//! Server-side HydraDragon Firewall YAML engine (`firewall_signatures/` + analyst `firewall/`).
//! Keeps EmergingThreats (`emerging-all.yaml`), legacy, monitored-site, and analyst rules
//! in the cloud instead of on every endpoint.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use daachorse::DoubleArrayAhoCorasick;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Default)]
pub struct FirewallCheckRequest {
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub ip_proto: Option<u8>,
    #[serde(default)]
    pub src_ip: Option<String>,
    #[serde(default)]
    pub dst_ip: Option<String>,
    #[serde(default)]
    pub src_port: u16,
    #[serde(default)]
    pub dst_port: u16,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub http_method: Option<String>,
    #[serde(default)]
    pub http_path: Option<String>,
    #[serde(default)]
    pub http_user_agent: Option<String>,
    #[serde(default)]
    pub http_content_type: Option<String>,
    #[serde(default)]
    pub http_referer: Option<String>,
    #[serde(default)]
    pub http_request_body: Option<String>,
    #[serde(default)]
    pub http_response_body: Option<String>,
    #[serde(default)]
    pub payload_b64: Option<String>,
    #[serde(default)]
    pub payload_len: Option<usize>,
    #[serde(default)]
    pub tcp_flags: Option<u8>,
    #[serde(default)]
    pub ja3: Option<String>,
    #[serde(default)]
    pub ja3s: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct FirewallCheckResult {
    pub matched: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rule_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub action: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_request_body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_response_body: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RuleProto {
    Http,
    Https,
    Udp,
    Tcp,
    Icmp,
    Arp,
    Any,
}

impl RuleProto {
    fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "http" => Self::Http,
            "https" => Self::Https,
            "udp" => Self::Udp,
            "tcp" => Self::Tcp,
            "icmp" => Self::Icmp,
            "arp" => Self::Arp,
            _ => Self::Any,
        }
    }

    fn matches(
        &self,
        req_proto: &str,
        ip_proto: Option<u8>,
        src_port: u16,
        dst_port: u16,
        has_tls: bool,
    ) -> bool {
        let rp = req_proto.trim().to_ascii_lowercase();
        let is_tcp = rp == "tcp" || rp == "http" || rp == "https" || ip_proto == Some(6);
        let is_udp = rp == "udp" || ip_proto == Some(17);
        let is_icmp = rp == "icmp" || ip_proto == Some(1) || ip_proto == Some(58);
        match self {
            Self::Any => true,
            Self::Tcp => is_tcp,
            Self::Udp => is_udp,
            Self::Icmp => is_icmp,
            Self::Http => rp == "http" || (is_tcp && (dst_port == 80 || src_port == 80)),
            Self::Https => {
                rp == "https" || (is_tcp && (has_tls || dst_port == 443 || src_port == 443))
            }
            Self::Arp => rp == "arp",
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct YamlIpMatcher {
    #[serde(default)]
    addresses: Vec<String>,
    #[serde(default)]
    cidr_ranges: Vec<String>,
}

struct CompiledIpMatcher {
    any: bool,
    exact: Vec<IpAddr>,
    v4_nets: Vec<(u32, u32)>,
    v6_nets: Vec<(u128, u128)>,
}

impl CompiledIpMatcher {
    fn from_yaml(m: YamlIpMatcher) -> Option<Self> {
        if m.addresses.is_empty() && m.cidr_ranges.is_empty() {
            return None;
        }
        let mut any = false;
        let mut exact = Vec::new();
        for a in m.addresses {
            let t = a.trim();
            if t == "*" || t.eq_ignore_ascii_case("any") {
                any = true;
            } else if let Ok(ip) = t.parse::<IpAddr>() {
                exact.push(ip);
            }
        }
        let mut v4_nets = Vec::new();
        let mut v6_nets = Vec::new();
        for c in m.cidr_ranges {
            let Some((net, bits)) = c.trim().split_once('/') else {
                continue;
            };
            let Ok(prefix) = bits.parse::<u32>() else {
                continue;
            };
            if let Ok(ip4) = net.parse::<Ipv4Addr>() {
                if prefix <= 32 {
                    let mask = if prefix == 0 {
                        0
                    } else {
                        !0u32 << (32 - prefix)
                    };
                    v4_nets.push((u32::from(ip4) & mask, mask));
                }
            } else if let Ok(ip6) = net.parse::<Ipv6Addr>() {
                if prefix <= 128 {
                    let mask = if prefix == 0 {
                        0
                    } else {
                        !0u128 << (128 - prefix)
                    };
                    v6_nets.push((u128::from(ip6) & mask, mask));
                }
            }
        }
        Some(Self {
            any,
            exact,
            v4_nets,
            v6_nets,
        })
    }

    fn matches(&self, ip: Option<IpAddr>) -> bool {
        if self.any {
            return true;
        }
        let Some(ip) = ip else {
            return false;
        };
        if self.exact.contains(&ip) {
            return true;
        }
        match ip {
            IpAddr::V4(v4) => {
                let n = u32::from(v4);
                self.v4_nets.iter().any(|&(net, mask)| (n & mask) == net)
            }
            IpAddr::V6(v6) => {
                let n = u128::from(v6);
                self.v6_nets.iter().any(|&(net, mask)| (n & mask) == net)
            }
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct YamlPortMatcher {
    #[serde(default)]
    ports: Vec<u16>,
    #[serde(default)]
    ranges: Vec<(u16, u16)>,
    #[serde(default)]
    excluded_ports: Vec<u16>,
}

impl YamlPortMatcher {
    fn is_trivial(&self) -> bool {
        self.ports.is_empty() && self.ranges.is_empty() && self.excluded_ports.is_empty()
    }

    fn matches(&self, port: u16) -> bool {
        if self.excluded_ports.contains(&port) {
            return false;
        }
        if self.ports.is_empty() && self.ranges.is_empty() {
            return true;
        }
        self.ports.contains(&port) || self.ranges.iter().any(|&(s, e)| port >= s && port <= e)
    }
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct YamlDomainMatcher {
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    case_insensitive: bool,
    #[serde(default)]
    subdomains: bool,
}

impl YamlDomainMatcher {
    fn matches(&self, host: Option<&str>) -> bool {
        if self.domains.is_empty() {
            return true;
        }
        let Some(host) = host else {
            return false;
        };
        let host_cmp: std::borrow::Cow<'_, str> = if self.case_insensitive {
            std::borrow::Cow::Owned(host.to_ascii_lowercase())
        } else {
            std::borrow::Cow::Borrowed(host)
        };
        for pattern in &self.domains {
            let pat_cmp: std::borrow::Cow<'_, str> = if self.case_insensitive {
                std::borrow::Cow::Owned(pattern.to_ascii_lowercase())
            } else {
                std::borrow::Cow::Borrowed(pattern.as_str())
            };
            if wildcard_match(&pat_cmp, &host_cmp, self.subdomains) {
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct YamlUrlMatcher {
    #[serde(default)]
    patterns: Vec<String>,
}

impl YamlUrlMatcher {
    fn matches(&self, url: Option<&str>) -> bool {
        if self.patterns.is_empty() {
            return true;
        }
        let Some(u) = url else {
            return false;
        };
        let u_lower = u.to_ascii_lowercase();
        self.patterns
            .iter()
            .any(|p| wildcard_match(&p.to_ascii_lowercase(), &u_lower, false))
    }
}

fn wildcard_match(pattern: &str, text: &str, subdomains: bool) -> bool {
    if pattern == "*" || pattern == "any" {
        return true;
    }
    if !pattern.contains('*') {
        if subdomains && (text == pattern || text.ends_with(&format!(".{pattern}"))) {
            return true;
        }
        return text == pattern;
    }
    if let Some(rest) = pattern.strip_prefix("*.") {
        if !rest.contains('*') {
            return text.ends_with(&pattern[1..]) || text == rest;
        }
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut pos = 0usize;
    if let Some(first) = parts.first().filter(|p| !p.is_empty()) {
        if !text.starts_with(first) {
            return false;
        }
        pos = first.len();
    }
    let last_idx = parts.len() - 1;
    for part in &parts[1..last_idx] {
        if part.is_empty() {
            continue;
        }
        let Some(found) = text[pos..].find(part) else {
            return false;
        };
        pos += found + part.len();
    }
    let last = parts[last_idx];
    last.is_empty() || text[pos..].ends_with(last)
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct YamlContentMatcher {
    #[serde(default)]
    literal: String,
    #[serde(default)]
    case_insensitive: bool,
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct YamlHexContent {
    #[serde(default)]
    hex: String,
    #[serde(default)]
    case_insensitive: bool,
    #[serde(default)]
    offset: Option<usize>,
    #[serde(default)]
    depth: Option<usize>,
    #[serde(default)]
    startswith: bool,
    #[serde(default)]
    endswith: bool,
    #[serde(default)]
    distance: Option<isize>,
    #[serde(default)]
    within: Option<usize>,
    #[serde(default)]
    negated: bool,
    #[serde(default)]
    buffer: Option<String>,
    #[serde(default)]
    url_decode: bool,
}

struct CompiledHexContent {
    bytes: Vec<u8>,
    lower_bytes: Vec<u8>,
    case_insensitive: bool,
    offset: Option<usize>,
    depth: Option<usize>,
    startswith: bool,
    endswith: bool,
    distance: Option<isize>,
    within: Option<usize>,
    negated: bool,
    buffer: Option<String>,
    url_decode: bool,
}

impl CompiledHexContent {
    fn from_yaml(h: YamlHexContent) -> Option<Self> {
        let bytes = decode_hex_bytes(&h.hex)?;
        let lower_bytes = if h.case_insensitive {
            bytes.iter().map(|b| b.to_ascii_lowercase()).collect()
        } else {
            Vec::new()
        };
        Some(Self {
            bytes,
            lower_bytes,
            case_insensitive: h.case_insensitive,
            offset: h.offset,
            depth: h.depth,
            startswith: h.startswith,
            endswith: h.endswith,
            distance: h.distance,
            within: h.within,
            negated: h.negated,
            buffer: h.buffer,
            url_decode: h.url_decode,
        })
    }

    fn find_match_in(&self, payload: &[u8], anchor_pos: Option<usize>) -> Option<(usize, usize)> {
        let decoded;
        let payload = if self.url_decode {
            decoded = percent_decode(payload);
            &decoded[..]
        } else {
            payload
        };
        if self.bytes.is_empty() {
            return if self.negated { None } else { Some((0, 0)) };
        }

        let base_start = if let (Some(anchor), Some(dist)) = (anchor_pos, self.distance) {
            if dist < 0 {
                anchor.saturating_sub(dist.unsigned_abs())
            } else {
                anchor.saturating_add(dist as usize)
            }
        } else {
            self.offset.unwrap_or(0)
        };
        if base_start >= payload.len() {
            return if self.negated {
                Some((anchor_pos.unwrap_or(0), anchor_pos.unwrap_or(0)))
            } else {
                None
            };
        }

        let end = if let (Some(anchor), Some(w)) = (anchor_pos, self.within) {
            anchor.saturating_add(w).min(payload.len())
        } else if let Some(d) = self.depth {
            base_start.saturating_add(d).min(payload.len())
        } else {
            payload.len()
        };
        if base_start >= end || (end - base_start) < self.bytes.len() {
            return if self.negated {
                Some((anchor_pos.unwrap_or(0), anchor_pos.unwrap_or(0)))
            } else {
                None
            };
        }

        let window = &payload[base_start..end];
        let nlen = self.bytes.len();
        let found = if self.startswith && self.endswith {
            let m = if self.case_insensitive {
                window.eq_ignore_ascii_case(&self.bytes)
            } else {
                window == self.bytes.as_slice()
            };
            m.then_some((base_start, base_start + nlen))
        } else if self.startswith {
            let prefix = &window[..nlen];
            let m = if self.case_insensitive {
                prefix.eq_ignore_ascii_case(&self.bytes)
            } else {
                prefix == self.bytes.as_slice()
            };
            m.then_some((base_start, base_start + nlen))
        } else if self.endswith {
            let suffix = &window[window.len() - nlen..];
            let m = if self.case_insensitive {
                suffix.eq_ignore_ascii_case(&self.bytes)
            } else {
                suffix == self.bytes.as_slice()
            };
            m.then(|| (end - nlen, end))
        } else if self.case_insensitive {
            window
                .windows(nlen)
                .position(|w| {
                    w.iter()
                        .map(|b| b.to_ascii_lowercase())
                        .eq(self.lower_bytes.iter().copied())
                })
                .map(|idx| (base_start + idx, base_start + idx + nlen))
        } else {
            window
                .windows(nlen)
                .position(|w| w == self.bytes.as_slice())
                .map(|idx| (base_start + idx, base_start + idx + nlen))
        };

        if self.negated {
            if found.is_some() {
                None
            } else {
                Some((anchor_pos.unwrap_or(0), anchor_pos.unwrap_or(0)))
            }
        } else {
            found
        }
    }
}

fn decode_hex_bytes(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for tok in s.split_whitespace() {
        let b = u8::from_str_radix(tok, 16).ok()?;
        out.push(b);
    }
    Some(out)
}

fn percent_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%' && i + 2 < input.len() {
            if let Ok(s) = std::str::from_utf8(&input[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(s, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct YamlRegexMatcher {
    pattern: String,
    #[serde(default)]
    case_insensitive: bool,
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct YamlJsonMatcher {
    key: String,
    #[serde(default)]
    value: String,
}

impl YamlJsonMatcher {
    fn matches(&self, text: &str) -> bool {
        let trimmed = text.trim();
        if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
            return false;
        }
        trimmed.contains(&format!("\"{}\"", self.key)) && trimmed.contains(&self.value)
    }
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct YamlDsizeMatcher {
    #[serde(default)]
    min: Option<usize>,
    #[serde(default)]
    max: Option<usize>,
    #[serde(default)]
    exact: Option<usize>,
    #[serde(default)]
    mod_divisor: Option<usize>,
    #[serde(default)]
    mod_offset: Option<usize>,
}

impl YamlDsizeMatcher {
    fn matches(&self, size: usize) -> bool {
        if let Some(exact) = self.exact {
            if size != exact {
                return false;
            }
        }
        if let Some(min) = self.min {
            if size < min {
                return false;
            }
        }
        if let Some(max) = self.max {
            if size > max {
                return false;
            }
        }
        if let (Some(div), Some(rem)) = (self.mod_divisor, self.mod_offset) {
            if div == 0 || (size % div) != rem {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct YamlIsDataAt {
    #[serde(default)]
    offset: usize,
    #[serde(default)]
    negated: bool,
}

fn default_true() -> bool {
    true
}

fn default_action() -> String {
    "block".to_string()
}

#[derive(Debug, Serialize, Deserialize)]
struct YamlRule {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    private: bool,
    #[serde(default)]
    protocol: String,
    #[serde(default = "default_action")]
    action: String,
    #[serde(default)]
    condition_logic: String,
    #[serde(default)]
    encoding: String,
    #[serde(default)]
    src_ip: Option<YamlIpMatcher>,
    #[serde(default)]
    dst_ip: Option<YamlIpMatcher>,
    #[serde(default)]
    src_port: Option<YamlPortMatcher>,
    #[serde(default)]
    dst_port: Option<YamlPortMatcher>,
    #[serde(default)]
    domain: Option<YamlDomainMatcher>,
    #[serde(default)]
    url: Option<YamlUrlMatcher>,
    #[serde(default)]
    content: Option<YamlContentMatcher>,
    #[serde(default)]
    contents: Vec<YamlHexContent>,
    #[serde(default)]
    regex: Option<YamlRegexMatcher>,
    #[serde(default)]
    http_request_body: Option<Vec<String>>,
    #[serde(default)]
    http_response_body: Option<Vec<String>>,
    #[serde(default)]
    json_match: Option<YamlJsonMatcher>,
    #[serde(default)]
    ip_proto: Option<u8>,
    #[serde(default)]
    dsize: Option<YamlDsizeMatcher>,
    #[serde(default)]
    bsize: Option<YamlDsizeMatcher>,
    #[serde(default)]
    urilen: Option<YamlDsizeMatcher>,
    #[serde(default)]
    isdataat: Vec<YamlIsDataAt>,
    #[serde(default)]
    tcp_flags: Option<String>,
    #[serde(default)]
    flowbits: Vec<YamlFlowbit>,
    #[serde(default)]
    ja3_hash: Option<String>,
    #[serde(default)]
    ja3s_hash: Option<String>,
    #[serde(default)]
    ja3_hashes: Vec<String>,
    #[serde(default)]
    ja3s_hashes: Vec<String>,
    #[serde(default)]
    change_request_body: Option<String>,
    #[serde(default)]
    change_response_body: Option<String>,
}

/// One `flowbits:` entry of a Suricata-style rule (converted from emerging-all.rules).
#[derive(Debug, Serialize, Deserialize, Default, Clone)]
struct YamlFlowbit {
    #[serde(default)]
    op: String,
    #[serde(default)]
    flag: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct YamlRuleFile {
    #[serde(default)]
    rules: Vec<YamlRule>,
    #[serde(default)]
    monitored_sites: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EncodingKind {
    Plain,
    Base64,
    Hex,
    Reverse,
}

impl EncodingKind {
    fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "base64" => Self::Base64,
            "hex" => Self::Hex,
            "reverse" => Self::Reverse,
            _ => Self::Plain,
        }
    }

    fn decode(&self, data: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::Plain => Some(data.to_vec()),
            Self::Reverse => Some(data.iter().rev().copied().collect()),
            Self::Base64 => STANDARD.decode(String::from_utf8_lossy(data).trim()).ok(),
            Self::Hex => {
                let s: String = String::from_utf8_lossy(data)
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                if s.len() % 2 != 0 {
                    return None;
                }
                let mut out = Vec::with_capacity(s.len() / 2);
                for i in (0..s.len()).step_by(2) {
                    out.push(u8::from_str_radix(&s[i..i + 2], 16).ok()?);
                }
                Some(out)
            }
        }
    }
}

struct CompiledRule {
    name: String,
    description: String,
    severity: Option<String>,
    protocol: RuleProto,
    action: String,
    /// Converter encoding of Suricata `flowbits:noalert`: the rule takes part
    /// in flowbit state transitions but never emits an alert itself.
    private: bool,
    or_logic: bool,
    encoding: EncodingKind,
    src_ip: Option<CompiledIpMatcher>,
    dst_ip: Option<CompiledIpMatcher>,
    src_port: Option<YamlPortMatcher>,
    dst_port: Option<YamlPortMatcher>,
    domain: Option<YamlDomainMatcher>,
    url: Option<YamlUrlMatcher>,
    content: Option<(Vec<u8>, bool)>,
    contents: Vec<CompiledHexContent>,
    regex_src: Option<(String, bool)>,
    regex_compiled: OnceLock<Option<Regex>>,
    http_request_body: Option<Vec<String>>,
    http_response_body: Option<Vec<String>>,
    json_match: Option<YamlJsonMatcher>,
    ip_proto: Option<u8>,
    dsize: Option<YamlDsizeMatcher>,
    bsize: Option<YamlDsizeMatcher>,
    urilen: Option<YamlDsizeMatcher>,
    isdataat: Vec<YamlIsDataAt>,
    tcp_flags: Option<String>,
    flowbit_isset: Vec<String>,
    flowbit_isnotset: Vec<String>,
    flowbit_set: Vec<String>,
    flowbit_unset: Vec<String>,
    flowbit_toggle: Vec<String>,
    ja3_any_hashes: Vec<String>,
    ja3_hashes: Vec<String>,
    ja3s_hashes: Vec<String>,
    change_request_body: Option<String>,
    change_response_body: Option<String>,
}

fn normalize_md5_hash(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.len() != 32 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

impl CompiledRule {
    fn from_yaml(r: YamlRule) -> Option<Self> {
        // `private: true` rules are NOT dropped: they are Suricata
        // `flowbits:noalert` helpers that arm flowbits for the chained alert
        // rules (e.g. ET JA3 client hash -> JA3S server response).
        if !r.enabled || r.name.trim().is_empty() {
            return None;
        }
        let protocol = RuleProto::parse(&r.protocol);
        let action = if r.action.trim().is_empty() {
            "block".to_string()
        } else {
            r.action.trim().to_ascii_lowercase()
        };
        let or_logic = r.condition_logic.trim().eq_ignore_ascii_case("or");
        let encoding = EncodingKind::parse(&r.encoding);
        let src_ip = r.src_ip.and_then(CompiledIpMatcher::from_yaml);
        let dst_ip = r.dst_ip.and_then(CompiledIpMatcher::from_yaml);
        let src_port = r.src_port.filter(|p| !p.is_trivial());
        let dst_port = r.dst_port.filter(|p| !p.is_trivial());
        let content = r.content.filter(|c| !c.literal.is_empty()).map(|c| {
            let b = if c.case_insensitive {
                c.literal.to_ascii_lowercase().into_bytes()
            } else {
                c.literal.into_bytes()
            };
            (b, c.case_insensitive)
        });
        let regex_src = r
            .regex
            .filter(|re| !re.pattern.is_empty())
            .map(|re| (re.pattern, re.case_insensitive));
        let ja3_any_hashes: Vec<String> = r
            .ja3_hash
            .as_deref()
            .and_then(normalize_md5_hash)
            .into_iter()
            .collect();
        let mut ja3_hashes: Vec<String> = r
            .ja3_hashes
            .iter()
            .filter_map(|h| normalize_md5_hash(h))
            .collect();
        let mut ja3s_hashes: Vec<String> = r
            .ja3s_hash
            .as_deref()
            .and_then(normalize_md5_hash)
            .into_iter()
            .collect();
        ja3s_hashes.extend(r.ja3s_hashes.iter().filter_map(|h| normalize_md5_hash(h)));

        let mut contents: Vec<CompiledHexContent> = Vec::new();
        for c in r
            .contents
            .into_iter()
            .filter_map(CompiledHexContent::from_yaml)
        {
            if !c.negated {
                if let Some(ref buf_name) = c.buffer {
                    if let Some(hash) = std::str::from_utf8(&c.bytes)
                        .ok()
                        .and_then(normalize_md5_hash)
                    {
                        match buf_name.as_str() {
                            "ja3_hash" | "ja3.hash" => {
                                ja3_hashes.push(hash);
                                continue;
                            }
                            "ja3s_hash" | "ja3s.hash" => {
                                ja3s_hashes.push(hash);
                                continue;
                            }
                            _ => {}
                        }
                    }
                }
            }
            contents.push(c);
        }

        Some(Self {
            name: r.name,
            description: r.description,
            severity: r.severity,
            protocol,
            action,
            private: r.private,
            or_logic,
            encoding,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            domain: r.domain,
            url: r.url,
            content,
            contents,
            regex_src,
            regex_compiled: OnceLock::new(),
            http_request_body: r.http_request_body.filter(|v| !v.is_empty()),
            http_response_body: r.http_response_body.filter(|v| !v.is_empty()),
            json_match: r.json_match,
            ip_proto: r.ip_proto,
            dsize: r.dsize,
            bsize: r.bsize,
            urilen: r.urilen,
            isdataat: r.isdataat,
            tcp_flags: r.tcp_flags,
            flowbit_isset: r
                .flowbits
                .iter()
                .filter(|f| f.op.eq_ignore_ascii_case("isset") && !f.flag.is_empty())
                .map(|f| f.flag.clone())
                .collect(),
            flowbit_isnotset: r
                .flowbits
                .iter()
                .filter(|f| f.op.eq_ignore_ascii_case("isnotset") && !f.flag.is_empty())
                .map(|f| f.flag.clone())
                .collect(),
            flowbit_set: r
                .flowbits
                .iter()
                .filter(|f| f.op.eq_ignore_ascii_case("set") && !f.flag.is_empty())
                .map(|f| f.flag.clone())
                .collect(),
            flowbit_unset: r
                .flowbits
                .iter()
                .filter(|f| f.op.eq_ignore_ascii_case("unset") && !f.flag.is_empty())
                .map(|f| f.flag.clone())
                .collect(),
            flowbit_toggle: r
                .flowbits
                .iter()
                .filter(|f| f.op.eq_ignore_ascii_case("toggle") && !f.flag.is_empty())
                .map(|f| f.flag.clone())
                .collect(),
            ja3_any_hashes,
            ja3_hashes,
            ja3s_hashes,
            change_request_body: r.change_request_body,
            change_response_body: r.change_response_body,
        })
    }

    fn regex(&self) -> Option<&Regex> {
        self.regex_compiled
            .get_or_init(|| {
                let (pat, ci) = self.regex_src.as_ref()?;
                let full = if *ci {
                    format!("(?i){pat}")
                } else {
                    pat.clone()
                };
                RegexBuilder::new(&full)
                    .size_limit(2 * 1024 * 1024)
                    .dfa_size_limit(2 * 1024 * 1024)
                    .build()
                    .ok()
            })
            .as_ref()
    }

    fn matches(&self, ctx: &EvalCtx<'_>) -> bool {
        let check = |cond: bool, has_match: &mut bool| -> Option<bool> {
            *has_match = true;
            if !self.or_logic && !cond {
                Some(false)
            } else if self.or_logic && cond {
                Some(true)
            } else {
                None
            }
        };

        let mut any_cond = false;

        if self.protocol != RuleProto::Any {
            let has_tls = ctx.ja3_lower.is_some() || ctx.ja3s_lower.is_some();
            if let Some(done) = check(
                self.protocol.matches(
                    &ctx.req.protocol,
                    ctx.req.ip_proto,
                    ctx.req.src_port,
                    ctx.req.dst_port,
                    has_tls,
                ),
                &mut any_cond,
            ) {
                return done;
            }
        }
        if let Some(ref ipm) = self.src_ip {
            if let Some(done) = check(ipm.matches(ctx.src_ip), &mut any_cond) {
                return done;
            }
        }
        if let Some(ref ipm) = self.dst_ip {
            if let Some(done) = check(ipm.matches(ctx.dst_ip), &mut any_cond) {
                return done;
            }
        }
        if let Some(ref pm) = self.src_port {
            if let Some(done) = check(pm.matches(ctx.req.src_port), &mut any_cond) {
                return done;
            }
        }
        if let Some(ref pm) = self.dst_port {
            if let Some(done) = check(pm.matches(ctx.req.dst_port), &mut any_cond) {
                return done;
            }
        }
        if let Some(ref dm) = self.domain {
            if let Some(done) = check(dm.matches(ctx.req.domain.as_deref()), &mut any_cond) {
                return done;
            }
        }
        if let Some(ref um) = self.url {
            if let Some(done) = check(um.matches(ctx.effective_url), &mut any_cond) {
                return done;
            }
        }
        if let Some((ref needle, ci)) = self.content {
            let decoded = self.encoding.decode(ctx.payload).unwrap_or_default();
            let hay = if ci {
                decoded
                    .iter()
                    .map(|b| b.to_ascii_lowercase())
                    .collect::<Vec<_>>()
            } else {
                decoded
            };
            let hit =
                !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle.as_slice());
            if let Some(done) = check(hit, &mut any_cond) {
                return done;
            }
        }
        if !self.contents.is_empty() {
            let mut last_end: Option<usize> = None;
            let mut all_ok = true;
            for c in &self.contents {
                let target_buf: &[u8] = match c.buffer.as_deref() {
                    Some("http_method") => ctx.req.http_method.as_deref().unwrap_or("").as_bytes(),
                    Some("http_path") | Some("http_uri") => ctx
                        .req
                        .http_path
                        .as_deref()
                        .or(ctx.effective_url)
                        .unwrap_or("")
                        .as_bytes(),
                    Some("http_host") => ctx.req.domain.as_deref().unwrap_or("").as_bytes(),
                    Some("http_user_agent") => {
                        ctx.req.http_user_agent.as_deref().unwrap_or("").as_bytes()
                    }
                    Some("http_referer") => {
                        ctx.req.http_referer.as_deref().unwrap_or("").as_bytes()
                    }
                    Some("http_content_type") => ctx
                        .req
                        .http_content_type
                        .as_deref()
                        .unwrap_or("")
                        .as_bytes(),
                    Some("http_request_body") => ctx
                        .req
                        .http_request_body
                        .as_deref()
                        .unwrap_or("")
                        .as_bytes(),
                    Some("http_response_body") => ctx
                        .req
                        .http_response_body
                        .as_deref()
                        .unwrap_or("")
                        .as_bytes(),
                    Some("ja3_hash") | Some("ja3.hash") => ctx.ja3_lower.unwrap_or("").as_bytes(),
                    Some("ja3s_hash") | Some("ja3s.hash") => {
                        ctx.ja3s_lower.unwrap_or("").as_bytes()
                    }
                    _ => ctx.payload,
                };
                if let Some((_, m_end)) = c.find_match_in(target_buf, last_end) {
                    if !c.negated {
                        last_end = Some(m_end);
                    }
                } else {
                    all_ok = false;
                    break;
                }
            }
            if let Some(done) = check(all_ok, &mut any_cond) {
                return done;
            }
        }
        if self.regex_src.is_some() {
            let decoded = self.encoding.decode(ctx.payload).unwrap_or_default();
            let text = String::from_utf8_lossy(&decoded);
            let hit = self.regex().is_some_and(|re| re.is_match(&text));
            if let Some(done) = check(hit, &mut any_cond) {
                return done;
            }
        }
        if let Some(ref patterns) = self.http_request_body {
            let body = ctx.req.http_request_body.as_deref().unwrap_or("");
            let hit = patterns.iter().any(|p| body.contains(p.as_str()));
            if let Some(done) = check(hit, &mut any_cond) {
                return done;
            }
        }
        if let Some(ref patterns) = self.http_response_body {
            let body = ctx.req.http_response_body.as_deref().unwrap_or("");
            let hit = patterns.iter().any(|p| body.contains(p.as_str()));
            if let Some(done) = check(hit, &mut any_cond) {
                return done;
            }
        }
        if let Some(ref jm) = self.json_match {
            let hit = (!ctx.payload.is_empty()
                && jm.matches(&String::from_utf8_lossy(ctx.payload)))
                || ctx
                    .req
                    .http_request_body
                    .as_deref()
                    .is_some_and(|b| jm.matches(b))
                || ctx
                    .req
                    .http_response_body
                    .as_deref()
                    .is_some_and(|b| jm.matches(b));
            if let Some(done) = check(hit, &mut any_cond) {
                return done;
            }
        }
        if let Some(proto) = self.ip_proto {
            let hit = ctx.req.ip_proto == Some(proto);
            if let Some(done) = check(hit, &mut any_cond) {
                return done;
            }
        }
        if let Some(ref tf) = self.tcp_flags {
            let hit = if ctx.req.ip_proto == Some(6) {
                ctx.req
                    .tcp_flags
                    .is_some_and(|actual| matches_tcp_flags(actual, tf))
            } else {
                true
            };
            if let Some(done) = check(hit, &mut any_cond) {
                return done;
            }
        }
        if let Some(ref ds) = self.dsize {
            if let Some(done) = check(ds.matches(ctx.payload_len), &mut any_cond) {
                return done;
            }
        }
        if let Some(ref bs) = self.bsize {
            if let Some(done) = check(bs.matches(ctx.payload.len()), &mut any_cond) {
                return done;
            }
        }
        if let Some(ref ul) = self.urilen {
            let len = ctx
                .effective_url
                .map(str::len)
                .or_else(|| ctx.req.http_path.as_deref().map(str::len))
                .unwrap_or(0);
            if let Some(done) = check(ul.matches(len), &mut any_cond) {
                return done;
            }
        }
        for ida in &self.isdataat {
            let has_data = ctx.payload.len() > ida.offset;
            let hit = if ida.negated { !has_data } else { has_data };
            if let Some(done) = check(hit, &mut any_cond) {
                return done;
            }
        }
        if !self.ja3_any_hashes.is_empty() {
            let hit = ctx
                .ja3_lower
                .is_some_and(|j| self.ja3_any_hashes.iter().any(|h| h == j))
                || ctx
                    .ja3s_lower
                    .is_some_and(|js| self.ja3_any_hashes.iter().any(|h| h == js));
            if let Some(done) = check(hit, &mut any_cond) {
                return done;
            }
        }
        if !self.ja3_hashes.is_empty() {
            let hit = ctx
                .ja3_lower
                .is_some_and(|j| self.ja3_hashes.iter().any(|h| h == j));
            if let Some(done) = check(hit, &mut any_cond) {
                return done;
            }
        }
        if !self.ja3s_hashes.is_empty() {
            let hit = ctx
                .ja3s_lower
                .is_some_and(|js| self.ja3s_hashes.iter().any(|h| h == js));
            if let Some(done) = check(hit, &mut any_cond) {
                return done;
            }
        }

        if self.or_logic { false } else { any_cond }
    }
}

fn matches_tcp_flags(actual_flags: u8, rule_flags: &str) -> bool {
    let trimmed = rule_flags.trim();
    if trimmed.is_empty() {
        return true;
    }
    let (modifier, flag_chars) = if trimmed.starts_with('!') {
        (Some("!"), &trimmed[1..])
    } else if trimmed.starts_with('*') {
        (Some("*"), &trimmed[1..])
    } else if trimmed.starts_with('+') {
        (Some("+"), &trimmed[1..])
    } else {
        (None, trimmed)
    };
    let mut target_mask = 0u8;
    for ch in flag_chars.chars() {
        match ch.to_ascii_uppercase() {
            'F' => target_mask |= 0x01,
            'S' => target_mask |= 0x02,
            'R' => target_mask |= 0x04,
            'P' => target_mask |= 0x08,
            'A' => target_mask |= 0x10,
            'U' => target_mask |= 0x20,
            'E' => target_mask |= 0x40,
            'C' => target_mask |= 0x80,
            _ => {}
        }
    }
    match modifier {
        Some("!") => (actual_flags & target_mask) == 0,
        Some("*") => (actual_flags & target_mask) != 0,
        Some("+") => (actual_flags & target_mask) == target_mask,
        None => (actual_flags & 0x3F) == (target_mask & 0x3F),
        _ => (actual_flags & target_mask) == target_mask,
    }
}

struct EvalCtx<'a> {
    req: &'a FirewallCheckRequest,
    src_ip: Option<IpAddr>,
    dst_ip: Option<IpAddr>,
    effective_url: Option<&'a str>,
    payload: &'a [u8],
    payload_len: usize,
    ja3_lower: Option<&'a str>,
    ja3s_lower: Option<&'a str>,
}

struct AcIndex {
    ac: Option<DoubleArrayAhoCorasick<u32>>,
    rules: Vec<Box<[usize]>>,
}

impl AcIndex {
    fn build(map: HashMap<Vec<u8>, Vec<usize>>) -> Self {
        if map.is_empty() {
            return Self {
                ac: None,
                rules: Vec::new(),
            };
        }
        let mut entries = Vec::with_capacity(map.len());
        let mut rules = Vec::with_capacity(map.len());
        for (idx, (pat, rids)) in map.into_iter().enumerate() {
            if pat.is_empty() {
                continue;
            }
            entries.push((pat, idx as u32));
            rules.push(rids.into_boxed_slice());
        }
        let ac = DoubleArrayAhoCorasick::<u32>::with_values(entries).ok();
        Self { ac, rules }
    }

    fn collect(&self, haystack: &[u8], out: &mut Vec<usize>) {
        let Some(ref ac) = self.ac else { return };
        if haystack.is_empty() {
            return;
        }
        for mat in ac.find_overlapping_iter(haystack) {
            if let Some(ids) = self.rules.get(mat.value() as usize) {
                out.extend_from_slice(ids);
            }
        }
    }
}

pub struct FirewallRuleIndex {
    rules: Vec<CompiledRule>,
    monitored_sites: Vec<String>,
    domain_ac: AcIndex,
    url_ac: AcIndex,
    bytes_ac_cs: AcIndex,
    bytes_ac_ci: AcIndex,
    ja3_map: HashMap<String, Vec<usize>>,
    ja3s_map: HashMap<String, Vec<usize>>,
    fallback_rules: Vec<usize>,
}

impl Default for FirewallRuleIndex {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            monitored_sites: Vec::new(),
            domain_ac: AcIndex {
                ac: None,
                rules: Vec::new(),
            },
            url_ac: AcIndex {
                ac: None,
                rules: Vec::new(),
            },
            bytes_ac_cs: AcIndex {
                ac: None,
                rules: Vec::new(),
            },
            bytes_ac_ci: AcIndex {
                ac: None,
                rules: Vec::new(),
            },
            ja3_map: HashMap::new(),
            ja3s_map: HashMap::new(),
            fallback_rules: Vec::new(),
        }
    }
}

fn longest_literal(pattern: &str, trim_dots: bool) -> Option<String> {
    let best = pattern
        .split('*')
        .map(|s| if trim_dots { s.trim_matches('.') } else { s })
        .filter(|s| s.len() >= 2)
        .max_by_key(|s| s.len())?;
    Some(best.to_ascii_lowercase())
}

fn compile_index(rules: Vec<CompiledRule>, monitored_sites: Vec<String>) -> FirewallRuleIndex {
    let mut domain_map: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
    let mut url_map: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
    let mut bytes_cs_map: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
    let mut bytes_ci_map: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
    let mut ja3_map: HashMap<String, Vec<usize>> = HashMap::new();
    let mut ja3s_map: HashMap<String, Vec<usize>> = HashMap::new();
    let mut fallback_rules = Vec::new();

    for (idx, r) in rules.iter().enumerate() {
        if r.or_logic {
            fallback_rules.push(idx);
            continue;
        }
        let mut indexed = false;

        if !r.ja3_any_hashes.is_empty() || !r.ja3_hashes.is_empty() || !r.ja3s_hashes.is_empty() {
            for h in r.ja3_any_hashes.iter().chain(r.ja3_hashes.iter()) {
                ja3_map.entry(h.clone()).or_default().push(idx);
            }
            for h in r.ja3_any_hashes.iter().chain(r.ja3s_hashes.iter()) {
                ja3s_map.entry(h.clone()).or_default().push(idx);
            }
            indexed = true;
        }

        if !indexed {
            if let Some(ref dm) = r.domain {
                if !dm.domains.is_empty()
                    && dm
                        .domains
                        .iter()
                        .all(|p| longest_literal(p, true).is_some())
                {
                    for p in &dm.domains {
                        if let Some(lit) = longest_literal(p, true) {
                            domain_map.entry(lit.into_bytes()).or_default().push(idx);
                        }
                    }
                    indexed = true;
                }
            }
        }

        if !indexed {
            if let Some(ref um) = r.url {
                if !um.patterns.is_empty()
                    && um
                        .patterns
                        .iter()
                        .all(|p| longest_literal(p, false).is_some())
                {
                    for p in &um.patterns {
                        if let Some(lit) = longest_literal(p, false) {
                            url_map.entry(lit.into_bytes()).or_default().push(idx);
                        }
                    }
                    indexed = true;
                }
            }
        }

        if !indexed {
            // Pick the longest non-negated raw-byte pattern (no url_decode) for prefiltering.
            if let Some(best) = r
                .contents
                .iter()
                .filter(|c| !c.negated && !c.url_decode && c.bytes.len() >= 2)
                .max_by_key(|c| c.bytes.len())
            {
                if best.case_insensitive {
                    bytes_ci_map
                        .entry(best.lower_bytes.clone())
                        .or_default()
                        .push(idx);
                } else {
                    bytes_cs_map
                        .entry(best.bytes.clone())
                        .or_default()
                        .push(idx);
                }
                indexed = true;
            } else if let Some((ref lit, ci)) = r.content {
                if lit.len() >= 2 && r.encoding == EncodingKind::Plain {
                    if ci {
                        bytes_ci_map.entry(lit.clone()).or_default().push(idx);
                    } else {
                        bytes_cs_map.entry(lit.clone()).or_default().push(idx);
                    }
                    indexed = true;
                }
            }
        }

        if !indexed {
            fallback_rules.push(idx);
        }
    }

    FirewallRuleIndex {
        domain_ac: AcIndex::build(domain_map),
        url_ac: AcIndex::build(url_map),
        bytes_ac_cs: AcIndex::build(bytes_cs_map),
        bytes_ac_ci: AcIndex::build(bytes_ci_map),
        ja3_map,
        ja3s_map,
        fallback_rules,
        rules,
        monitored_sites,
    }
}

/// Builds an isolated rule index from raw YAML text (useful for tests or ad-hoc evaluation).
#[cfg(test)]
pub fn build_index_from_yaml_str(yaml_body: &str) -> Result<FirewallRuleIndex, String> {
    let rf = yaml_serde::from_str::<YamlRuleFile>(yaml_body)
        .map_err(|e| format!("firewall YAML parse error: {e}"))?;
    let rules = rf
        .rules
        .into_iter()
        .filter_map(CompiledRule::from_yaml)
        .collect();
    Ok(compile_index(rules, rf.monitored_sites))
}

#[derive(Serialize, Deserialize)]
struct FirewallRuleCache {
    version: u32,
    files: Vec<(String, u64, u64)>, // (canonical_path, len, mtime_secs)
    monitored_sites: Vec<String>,
    rules: Vec<(bool, YamlRule)>, // (is_emerging, rule)
}

const FIREWALL_CACHE_VERSION: u32 = 1;

fn file_fingerprint(path: &Path) -> Option<(String, u64, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let canon = std::fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned();
    Some((canon, meta.len(), mtime))
}

fn collect_top_yaml_files(shipped_dir: &Path, analyst_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if shipped_dir.is_dir() {
        let entry = shipped_dir.join("rules.yaml");
        if entry.is_file() {
            out.push(entry);
        }
        if let Ok(rd) = std::fs::read_dir(shipped_dir) {
            let mut rest: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            rest.sort();
            for p in rest {
                if p.is_file()
                    && p.extension()
                        .and_then(|x| x.to_str())
                        .is_some_and(|x| x.eq_ignore_ascii_case("yaml"))
                {
                    out.push(p);
                }
            }
        }
    }
    if analyst_dir.is_dir() {
        if let Ok(rd) = std::fs::read_dir(analyst_dir) {
            let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            files.sort();
            for p in files {
                if p.is_file()
                    && p.extension()
                        .and_then(|x| x.to_str())
                        .is_some_and(|x| x.eq_ignore_ascii_case("yaml"))
                {
                    out.push(p);
                }
            }
        }
    }
    out
}

fn try_load_rule_cache(
    cache_path: &Path,
    top_files: &[PathBuf],
) -> Option<FirewallRuleCache> {
    let f = std::fs::File::open(cache_path).ok()?;
    let cache: FirewallRuleCache =
        serde_json::from_reader(std::io::BufReader::with_capacity(4 * 1024 * 1024, f)).ok()?;
    if cache.version != FIREWALL_CACHE_VERSION {
        return None;
    }
    let cached_paths: HashSet<&str> = cache.files.iter().map(|(p, _, _)| p.as_str()).collect();
    for p in top_files {
        let (canon, _, _) = file_fingerprint(p)?;
        if !cached_paths.contains(canon.as_str()) {
            return None;
        }
    }
    for (p, len, mtime) in &cache.files {
        let (_, cur_len, cur_mtime) = file_fingerprint(Path::new(p))?;
        if cur_len != *len || cur_mtime != *mtime {
            return None;
        }
    }
    Some(cache)
}

fn save_rule_cache(cache_path: &Path, cache: &FirewallRuleCache) {
    let tmp = cache_path.with_extension("cache.tmp");
    let Ok(f) = std::fs::File::create(&tmp) else {
        return;
    };
    let mut w = std::io::BufWriter::with_capacity(4 * 1024 * 1024, f);
    if serde_json::to_writer(&mut w, cache).is_ok()
        && std::io::Write::flush(&mut w).is_ok()
    {
        drop(w);
        if std::fs::rename(&tmp, cache_path).is_err() {
            let _ = std::fs::remove_file(cache_path);
            let _ = std::fs::rename(&tmp, cache_path);
        }
    } else {
        let _ = std::fs::remove_file(&tmp);
    }
}

fn compile_yaml_rules_parallel(
    raw_rules: Vec<(bool, YamlRule)>,
    push_site: &mut impl FnMut(&str),
) -> Vec<CompiledRule> {
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 8);
    let compiled: Vec<CompiledRule> = if raw_rules.len() < 1000 || workers == 1 {
        raw_rules
            .into_iter()
            .filter_map(|(is_em, r)| {
                let c = CompiledRule::from_yaml(r)?;
                if !is_em && matches!(c.protocol, RuleProto::Http | RuleProto::Https) {
                    if let Some(ref dm) = c.domain {
                        for d in &dm.domains {
                            push_site(d);
                        }
                    }
                }
                Some(c)
            })
            .collect()
    } else {
        let total = raw_rules.len();
        let chunk_len = total.div_ceil(workers);
        let mut iter = raw_rules.into_iter();
        let mut chunks: Vec<Vec<(bool, YamlRule)>> = Vec::with_capacity(workers);
        loop {
            let c: Vec<_> = iter.by_ref().take(chunk_len).collect();
            if c.is_empty() {
                break;
            }
            chunks.push(c);
        }
        let mut parts = Vec::with_capacity(chunks.len());
        std::thread::scope(|s| {
            let handles: Vec<_> = chunks
                .into_iter()
                .map(|chunk| {
                    s.spawn(move || {
                        chunk
                            .into_iter()
                            .filter_map(|(is_em, r)| {
                                CompiledRule::from_yaml(r).map(|c| (is_em, c))
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            for h in handles {
                if let Ok(p) = h.join() {
                    parts.push(p);
                }
            }
        });
        let mut out = Vec::with_capacity(total);
        for p in parts {
            for (is_em, c) in p {
                if !is_em && matches!(c.protocol, RuleProto::Http | RuleProto::Https) {
                    if let Some(ref dm) = c.domain {
                        for d in &dm.domains {
                            push_site(d);
                        }
                    }
                }
                out.push(c);
            }
        }
        return out;
    };
    compiled
}

fn build_index_from_dirs(
    shipped_dir: &Path,
    analyst_dir: &Path,
    cache_path: Option<&Path>,
) -> (FirewallRuleIndex, bool) {
    let started = Instant::now();
    let top_files = collect_top_yaml_files(shipped_dir, analyst_dir);
    let mut monitored_sites = Vec::new();
    let mut seen_sites: HashSet<String> = HashSet::new();
    let mut push_site = |site: &str| {
        let clean = site.trim();
        if clean.is_empty() || clean == "*" || clean.eq_ignore_ascii_case("any") {
            return;
        }
        if seen_sites.insert(clean.to_ascii_lowercase()) {
            monitored_sites.push(clean.to_string());
        }
    };

    if let Some(cp) = cache_path {
        if let Some(cached) = try_load_rule_cache(cp, &top_files) {
            for site in cached.monitored_sites {
                push_site(&site);
            }
            let rules = compile_yaml_rules_parallel(cached.rules, &mut push_site);
            let index = compile_index(rules, monitored_sites);
            eprintln!(
                "[firewall] loaded {} active rules ({} monitored sites, {} fallback, cached) in {} ms",
                index.rules.len(),
                index.monitored_sites.len(),
                index.fallback_rules.len(),
                started.elapsed().as_millis()
            );
            return (index, true);
        }
    }

    let mut raw_rules: Vec<(bool, YamlRule)> = Vec::new();
    let mut visited: HashSet<PathBuf> = HashSet::new();
    let mut fingerprints: Vec<(String, u64, u64)> = Vec::new();
    {
        let mut add_site = |site: &str| {
            let clean = site.trim();
            if clean.is_empty() || clean == "*" || clean.eq_ignore_ascii_case("any") {
                return;
            }
            if seen_sites.insert(clean.to_ascii_lowercase()) {
                monitored_sites.push(clean.to_string());
            }
        };
        for p in &top_files {
            load_yaml_recursive(
                p,
                &mut visited,
                &mut fingerprints,
                &mut raw_rules,
                &mut add_site,
            );
        }
    }

    if let Some(cp) = cache_path {
        if !crate::config::is_standby() && !crate::config::is_archive() && !raw_rules.is_empty() {
            let tmp = cp.with_extension("cache.tmp");
            if let Ok(f) = std::fs::File::create(&tmp) {
                #[derive(Serialize)]
                struct CacheRef<'a> {
                    version: u32,
                    files: &'a [(String, u64, u64)],
                    monitored_sites: &'a [String],
                    rules: &'a [(bool, YamlRule)],
                }
                let mut w = std::io::BufWriter::with_capacity(4 * 1024 * 1024, f);
                let ok = serde_json::to_writer(
                    &mut w,
                    &CacheRef {
                        version: FIREWALL_CACHE_VERSION,
                        files: &fingerprints,
                        monitored_sites: &monitored_sites,
                        rules: &raw_rules,
                    },
                )
                .is_ok()
                    && std::io::Write::flush(&mut w).is_ok();
                drop(w);
                if ok {
                    if std::fs::rename(&tmp, cp).is_err() {
                        let _ = std::fs::remove_file(cp);
                        let _ = std::fs::rename(&tmp, cp);
                    }
                } else {
                    let _ = std::fs::remove_file(&tmp);
                }
            }
        }
    }

    let mut add_site = |site: &str| {
        let clean = site.trim();
        if clean.is_empty() || clean == "*" || clean.eq_ignore_ascii_case("any") {
            return;
        }
        if seen_sites.insert(clean.to_ascii_lowercase()) {
            monitored_sites.push(clean.to_string());
        }
    };
    let rules = compile_yaml_rules_parallel(raw_rules, &mut add_site);
    let index = compile_index(rules, monitored_sites);
    eprintln!(
        "[firewall] loaded {} active rules ({} monitored sites, {} fallback) in {} ms",
        index.rules.len(),
        index.monitored_sites.len(),
        index.fallback_rules.len(),
        started.elapsed().as_millis()
    );
    (index, false)
}

#[cfg(test)]
pub(crate) fn bench_build_index_from_dirs(
    shipped_dir: &Path,
    analyst_dir: &Path,
    cache_path: Option<&Path>,
) -> (usize, bool) {
    let (idx, cached) = build_index_from_dirs(shipped_dir, analyst_dir, cache_path);
    (idx.rules.len(), cached)
}

fn build_index() -> FirewallRuleIndex {
    let shipped_dir = crate::sslbl::firewall_signatures_dir();
    let analyst_dir =
        crate::human_review::analyst_dir().join(crate::analyst_engine::SigKind::Firewall.folder());
    let cache_path = crate::config::app_dir().join("firewall_rules.cache");
    build_index_from_dirs(&shipped_dir, &analyst_dir, Some(&cache_path)).0
}

fn load_yaml_recursive(
    path: &Path,
    visited: &mut HashSet<PathBuf>,
    fingerprints: &mut Vec<(String, u64, u64)>,
    out_rules: &mut Vec<(bool, YamlRule)>,
    push_site: &mut impl FnMut(&str),
) {
    let key = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !visited.insert(key) {
        return;
    }
    if let Some(fp) = file_fingerprint(path) {
        fingerprints.push(fp);
    }
    let Ok(raw) = std::fs::read_to_string(path) else {
        return;
    };
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let has_include = raw
        .lines()
        .any(|line| line.trim_start().starts_with("!include"));
    let cleaned = if has_include {
        let mut buf = String::with_capacity(raw.len());
        for line in raw.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("!include") {
                if let Some(target) = rest.split_whitespace().next() {
                    let inc_path = parent.join(target);
                    if inc_path.is_file() {
                        load_yaml_recursive(&inc_path, visited, fingerprints, out_rules, push_site);
                    }
                }
            } else {
                buf.push_str(line);
                buf.push('\n');
            }
        }
        buf
    } else {
        String::new()
    };
    let body = if has_include { &cleaned } else { &raw };
    if body.trim().is_empty() {
        return;
    }

    let is_emerging = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("emerging-all.yaml"));

    let (parsed_rules, sites) = if let Ok(rf) = yaml_serde::from_str::<YamlRuleFile>(body) {
        (rf.rules, rf.monitored_sites)
    } else if let Ok(list) = yaml_serde::from_str::<Vec<YamlRule>>(body) {
        (list, Vec::new())
    } else {
        eprintln!("[firewall] failed to parse YAML {}", path.display());
        return;
    };

    for site in sites {
        push_site(&site);
    }

    for r in parsed_rules {
        out_rules.push((is_emerging, r));
    }
}

static INDEX: OnceLock<RwLock<FirewallRuleIndex>> = OnceLock::new();

fn index() -> &'static RwLock<FirewallRuleIndex> {
    INDEX.get_or_init(|| RwLock::new(build_index()))
}

/// Ensures all shipped and analyst firewall rules are loaded into memory.
pub fn preload() {
    let _ = index();
    flow_state_prune();
}

// ---------------------------------------------------------------------------
// FLOWBITS (per-connection state)
//
// Suricata rules such as `sid:2060262` only make sense when the earlier
// packets of the same flow set a flag (`ET.implantjs.ack`). Clients send one
// packet at a time, so the engine keeps that state here, keyed by flow
// (bidirectional 5-tuple). Without this, `isset` rules degenerate to weak
// byte-range matches and fire on ordinary binary traffic (false positives).
// ---------------------------------------------------------------------------

const FLOW_TTL: Duration = Duration::from_secs(600);
const FLOW_MAX_STATES: usize = 65_536;

#[derive(Debug, Clone)]
struct FlowEntry {
    bits: HashSet<String>,
    last_seen: Instant,
}

impl Default for FlowEntry {
    fn default() -> Self {
        Self {
            bits: HashSet::new(),
            last_seen: Instant::now(),
        }
    }
}

fn flow_states() -> &'static RwLock<HashMap<String, FlowEntry>> {
    static FLOW_STATES: OnceLock<RwLock<HashMap<String, FlowEntry>>> = OnceLock::new();
    FLOW_STATES.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Bidirectional flow key; `None` when the request carries too little
/// addressing to identify a flow (flowbit rules are skipped then).
fn flow_key(req: &FirewallCheckRequest) -> Option<String> {
    let src = req.src_ip.as_deref()?;
    let dst = req.dst_ip.as_deref()?;
    let (a, b) = if (src, req.src_port) <= (dst, req.dst_port) {
        (
            format!("{src}:{}", req.src_port),
            format!("{dst}:{}", req.dst_port),
        )
    } else {
        (
            format!("{dst}:{}", req.dst_port),
            format!("{src}:{}", req.src_port),
        )
    };
    // Flowbits are per connection, so key them by transport only: the same
    // TLS flow is reported as `tcp` by the flow telemetry and as `https`/`tls`
    // by the packet check path.
    let raw_proto = req.protocol.trim().to_ascii_lowercase();
    let proto = match raw_proto.as_str() {
        "udp" => "udp",
        "icmp" | "icmpv6" => "icmp",
        "http" | "https" | "tls" | "ssl" | "" | "tcp" => "tcp",
        other => other,
    };
    Some(format!("{proto}|{a}|{b}"))
}

fn flow_bits_for(key: Option<&str>) -> Option<HashSet<String>> {
    let key = key?;
    let mut states = flow_states().write().unwrap();
    let now = Instant::now();
    let entry = states
        .get_mut(key)
        .filter(|e| now.duration_since(e.last_seen) < FLOW_TTL);
    match entry {
        Some(e) => {
            e.last_seen = now;
            Some(e.bits.clone())
        }
        None => Some(HashSet::new()),
    }
}

fn flow_apply(key: Option<&str>, set: &[String], unset: &[String], toggle: &[String]) {
    if set.is_empty() && unset.is_empty() && toggle.is_empty() {
        return;
    }
    let Some(key) = key else { return };
    let mut states = flow_states().write().unwrap();
    let now = Instant::now();
    let entry = states.entry(key.to_string()).or_default();
    entry.last_seen = now;
    for f in set {
        entry.bits.insert(f.clone());
    }
    for f in unset {
        entry.bits.remove(f);
    }
    for f in toggle {
        if !entry.bits.remove(f) {
            entry.bits.insert(f.clone());
        }
    }
}

/// Drops expired flows; keeps the map bounded under packet floods.
fn flow_state_prune() {
    let mut states = flow_states().write().unwrap();
    let now = Instant::now();
    states.retain(|_, e| now.duration_since(e.last_seen) < FLOW_TTL);
    if states.len() > FLOW_MAX_STATES {
        // Drop the oldest half rather than thrashing on every packet.
        let mut order: Vec<_> = states
            .iter()
            .map(|(k, e)| (e.last_seen, k.clone()))
            .collect();
        order.sort_unstable();
        let drop_until = order.len() / 2;
        for (_, k) in &order[..drop_until] {
            states.remove(k);
        }
    }
}

/// Reloads shipped and analyst firewall rules from disk (after dashboard rule edits).
pub fn reload() -> String {
    let fresh = build_index();
    let summary = format!(
        "{} active rule(s), {} monitored site(s)",
        fresh.rules.len(),
        fresh.monitored_sites.len()
    );
    *index().write().unwrap() = fresh;
    summary
}

/// Configured `monitored_sites` (plus custom HTTP/HTTPS rule domains) for client TLS proxy steering.
pub fn monitored_sites() -> Vec<String> {
    index().read().unwrap().monitored_sites.clone()
}

/// Evaluates one client packet or HTTP proxy request/response against a specific rule index.
pub fn evaluate_in_index(
    guard: &FirewallRuleIndex,
    req: &FirewallCheckRequest,
) -> FirewallCheckResult {
    evaluate_in_index_match(guard, req, None)
        .map(|(_, result)| result)
        .unwrap_or_default()
}

/// Core matcher shared by the packet/HTTP path and the TLS flow-telemetry
/// lookup. `only_candidates` restricts evaluation to a specific candidate list
/// (fingerprint lookups) so a synthetic empty request cannot trip payload or
/// size rules.
///
/// Suricata semantics honored here:
/// - `flowbits: isset` / `isnotset` gate the rule on per-connection state;
///   such a rule never fires when there is no flow state.
/// - `flowbits: set` / `unset` / `toggle` are applied when the rule matches.
/// - `private: true` (`flowbits:noalert`) helper rules update the flow state
///   but never emit an alert themselves.
fn evaluate_in_index_match(
    guard: &FirewallRuleIndex,
    req: &FirewallCheckRequest,
    only_candidates: Option<&[usize]>,
) -> Option<(usize, FirewallCheckResult)> {
    if guard.rules.is_empty() {
        return None;
    }
    let payload_owned = req
        .payload_b64
        .as_deref()
        .and_then(|b| STANDARD.decode(b.trim()).ok())
        .unwrap_or_default();
    let body_len = req.http_request_body.as_deref().map(str::len).unwrap_or(0)
        + req.http_response_body.as_deref().map(str::len).unwrap_or(0);
    let payload_len = req.payload_len.unwrap_or_else(|| {
        if !payload_owned.is_empty() {
            payload_owned.len()
        } else {
            body_len
        }
    });
    let effective_url = req.url.as_deref().or(req.http_path.as_deref());
    let src_ip = req.src_ip.as_deref().and_then(|s| s.parse::<IpAddr>().ok());
    let dst_ip = req.dst_ip.as_deref().and_then(|s| s.parse::<IpAddr>().ok());
    let ja3_norm = req.ja3.as_deref().and_then(normalize_md5_hash);
    let ja3s_norm = req.ja3s.as_deref().and_then(normalize_md5_hash);
    let ctx = EvalCtx {
        req,
        src_ip,
        dst_ip,
        effective_url,
        payload: &payload_owned,
        payload_len,
        ja3_lower: ja3_norm.as_deref(),
        ja3s_lower: ja3s_norm.as_deref(),
    };

    let flow = flow_key(req);
    let mut flow_bits = flow_bits_for(flow.as_deref());

    let candidates = if let Some(list) = only_candidates {
        let mut list = list.to_vec();
        list.sort_unstable();
        list.dedup();
        list
    } else {
        let mut candidates = Vec::with_capacity(64 + guard.fallback_rules.len());
        candidates.extend_from_slice(&guard.fallback_rules);

        if let Some(ref j) = ja3_norm {
            if let Some(ids) = guard.ja3_map.get(j) {
                candidates.extend_from_slice(ids);
            }
        }
        if let Some(ref js) = ja3s_norm {
            if let Some(ids) = guard.ja3s_map.get(js) {
                candidates.extend_from_slice(ids);
            }
        }
        if let Some(ref dom) = req.domain {
            guard
                .domain_ac
                .collect(dom.to_ascii_lowercase().as_bytes(), &mut candidates);
        }
        if let Some(u) = effective_url {
            guard
                .url_ac
                .collect(u.to_ascii_lowercase().as_bytes(), &mut candidates);
        }
        if let Some(ref p) = req.http_path {
            if Some(p.as_str()) != effective_url {
                guard
                    .url_ac
                    .collect(p.to_ascii_lowercase().as_bytes(), &mut candidates);
            }
        }

        let mut collect_bytes = |buf: &[u8]| {
            if buf.is_empty() {
                return;
            }
            guard.bytes_ac_cs.collect(buf, &mut candidates);
            let lower: Vec<u8> = buf.iter().map(|b| b.to_ascii_lowercase()).collect();
            guard.bytes_ac_ci.collect(&lower, &mut candidates);
        };
        collect_bytes(&payload_owned);
        for opt in [
            &req.http_method,
            &req.http_path,
            &req.domain,
            &req.http_user_agent,
            &req.http_referer,
            &req.http_content_type,
            &req.http_request_body,
            &req.http_response_body,
        ] {
            if let Some(s) = opt {
                collect_bytes(s.as_bytes());
            }
        }

        candidates.sort_unstable();
        candidates.dedup();
        candidates
    };

    for idx in candidates {
        let rule = &guard.rules[idx];
        // Flowbit preconditions: without per-connection state the rule would
        // be a false-positive factory, so gate every candidate on it.
        if !flowbit_preconditions_met(rule, flow_bits.as_ref()) {
            continue;
        }
        if !rule.matches(&ctx) {
            continue;
        }
        flow_apply(
            flow.as_deref(),
            &rule.flowbit_set,
            &rule.flowbit_unset,
            &rule.flowbit_toggle,
        );
        apply_flowbits_local(&mut flow_bits, rule);
        // `flowbits:noalert` helper: arms the flow state, never alerts.
        if rule.private {
            continue;
        }
        return Some((
            idx,
            FirewallCheckResult {
                matched: true,
                rule_name: rule.name.clone(),
                action: rule.action.clone(),
                description: rule.description.clone(),
                severity: rule.severity.clone(),
                change_request_body: rule.change_request_body.clone(),
                change_response_body: rule.change_response_body.clone(),
            },
        ));
    }
    None
}

fn flowbit_preconditions_met(rule: &CompiledRule, bits: Option<&HashSet<String>>) -> bool {
    match bits {
        Some(bits) => {
            rule.flowbit_isset.iter().all(|f| bits.contains(f))
                && rule.flowbit_isnotset.iter().all(|f| !bits.contains(f))
        }
        None => rule.flowbit_isset.is_empty() && rule.flowbit_isnotset.is_empty(),
    }
}

/// Mirrors a matched rule's flowbit mutations into this evaluation's local
/// snapshot so later candidates of the same call observe them.
fn apply_flowbits_local(bits: &mut Option<HashSet<String>>, rule: &CompiledRule) {
    let Some(bits) = bits.as_mut() else { return };
    for f in &rule.flowbit_set {
        bits.insert(f.clone());
    }
    for f in &rule.flowbit_unset {
        bits.remove(f);
    }
    for f in &rule.flowbit_toggle {
        if !bits.remove(f) {
            bits.insert(f.clone());
        }
    }
}

/// Evaluates one client packet or HTTP proxy request/response against the loaded firewall rules.
pub fn evaluate(req: &FirewallCheckRequest) -> FirewallCheckResult {
    let guard = index().read().unwrap();
    evaluate_in_index(&guard, req)
}

/// One observed TLS connection fed to the firewall fingerprint engine.
///
/// The endpoints are part of the key to the per-flow flowbit state, so
/// Suricata-style chained rules behave as written: the client-JA3 helper rule
/// (`flowbits: set`, `flowbits:noalert`) arms the flag on the connection and
/// the paired server-JA3S rule (`flowbits: isset`) fires only then. Without a
/// flow identity no `isset` rule may match at all.
#[derive(Debug, Clone, Copy)]
pub struct TlsFlowView<'a> {
    pub ja3: Option<&'a str>,
    pub ja3s: Option<&'a str>,
    pub src_ip: &'a str,
    pub src_port: u16,
    pub dst_ip: &'a str,
    pub dst_port: u16,
    pub protocol: &'a str,
}

impl<'a> TlsFlowView<'a> {
    fn fingerprint_request(
        &self,
        ja3: Option<String>,
        ja3s: Option<String>,
    ) -> FirewallCheckRequest {
        let protocol = self.protocol.trim();
        let proto_lower = protocol.to_ascii_lowercase();
        let ip_proto = match proto_lower.as_str() {
            "udp" => Some(17u8),
            "icmp" | "icmpv6" => Some(1u8),
            _ => Some(6u8),
        };
        FirewallCheckRequest {
            protocol: if protocol.is_empty() {
                "tcp".to_string()
            } else {
                protocol.to_string()
            },
            ip_proto,
            src_ip: (!self.src_ip.trim().is_empty()).then(|| self.src_ip.trim().to_string()),
            dst_ip: (!self.dst_ip.trim().is_empty()).then(|| self.dst_ip.trim().to_string()),
            src_port: self.src_port,
            dst_port: self.dst_port,
            ja3,
            ja3s,
            ..Default::default()
        }
    }
}

/// Evaluates one TLS connection's ja3 (ClientHello) / ja3s (ServerHello)
/// fingerprints against an explicit rule index with the same flowbit gating
/// and state transitions as `evaluate_in_index`.
pub fn lookup_tls_fingerprint_in_index(
    guard: &FirewallRuleIndex,
    flow: &TlsFlowView<'_>,
) -> Option<(&'static str, String, FirewallCheckResult)> {
    if guard.ja3_map.is_empty() && guard.ja3s_map.is_empty() {
        return None;
    }
    let ja3 = flow.ja3.and_then(normalize_md5_hash);
    let ja3s = flow.ja3s.and_then(normalize_md5_hash);

    // ClientHello is evaluated before ServerHello on the same connection:
    // the client-JA3 rules (`flowbits: set`, noalert) arm the flags first,
    // then the server-JA3S rules (`flowbits: isset`) can match.
    let phases: [(&'static str, Option<&String>, &HashMap<String, Vec<usize>>); 2] = [
        ("JA3", ja3.as_ref(), &guard.ja3_map),
        ("JA3S", ja3s.as_ref(), &guard.ja3s_map),
    ];
    for (kind, hash_opt, map) in phases {
        let Some(hash) = hash_opt else { continue };
        let Some(ids) = map.get(hash) else { continue };
        let req = flow.fingerprint_request(
            (kind == "JA3").then(|| hash.clone()),
            (kind == "JA3S").then(|| hash.clone()),
        );
        if let Some((_, result)) = evaluate_in_index_match(guard, &req, Some(ids)) {
            return Some((kind, hash.clone(), result));
        }
    }
    None
}

/// Looks up a TLS connection's ja3/ja3s fingerprints against the loaded cloud firewall rules.
pub fn lookup_tls_fingerprint(
    flow: &TlsFlowView<'_>,
) -> Option<(&'static str, String, FirewallCheckResult)> {
    let guard = index().read().unwrap();
    lookup_tls_fingerprint_in_index(&guard, flow)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tls_view<'a>(ja3: Option<&'a str>, ja3s: Option<&'a str>) -> TlsFlowView<'a> {
        TlsFlowView {
            ja3,
            ja3s,
            src_ip: "10.1.2.3",
            src_port: 51000,
            dst_ip: "93.184.216.34",
            dst_port: 8443,
            protocol: "tcp",
        }
    }

    #[test]
    fn ja3_and_ja3s_rules_match_case_insensitively_across_ports() {
        let yaml = r#"
rules:
  - name: "TLS.CobaltStrike.MalleableC2"
    description: "CobaltStrike C2"
    severity: "critical"
    protocol: https
    action: block
    ja3_hashes:
      - "eb88d0b3e1961a0562f006e5ce2a0b87"
  - name: "TLS.CobaltStrike.Server.JA3S"
    protocol: tcp
    action: block
    ja3s_hashes:
      - "ae4edc6faf64d08308082ad26be60767"
  - name: "TLS.Suricata.Legacy"
    protocol: tcp
    action: block
    ja3_hash: "8916410db85077a5460817142dcbc8de"
"#;
        let idx = build_index_from_yaml_str(yaml).unwrap();
        assert!(idx.fallback_rules.is_empty());

        // Non-443 port (8443) still matches `protocol: https` when ja3 is present.
        let req = FirewallCheckRequest {
            protocol: "tcp".to_string(),
            ip_proto: Some(6),
            dst_port: 8443,
            ja3: Some("EB88D0B3E1961A0562F006E5CE2A0B87".to_string()),
            ..Default::default()
        };
        let res = evaluate_in_index(&idx, &req);
        assert!(res.matched);
        assert_eq!(res.rule_name, "TLS.CobaltStrike.MalleableC2");
        assert_eq!(res.action, "block");

        let hit = lookup_tls_fingerprint_in_index(
            &idx,
            &tls_view(None, Some("ae4edc6faf64d08308082ad26be60767")),
        );
        assert_eq!(hit.as_ref().map(|(k, _, _)| *k), Some("JA3S"));
        assert_eq!(
            hit.as_ref().map(|(_, _, r)| r.rule_name.as_str()),
            Some("TLS.CobaltStrike.Server.JA3S")
        );

        // Suricata `ja3_hash` field matches either ja3 or ja3s.
        let suri = lookup_tls_fingerprint_in_index(
            &idx,
            &tls_view(Some("8916410db85077a5460817142dcbc8de"), None),
        );
        assert_eq!(
            suri.as_ref().map(|(_, _, r)| r.rule_name.as_str()),
            Some("TLS.Suricata.Legacy")
        );
    }

    #[test]
    fn flowbit_gated_rules_need_flow_state() {
        let yaml = r#"
rules:
  - name: "Test.Handshake.SYN"
    description: "sets the flag"
    protocol: tcp
    action: traffic_attack
    contents:
      - hex: "13 37"
    dsize:
      exact: 2
    flowbits:
      - op: set
        flag: "Test.flow"
  - name: "Test.C2.DbgCmd"
    description: "needs the flag"
    protocol: tcp
    action: traffic_attack
    byte_test:
      - nbytes: 1
        operator: ">"
        value: 223
        offset: 0
    flowbits:
      - op: isset
        flag: "Test.flow"
"#;
        let idx = build_index_from_yaml_str(yaml).unwrap();
        let req = |payload: &[u8]| FirewallCheckRequest {
            protocol: "tcp".to_string(),
            ip_proto: Some(6),
            src_ip: Some("10.9.9.9".to_string()),
            dst_ip: Some("10.9.9.10".to_string()),
            src_port: 44444,
            dst_port: 55555,
            payload_b64: Some(STANDARD.encode(payload)),
            payload_len: Some(payload.len()),
            ..Default::default()
        };

        // Setter packet alone matches the SYN rule and arms the flag.
        let res = evaluate_in_index(&idx, &req(&[0x13, 0x37]));
        assert!(res.matched);
        assert_eq!(res.rule_name, "Test.Handshake.SYN");

        // Same flow, first byte in 0xE0-0xE9: the gated C2 rule may now fire.
        let res = evaluate_in_index(&idx, &req(&[0xE1, 0x00]));
        assert!(res.matched);
        assert_eq!(res.rule_name, "Test.C2.DbgCmd");

        // A different flow never saw the handshake: the gated rule must stay quiet.
        let mut other = req(&[0xE1, 0x00]);
        other.src_ip = Some("10.9.9.11".to_string());
        other.dst_ip = Some("10.9.9.12".to_string());
        let res = evaluate_in_index(&idx, &other);
        assert!(!res.matched, "isset rule fired without flow state");
    }

    #[test]
    fn ja3s_flowbit_rules_need_client_ja3_on_same_flow() {
        // Mirrors ET sid:2033047 (client JA3 helper: flowbits set + noalert,
        // converted to `private: true`) chained to sid:2033055 (server JA3S
        // rule gated by `flowbits: isset`).
        let yaml = r#"
rules:
  - name: "sid:2033055"
    description: "ET JA3 Hash - Possible Rclone Client Response (Mega Storage)"
    severity: "major"
    enabled: true
    protocol: tcp
    action: traffic_attack
    ja3s_hashes:
      - "eb1d94daa7e0344597e756a1fb6e7054"
    flowbits:
      - op: isset
        flag: "Test.rclone.chain"
  - name: "sid:2033047"
    description: "ET JA3 Hash - Possible Rclone Client Activity"
    severity: "major"
    enabled: true
    protocol: tcp
    action: traffic_attack
    ja3_hashes:
      - "d0ee3237a14bbd89ca4d2b5356ab20ba"
    flowbits:
      - op: set
        flag: "Test.rclone.chain"
    private: true
"#;
        let idx = build_index_from_yaml_str(yaml).unwrap();
        // The noalert helper stays in the index; it only arms flow state.
        assert_eq!(idx.rules.len(), 2);
        assert!(idx.rules[1].private);

        // A generic TLS 1.3 ServerHello on its own (browser, Defender, ...)
        // must NOT fire: the `isset` gate is not met.
        let server_only = lookup_tls_fingerprint_in_index(
            &idx,
            &tls_view(None, Some("eb1d94daa7e0344597e756a1fb6e7054")),
        );
        assert!(
            server_only.is_none(),
            "isset-gated JA3S rule fired without the client-JA3 flowbit"
        );

        // The client helper match arms the flag on its flow and emits no alert.
        let client_only = lookup_tls_fingerprint_in_index(
            &idx,
            &tls_view(Some("d0ee3237a14bbd89ca4d2b5356ab20ba"), None),
        );
        assert!(
            client_only.is_none(),
            "flowbits:noalert helper rule emitted an alert"
        );

        // Server response on the same connection (inbound ServerHello records
        // swap src/dst) now fires.
        let same_flow_reversed = TlsFlowView {
            ja3: None,
            ja3s: Some("eb1d94daa7e0344597e756a1fb6e7054"),
            src_ip: "93.184.216.34",
            src_port: 8443,
            dst_ip: "10.1.2.3",
            dst_port: 51000,
            protocol: "TCP",
        };
        let hit = lookup_tls_fingerprint_in_index(&idx, &same_flow_reversed);
        assert_eq!(hit.as_ref().map(|(k, _, _)| *k), Some("JA3S"));
        assert_eq!(
            hit.as_ref().map(|(_, _, r)| r.rule_name.as_str()),
            Some("sid:2033055")
        );

        // Another connection must not inherit the flag from the first one.
        let other_flow = TlsFlowView {
            ja3: None,
            ja3s: Some("eb1d94daa7e0344597e756a1fb6e7054"),
            src_ip: "10.1.2.3",
            src_port: 51001,
            dst_ip: "93.184.216.34",
            dst_port: 8443,
            protocol: "tcp",
        };
        assert!(lookup_tls_fingerprint_in_index(&idx, &other_flow).is_none());
    }
}
