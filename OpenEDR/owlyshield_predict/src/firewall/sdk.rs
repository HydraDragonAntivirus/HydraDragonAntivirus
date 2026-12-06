// HydraDragonFirewall SDK - Complete Implementation
// Features: Base58, Base64, Reverse, Hex, HTTP, HTTPS, UDP, TCP, ICMP, ARP,
// IP Address, Domain, URL, File Type, Regex, YAML Signatures, Comments,
// Traffic Attack, Block, Allow, Ask, Change Packet, Solve Packet,
// Port, Localhost, Routine, AND/OR Conditions, Rule Name, Description

use super::engine::{FirewallSettings, LogEntry, LogLevel, PacketInfo, Protocol, emit_log_event};
use base64::Engine;
use daachorse::DoubleArrayAhoCorasick;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing;

/// Millis timestamp for diagnostics. Diagnostics go through emit_log_event,
/// never eprintln: a Windows service has no console, so stderr text is lost.
fn sdk_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

// ============================================================================
// ENCODING SUPPORT (Features 1-4)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ContentEncoding {
    Base58,
    Base64,
    Reverse,
    Hex,
    #[default]
    Plain,
}

impl ContentEncoding {
    /// Decode content based on encoding type
    pub fn decode(&self, data: &[u8]) -> Option<Vec<u8>> {
        match self {
            ContentEncoding::Base58 => {
                let text = String::from_utf8_lossy(data);
                bs58::decode(text.trim()).into_vec().ok()
            }
            ContentEncoding::Base64 => {
                let text = String::from_utf8_lossy(data);
                base64::engine::general_purpose::STANDARD
                    .decode(text.trim())
                    .ok()
            }
            ContentEncoding::Reverse => Some(data.iter().rev().cloned().collect()),
            ContentEncoding::Hex => {
                let text = String::from_utf8_lossy(data);
                let hex_str = text.trim().replace(" ", "");
                if hex_str.len() % 2 != 0 {
                    return None;
                }
                let mut result = Vec::with_capacity(hex_str.len() / 2);
                for i in (0..hex_str.len()).step_by(2) {
                    if let Ok(byte) = u8::from_str_radix(&hex_str[i..i + 2], 16) {
                        result.push(byte);
                    } else {
                        return None;
                    }
                }
                Some(result)
            }
            ContentEncoding::Plain => Some(data.to_vec()),
        }
    }

    /// Encode content to specified format
    pub fn encode(&self, data: &[u8]) -> String {
        match self {
            ContentEncoding::Base58 => bs58::encode(data).into_string(),
            ContentEncoding::Base64 => base64::engine::general_purpose::STANDARD.encode(data),
            ContentEncoding::Reverse => {
                String::from_utf8_lossy(&data.iter().rev().cloned().collect::<Vec<u8>>())
                    .to_string()
            }
            ContentEncoding::Hex => data.iter().map(|b| format!("{:02x}", b)).collect(),
            ContentEncoding::Plain => String::from_utf8_lossy(data).to_string(),
        }
    }
}

// ============================================================================
// PROTOCOL SUPPORT (Features 5-11)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "lowercase")]
pub enum RuleProtocol {
    HTTP,
    HTTPS,
    UDP,
    TCP,
    ICMP,
    ARP,
    #[default]
    Any,
}

impl RuleProtocol {
    /// Check if protocol matches the packet
    pub fn matches(&self, packet: &PacketInfo) -> bool {
        match self {
            RuleProtocol::Any => true,
            RuleProtocol::TCP => packet.protocol == Protocol::TCP,
            RuleProtocol::UDP => packet.protocol == Protocol::UDP,
            RuleProtocol::ICMP => packet.protocol == Protocol::ICMP,
            RuleProtocol::HTTP => {
                packet.protocol == Protocol::TCP && (packet.dst_port == 80 || packet.src_port == 80)
            }
            RuleProtocol::HTTPS => {
                packet.protocol == Protocol::TCP
                    && (packet.dst_port == 443 || packet.src_port == 443)
            }
            RuleProtocol::ARP => {
                // ARP is typically identified by Raw protocol number 0x0806
                matches!(packet.protocol, Protocol::Raw(n) if n == 0)
            }
        }
    }
}

// ============================================================================
// IP ADDRESS MATCHING (Feature 11)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct IpMatcher {
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub cidr_ranges: Vec<String>,
}

impl IpMatcher {
    pub fn matches(&self, ip: IpAddr) -> bool {
        if self.addresses.is_empty() && self.cidr_ranges.is_empty() {
            return true; // Empty matcher = any
        }

        let ip_str = ip.to_string();

        // Check exact addresses
        for addr in &self.addresses {
            if addr == "*" || addr == "any" || addr == &ip_str {
                return true;
            }
        }

        // Check CIDR ranges
        for cidr in &self.cidr_ranges {
            if self.ip_in_cidr(ip, cidr) {
                return true;
            }
        }

        false
    }

    fn ip_in_cidr(&self, ip: IpAddr, cidr: &str) -> bool {
        let parts: Vec<&str> = cidr.split('/').collect();
        if parts.len() != 2 {
            return false;
        }

        match ip {
            IpAddr::V4(ipv4) => {
                let Ok(network) = parts[0].parse::<Ipv4Addr>() else {
                    return false;
                };
                let Ok(prefix_len) = parts[1].parse::<u32>() else {
                    return false;
                };

                if prefix_len > 32 {
                    return false;
                }

                let mask = if prefix_len == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix_len)
                };

                let ip_u32 = u32::from(ipv4);
                let network_u32 = u32::from(network);

                (ip_u32 & mask) == (network_u32 & mask)
            }
            IpAddr::V6(ipv6) => {
                let Ok(network) = parts[0].parse::<Ipv6Addr>() else {
                    return false;
                };
                let Ok(prefix_len) = parts[1].parse::<u32>() else {
                    return false;
                };

                if prefix_len > 128 {
                    return false;
                }

                let mask = if prefix_len == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix_len)
                };

                let ip_u128 = u128::from(ipv6);
                let network_u128 = u128::from(network);

                (ip_u128 & mask) == (network_u128 & mask)
            }
        }
    }
}

// ============================================================================
// DOMAIN MATCHING (Feature 12)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct DomainMatcher {
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub case_insensitive: bool,
    #[serde(default)]
    pub subdomains: bool,
}

impl DomainMatcher {
    pub fn matches(&self, hostname: Option<&str>) -> bool {
        if self.domains.is_empty() {
            return true;
        }

        let Some(host) = hostname else {
            return false;
        };

        let host_check = if self.case_insensitive {
            host.to_lowercase()
        } else {
            host.to_string()
        };

        for pattern in &self.domains {
            let pattern_check = if self.case_insensitive {
                pattern.to_lowercase()
            } else {
                pattern.clone()
            };

            if self.wildcard_match(&pattern_check, &host_check) {
                return true;
            }
        }

        false
    }

    fn wildcard_match(&self, pattern: &str, text: &str) -> bool {
        if pattern == "*" || pattern == "any" {
            return true;
        }

        // Handle *.example.com
        if pattern.starts_with("*.") {
            let suffix = &pattern[1..];
            return text.ends_with(suffix) || text == &pattern[2..];
        }

        // Handle subdomains flag (e.g. from Suricata dotprefix)
        if self.subdomains {
            if text == pattern || text.ends_with(&format!(".{}", pattern)) {
                return true;
            }
        }

        // Handle *keyword*
        if pattern.starts_with('*') && pattern.ends_with('*') && pattern.len() > 2 {
            let keyword = &pattern[1..pattern.len() - 1];
            return text.contains(keyword);
        }

        // Handle keyword*
        if pattern.ends_with('*') {
            let prefix = &pattern[..pattern.len() - 1];
            return text.starts_with(prefix);
        }

        // Handle *keyword
        if pattern.starts_with('*') {
            let suffix = &pattern[1..];
            return text.ends_with(suffix);
        }

        text == pattern
    }
}

// ============================================================================
// URL MATCHING (Feature 13)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct UrlMatcher {
    #[serde(default)]
    pub patterns: Vec<String>,
}

impl UrlMatcher {
    pub fn matches(&self, url: Option<&str>) -> bool {
        if self.patterns.is_empty() {
            return true;
        }

        let Some(u) = url else {
            return false;
        };

        let url_lower = u.to_lowercase();

        for pattern in &self.patterns {
            let pattern_lower = pattern.to_lowercase();
            if self.wildcard_match(&pattern_lower, &url_lower) {
                return true;
            }
        }

        false
    }

    fn wildcard_match(&self, pattern: &str, text: &str) -> bool {
        if pattern == "*" || pattern == "any" {
            return true;
        }

        // Handle */path/* style patterns
        let parts: Vec<&str> = pattern.split('*').collect();
        if parts.len() == 1 {
            return text == pattern;
        }

        let mut pos = 0;
        for (i, part) in parts.iter().enumerate() {
            if part.is_empty() {
                continue;
            }
            if let Some(found_pos) = text[pos..].find(part) {
                if i == 0 && found_pos != 0 {
                    return false; // First part must be at start if no leading *
                }
                pos += found_pos + part.len();
            } else {
                return false;
            }
        }

        // If pattern doesn't end with *, text must end exactly
        if !pattern.ends_with('*') && pos != text.len() {
            return false;
        }

        true
    }
}

// ============================================================================
// FILE TYPE MATCHING (Feature 14)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct FileTypeMatcher {
    #[serde(default)]
    pub file_types: Vec<String>,
}

impl FileTypeMatcher {
    pub fn matches(&self, detected_type: Option<&str>) -> bool {
        if self.file_types.is_empty() {
            return true;
        }

        let Some(ftype) = detected_type else {
            return false;
        };

        let ftype_lower = ftype.to_lowercase();
        self.file_types
            .iter()
            .any(|t| t.to_lowercase() == ftype_lower)
    }
}

// ============================================================================
// CONTENT MATCHING (Suricata `content:`) — literal substring, no regex cost
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ContentMatcher {
    /// Raw literal payload substring (Suricata `content:"..."`).
    #[serde(default)]
    pub literal: String,
    /// Match case-insensitively when the Suricata content had `nocase`.
    #[serde(default)]
    pub case_insensitive: bool,
}

impl ContentMatcher {
    pub fn matches(&self, payload: &[u8]) -> bool {
        if self.literal.is_empty() {
            return true;
        }
        if self.case_insensitive {
            let needle = self.literal.to_lowercase();
            if needle.is_empty() {
                return true;
            }
            let text = String::from_utf8_lossy(payload);
            text.to_lowercase().contains(&needle)
        } else {
            let needle = self.literal.as_bytes();
            payload.windows(needle.len()).any(|w| w == needle)
        }
    }
}

// ============================================================================
// HEX CONTENT MATCHING (Suricata `content:` with hex segments |xx xx|)
// Matches the `contents: [{ hex: "AA BB CC", case_insensitive: bool }]` YAML
// format produced by convert_emerging_rules.py.  All items must match (AND).
// ============================================================================

/// Decode a space-separated uppercase hex string like "41 42 43" to raw bytes.
fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for tok in s.split_whitespace() {
        let byte = u8::from_str_radix(tok, 16).ok()?;
        out.push(byte);
    }
    if out.is_empty() { None } else { Some(out) }
}

/// One Suricata `content:` pattern expressed as a hex string.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct HexContent {
    /// Space-separated uppercase hex bytes, e.g. `"41 42 43"` for "ABC".
    #[serde(default)]
    pub hex: String,
    /// True when the Suricata `content:` had a `nocase` modifier.
    #[serde(default)]
    pub case_insensitive: bool,
    /// Suricata `offset` — search starts at this byte offset in the payload.
    #[serde(default)]
    pub offset: Option<usize>,
    /// Suricata `depth` — search at most this many bytes from offset.
    #[serde(default)]
    pub depth: Option<usize>,
    /// Suricata `startswith` — pattern must match at the start of the window / payload.
    #[serde(default)]
    pub startswith: bool,
    /// Suricata `endswith` — pattern must match at the end of the window / payload.
    #[serde(default)]
    pub endswith: bool,
    /// Suricata `distance` — relative offset from previous match.
    #[serde(default)]
    pub distance: Option<isize>,
    /// Suricata `within` — maximum byte range from previous match.
    #[serde(default)]
    pub within: Option<usize>,
    /// Suricata `content:!"..."` — pattern must NOT match in the window.
    #[serde(default)]
    pub negated: bool,
    /// Target buffer name (e.g. "http_user_agent", "http_referer", "http_content_type", "http_request_body", "http_response_body")
    #[serde(default)]
    pub buffer: Option<String>,
    /// Suricata `url_decode` modifier
    #[serde(default)]
    pub url_decode: bool,
    /// Suricata `strip_whitespace` modifier
    #[serde(default)]
    pub strip_whitespace: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ByteJump {
    pub count: usize,
    pub offset: isize,
    #[serde(default)]
    pub relative: bool,
    #[serde(default)]
    pub multiplier: usize,
    #[serde(default)]
    pub big_endian: bool,
    #[serde(default)]
    pub string: bool,
    #[serde(default)]
    pub hex: bool,
    #[serde(default)]
    pub dec: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ByteExtract {
    pub count: usize,
    pub offset: isize,
    pub name: String,
    #[serde(default)]
    pub relative: bool,
    #[serde(default)]
    pub multiplier: usize,
    #[serde(default)]
    pub big_endian: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct IsDataAt {
    #[serde(default)]
    pub offset: usize,
    #[serde(default)]
    pub relative: bool,
    #[serde(default)]
    pub negated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct StreamSizeMatcher {
    #[serde(default)]
    pub direction: Option<String>,
    #[serde(default)]
    pub operator: String,
    #[serde(default)]
    pub size: usize,
}

fn percent_decode(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(b) =
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
            {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

pub fn matches_tcp_flags(actual_flags: u8, rule_flags: &str) -> bool {
    let s = rule_flags.trim();
    if s.is_empty() {
        return true;
    }
    let (modifier, flag_chars) = if s.starts_with('+') || s.starts_with('*') || s.starts_with('!') {
        (Some(&s[0..1]), &s[1..])
    } else if s.ends_with('+') || s.ends_with('*') || s.ends_with('!') {
        (Some(&s[s.len() - 1..]), &s[..s.len() - 1])
    } else {
        (None, s)
    };

    let mut target_mask = 0u8;
    for ch in flag_chars.chars() {
        match ch.to_ascii_uppercase() {
            'F' => target_mask |= 0x01, // FIN
            'S' => target_mask |= 0x02, // SYN
            'R' => target_mask |= 0x04, // RST
            'P' => target_mask |= 0x08, // PSH
            'A' => target_mask |= 0x10, // ACK
            'U' => target_mask |= 0x20, // URG
            'E' => target_mask |= 0x40, // ECE
            'C' => target_mask |= 0x80, // CWR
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

impl HexContent {
    /// Finds the match position (match_start, match_end) in `payload`.
    /// `anchor_pos` is the end offset of the previous content match when chaining multiple patterns.
    pub fn find_match_in(
        &self,
        payload: &[u8],
        anchor_pos: Option<usize>,
    ) -> Option<(usize, usize)> {
        let decoded_storage;
        let payload = if self.url_decode {
            decoded_storage = percent_decode(payload);
            &decoded_storage[..]
        } else {
            payload
        };

        let needle = decode_hex(&self.hex)?;
        if needle.is_empty() {
            return if self.negated { None } else { Some((0, 0)) };
        }

        // Determine start offset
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

        // Determine end offset
        let end = if let (Some(anchor), Some(w)) = (anchor_pos, self.within) {
            anchor.saturating_add(w).min(payload.len())
        } else if let Some(d) = self.depth {
            base_start.saturating_add(d).min(payload.len())
        } else {
            payload.len()
        };

        if base_start >= end || (end - base_start) < needle.len() {
            return if self.negated {
                Some((anchor_pos.unwrap_or(0), anchor_pos.unwrap_or(0)))
            } else {
                None
            };
        }

        let window = &payload[base_start..end];

        let found = if self.startswith && self.endswith {
            let matched = if self.case_insensitive {
                window.eq_ignore_ascii_case(&needle)
            } else {
                window == needle.as_slice()
            };
            if matched {
                Some((base_start, base_start + needle.len()))
            } else {
                None
            }
        } else if self.startswith {
            let prefix = &window[..needle.len()];
            let matched = if self.case_insensitive {
                prefix.eq_ignore_ascii_case(&needle)
            } else {
                prefix == needle.as_slice()
            };
            if matched {
                Some((base_start, base_start + needle.len()))
            } else {
                None
            }
        } else if self.endswith {
            let suffix = &window[window.len() - needle.len()..];
            let matched = if self.case_insensitive {
                suffix.eq_ignore_ascii_case(&needle)
            } else {
                suffix == needle.as_slice()
            };
            if matched {
                let start_idx = end - needle.len();
                Some((start_idx, end))
            } else {
                None
            }
        } else if self.case_insensitive {
            let needle_lower: Vec<u8> = needle.iter().map(|b| b.to_ascii_lowercase()).collect();
            let mut res = None;
            for (idx, w) in window.windows(needle_lower.len()).enumerate() {
                if w.iter()
                    .map(|b| b.to_ascii_lowercase())
                    .eq(needle_lower.iter().cloned())
                {
                    let match_start = base_start + idx;
                    res = Some((match_start, match_start + needle.len()));
                    break;
                }
            }
            res
        } else {
            let mut res = None;
            for (idx, w) in window.windows(needle.len()).enumerate() {
                if w == needle.as_slice() {
                    let match_start = base_start + idx;
                    res = Some((match_start, match_start + needle.len()));
                    break;
                }
            }
            res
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

    /// Returns true when this pattern is present anywhere in `payload`
    /// (or within the offset/depth/startswith/endswith window).
    pub fn matches(&self, payload: &[u8]) -> bool {
        self.find_match_in(payload, None).is_some()
    }
}

// ============================================================================
// REGEX MATCHING (Feature 15)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct RegexMatcher {
    pub pattern: String,
    pub case_insensitive: bool,
}

fn compile_sdk_regex(pattern_str: &str) -> Option<Regex> {
    regex::RegexBuilder::new(pattern_str)
        .size_limit(4 * 1024 * 1024)
        .dfa_size_limit(4 * 1024 * 1024)
        .build()
        .ok()
}

impl RegexMatcher {
    pub fn matches(&self, data: &[u8]) -> bool {
        if self.pattern.is_empty() {
            return true;
        }

        let pattern_str = if self.case_insensitive {
            format!("(?i){}", self.pattern)
        } else {
            self.pattern.clone()
        };

        let Some(re) = compile_sdk_regex(&pattern_str) else {
            return false;
        };

        let text = String::from_utf8_lossy(data);
        re.is_match(&text)
    }
}

// ============================================================================
// PORT MATCHING (Feature 25)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct PortMatcher {
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub ranges: Vec<(u16, u16)>,
    #[serde(default)]
    pub excluded_ports: Vec<u16>,
}

impl PortMatcher {
    pub fn matches(&self, port: u16) -> bool {
        if self.excluded_ports.contains(&port) {
            return false;
        }

        if self.ports.is_empty() && self.ranges.is_empty() {
            return true;
        }

        if self.ports.contains(&port) {
            return true;
        }

        for (start, end) in &self.ranges {
            if port >= *start && port <= *end {
                return true;
            }
        }

        false
    }
}

// ============================================================================
// ENTROPY MATCHING (Feature 32 - New)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct EntropyMatcher {
    pub min_entropy: f64,
}

impl EntropyMatcher {
    pub fn matches(&self, entropy: Option<f64>) -> bool {
        if let Some(e) = entropy {
            return e >= self.min_entropy;
        }
        false
    }
}
// ============================================================================
// LOCALHOST DETECTION (Feature 26)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "snake_case")]
pub enum LocalhostType {
    Loopback, // 127.x.x.x
    PrivateA, // 10.x.x.x
    PrivateB, // 172.16-31.x.x
    PrivateC, // 192.168.x.x
    Private,  // Match any private subnets (A, B, C) except Loopback/Any
    Any,      // 0.0.0.0
    #[default]
    All, // Match any localhost/private type
    None,     // Disable localhost matching
}

impl LocalhostType {
    pub fn matches(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ipv4) => match self {
                LocalhostType::None => true, // Always passes (no filter)
                LocalhostType::Loopback => ipv4.octets()[0] == 127,
                LocalhostType::PrivateA => ipv4.octets()[0] == 10,
                LocalhostType::PrivateB => {
                    ipv4.octets()[0] == 172 && ipv4.octets()[1] >= 16 && ipv4.octets()[1] <= 31
                }
                LocalhostType::PrivateC => ipv4.octets()[0] == 192 && ipv4.octets()[1] == 168,
                LocalhostType::Private => {
                    LocalhostType::PrivateA.matches(ip)
                        || LocalhostType::PrivateB.matches(ip)
                        || LocalhostType::PrivateC.matches(ip)
                }
                LocalhostType::Any => ipv4 == Ipv4Addr::new(0, 0, 0, 0),
                LocalhostType::All => {
                    LocalhostType::Loopback.matches(ip)
                        || LocalhostType::PrivateA.matches(ip)
                        || LocalhostType::PrivateB.matches(ip)
                        || LocalhostType::PrivateC.matches(ip)
                        || LocalhostType::Any.matches(ip)
                }
            },
            IpAddr::V6(ipv6) => match self {
                LocalhostType::None => true,
                LocalhostType::Loopback => ipv6.is_loopback(),
                LocalhostType::Private => ipv6.is_unique_local() || ipv6.is_unicast_link_local(),
                LocalhostType::PrivateA | LocalhostType::PrivateB | LocalhostType::PrivateC => {
                    ipv6.is_unique_local() || ipv6.is_unicast_link_local()
                }
                LocalhostType::Any => ipv6.is_unspecified(),
                LocalhostType::All => {
                    ipv6.is_loopback()
                        || ipv6.is_unique_local()
                        || ipv6.is_unicast_link_local()
                        || ipv6.is_unspecified()
                }
            },
        }
    }
}

// ============================================================================
// TRAFFIC ROUTINE (Feature 27)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct TrafficRoutine {
    #[serde(default)]
    pub from_ip: Option<String>,
    #[serde(default)]
    pub from_port: Option<u16>,
    #[serde(default)]
    pub to_ip: Option<String>,
    #[serde(default)]
    pub to_port: Option<u16>,
}

impl TrafficRoutine {
    pub fn matches(&self, packet: &PacketInfo) -> bool {
        // Match source IP
        if let Some(ref from_ip) = self.from_ip {
            if from_ip != "any" && from_ip != "*" {
                let ip_str = packet.src_ip.to_string();
                if from_ip != &ip_str {
                    return false;
                }
            }
        }

        // Match source port
        if let Some(from_port) = self.from_port {
            if from_port != 0 && from_port != packet.src_port {
                return false;
            }
        }

        // Match destination IP
        if let Some(ref to_ip) = self.to_ip {
            if to_ip != "any" && to_ip != "*" {
                let ip_str = packet.dst_ip.to_string();
                if to_ip != &ip_str {
                    return false;
                }
            }
        }

        // Match destination port
        if let Some(to_port) = self.to_port {
            if to_port != 0 && to_port != packet.dst_port {
                return false;
            }
        }

        true
    }
}

// ============================================================================
// ACTIONS (Features 18-24)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    TrafficAttack, // Feature 18: Detect/log attack patterns
    Block,         // Feature 19
    #[default]
    Allow, // Feature 20
    Ask,           // Feature 21: Prompt user
    Terminate,     // Terminate the process associated with the packet
    Quarantine,    // Quarantine the file associated with the process
    KillAndRemove, // Terminate and remove the file
    ChangePacket,  // Feature 22: Modify packet payload
    SolvePacket,   // Feature 23: Fix/normalize packet
    ChangeRequestBody, // Replace the HTTP request body with change_request_body
    ChangeResponseBody, // Replace the HTTP response body with change_response_body
}

// ============================================================================
// CONDITION LOGIC (Feature 28)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ConditionLogic {
    #[default]
    And,
    Or,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContentMatchData {
    pub pattern: String,
    pub encoding: ContentEncoding,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", untagged)]
pub enum RuleCondition {
    And(Vec<RuleCondition>),
    Or(Vec<RuleCondition>),
    Protocol(RuleProtocol),
    SrcIp(IpMatcher),
    DstIp(IpMatcher),
    SrcPort(PortMatcher),
    DstPort(PortMatcher),
    Domain(DomainMatcher),
    Url(UrlMatcher),
    FileType(FileTypeMatcher),
    Regex(RegexMatcher),
    Localhost(LocalhostType),
    ContentMatch(ContentMatchData),
    Entropy(EntropyMatcher),
    SanctumDetected,
    JsonMatch(JsonMatcher),
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct JsonMatcher {
    pub key: String,
    pub value: String,
}

impl JsonMatcher {
    pub fn matches(&self, payload: &[u8]) -> bool {
        let text = String::from_utf8_lossy(payload);
        if !text.trim().starts_with('{') && !text.trim().starts_with('[') {
            return false;
        }
        // Simple heuristic: key and value appear in the JSON
        text.contains(&format!("\"{}\"", self.key)) && text.contains(&self.value)
    }
}

impl RuleCondition {
    pub fn matches(&self, packet: &PacketInfo, payload: &[u8]) -> bool {
        match self {
            RuleCondition::And(conds) => conds.iter().all(|c| c.matches(packet, payload)),
            RuleCondition::Or(conds) => conds.iter().any(|c| c.matches(packet, payload)),
            RuleCondition::Protocol(proto) => proto.matches(packet),
            RuleCondition::SrcIp(matcher) => matcher.matches(packet.src_ip),
            RuleCondition::DstIp(matcher) => matcher.matches(packet.dst_ip),
            RuleCondition::SrcPort(matcher) => matcher.matches(packet.src_port),
            RuleCondition::DstPort(matcher) => matcher.matches(packet.dst_port),
            RuleCondition::Domain(matcher) => matcher.matches(packet.hostname.as_deref()),
            RuleCondition::Url(matcher) => matcher.matches(packet.full_url.as_deref()),
            RuleCondition::FileType(matcher) => {
                matcher.matches(packet.detected_file_type.as_deref())
            }
            RuleCondition::Regex(matcher) => matcher.matches(payload),
            RuleCondition::Localhost(localhost_type) => {
                if packet.outbound {
                    localhost_type.matches(packet.dst_ip)
                } else {
                    localhost_type.matches(packet.src_ip)
                }
            }
            RuleCondition::ContentMatch(data) => {
                // Try to find pattern in decoded content
                if let Some(decoded) = data.encoding.decode(payload) {
                    let text = String::from_utf8_lossy(&decoded);
                    text.contains(&data.pattern)
                } else {
                    false
                }
            }
            RuleCondition::Entropy(matcher) => matcher.matches(packet.payload_entropy),
            RuleCondition::SanctumDetected => {
                crate::edr_rules::is_pid_sanctum_detected(packet.process_id)
            }
            RuleCondition::JsonMatch(matcher) => matcher.matches(payload),
        }
    }

    pub fn requires_entropy(&self) -> bool {
        matches!(self, RuleCondition::Entropy(_))
    }

    pub fn requires_file_type(&self) -> bool {
        matches!(self, RuleCondition::FileType(_))
    }

    fn is_meaningful_non_entropy(&self) -> bool {
        match self {
            RuleCondition::Protocol(proto) => *proto != RuleProtocol::Any,
            RuleCondition::SrcIp(matcher) => {
                !matcher.addresses.is_empty() || !matcher.cidr_ranges.is_empty()
            }
            RuleCondition::DstIp(matcher) => {
                !matcher.addresses.is_empty() || !matcher.cidr_ranges.is_empty()
            }
            RuleCondition::SrcPort(matcher) => {
                !matcher.ports.is_empty() || !matcher.ranges.is_empty()
            }
            RuleCondition::DstPort(matcher) => {
                !matcher.ports.is_empty() || !matcher.ranges.is_empty()
            }
            RuleCondition::Domain(matcher) => !matcher.domains.is_empty(),
            RuleCondition::Url(matcher) => !matcher.patterns.is_empty(),
            RuleCondition::FileType(matcher) => !matcher.file_types.is_empty(),
            RuleCondition::Regex(matcher) => !matcher.pattern.is_empty(),
            RuleCondition::Localhost(_) => true,
            RuleCondition::ContentMatch(data) => !data.pattern.is_empty(),
            RuleCondition::Entropy(_) => false,
            RuleCondition::And(conds) => conds.iter().any(|c| c.is_meaningful_non_entropy()),
            RuleCondition::Or(conds) => conds.iter().any(|c| c.is_meaningful_non_entropy()),
            RuleCondition::SanctumDetected => true,
            RuleCondition::JsonMatch(_) => true,
        }
    }
}

// ============================================================================
// SDK RULE (Features 16, 17, 29, 30)
// ============================================================================

// ---------------------------------------------------------------------------
// Suricata-style matchers (ip_proto, dsize, byte_test, flow, flowbits)
// ---------------------------------------------------------------------------

/// Matches the raw IP protocol number (Suricata `ip_proto`).
/// Example: 41 = IPv6 encapsulation (6in4), 47 = GRE, 50 = ESP.

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct DsizeMatcher {
    /// Minimum payload size (inclusive)
    #[serde(default)]
    pub min: Option<usize>,
    /// Maximum payload size (inclusive)
    #[serde(default)]
    pub max: Option<usize>,
    /// Exact payload size
    #[serde(default)]
    pub exact: Option<usize>,
    /// Modulo divisor (Suricata `dsize:min:max:mod:offset`)
    #[serde(default)]
    pub mod_divisor: Option<usize>,
    /// Expected remainder when size % mod_divisor
    #[serde(default)]
    pub mod_offset: Option<usize>,
}

impl DsizeMatcher {
    pub fn matches(&self, size: usize) -> bool {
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
        if let (Some(d), Some(o)) = (self.mod_divisor, self.mod_offset) {
            if d == 0 {
                return false;
            }
            if size % d != o {
                return false;
            }
        }
        true
    }
}

/// Suricata `byte_test:bytes_to_convert,operator,value,offset[,relative][,big|little][,...]`.
/// `relative` offsets are treated as absolute from payload start (the SDK does
/// not anchor to content-match positions).
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ByteTest {
    #[serde(default)]
    pub nbytes: usize,
    #[serde(default)]
    pub operator: String,
    #[serde(default)]
    pub value: u64,
    #[serde(default)]
    pub offset: i64,
    #[serde(default)]
    pub relative: bool,
    #[serde(default = "default_true")]
    pub big_endian: bool,
    #[serde(default)]
    pub string: bool,
    #[serde(default)]
    pub base: String,
    #[serde(default)]
    pub no_case: bool,
}

impl ByteTest {
    pub fn matches(&self, payload: &[u8]) -> bool {
        let n = self.nbytes.clamp(1, 8);
        let offset = self.offset.max(0) as usize;
        if offset + n > payload.len() {
            return false;
        }
        let bytes = &payload[offset..offset + n];

        if self.string {
            let hay = if self.no_case {
                bytes.to_ascii_lowercase()
            } else {
                bytes.to_vec()
            };
            let mut needle = if self.big_endian {
                self.value.to_be_bytes()[8 - n..].to_vec()
            } else {
                self.value.to_le_bytes()[..n].to_vec()
            };
            if self.no_case {
                needle = needle.to_ascii_lowercase();
            }
            return hay == needle;
        }

        let num = if self.big_endian {
            let mut b = [0u8; 8];
            b[8 - n..].copy_from_slice(bytes);
            u64::from_be_bytes(b)
        } else {
            let mut b = [0u8; 8];
            b[..n].copy_from_slice(bytes);
            u64::from_le_bytes(b)
        };

        match self.operator.as_str() {
            ">" => num > self.value,
            "<" => num < self.value,
            "=" | "==" => num == self.value,
            "!=" => num != self.value,
            ">=" => num >= self.value,
            "<=" => num <= self.value,
            "&" => (num & self.value) != 0,
            "^" => (num ^ self.value) != 0,
            _ => false,
        }
    }
}

/// Suricata `flow:established,to_client,to_server,stateless` matching.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub struct FlowMatcher {
    #[serde(default)]
    pub established: bool,
    #[serde(default)]
    pub to_client: bool,
    #[serde(default)]
    pub to_server: bool,
    #[serde(default)]
    pub stateless: bool,
}

/// Suricata `flowbits:<op>,<flag>` operation. `op` is one of
/// set / unset / toggle / isset / isnotset. set/unset/toggle are applied after
/// a rule matches; isset/isnotset gate the rule during evaluation.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct FlowbitOp {
    #[serde(default)]
    pub op: String,
    #[serde(default)]
    pub flag: String,
}

/// Bidirectional flow key (5-tuple normalized so a->b == b->a).
#[derive(Clone, Debug, Hash, Eq, PartialEq)]
struct FlowKey {
    a: (IpAddr, u16),
    b: (IpAddr, u16),
    proto: u8,
}

impl FlowKey {
    fn new(src_ip: IpAddr, src_port: u16, dst_ip: IpAddr, dst_port: u16, proto: u8) -> Self {
        let x = (src_ip, src_port);
        let y = (dst_ip, dst_port);
        if x <= y {
            Self { a: x, b: y, proto }
        } else {
            Self { a: y, b: x, proto }
        }
    }
}

#[derive(Default)]
struct FlowEntry {
    seen_a: bool,
    seen_b: bool,
    flags: HashSet<String>,
    last_seen: u64,
}

/// Per-flow connection + flowbit state. Tracks which direction of each flow has
/// been observed (for `flow:established`) and the set of flowbit flags.
pub struct FlowState {
    flows: HashMap<FlowKey, FlowEntry>,
    max_flows: usize,
    ttl_secs: u64,
}

impl Default for FlowState {
    fn default() -> Self {
        Self {
            flows: HashMap::new(),
            max_flows: 20_000,
            ttl_secs: 300,
        }
    }
}

impl FlowState {
    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn key_of(info: &PacketInfo) -> FlowKey {
        FlowKey::new(
            info.src_ip,
            info.src_port,
            info.dst_ip,
            info.dst_port,
            info.ip_proto,
        )
    }

    /// true if this packet travels from the normalized endpoint `a` to `b`
    fn is_a_to_b(info: &PacketInfo) -> bool {
        (info.src_ip, info.src_port) <= (info.dst_ip, info.dst_port)
    }

    /// Record that a packet of this flow was seen (both directions must be seen
    /// before the flow counts as established).
    pub fn record(&mut self, info: &PacketInfo) {
        let now = Self::now();
        self.prune(now);
        let key = Self::key_of(info);
        let dir_a = Self::is_a_to_b(info);
        let entry = self.flows.entry(key).or_default();
        if dir_a {
            entry.seen_a = true;
        } else {
            entry.seen_b = true;
        }
        entry.last_seen = now;
    }

    pub fn is_established(&self, info: &PacketInfo) -> bool {
        self.flows
            .get(&Self::key_of(info))
            .map_or(false, |e| e.seen_a && e.seen_b)
    }

    pub fn has_flag(&self, info: &PacketInfo, flag: &str) -> bool {
        self.flows
            .get(&Self::key_of(info))
            .map_or(false, |e| e.flags.contains(flag))
    }

    fn entry_mut(&mut self, info: &PacketInfo) -> &mut FlowEntry {
        let now = Self::now();
        self.prune(now);
        let key = Self::key_of(info);
        let entry = self.flows.entry(key).or_default();
        entry.last_seen = now;
        entry
    }

    pub fn set_flag(&mut self, info: &PacketInfo, flag: &str) {
        self.entry_mut(info).flags.insert(flag.to_string());
    }

    pub fn unset_flag(&mut self, info: &PacketInfo, flag: &str) {
        self.entry_mut(info).flags.remove(flag);
    }

    pub fn toggle_flag(&mut self, info: &PacketInfo, flag: &str) {
        let entry = self.entry_mut(info);
        if !entry.flags.remove(flag) {
            entry.flags.insert(flag.to_string());
        }
    }

    fn prune(&mut self, now: u64) {
        if self.flows.len() < self.max_flows {
            return;
        }
        self.flows
            .retain(|_, e| now.saturating_sub(e.last_seen) < self.ttl_secs);
        while self.flows.len() >= self.max_flows {
            let mut oldest_key: Option<FlowKey> = None;
            let mut oldest_ts = u64::MAX;
            for (k, e) in &self.flows {
                if e.last_seen < oldest_ts {
                    oldest_ts = e.last_seen;
                    oldest_key = Some(k.clone());
                }
            }
            match oldest_key {
                Some(k) => {
                    self.flows.remove(&k);
                }
                None => break,
            }
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SdkRule {
    // Feature 29: Rule name
    pub name: String,
    // Feature 30: Description
    #[serde(default)]
    pub description: String,
    /// Severity level (from EmergingThreats `signature_severity` metadata):
    /// informational / low / medium / high / critical. Absent when unknown.
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    // Private rule flag (YARA-style): evaluated but doesn't generate alerts
    #[serde(default)]
    pub private: bool,
    // Features 5-11: Protocol
    #[serde(default)]
    pub protocol: RuleProtocol,
    // Features 18-24: Action
    #[serde(default)]
    pub action: RuleAction,
    // Feature 28: Condition logic (AND/OR)
    #[serde(default)]
    pub condition_logic: ConditionLogic,
    // Features 1-4: Content encoding
    #[serde(default)]
    pub encoding: ContentEncoding,
    // Feature 11: Source IP
    #[serde(default)]
    pub src_ip: Option<IpMatcher>,
    // Feature 11: Destination IP
    #[serde(default)]
    pub dst_ip: Option<IpMatcher>,
    // Feature 25: Source port
    #[serde(default)]
    pub src_port: Option<PortMatcher>,
    // Feature 25: Destination port
    #[serde(default)]
    pub dst_port: Option<PortMatcher>,
    // Feature 12: Domain matching
    #[serde(default)]
    pub domain: Option<DomainMatcher>,
    // Feature 13: URL matching
    #[serde(default)]
    pub url: Option<UrlMatcher>,
    // Feature 14: File type matching
    #[serde(default)]
    pub file_type: Option<FileTypeMatcher>,
    // Feature 33: Content (literal substring) matching — cheap no-regex path
    #[serde(default)]
    pub content: Option<ContentMatcher>,
    /// Suricata-style hex content patterns produced by convert_emerging_rules.py.
    /// Each `{ hex: "AA BB CC", case_insensitive: bool }` item is matched
    /// byte-exactly against the payload; ALL items must match (AND logic).
    #[serde(default)]
    pub contents: Vec<HexContent>,
    // Feature 15: Regex matching
    #[serde(default)]
    pub regex: Option<RegexMatcher>,
    // Feature 26: Localhost type
    #[serde(default)]
    pub localhost_type: Option<LocalhostType>,
    // Feature 27: Traffic routine
    #[serde(default)]
    pub routine: Option<TrafficRoutine>,
    // Feature 28: Additional conditions
    #[serde(default)]
    pub conditions: Vec<RuleCondition>,
    // Feature 32: Entropy threshold
    #[serde(default)]
    pub entropy_threshold: Option<f64>,
    // Packet modification data (for ChangePacket action)
    #[serde(default)]
    pub change_data: Option<String>,
    /// Replacement body text for the ChangeRequestBody action
    #[serde(default)]
    pub change_request_body: Option<String>,
    /// Replacement body text for the ChangeResponseBody action
    #[serde(default)]
    pub change_response_body: Option<String>,
    /// Patterns to match against the HTTP request body (substring match, any pattern is sufficient)
    #[serde(default)]
    pub http_request_body: Option<Vec<String>>,
    /// Patterns to match against the HTTP response body (substring match, any pattern is sufficient)
    #[serde(default)]
    pub http_response_body: Option<Vec<String>>,
    /// If true, use regex replacement for the body changer
    #[serde(default)]
    pub use_regex_replacement: bool,
    /// Regex pattern to search for in the body
    #[serde(default)]
    pub search_pattern: Option<String>,
    // JSON matching
    #[serde(default)]
    pub json_match: Option<JsonMatcher>,
    /// YARA-style rule dependencies: list of private rule names that must match
    /// before this rule can trigger. Example: depends_on: ["private_rule1", "private_rule2"]
    #[serde(default)]
    pub depends_on: Vec<String>,
    /// Raw IP protocol number to match (Suricata `ip_proto`), e.g. 41 = 6in4
    #[serde(default)]
    pub ip_proto: Option<u8>,
    /// Payload size matcher (Suricata `dsize`)
    #[serde(default)]
    pub dsize: Option<DsizeMatcher>,
    /// Payload byte tests (Suricata `byte_test`)
    #[serde(default)]
    pub byte_test: Vec<ByteTest>,
    /// Flow state / direction matcher (Suricata `flow`)
    #[serde(default)]
    pub flow: Option<FlowMatcher>,
    /// Flowbit operations (Suricata `flowbits`): isset/isnotset gate matching;
    /// set/unset/toggle are applied when the rule matches.
    #[serde(default)]
    pub flowbits: Vec<FlowbitOp>,
    /// Buffer size matcher (Suricata `bsize`)
    #[serde(default)]
    pub bsize: Option<DsizeMatcher>,
    /// Victim target endpoint (Suricata `target`, e.g. "src_ip", "dest_ip")
    #[serde(default)]
    pub target: Option<String>,
    /// Attack classification (Suricata `classtype`)
    #[serde(default)]
    pub classtype: Option<String>,
    /// Signature revision (Suricata `rev`)
    #[serde(default)]
    pub rev: Option<u32>,
    /// Alert rate-limiting threshold (Suricata `threshold`)
    #[serde(default)]
    pub threshold: Option<String>,
    /// External documentation and CVE references (Suricata `reference`)
    #[serde(default)]
    pub references: Vec<String>,
    /// Structured rule metadata tags
    #[serde(default)]
    pub metadata: Option<serde_yaml::Value>,
    /// URI length matcher (Suricata `urilen`)
    #[serde(default)]
    pub urilen: Option<DsizeMatcher>,
    /// Payload length checks (Suricata `isdataat`)
    #[serde(default)]
    pub isdataat: Vec<IsDataAt>,
    /// Stream size limiter (Suricata `stream_size`)
    #[serde(default)]
    pub stream_size: Option<StreamSizeMatcher>,
    /// ICMP type (Suricata `itype`)
    #[serde(default)]
    pub itype: Option<u8>,
    /// ICMP code (Suricata `icode`)
    #[serde(default)]
    pub icode: Option<u8>,
    /// Byte jump operations (Suricata `byte_jump`)
    #[serde(default)]
    pub byte_jump: Vec<ByteJump>,
    /// Byte extract operations (Suricata `byte_extract`)
    #[serde(default)]
    pub byte_extract: Vec<ByteExtract>,
    /// TCP flags matcher (Suricata `flags`)
    #[serde(default)]
    pub tcp_flags: Option<String>,
    /// TLS JA3 fingerprint hash (Suricata `ja3_hash`)
    #[serde(default)]
    pub ja3_hash: Option<String>,
    /// Host-level persistent bits (Suricata `xbits`)
    #[serde(default)]
    pub xbits: Vec<FlowbitOp>,
    /// Flow integer operations (Suricata `flowint`)
    #[serde(default)]
    pub flowint: Vec<String>,
    /// Application layer protocol (Suricata `app-layer-protocol`)
    #[serde(default)]
    pub app_proto: Option<String>,
    /// Application layer event (Suricata `app-layer-event`)
    #[serde(default)]
    pub app_event: Option<String>,
    /// Logging tag (Suricata `tag`)
    #[serde(default)]
    pub tag: Option<String>,
    /// ASN.1 decoding check (Suricata `asn1`)
    #[serde(default)]
    pub asn1: Option<String>,
    /// Byte math operation (Suricata `byte_math`)
    #[serde(default)]
    pub byte_math: Option<String>,
    /// ICMP ID (Suricata `icmp_id`)
    #[serde(default)]
    pub icmp_id: Option<u16>,
    /// ICMP Sequence (Suricata `icmp_seq`)
    #[serde(default)]
    pub icmp_seq: Option<u16>,
    /// FTP bounce attack check (Suricata `ftpbounce`)
    #[serde(default)]
    pub ftpbounce: bool,
    /// TCP window size (Suricata `window`)
    #[serde(default)]
    pub window: Option<u16>,
    /// SNMP version (Suricata `snmp.version`)
    #[serde(default)]
    pub snmp_version: Option<String>,
}

fn default_true() -> bool {
    true
}

impl SdkRule {
    pub fn apply_replacement(&self, body: &str) -> String {
        if !self.use_regex_replacement {
            if self.action == RuleAction::ChangeRequestBody {
                return self
                    .change_request_body
                    .clone()
                    .unwrap_or_else(|| body.to_string());
            } else if self.action == RuleAction::ChangeResponseBody {
                return self
                    .change_response_body
                    .clone()
                    .unwrap_or_else(|| body.to_string());
            }
            return body.to_string();
        }

        let Some(search) = &self.search_pattern else {
            return body.to_string();
        };
        let replace_with = match self.action {
            RuleAction::ChangeRequestBody => self.change_request_body.as_deref().unwrap_or(""),
            RuleAction::ChangeResponseBody => self.change_response_body.as_deref().unwrap_or(""),
            _ => return body.to_string(),
        };

        if let Ok(re) = Regex::new(search) {
            re.replace_all(body, replace_with).into_owned()
        } else {
            body.to_string()
        }
    }

    /// Evaluate if this rule matches the packet (no flow context).
    pub fn matches(&self, packet: &PacketInfo, payload: &[u8]) -> bool {
        self.matches_impl(packet, payload, None)
    }

    /// Evaluate with flow context: flowbit isset/isnotset gates are checked and
    /// flowbit set/unset/toggle ops are applied when the rule matches.
    pub fn matches_with_flow(
        &self,
        packet: &PacketInfo,
        payload: &[u8],
        flow: &mut FlowState,
    ) -> bool {
        let matched = self.matches_impl(packet, payload, Some(flow));
        if matched {
            self.apply_flowbits(packet, flow);
        }
        matched
    }

    fn apply_flowbits(&self, packet: &PacketInfo, flow: &mut FlowState) {
        for op in &self.flowbits {
            match op.op.as_str() {
                "set" => flow.set_flag(packet, &op.flag),
                "unset" => flow.unset_flag(packet, &op.flag),
                "toggle" => flow.toggle_flag(packet, &op.flag),
                _ => {}
            }
        }
    }

    fn matches_impl(&self, packet: &PacketInfo, payload: &[u8], flow: Option<&FlowState>) -> bool {
        if !self.enabled {
            return false;
        }

        // We use a closure or a macro if we wanted to be extreme,
        // but a simple helper or inline checks are fine for Rust's optimizer.
        let mut check_results = std::iter::from_fn({
            let mut step = 0;
            let mut conditions_idx = 0;
            let mut byte_test_idx = 0;
            let mut flowbit_idx = 0;
            let mut decoded_payload: Option<Vec<u8>> = None;

            move || {
                loop {
                    match step {
                        0 => {
                            step += 1;
                            return Some(self.protocol.matches(packet));
                        }
                        1 => {
                            step += 1;
                            if let Some(ref matcher) = self.src_ip {
                                return Some(matcher.matches(packet.src_ip));
                            }
                        }
                        2 => {
                            step += 1;
                            if let Some(ref matcher) = self.dst_ip {
                                return Some(matcher.matches(packet.dst_ip));
                            }
                        }
                        3 => {
                            step += 1;
                            if let Some(ref matcher) = self.src_port {
                                return Some(matcher.matches(packet.src_port));
                            }
                        }
                        4 => {
                            step += 1;
                            if let Some(ref matcher) = self.dst_port {
                                return Some(matcher.matches(packet.dst_port));
                            }
                        }
                        5 => {
                            step += 1;
                            if let Some(ref matcher) = self.domain {
                                return Some(matcher.matches(packet.hostname.as_deref()));
                            }
                        }
                        6 => {
                            step += 1;
                            if let Some(ref matcher) = self.url {
                                return Some(matcher.matches(packet.full_url.as_deref()));
                            }
                        }
                        7 => {
                            step += 1;
                            if let Some(ref matcher) = self.file_type {
                                return Some(matcher.matches(packet.detected_file_type.as_deref()));
                            }
                        }
                        8 => {
                            step += 1;
                            if let Some(ref matcher) = self.content {
                                return Some(matcher.matches(payload));
                            }
                        }
                        9 => {
                            step += 1;
                            // `contents: [{ hex, case_insensitive, offset, depth, startswith, endswith, distance, within }]`
                            // All items must match in sequential order (Suricata AND-logic with distance/within anchoring).
                            if !self.contents.is_empty() {
                                let mut last_end = None;
                                let mut all_matched = true;
                                for c in &self.contents {
                                    let target_buf: &[u8] = match c.buffer.as_deref() {
                                        Some("http_user_agent") => packet
                                            .http_user_agent
                                            .as_deref()
                                            .map(|s| s.as_bytes())
                                            .unwrap_or(b""),
                                        Some("http_referer") => packet
                                            .http_referer
                                            .as_deref()
                                            .map(|s| s.as_bytes())
                                            .unwrap_or(b""),
                                        Some("http_content_type") => packet
                                            .http_content_type
                                            .as_deref()
                                            .map(|s| s.as_bytes())
                                            .unwrap_or(b""),
                                        Some("http_request_body") => packet
                                            .http_request_body
                                            .as_deref()
                                            .map(|s| s.as_bytes())
                                            .unwrap_or(b""),
                                        Some("http_response_body") => packet
                                            .http_response_body
                                            .as_deref()
                                            .map(|s| s.as_bytes())
                                            .unwrap_or(b""),
                                        Some("http_path") => packet
                                            .http_path
                                            .as_deref()
                                            .map(|s| s.as_bytes())
                                            .unwrap_or(b""),
                                        _ => payload,
                                    };
                                    if let Some((_, m_end)) = c.find_match_in(target_buf, last_end)
                                    {
                                        if !c.negated {
                                            last_end = Some(m_end);
                                            for bj in &self.byte_jump {
                                                let offset = if bj.relative {
                                                    m_end as isize + bj.offset
                                                } else {
                                                    bj.offset
                                                };
                                                if offset >= 0
                                                    && (offset as usize) + bj.count
                                                        <= target_buf.len()
                                                {
                                                    let slice = &target_buf[offset as usize
                                                        ..(offset as usize) + bj.count];
                                                    let val: usize = if bj.string {
                                                        std::str::from_utf8(slice)
                                                            .ok()
                                                            .and_then(|s| s.trim().parse().ok())
                                                            .unwrap_or(0)
                                                    } else if bj.count == 1 {
                                                        slice[0] as usize
                                                    } else if bj.count == 2 {
                                                        if bj.big_endian {
                                                            u16::from_be_bytes([slice[0], slice[1]])
                                                                as usize
                                                        } else {
                                                            u16::from_le_bytes([slice[0], slice[1]])
                                                                as usize
                                                        }
                                                    } else if bj.count == 4 {
                                                        if bj.big_endian {
                                                            u32::from_be_bytes([
                                                                slice[0], slice[1], slice[2],
                                                                slice[3],
                                                            ])
                                                                as usize
                                                        } else {
                                                            u32::from_le_bytes([
                                                                slice[0], slice[1], slice[2],
                                                                slice[3],
                                                            ])
                                                                as usize
                                                        }
                                                    } else {
                                                        0
                                                    };
                                                    let mult = if bj.multiplier > 0 {
                                                        bj.multiplier
                                                    } else {
                                                        1
                                                    };
                                                    last_end = Some(
                                                        last_end
                                                            .unwrap_or(0)
                                                            .saturating_add(val * mult),
                                                    );
                                                }
                                            }
                                        }
                                    } else {
                                        all_matched = false;
                                        break;
                                    }
                                }
                                return Some(all_matched);
                            }
                        }
                        10 => {
                            step += 1;
                            if let Some(ref matcher) = self.regex {
                                if decoded_payload.is_none() {
                                    decoded_payload = Some(
                                        self.encoding
                                            .decode(payload)
                                            .unwrap_or_else(|| payload.to_vec()),
                                    );
                                }
                                return Some(matcher.matches(decoded_payload.as_ref().unwrap()));
                            }
                        }
                        11 => {
                            step += 1;
                            if let Some(ref localhost_type) = self.localhost_type {
                                return Some(if packet.outbound {
                                    localhost_type.matches(packet.dst_ip)
                                } else {
                                    localhost_type.matches(packet.src_ip)
                                });
                            }
                        }
                        12 => {
                            step += 1;
                            if let Some(ref routine) = self.routine {
                                return Some(routine.matches(packet));
                            }
                        }
                        13 => {
                            if conditions_idx < self.conditions.len() {
                                if decoded_payload.is_none() {
                                    decoded_payload = Some(
                                        self.encoding
                                            .decode(payload)
                                            .unwrap_or_else(|| payload.to_vec()),
                                    );
                                }
                                let res = self.conditions[conditions_idx]
                                    .matches(packet, decoded_payload.as_ref().unwrap());
                                conditions_idx += 1;
                                return Some(res);
                            }
                            step += 1;
                        }
                        14 => {
                            step += 1;
                            if let Some(threshold) = self.entropy_threshold {
                                return Some(packet.payload_entropy.unwrap_or(0.0) >= threshold);
                            }
                        }
                        15 => {
                            step += 1;
                            if let Some(ref patterns) = self.http_request_body {
                                if !patterns.is_empty() {
                                    let body = packet.http_request_body.as_deref().unwrap_or("");
                                    return Some(
                                        patterns.iter().any(|p| body.contains(p.as_str())),
                                    );
                                }
                            }
                        }
                        16 => {
                            step += 1;
                            if let Some(ref patterns) = self.http_response_body {
                                if !patterns.is_empty() {
                                    let body = packet.http_response_body.as_deref().unwrap_or("");
                                    return Some(
                                        patterns.iter().any(|p| body.contains(p.as_str())),
                                    );
                                }
                            }
                        }
                        17 => {
                            step += 1;
                            if let Some(ref matcher) = self.json_match {
                                return Some(matcher.matches(payload));
                            }
                        }
                        18 => {
                            step += 1;
                            if let Some(proto) = self.ip_proto {
                                if packet.ip_proto != proto {
                                    return Some(false);
                                }
                            }
                            if let Some(ref tf) = self.tcp_flags {
                                if packet.ip_proto == 6 {
                                    let actual = packet.tcp_flags.unwrap_or(0);
                                    if !matches_tcp_flags(actual, tf) {
                                        return Some(false);
                                    }
                                }
                            }
                            if let Some(ref expected_ja3) = self.ja3_hash {
                                let matched = packet
                                    .ja3
                                    .as_deref()
                                    .map(|j| j.eq_ignore_ascii_case(expected_ja3))
                                    .unwrap_or(false)
                                    || packet
                                        .ja3s
                                        .as_deref()
                                        .map(|j| j.eq_ignore_ascii_case(expected_ja3))
                                        .unwrap_or(false);
                                if !matched {
                                    return Some(false);
                                }
                            }
                            if let Some(ref app) = self.app_proto {
                                let label = packet.protocol.label().to_lowercase();
                                if !label.contains(&app.to_lowercase()) {
                                    return Some(false);
                                }
                            }
                        }
                        19 => {
                            step += 1;
                            if let Some(ref matcher) = self.dsize {
                                if !matcher.matches(packet.size) {
                                    return Some(false);
                                }
                            }
                            if let Some(ref matcher) = self.bsize {
                                if !matcher.matches(payload.len()) {
                                    return Some(false);
                                }
                            }
                            if let Some(ref matcher) = self.urilen {
                                let url_len = packet
                                    .full_url
                                    .as_deref()
                                    .map(|u| u.len())
                                    .or_else(|| packet.http_path.as_deref().map(|p| p.len()))
                                    .unwrap_or(0);
                                if !matcher.matches(url_len) {
                                    return Some(false);
                                }
                            }
                            for ida in &self.isdataat {
                                let has_data = payload.len() > ida.offset;
                                if ida.negated {
                                    if has_data {
                                        return Some(false);
                                    }
                                } else if !has_data {
                                    return Some(false);
                                }
                            }
                            if let Some(ref sm) = self.stream_size {
                                let stream_len = packet.size;
                                let matched = match sm.operator.as_str() {
                                    "<" => stream_len < sm.size,
                                    ">" => stream_len > sm.size,
                                    "=" | "==" => stream_len == sm.size,
                                    _ => true,
                                };
                                if !matched {
                                    return Some(false);
                                }
                            }
                            if packet.ip_proto == 1 && !payload.is_empty() {
                                if let Some(it) = self.itype {
                                    if payload[0] != it {
                                        return Some(false);
                                    }
                                }
                                if let Some(ic) = self.icode {
                                    if payload.len() > 1 && payload[1] != ic {
                                        return Some(false);
                                    }
                                }
                            }
                        }
                        20 => {
                            if byte_test_idx < self.byte_test.len() {
                                let res = self.byte_test[byte_test_idx].matches(payload);
                                byte_test_idx += 1;
                                return Some(res);
                            }
                            step += 1;
                        }
                        21 => {
                            step += 1;
                            if let Some(ref fm) = self.flow {
                                if fm.to_server && !packet.outbound {
                                    return Some(false);
                                }
                                if fm.to_client && packet.outbound {
                                    return Some(false);
                                }
                                if fm.established {
                                    match flow {
                                        Some(f) => {
                                            if !f.is_established(packet) {
                                                return Some(false);
                                            }
                                        }
                                        None => {}
                                    }
                                }
                            }
                        }
                        22 => {
                            while flowbit_idx < self.flowbits.len() {
                                let op = &self.flowbits[flowbit_idx];
                                flowbit_idx += 1;
                                match op.op.as_str() {
                                    "isset" => {
                                        return Some(match flow {
                                            Some(f) => f.has_flag(packet, &op.flag),
                                            None => true,
                                        });
                                    }
                                    "isnotset" => {
                                        return Some(match flow {
                                            Some(f) => !f.has_flag(packet, &op.flag),
                                            None => true,
                                        });
                                    }
                                    _ => {}
                                }
                            }
                            step += 1;
                        }
                        _ => return None,
                    }
                }
            }
        });

        match self.condition_logic {
            ConditionLogic::And => check_results.all(|m| m),
            ConditionLogic::Or => {
                // For OR logic, we need to know if we even had any checks
                // because an empty rule matches everything by default in original logic.
                // However, AND of empty is true, OR of empty would be false?
                // The original code:
                // if matches.is_empty() { return true; }
                // match self.condition_logic { AND => all, OR => any }
                // So OR of empty was true?? That seems wrong but I should preserve it if so.

                let mut any_checked = false;
                let mut found_match = false;
                for m in check_results {
                    any_checked = true;
                    if m {
                        found_match = true;
                        break;
                    }
                }
                if !any_checked { true } else { found_match }
            }
        }
    }

    pub fn requires_entropy(&self) -> bool {
        self.entropy_threshold.is_some()
            || self.conditions.iter().any(RuleCondition::requires_entropy)
    }

    pub fn requires_file_type(&self) -> bool {
        self.file_type.is_some()
            || self
                .conditions
                .iter()
                .any(RuleCondition::requires_file_type)
    }

    pub fn requires_deferred_inspection(&self) -> bool {
        self.requires_entropy() || self.requires_file_type()
    }

    fn has_meaningful_non_entropy_matchers(&self) -> bool {
        if self.protocol != RuleProtocol::Any {
            return true;
        }

        if self
            .src_ip
            .as_ref()
            .is_some_and(|matcher| !matcher.addresses.is_empty() || !matcher.cidr_ranges.is_empty())
        {
            return true;
        }

        if self
            .dst_ip
            .as_ref()
            .is_some_and(|matcher| !matcher.addresses.is_empty() || !matcher.cidr_ranges.is_empty())
        {
            return true;
        }

        if self
            .src_port
            .as_ref()
            .is_some_and(|matcher| !matcher.ports.is_empty() || !matcher.ranges.is_empty())
        {
            return true;
        }

        if self
            .dst_port
            .as_ref()
            .is_some_and(|matcher| !matcher.ports.is_empty() || !matcher.ranges.is_empty())
        {
            return true;
        }

        if self
            .domain
            .as_ref()
            .is_some_and(|matcher| !matcher.domains.is_empty())
        {
            return true;
        }

        if self
            .url
            .as_ref()
            .is_some_and(|matcher| !matcher.patterns.is_empty())
        {
            return true;
        }

        if self
            .file_type
            .as_ref()
            .is_some_and(|matcher| !matcher.file_types.is_empty())
        {
            return true;
        }

        if self
            .regex
            .as_ref()
            .is_some_and(|matcher| !matcher.pattern.is_empty())
        {
            return true;
        }

        if self.localhost_type.is_some() {
            return true;
        }

        if self.routine.as_ref().is_some_and(|routine| {
            routine.from_ip.is_some()
                || routine.from_port.is_some()
                || routine.to_ip.is_some()
                || routine.to_port.is_some()
        }) {
            return true;
        }

        if self
            .conditions
            .iter()
            .any(RuleCondition::is_meaningful_non_entropy)
        {
            return true;
        }

        false
    }

    pub fn is_entropy_only_ask_rule(&self) -> bool {
        self.action == RuleAction::Ask
            && self.requires_entropy()
            && !self.has_meaningful_non_entropy_matchers()
    }
}

// ============================================================================
// YAML RULE FILE FORMAT (Feature 16, 17)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SdkRuleFile {
    #[serde(default)]
    pub rules: Vec<SdkRule>,
    /// When true this file is loaded for metadata/index purposes only.
    /// Rules are still imported; the flag is informational for the loader.
    #[serde(default)]
    pub metadata_only: bool,
    /// Targeted hosts/domains for TLS proxy inspection.
    #[serde(default)]
    pub monitored_sites: Vec<String>,
}

impl SdkRuleFile {
    /// Load rules from YAML file (supports # comments and !include - Feature 17 extension)
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let path_ref = path.as_ref();
        let content = fs::read_to_string(path_ref)
            .map_err(|e| format!("Failed to read rules file {}: {}", path_ref.display(), e))?;

        let mut final_rules = Vec::new();
        let mut final_monitored_sites = Vec::new();
        let base_dir = path_ref.parent().unwrap_or(Path::new("."));

        // Pre-process: Filter out !include lines only when present to avoid duplicating large files.
        let has_includes = content
            .lines()
            .any(|line| line.trim().starts_with("!include "));
        let sanitized_owned: String;
        let sanitized_content: &str = if has_includes {
            sanitized_owned = content
                .lines()
                .filter(|line| !line.trim().starts_with("!include "))
                .collect::<Vec<_>>()
                .join("\n");
            &sanitized_owned
        } else {
            &content
        };

        if !sanitized_content.trim().is_empty() {
            let current_file: SdkRuleFile = serde_yaml::from_str(sanitized_content)
                .map_err(|e| format!("Failed to parse rules YAML {}: {}", path_ref.display(), e))?;
            final_rules.extend(current_file.rules);
            final_monitored_sites.extend(current_file.monitored_sites);
        }

        // Process includes
        if has_includes {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("!include ") {
                    // First whitespace-separated token is the filename; a trailing
                    // `metadata_only` modifier means: merge monitored_sites but do
                    // NOT enforce its rules per packet (index/metadata only).
                    // Example: `!include emerging-all.yaml metadata_only`
                    let rest = trimmed["!include ".len()..].trim();
                    let include_path_str = rest
                        .split_whitespace()
                        .next()
                        .unwrap_or(rest)
                        .trim_matches('"')
                        .trim_matches('\'');
                    let metadata_only = rest
                        .split_whitespace()
                        .skip(1)
                        .any(|t| t == "metadata_only");
                    let include_path = base_dir.join(include_path_str);

                    if metadata_only {
                        if include_path.exists() {
                            final_monitored_sites
                                .extend(Self::load_monitored_sites_only(&include_path)?);
                        }
                    } else {
                        let included_file = Self::load_from_file(&include_path)?;
                        final_rules.extend(included_file.rules);
                        final_monitored_sites.extend(included_file.monitored_sites);
                    }
                }
            }
        }

        Ok(Self {
            rules: final_rules,
            metadata_only: false,
            monitored_sites: final_monitored_sites,
        })
    }

    /// Streams `path` line-by-line to extract only top-level `monitored_sites`
    /// without parsing `rules:` into memory (avoids huge RAM spikes on `metadata_only`
    /// rule files such as `emerging-all.yaml`).
    fn load_monitored_sites_only(path: &Path) -> Result<Vec<String>, String> {
        use std::io::{BufRead, BufReader};

        let file = fs::File::open(path)
            .map_err(|e| format!("Failed to read rules file {}: {}", path.display(), e))?;
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let base_dir = path.parent().unwrap_or(Path::new("."));
        let mut sites = Vec::new();
        let mut line = String::new();
        let mut in_monitored_sites = false;

        let clean_entry = |raw: &str| -> Option<String> {
            let unquoted = raw.trim().trim_matches('"').trim_matches('\'').trim();
            (!unquoted.is_empty()).then(|| unquoted.to_string())
        };

        loop {
            line.clear();
            let n = reader
                .read_line(&mut line)
                .map_err(|e| format!("Failed to read rules file {}: {}", path.display(), e))?;
            if n == 0 {
                break;
            }
            let raw = line.trim_end_matches(&['\r', '\n'][..]);
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }

            if let Some(rest) = trimmed.strip_prefix("!include ") {
                let inc_str = rest
                    .split_whitespace()
                    .next()
                    .unwrap_or(rest)
                    .trim_matches('"')
                    .trim_matches('\'');
                let inc_path = base_dir.join(inc_str);
                if inc_path.exists() {
                    sites.extend(Self::load_monitored_sites_only(&inc_path)?);
                }
                continue;
            }

            let is_top_level =
                !raw.starts_with(' ') && !raw.starts_with('\t') && !trimmed.starts_with('-');
            if is_top_level {
                in_monitored_sites = false;
                if let Some(after) = trimmed.strip_prefix("monitored_sites:") {
                    let val = after.split('#').next().unwrap_or("").trim();
                    if val.starts_with('[') && val.ends_with(']') {
                        for item in val[1..val.len() - 1].split(',') {
                            if let Some(s) = clean_entry(item) {
                                sites.push(s);
                            }
                        }
                    } else if val.is_empty() {
                        in_monitored_sites = true;
                    }
                }
                continue;
            }

            if in_monitored_sites {
                if let Some(item) = trimmed.strip_prefix('-') {
                    let val = item.split('#').next().unwrap_or("").trim();
                    if let Some(s) = clean_entry(val) {
                        sites.push(s);
                    }
                }
            }
        }

        Ok(sites)
    }

    /// Load rules from YAML string (legacy support)
    pub fn load_from_string(content: &str) -> Result<Self, String> {
        serde_yaml::from_str(content)
            .map_err(|e| format!("Failed to parse rules YAML string: {}", e))
    }

    /// Save rules to YAML file
    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> Result<(), String> {
        let content =
            serde_yaml::to_string(self).map_err(|e| format!("Failed to serialize rules: {}", e))?;

        fs::write(path, content).map_err(|e| format!("Failed to write rules file: {}", e))
    }
}

// ============================================================================
// SDK RULE RESULT
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuleMatchResult {
    pub rule_name: String,
    pub action: RuleAction,
    pub description: String,
    /// Severity of the matched rule, if known (informational/low/medium/high/critical)
    #[serde(default)]
    pub severity: Option<String>,
    pub change_data: Option<String>,
    pub change_request_body: Option<String>,
    pub change_response_body: Option<String>,
    /// Indicates if this match came from a private rule (for logging/debugging)
    #[serde(default)]
    pub is_private_rule_match: bool,
    /// Detected subdomain if domain matching was used
    #[serde(default)]
    pub detected_subdomain: Option<String>,
    /// Detected base domain if domain matching was used
    #[serde(default)]
    pub detected_domain: Option<String>,
    /// Indicates if subdomain detection used public_suffixes.txt (true) or simple parsing (false)
    #[serde(default)]
    pub used_public_suffix_list: bool,
    /// List of private rules that matched (for debugging complex rule chains)
    #[serde(default)]
    pub matched_private_rules: Vec<String>,
}

// ============================================================================
// SDK REGISTRY
// ============================================================================

pub struct SdkRegistry {
    pub rules: Vec<SdkRule>,
    pub monitored_sites: Vec<String>,
    domain_index: Option<DoubleArrayAhoCorasick<u32>>,
    url_index: Option<DoubleArrayAhoCorasick<u32>>,
    content_index: Option<DoubleArrayAhoCorasick<u32>>,
    domain_pattern_rules: Vec<Box<[usize]>>,
    url_pattern_rules: Vec<Box<[usize]>>,
    content_pattern_rules: Vec<Box<[usize]>>,
    unindexed_rules: Vec<usize>,
    pub listeners: Vec<Arc<dyn PacketListener>>,
    pub changers: Vec<Arc<dyn PacketChanger>>,
    /// Per-flow connection + flowbit state (Suricata flow/flowbits)
    pub flow_state: Mutex<FlowState>,
}

impl SdkRegistry {
    pub fn new() -> Self {
        Self {
            rules: Vec::new(),
            monitored_sites: Vec::new(),
            domain_index: None,
            url_index: None,
            content_index: None,
            domain_pattern_rules: Vec::new(),
            url_pattern_rules: Vec::new(),
            content_pattern_rules: Vec::new(),
            unindexed_rules: Vec::new(),
            listeners: Vec::new(),
            changers: Vec::new(),
            flow_state: Mutex::new(FlowState::default()),
        }
    }

    pub fn with_defaults() -> Self {
        let mut registry = Self::new();
        registry.load_default_rules();
        registry
    }

    pub fn load_default_rules(&mut self) {
        // Firewall rules and monitored_sites live exclusively in the cloud (`openedr_cloud`).
        // Endpoints do not ship or load local YAML rule sets.
        self.rules.clear();
        self.rebuild_match_index();
    }

    pub fn set_monitored_sites(&mut self, sites: Vec<String>) {
        self.monitored_sites = sites;
    }

    pub fn load_rules_from_file<P: AsRef<Path>>(&mut self, path: P) -> Result<(), String> {
        let rule_file = SdkRuleFile::load_from_file(path)?;
        self.monitored_sites = rule_file.monitored_sites;
        self.rules = Self::sanitize_rules(rule_file.rules);
        self.rebuild_match_index();
        Ok(())
    }

    /// Checks whether `host` is targeted by monitored_sites.yaml or any active SDK domain rule.
    pub fn is_monitored_site(&self, host: &str) -> bool {
        self.monitored_site_match(host).is_some()
    }

    /// Same check as [`Self::is_monitored_site`], but returns the matched
    /// monitored_sites pattern or SDK rule name so steering decisions that
    /// depend on it can be audited in logs (e.g. "which rule steered msn.com
    /// into the proxy even with mitm_all_traffic=false").
    pub fn monitored_site_match(&self, host: &str) -> Option<String> {
        let clean = host.trim().trim_start_matches('.').to_ascii_lowercase();
        if clean.is_empty() {
            return None;
        }

        for pattern in &self.monitored_sites {
            let pat = pattern.trim().trim_start_matches('.').to_ascii_lowercase();
            if pat == clean {
                return Some(format!("monitored_sites:{}", pattern.trim()));
            }
            if let Some(suffix) = pat.strip_prefix("*.") {
                if clean == suffix || clean.ends_with(&format!(".{}", suffix)) {
                    return Some(format!("monitored_sites:{}", pattern.trim()));
                }
            } else if let Some(suffix) = pat.strip_prefix('*') {
                if clean.ends_with(suffix) {
                    return Some(format!("monitored_sites:{}", pattern.trim()));
                }
            } else if clean.ends_with(&format!(".{}", pat)) {
                return Some(format!("monitored_sites:{}", pattern.trim()));
            }
        }

        for rule in &self.rules {
            if !rule.enabled {
                continue;
            }
            if let Some(ref d) = rule.domain {
                if d.matches(Some(&clean)) {
                    return Some(format!("sdk-rule:{}", rule.name));
                }
            }
        }

        None
    }

    pub fn add_rule(&mut self, rule: SdkRule) {
        self.rules.extend(Self::sanitize_rules(vec![rule]));
        self.rebuild_match_index();
    }

    fn rebuild_match_index(&mut self) {
        use std::collections::HashMap;

        let mut domain_patterns: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
        let mut url_patterns: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
        let mut content_patterns: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
        let mut unindexed = Vec::new();

        for (rule_id, rule) in self.rules.iter().enumerate() {
            if !rule.enabled {
                continue;
            }

            let mut indexed = false;

            if let Some(matcher) = &rule.domain {
                if matcher.domains.is_empty() {
                    indexed = true;
                } else {
                    for pattern in &matcher.domains {
                        if pattern == "*" || pattern.eq_ignore_ascii_case("any") {
                            indexed = true;
                            continue;
                        }
                        if let Some(literal) = Self::domain_index_literal(pattern) {
                            domain_patterns
                                .entry(literal.to_lowercase().into_bytes())
                                .or_default()
                                .push(rule_id);
                            indexed = true;
                        }
                    }
                }
            }

            if let Some(matcher) = &rule.url {
                if matcher.patterns.is_empty() {
                    indexed = true;
                } else {
                    for pattern in &matcher.patterns {
                        if pattern == "*" || pattern.eq_ignore_ascii_case("any") {
                            indexed = true;
                            continue;
                        }
                        if let Some(literal) = Self::url_index_literal(pattern) {
                            url_patterns
                                .entry(literal.to_lowercase().into_bytes())
                                .or_default()
                                .push(rule_id);
                            indexed = true;
                        }
                    }
                }
            }

            if let Some(matcher) = &rule.content {
                if matcher.literal.is_empty() {
                    indexed = true;
                } else if !matcher.case_insensitive {
                    // Case-insensitive contents cannot safely share the
                    // lowercased haystack of this index; they stay unindexed.
                    content_patterns
                        .entry(matcher.literal.as_bytes().to_vec())
                        .or_default()
                        .push(rule_id);
                    indexed = true;
                }
            }

            // Rules without a usable content index remain in the cheap fallback
            // set so protocol/IP/port-only and wildcard rules are never skipped.
            if !indexed {
                unindexed.push(rule_id);
            }
        }

        let (domain_index, domain_pattern_rules) = Self::build_daachorse_index(domain_patterns);
        let (url_index, url_pattern_rules) = Self::build_daachorse_index(url_patterns);
        let (content_index, content_pattern_rules) = Self::build_daachorse_index(content_patterns);

        self.domain_index = domain_index;
        self.url_index = url_index;
        self.content_index = content_index;
        self.domain_pattern_rules = domain_pattern_rules;
        self.url_pattern_rules = url_pattern_rules;
        self.content_pattern_rules = content_pattern_rules;
        self.unindexed_rules = unindexed;
    }

    fn build_daachorse_index(
        patterns: HashMap<Vec<u8>, Vec<usize>>,
    ) -> (Option<DoubleArrayAhoCorasick<u32>>, Vec<Box<[usize]>>) {
        if patterns.is_empty() {
            return (None, Vec::new());
        }

        let mut pattern_rules = Vec::with_capacity(patterns.len());
        let mut entries = Vec::with_capacity(patterns.len());

        for (value, (pattern, rules)) in patterns.into_iter().enumerate() {
            entries.push((pattern, value as u32));
            pattern_rules.push(rules.into_boxed_slice());
        }

        let scanner = DoubleArrayAhoCorasick::with_values(entries)
            .expect("firewall Daachorse index build should succeed");

        (Some(scanner), pattern_rules)
    }

    fn domain_index_literal(pattern: &str) -> Option<String> {
        if pattern.starts_with("*.") {
            return Some(pattern[2..].to_string());
        }
        let literal = pattern.trim_matches('*');
        (!literal.is_empty()).then(|| literal.to_string())
    }

    fn url_index_literal(pattern: &str) -> Option<String> {
        pattern
            .split('*')
            .filter(|part| !part.is_empty())
            .max_by_key(|part| part.len())
            .map(str::to_string)
    }

    fn indexed_rule_ids(&self, packet: &PacketInfo, payload: &[u8]) -> Vec<usize> {
        let mut ids = self.unindexed_rules.clone();

        if let (Some(scanner), Some(hostname)) = (&self.domain_index, packet.hostname.as_deref()) {
            let haystack = hostname.to_lowercase();
            for m in scanner.find_overlapping_iter(haystack.as_bytes()) {
                if let Some(rules) = self.domain_pattern_rules.get(m.value() as usize) {
                    ids.extend(rules.iter().copied());
                }
            }
        }

        if let (Some(scanner), Some(url)) = (&self.url_index, packet.full_url.as_deref()) {
            let haystack = url.to_lowercase();
            for m in scanner.find_overlapping_iter(haystack.as_bytes()) {
                if let Some(rules) = self.url_pattern_rules.get(m.value() as usize) {
                    ids.extend(rules.iter().copied());
                }
            }
        }

        if let Some(scanner) = &self.content_index {
            for m in scanner.find_overlapping_iter(payload) {
                if let Some(rules) = self.content_pattern_rules.get(m.value() as usize) {
                    ids.extend(rules.iter().copied());
                }
            }
        }

        ids.sort_unstable();
        ids.dedup();
        ids
    }

    pub fn register_listener(&mut self, listener: Arc<dyn PacketListener>) {
        self.listeners.push(listener);
    }

    pub fn register_changer(&mut self, changer: Arc<dyn PacketChanger>) {
        self.changers.push(changer);
    }

    /// Check if all dependencies (depends_on) are satisfied for a rule
    fn dependencies_satisfied(rule: &SdkRule, matched_private_rules: &[String]) -> bool {
        if rule.depends_on.is_empty() {
            return true; // No dependencies
        }

        // All dependencies must be in the matched_private_rules list
        rule.depends_on
            .iter()
            .all(|dep| matched_private_rules.contains(dep))
    }

    /// Lock the flow state and record this packet so `flow:established` works.
    fn flow_guard(&self, packet: &PacketInfo) -> std::sync::MutexGuard<'_, FlowState> {
        let mut guard = self.flow_state.lock().unwrap();
        guard.record(packet);
        guard
    }

    /// Forward a private-rule match to OpenEDR for further matching.
    ///
    /// Private (YARA-style) rules never alert on their own: instead of acting
    /// locally, the match is emitted as a JSONL telemetry event so the OpenEDR
    /// side can correlate it with its own policy matches. Public rule matches
    /// are handled by the firewall itself and are NOT forwarded here.
    fn send_private_match_to_openedr(rule: &SdkRule, packet: &PacketInfo) {
        let event = serde_json::json!({
            "type": "FIREWALL_PRIVATE_MATCH",
            "rule": rule.name,
            "severity": rule.severity,
            "description": rule.description,
            "process_id": packet.process_id,
            "image_path": packet.image_path,
            "protocol": format!("{:?}", packet.protocol),
            "src_ip": packet.src_ip.to_string(),
            "dst_ip": packet.dst_ip.to_string(),
            "dst_port": packet.dst_port,
            "hostname": packet.hostname,
            "dns_query": packet.dns_query,
            "full_url": packet.full_url,
            "ja3": packet.ja3,
            "ja3s": packet.ja3s,
            "timestamp_ms": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
        });

        if crate::ffi::send_telemetry_line(crate::ffi::TelemetryLine::OpenedrEvent(
            event.to_string(),
        )) {
            tracing::debug!(
                "Private rule '{}' forwarded to OpenEDR for further matching",
                rule.name
            );
        }
    }

    /// Evaluate all rules against packet, return first matching rule
    pub fn evaluate(
        &self,
        packet: &PacketInfo,
        payload: &[u8],
        _settings: &FirewallSettings,
        _context: &PacketContext,
    ) -> Option<RuleMatchResult> {
        let mut matched_private_rules = Vec::new();
        let mut flow = self.flow_guard(packet);

        for rule in &self.rules {
            if rule.matches_with_flow(packet, payload, &mut flow) {
                // Track private rule matches for debugging
                if rule.private {
                    matched_private_rules.push(rule.name.clone());
                    tracing::debug!("Private rule matched (not generating alert): {}", rule.name);
                    Self::send_private_match_to_openedr(rule, packet);
                    continue;
                }

                // Check if dependencies are satisfied (YARA-style)
                if !Self::dependencies_satisfied(rule, &matched_private_rules) {
                    tracing::debug!(
                        "Rule '{}' matched but dependencies not satisfied. Required: {:?}, Matched: {:?}",
                        rule.name,
                        rule.depends_on,
                        matched_private_rules
                    );
                    continue;
                }

                let (detected_domain, detected_subdomain, used_psl) =
                    Self::extract_domain_info(packet, rule);

                // Log private rules that were evaluated before this match
                if !matched_private_rules.is_empty() {
                    tracing::debug!(
                        "Rule '{}' matched after evaluating private rules: {:?}",
                        rule.name,
                        matched_private_rules
                    );
                }

                return Some(RuleMatchResult {
                    rule_name: rule.name.clone(),
                    action: rule.action.clone(),
                    description: rule.description.clone(),
                    severity: rule.severity.clone(),
                    change_data: rule.change_data.clone(),
                    change_request_body: rule.change_request_body.clone(),
                    change_response_body: rule.change_response_body.clone(),
                    is_private_rule_match: false,
                    detected_subdomain,
                    detected_domain,
                    used_public_suffix_list: used_psl,
                    matched_private_rules,
                });
            }
        }
        None
    }

    pub fn evaluate_all(
        &self,
        packet: &PacketInfo,
        payload: &[u8],
        _settings: &FirewallSettings,
        _context: &PacketContext,
    ) -> Vec<RuleMatchResult> {
        let mut matched_private_rules = Vec::new();
        let mut flow = self.flow_guard(packet);

        // First pass: collect private rule matches
        for rule in &self.rules {
            if rule.matches_with_flow(packet, payload, &mut flow) && rule.private {
                matched_private_rules.push(rule.name.clone());
                tracing::debug!("Private rule matched (not generating alert): {}", rule.name);
                Self::send_private_match_to_openedr(rule, packet);
            }
        }

        // Log if any private rules matched before collecting public matches
        if !matched_private_rules.is_empty() {
            tracing::debug!(
                "Evaluated {} private rule(s) before public rules: {:?}",
                matched_private_rules.len(),
                matched_private_rules
            );
        }

        // Second pass: collect public rule matches
        self.rules
            .iter()
            .filter_map(|rule| {
                if rule.matches_with_flow(packet, payload, &mut flow) && !rule.private {
                    // Check if dependencies are satisfied (YARA-style)
                    if !Self::dependencies_satisfied(rule, &matched_private_rules) {
                        tracing::debug!(
                            "Rule '{}' matched but dependencies not satisfied. Required: {:?}, Matched: {:?}",
                            rule.name, rule.depends_on, matched_private_rules
                        );
                        return None;
                    }
                    
                    let (detected_domain, detected_subdomain, used_psl) = Self::extract_domain_info(packet, rule);
                    
                    tracing::debug!("Public rule '{}' matched (generating alert)", rule.name);
                    
                    Some(RuleMatchResult {
                        rule_name: rule.name.clone(),
                        action: rule.action.clone(),
                        description: rule.description.clone(),
                        severity: rule.severity.clone(),
                        change_data: rule.change_data.clone(),
                        change_request_body: rule.change_request_body.clone(),
                        change_response_body: rule.change_response_body.clone(),
                        is_private_rule_match: false,
                        detected_subdomain,
                        detected_domain,
                        used_public_suffix_list: used_psl,
                        matched_private_rules: matched_private_rules.clone(),
                    })
                } else {
                    None
                }
            })
            .collect()
    }

    /// Optimized evaluation that returns the first match found.
    /// Useful for "Block" scenarios where we don't need to see other matches.
    pub fn evaluate_first_match(
        &self,
        packet: &PacketInfo,
        payload: &[u8],
        defer_heavy_rules: bool,
    ) -> Option<RuleMatchResult> {
        let mut matched_private_rules = Vec::new();
        let mut flow = self.flow_guard(packet);

        self.indexed_rule_ids(packet, payload)
            .into_iter()
            .filter_map(|rule_id| self.rules.get(rule_id))
            .filter(|rule| !defer_heavy_rules || !rule.requires_deferred_inspection())
            .find_map(|rule| {
                if rule.matches_with_flow(packet, payload, &mut flow) {
                    if rule.private {
                        matched_private_rules.push(rule.name.clone());
                        tracing::debug!("Private rule matched (not generating alert): {}", rule.name);
                        Self::send_private_match_to_openedr(rule, packet);
                        return None;
                    }
                    
                    // Check if dependencies are satisfied (YARA-style)
                    if !Self::dependencies_satisfied(rule, &matched_private_rules) {
                        tracing::debug!(
                            "Rule '{}' matched but dependencies not satisfied. Required: {:?}, Matched: {:?}",
                            rule.name, rule.depends_on, matched_private_rules
                        );
                        return None;
                    }
                    
                    let (detected_domain, detected_subdomain, used_psl) = Self::extract_domain_info(packet, rule);
                    
                    // Log private rules that were evaluated before this match
                    if !matched_private_rules.is_empty() {
                        tracing::debug!("First match rule '{}' found after evaluating private rules: {:?}", rule.name, matched_private_rules);
                    }
                    
                    Some(RuleMatchResult {
                        rule_name: rule.name.clone(),
                        action: rule.action.clone(),
                        description: rule.description.clone(),
                        severity: rule.severity.clone(),
                        change_data: rule.change_data.clone(),
                        change_request_body: rule.change_request_body.clone(),
                        change_response_body: rule.change_response_body.clone(),
                        is_private_rule_match: false,
                        detected_subdomain,
                        detected_domain,
                        used_public_suffix_list: used_psl,
                        matched_private_rules: matched_private_rules.clone(),
                    })
                } else {
                    None
                }
            })
    }

    /// Extract domain and subdomain information from packet if domain matching was used
    /// Returns: (domain, subdomain, used_public_suffix_list)
    fn extract_domain_info(
        packet: &PacketInfo,
        rule: &SdkRule,
    ) -> (Option<String>, Option<String>, bool) {
        // Check if rule has domain matcher
        if rule.domain.is_none() {
            return (None, None, false);
        }

        let hostname = match &packet.hostname {
            Some(h) => h,
            None => return (None, None, false),
        };

        // Simple subdomain detection without public_suffixes.txt
        // This is basic but works for most cases
        // TODO: Add public_suffixes.txt support for accurate complex TLD handling
        let parts: Vec<&str> = hostname.split('.').collect();

        if parts.len() <= 2 {
            // example.com - no subdomain
            return (Some(hostname.clone()), None, false);
        }

        // For now, assume last 2 parts are domain (works for .com, .net, .org, etc.)
        // For complex TLDs like .co.uk, this would need public_suffixes.txt
        let domain = parts[parts.len() - 2..].join(".");
        let subdomain = parts[..parts.len() - 2].join(".");

        // used_public_suffix_list = false because we're using simple parsing
        (Some(domain), Some(subdomain), false)
    }

    pub fn needs_entropy(&self) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.enabled && rule.requires_entropy())
    }

    pub fn needs_file_type(&self) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.enabled && rule.requires_file_type())
    }

    fn sanitize_rules(mut rules: Vec<SdkRule>) -> Vec<SdkRule> {
        // Validate dependencies before sanitizing
        Self::validate_dependencies(&rules);

        for rule in &mut rules {
            let is_named_entropy_prompt = rule
                .name
                .eq_ignore_ascii_case("Ask To Block Encrypted Exfiltration")
                && rule.entropy_threshold == Some(7.95);

            if rule.enabled && (is_named_entropy_prompt || rule.is_entropy_only_ask_rule()) {
                let now = sdk_now_ms();
                emit_log_event(LogEntry {
                    id: format!("{}-sdk-entropy-rule", now),
                    timestamp: now,
                    level: LogLevel::Info,
                    message: format!(
                        "[SDK] Disabling entropy-only ask rule [{}] to keep network decisions off the hot path",
                        rule.name
                    ),
                });
                rule.enabled = false;
            }
        }

        rules
    }

    /// Validate rule dependencies to prevent circular dependencies
    fn validate_dependencies(rules: &[SdkRule]) {
        use std::collections::{HashMap, HashSet};

        // Build a map of rule names to their dependencies
        let mut dep_map: HashMap<&str, Vec<&str>> = HashMap::new();
        let mut all_rule_names: HashSet<&str> = HashSet::new();

        for rule in rules {
            all_rule_names.insert(&rule.name);
            if !rule.depends_on.is_empty() {
                dep_map.insert(
                    &rule.name,
                    rule.depends_on.iter().map(|s| s.as_str()).collect(),
                );
            }
        }

        // Check for missing dependencies
        for (rule_name, deps) in &dep_map {
            for dep in deps {
                if !all_rule_names.contains(dep) {
                    let now = sdk_now_ms();
                    emit_log_event(LogEntry {
                        id: format!("{}-sdk-dep-missing", now),
                        timestamp: now,
                        level: LogLevel::Warning,
                        message: format!(
                            "[SDK] Warning: Rule '{}' depends on '{}' which does not exist",
                            rule_name, dep
                        ),
                    });
                }
            }
        }

        // Check for circular dependencies using DFS
        for rule_name in dep_map.keys() {
            let mut visited = HashSet::new();
            let mut stack = HashSet::new();

            if Self::has_circular_dependency(rule_name, &dep_map, &mut visited, &mut stack) {
                let now = sdk_now_ms();
                emit_log_event(LogEntry {
                    id: format!("{}-sdk-dep-cycle", now),
                    timestamp: now,
                    level: LogLevel::Warning,
                    message: format!(
                        "[SDK] Error: Circular dependency detected involving rule '{}'. Chain: {:?}",
                        rule_name, stack
                    ),
                });
            }
        }
    }

    /// Detect circular dependencies using depth-first search
    fn has_circular_dependency<'a>(
        rule_name: &'a str,
        dep_map: &HashMap<&'a str, Vec<&'a str>>,
        visited: &mut HashSet<&'a str>,
        stack: &mut HashSet<&'a str>,
    ) -> bool {
        // If already in the current path, we found a cycle
        if stack.contains(rule_name) {
            return true;
        }

        // If already fully explored, no cycle from this node
        if visited.contains(rule_name) {
            return false;
        }

        // Mark as being explored
        visited.insert(rule_name);
        stack.insert(rule_name);

        // Check all dependencies
        if let Some(deps) = dep_map.get(rule_name) {
            for dep in deps {
                if Self::has_circular_dependency(dep, dep_map, visited, stack) {
                    return true;
                }
            }
        }

        // Remove from current path
        stack.remove(rule_name);
        false
    }

    pub fn list_rules(&self) -> Vec<&SdkRule> {
        self.rules.iter().collect()
    }

    pub fn toggle_rule(&mut self, name: &str, enabled: bool) -> bool {
        if let Some(rule) = self.rules.iter_mut().find(|r| r.name == name) {
            if enabled && rule.is_entropy_only_ask_rule() {
                let now = sdk_now_ms();
                emit_log_event(LogEntry {
                    id: format!("{}-sdk-entropy-rule", now),
                    timestamp: now,
                    level: LogLevel::Warning,
                    message: format!(
                        "[SDK] Refusing to enable entropy-only ask rule [{}] because it harms the hot path",
                        rule.name
                    ),
                });
                rule.enabled = false;
                return false;
            }

            rule.enabled = enabled;
            return true;
        }
        false
    }
}

// ============================================================================
// PACKET CONTEXT
// ============================================================================

#[derive(Clone, Debug)]
pub struct PacketContext {
    pub process_id: u32,
    pub process_name: String,
    pub process_path: String,
}

// ============================================================================
// TRAITS
// ============================================================================

/// Trait for components that passively listen to/log network traffic
pub trait PacketListener: Send + Sync {
    fn on_packet(&self, data: &[u8], info: &PacketInfo, context: &PacketContext);
}

/// Trait for components that can modify network packets
pub trait PacketChanger: Send + Sync {
    fn modify(&self, data: &mut Vec<u8>, info: &PacketInfo, context: &PacketContext) -> bool;
}

// ============================================================================
// RAW PACKET (For logging/export)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RawPacket {
    pub id: String,
    pub timestamp: u64,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: Protocol,
    pub length: usize,
    pub payload_hex: String,
    pub payload_preview: String,
    pub summary: String,
    pub process_id: u32,
    pub process_name: String,
    pub process_path: String,
    pub action: String,
    pub rule: String,
    pub hostname: Option<String>,
}

impl RawPacket {
    pub fn from_parts(
        id: impl Into<String>,
        data: &[u8],
        info: &PacketInfo,
        context: &PacketContext,
        action: impl Into<String>,
        rule: impl Into<String>,
    ) -> Self {
        let payload_preview = String::from_utf8_lossy(data)
            .chars()
            .take(120)
            .collect::<String>();

        let summary = format!(
            "{}:{} -> {}:{} ({:?})",
            info.src_ip, info.src_port, info.dst_ip, info.dst_port, info.protocol
        );

        let payload_hex = data
            .iter()
            .map(|byte| format!("{:02x}", byte))
            .collect::<String>();

        Self {
            id: id.into(),
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or_default(),
            src_ip: info.src_ip.to_string(),
            dst_ip: info.dst_ip.to_string(),
            src_port: info.src_port,
            dst_port: info.dst_port,
            protocol: info.protocol,
            length: data.len(),
            payload_hex,
            payload_preview,
            summary,
            process_id: context.process_id,
            process_name: context.process_name.clone(),
            process_path: context.process_path.clone(),
            action: action.into(),
            rule: rule.into(),
            hostname: info.hostname.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hex_content_offset_depth_no_panic() {
        let matcher = HexContent {
            hex: "AA BB".to_string(),
            case_insensitive: false,
            offset: Some(12),
            depth: Some(4),
            ..Default::default()
        };

        // Short payload (< 12 bytes)
        assert!(!matcher.matches(&[0u8; 8]));
        // Payload with 12 bytes exactly (window empty)
        assert!(!matcher.matches(&[0u8; 12]));
        // Payload with 16 bytes, does not contain AA BB
        assert!(!matcher.matches(&[0u8; 16]));
        // Payload with AA BB at offset 12
        let mut payload = vec![0u8; 20];
        payload[12] = 0xAA;
        payload[13] = 0xBB;
        assert!(matcher.matches(&payload));
    }

    #[test]
    fn test_hex_content_startswith_endswith_false_positive_prevention() {
        // sid:2007942: content:"_"; startswith; endswith;
        let underscore_rule = HexContent {
            hex: "5F".to_string(), // ASCII '_'
            case_insensitive: false,
            startswith: true,
            endswith: true,
            ..Default::default()
        };

        // Normal HTTP/TLS payload containing an underscore inside
        let normal_payload = b"GET /api_v1/endpoint HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert!(!underscore_rule.matches(normal_payload));

        // Exact match
        assert!(underscore_rule.matches(b"_"));

        // sid:2003497: content:"ms"; startswith; endswith;
        let ms_rule = HexContent {
            hex: "6D 73".to_string(), // "ms"
            case_insensitive: false,
            startswith: true,
            endswith: true,
            ..Default::default()
        };

        let normal_payload2 = b"Host: checksum.forms.example.com\r\n";
        assert!(!ms_rule.matches(normal_payload2));
        assert!(ms_rule.matches(b"ms"));
    }

    #[test]
    fn test_hex_content_negated() {
        let not_pwhdr = HexContent {
            hex: "50 57 48 44 52".to_string(), // "PWHDR"
            case_insensitive: false,
            offset: None,
            depth: Some(5),
            negated: true,
            ..Default::default()
        };

        // Payload that DOES NOT contain PWHDR in first 5 bytes -> matches
        assert!(not_pwhdr.matches(b"HELLO WORLD"));

        // Payload that DOES contain PWHDR at start -> does NOT match
        assert!(!not_pwhdr.matches(b"PWHDR12345"));
    }

    #[test]
    fn test_port_matcher_excluded_ports() {
        let matcher = PortMatcher {
            ports: vec![],
            ranges: vec![],
            excluded_ports: vec![80, 443],
        };

        assert!(!matcher.matches(80));
        assert!(!matcher.matches(443));
        assert!(matcher.matches(8080));
        assert!(matcher.matches(53));
    }

    #[test]
    fn test_domain_matcher_subdomains() {
        let matcher = DomainMatcher {
            domains: vec!["example.com".to_string()],
            case_insensitive: true,
            subdomains: true,
        };

        // Exact match
        assert!(matcher.matches(Some("example.com")));
        // Subdomain
        assert!(matcher.matches(Some("api.example.com")));
        assert!(matcher.matches(Some("sub.api.example.com")));
        // Other domain
        assert!(!matcher.matches(Some("notexample.com")));
        assert!(!matcher.matches(Some("google.com")));
    }

    #[test]
    fn test_sdk_rule_deserialization_with_all_metadata() {
        let yaml_str = r#"
name: "sid:2018432"
description: "ET HUNTING SUSPICIOUS Possible automated connectivity check"
severity: "major"
enabled: true
protocol: tcp
action: traffic_attack
domain:
  domains: ["www.bing.com"]
  case_insensitive: false
  subdomains: true
contents:
  - hex: "47 45 54"
    case_insensitive: false
    startswith: true
  - hex: "0D 0A 75 73 65 72 2D 61 67 65 6E 74 0D 0A"
    case_insensitive: true
    negated: true
flow:
  established: true
  to_server: true
classtype: "bad-unknown"
rev: 4
threshold: "type limit, count 1, seconds 300, track by_src"
target: "dest_ip"
bsize:
  exact: 1
metadata:
  affected_product:
    - "Web_Browsers"
    - "Web_Browser_Plugins"
  attack_target: "Client_Endpoint"
  confidence: "Medium"
references:
  - "url,www.bing.com"
"#;
        let rule: SdkRule = serde_yaml::from_str(yaml_str).expect("Failed to deserialize SdkRule");
        assert_eq!(rule.name, "sid:2018432");
        assert_eq!(rule.classtype.as_deref(), Some("bad-unknown"));
        assert_eq!(rule.rev, Some(4));
        assert_eq!(rule.target.as_deref(), Some("dest_ip"));
        assert_eq!(
            rule.threshold.as_deref(),
            Some("type limit, count 1, seconds 300, track by_src")
        );
        assert_eq!(rule.references, vec!["url,www.bing.com"]);
        assert!(rule.domain.unwrap().subdomains);
        assert_eq!(rule.bsize.unwrap().exact, Some(1));
        assert!(rule.metadata.is_some());
    }

    #[test]
    fn test_tcp_flags_matching() {
        let syn_flags = 0x02;
        assert!(matches_tcp_flags(syn_flags, "S"));
        assert!(matches_tcp_flags(syn_flags, "+S"));
        assert!(!matches_tcp_flags(syn_flags, "SA"));
        assert!(!matches_tcp_flags(syn_flags, "!S"));

        let syn_ack_flags = 0x12; // ACK (0x10) | SYN (0x02)
        assert!(matches_tcp_flags(syn_ack_flags, "SA"));
        assert!(matches_tcp_flags(syn_ack_flags, "+S"));
        assert!(matches_tcp_flags(syn_ack_flags, "+A"));
        assert!(!matches_tcp_flags(syn_ack_flags, "*F"));
        assert!(matches_tcp_flags(syn_ack_flags, "*S"));
        assert!(matches_tcp_flags(syn_ack_flags, "!F"));
    }

    #[test]
    fn test_url_decode_percent_decoding() {
        // Hex "2E 2E 2F" is ASCII "../"
        let dot_dot_rule = HexContent {
            hex: "2E 2E 2F".to_string(),
            url_decode: true,
            ..Default::default()
        };

        // URL encoded payload: "%2e%2e%2fetc/passwd"
        let encoded_payload = b"GET /download?file=%2e%2e%2fetc/passwd HTTP/1.1\r\n";
        assert!(dot_dot_rule.matches(encoded_payload));

        // Space decoding: Hex "20 61 64 6D 69 6E" is " admin"
        let admin_rule = HexContent {
            hex: "20 61 64 6D 69 6E".to_string(),
            url_decode: true,
            ..Default::default()
        };
        let encoded_space_payload = b"GET /api?user=%20admin HTTP/1.1\r\n";
        assert!(admin_rule.matches(encoded_space_payload));
    }

    #[test]
    fn test_full_rule_evaluation_bounds_and_flags() {
        let yaml_str = r#"
name: "sid:999999"
description: "Test Rule with Bounds, TCP Flags, and Size"
enabled: true
protocol: tcp
action: traffic_attack
tcp_flags: "+S"
urilen:
  min: 5
  max: 30
isdataat:
  - offset: 10
    negated: false
stream_size:
  operator: "<"
  size: 500
contents:
  - hex: "47 45 54" # "GET"
    startswith: true
"#;
        let rule: SdkRule = serde_yaml::from_str(yaml_str).expect("Failed to deserialize SdkRule");

        let packet = PacketInfo {
            timestamp: 0,
            protocol: Protocol::TCP,
            ip_proto: 6,
            src_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 50)),
            dst_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
            src_port: 54321,
            dst_port: 80,
            size: 250,
            outbound: true,
            process_id: 1234,
            dns_query: None,
            hostname: Some("example.com".to_string()),
            full_url: Some("http://example.com/api/test".to_string()),
            tls_handshake: false,
            http_method: Some("GET".to_string()),
            http_path: Some("/api/test".to_string()),
            http_user_agent: None,
            http_content_type: None,
            http_referer: None,
            payload_entropy: None,
            payload_sample: None,
            payload_urls: vec![],
            payload_domains: vec![],
            image_path: "C:\\test.exe".to_string(),
            detected_file_type: None,
            http_request_body: None,
            http_response_body: None,
            tcp_flags: Some(0x02), // SYN flag
            ja3: None,
            ja3s: None,
        };

        let payload = b"GET /api/test HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert!(rule.matches(&packet, payload));

        // Test non-matching TCP flags (ACK instead of SYN)
        let mut bad_packet = packet.clone();
        bad_packet.tcp_flags = Some(0x10); // ACK only
        assert!(!rule.matches(&bad_packet, payload));

        // Test failing stream_size (> 500)
        let mut big_packet = packet.clone();
        big_packet.size = 600;
        assert!(!rule.matches(&big_packet, payload));
    }
}
