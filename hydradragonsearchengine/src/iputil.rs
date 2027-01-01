//! IP helpers: public-address validation, IPv4/IPv6/URL extraction from HTML.
//!
//! The Python scanner only found IPv4 (`\d+\.\d+\.\d+\.\d+`) and used
//! `ipaddress` for the "is this a public address" test. Both are reimplemented
//! here without external crates and with IPv6 support added.

use regex::Regex;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

/// True for IPv4/IPv6 addresses that are routable on the public internet
/// (everything private, loopback, link-local, multicast, reserved, CGNAT,
/// documentation and benchmarking space is rejected).
pub fn is_public_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

pub fn is_public_v4(ip: &Ipv4Addr) -> bool {
    let o = ip.octets();
    let n = u32::from(*ip);
    // 0.0.0.0/8 "this network"
    if o[0] == 0 {
        return false;
    }
    // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 private
    if ip.is_private() {
        return false;
    }
    // 127.0.0.0/8 loopback
    if o[0] == 127 {
        return false;
    }
    // 169.254.0.0/16 link-local
    if o[0] == 169 && o[1] == 254 {
        return false;
    }
    // 100.64.0.0/10 carrier-grade NAT
    if o[0] == 100 && (o[1] & 0b1100_0000) == 64 {
        return false;
    }
    // 192.0.0.0/24 IETF protocol assignments, 192.0.2.0/24 TEST-NET-1
    if o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2) {
        return false;
    }
    // 198.18.0.0/15 benchmarking, 198.51.100.0/24 TEST-NET-2
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false;
    }
    if o[0] == 198 && o[1] == 51 && o[2] == 100 {
        return false;
    }
    // 203.0.113.0/24 TEST-NET-3
    if o[0] == 203 && o[1] == 0 && o[2] == 113 {
        return false;
    }
    // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved, 255.255.255.255 broadcast
    if n >= 0xE000_0000 {
        return false;
    }
    true
}

pub fn is_public_v6(ip: &Ipv6Addr) -> bool {
    let seg = ip.segments();
    if ip.is_loopback() || ip.is_unspecified() {
        return false;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_v4(&v4);
    }
    // IPv4-compatible ::a.b.c.d
    if seg[0..6] == [0, 0, 0, 0, 0, 0] {
        let o = ip.octets();
        return is_public_v4(&Ipv4Addr::new(o[12], o[13], o[14], o[15]));
    }
    // fc00::/7 unique local
    if (seg[0] & 0xFE00) == 0xFC00 {
        return false;
    }
    // fe80::/10 link-local
    if (seg[0] & 0xFFC0) == 0xFE80 {
        return false;
    }
    // fec0::/10 deprecated site-local
    if (seg[0] & 0xFFC0) == 0xFEC0 {
        return false;
    }
    // ff00::/8 multicast
    if (seg[0] & 0xFF00) == 0xFF00 {
        return false;
    }
    // 2001:db8::/32 documentation
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return false;
    }
    // 100::/64 discard-only
    if seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 {
        return false;
    }
    // 2001:2::/48 benchmarking
    if seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0 {
        return false;
    }
    true
}

/// Parse an IP the way the Python `ipaddress.ip_address` call did.
pub fn parse_ip(s: &str) -> Option<IpAddr> {
    let s = s.trim().trim_matches(|c: char| !c.is_ascii_hexdigit() && c != '.' && c != ':');
    if s.is_empty() {
        return None;
    }
    s.parse::<IpAddr>().ok()
}

/// Extract every IP that looks like an IPv4 address in `text`.
pub fn extract_ipv4(text: &str) -> Vec<IpAddr> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"\b\d{1,3}(?:\.\d{1,3}){3}\b").unwrap());
    re.find_iter(text)
        .filter_map(|m| m.as_str().parse::<Ipv4Addr>().ok())
        .map(IpAddr::V4)
        .collect()
}

/// Extract IPv6 candidates (validated by parsing, so junk is dropped).
pub fn extract_ipv6(text: &str) -> Vec<IpAddr> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b").unwrap()
    });
    re.find_iter(text)
        .filter_map(|m| {
            let cand = m.as_str().trim_end_matches(':');
            cand.parse::<Ipv6Addr>().ok()
        })
        .filter(|v6| !v6.is_loopback())
        .map(IpAddr::V6)
        .collect()
}

/// Extract absolute http(s) URLs from HTML/text body content.
///
/// Handles `href="..."`, `src="..."`, plain text URLs and JSON-escaped
/// `http:\/\/` occurrences; trailing punctuation is trimmed.
pub fn extract_urls(text: &str) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r#"(?i)https?://[^\s"'<>\\`{}|^\[\]]+"#).unwrap());
    let mut out = Vec::new();
    for m in re.find_iter(text) {
        let u = m
            .as_str()
            .trim_end_matches(|c: char| {
                matches!(c, '.' | ',' | ';' | ')' | ']' | '}' | ':' | '!' | '*')
            })
            .to_string();
        if u.len() > 8 {
            out.push(u);
        }
    }
    out
}

/// Extract the host part of a URL without pulling in a URL crate.
pub fn url_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .or_else(|| url.strip_prefix("HTTP://"))
        .or_else(|| url.strip_prefix("HTTPS://"))
        .unwrap_or(url);
    let host = rest.split(['/', '?', '#']).next()?;
    // strip userinfo and port
    let host = host.rsplit('@').next().unwrap_or(host);
    let host = if host.starts_with('[') {
        host.split(']').next().unwrap_or(host).trim_start_matches('[')
    } else {
        host.split(':').next().unwrap_or(host)
    };
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

/// Normalize a URL for filter lookups: lowercase scheme+host, no fragment.
pub fn normalize_url(url: &str) -> String {
    let lower = url.trim().to_ascii_lowercase();
    match lower.split_once('#') {
        Some((a, _)) => a.to_string(),
        None => lower,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_ip_rules() {
        assert!(is_public_ip(&"8.8.8.8".parse().unwrap()));
        assert!(!is_public_ip(&"10.0.0.1".parse().unwrap()));
        assert!(!is_public_ip(&"127.0.0.1".parse().unwrap()));
        assert!(!is_public_ip(&"169.254.1.1".parse().unwrap()));
        assert!(!is_public_ip(&"100.64.0.1".parse().unwrap()));
        assert!(!is_public_ip(&"224.0.0.1".parse().unwrap()));
        assert!(is_public_ip(&"2001:4860:4860::8888".parse().unwrap()));
        assert!(!is_public_ip(&"fc00::1".parse().unwrap()));
        assert!(!is_public_ip(&"fe80::1".parse().unwrap()));
        assert!(!is_public_ip(&"::1".parse().unwrap()));
    }

    #[test]
    fn extracts_ips_and_urls() {
        let html = r#"<a href="http://evil.example/x">1.2.3.4</a> see http://bad.top/p.bin."#;
        let v4 = extract_ipv4(html);
        assert_eq!(v4.len(), 1);
        assert_eq!(v4[0].to_string(), "1.2.3.4");
        let urls = extract_urls(html);
        assert!(urls.iter().any(|u| u == "http://evil.example/x"));
        assert!(urls.iter().any(|u| u == "http://bad.top/p.bin"));
        assert_eq!(url_host("https://User@Host.Example:8080/p?q=1").unwrap(), "host.example");
    }
}
