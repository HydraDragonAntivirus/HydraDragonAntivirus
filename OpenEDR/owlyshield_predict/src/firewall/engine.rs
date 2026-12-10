use super::file_magic::FileMagicChecker;
use super::quarantine::{compute_sha256, quarantine_file as write_quarantine_file};
use hydradragon_shared::{
    QUARANTINE_PATH, TlsInspectionMode, TlsProxyConfig, default_bypass_hosts,
};
use lazy_static::lazy_static;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::oneshot;
use windivert::prelude::*;

static GLOBAL_FLOW_TX: OnceLock<
    Mutex<Option<mpsc::Sender<crate::edr_feedback::NetworkFlowRecord>>>,
> = OnceLock::new();
static GLOBAL_HYDRANET_TX: OnceLock<Mutex<Option<mpsc::Sender<String>>>> = OnceLock::new();

fn global_flow_tx() -> &'static Mutex<Option<mpsc::Sender<crate::edr_feedback::NetworkFlowRecord>>>
{
    GLOBAL_FLOW_TX.get_or_init(|| Mutex::new(None))
}

fn global_hydranet_tx() -> &'static Mutex<Option<mpsc::Sender<String>>> {
    GLOBAL_HYDRANET_TX.get_or_init(|| Mutex::new(None))
}

pub(crate) fn sanitize_hydranet_field(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .take(2048)
        .collect()
}

/// Forwards a formatted HydraNetEvent line (such as `HTTP_REQ:` from the TLS proxy)
/// onto the active firewall->libnetmon pipe sender when the engine is running.
pub(crate) fn send_global_hydranet_line(msg: String) {
    if let Ok(guard) = global_hydranet_tx().lock() {
        if let Some(ref tx) = *guard {
            let _ = tx.send(msg);
        }
    }
}

/// Queues a network flow (including HTTP/HTTPS proxy URLs) onto the batched VirusKov
/// telemetry streamer, falling back to an async one-shot post if the engine hasn't started.
pub(crate) fn enqueue_network_flow(rec: crate::edr_feedback::NetworkFlowRecord) {
    let mut unsent = Some(rec);
    if let Ok(guard) = global_flow_tx().lock() {
        if let Some(ref tx) = *guard {
            if let Some(r) = unsent.take() {
                match tx.send(r) {
                    Ok(()) => return,
                    Err(e) => unsent = Some(e.0),
                }
            }
        }
    }
    if let Some(r) = unsent {
        crate::edr_feedback::stream_network_flows_async(vec![r]);
    }
}

lazy_static! {
    static ref URL_REGEX: Regex =
        Regex::new(r"(?i)https?://[A-Za-z0-9._~:/?#\\[\\]@!$&'()*+,;=%-]+")
            .expect("failed to compile URL regex");
    static ref DOMAIN_TOKEN_REGEX: Regex =
        Regex::new(r"(?i)\b(([a-z0-9][a-z0-9-]{0,62}\.)+[a-z]{2,})\b")
            .expect("failed to compile domain token regex");
}
// Imports updated below

#[derive(Clone, Debug, Default)]
struct CidrIndex {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl CidrIndex {
    fn from_cidrs(cidrs: &[String]) -> Self {
        let mut index = Self::default();
        for cidr in cidrs {
            index.add(cidr);
        }
        index.normalize();
        index
    }

    fn add(&mut self, cidr: &str) -> bool {
        let trimmed = cidr.trim();
        if trimmed == "0.0.0.0/0"
            || trimmed == "0.0.0.0"
            || trimmed == "::/0"
            || trimmed == "::"
            || trimmed.ends_with("/0")
        {
            return false;
        }
        match Self::parse_interval(cidr) {
            Some(CidrInterval::V4(start, end)) => {
                self.v4.push((start, end));
                true
            }
            Some(CidrInterval::V6(start, end)) => {
                self.v6.push((start, end));
                true
            }
            None => false,
        }
    }

    fn normalize(&mut self) {
        Self::merge_intervals_u32(&mut self.v4);
        Self::merge_intervals_u128(&mut self.v6);
    }

    fn contains(&self, ip: IpAddr) -> bool {
        if ip.is_unspecified() || ip.is_loopback() {
            return false;
        }
        match ip {
            IpAddr::V4(ipv4) => Self::contains_value(&self.v4, u32::from(ipv4)),
            IpAddr::V6(ipv6) => Self::contains_value(&self.v6, u128::from(ipv6)),
        }
    }

    fn parse_interval(cidr: &str) -> Option<CidrInterval> {
        let cidr = cidr.trim();
        if let Some((network, prefix)) = cidr.split_once('/') {
            let prefix_len = prefix.parse::<u32>().ok()?;

            if let Ok(ipv4) = network.parse::<Ipv4Addr>() {
                // 0.0.0.0/0 protection: prefix_len == 0 or unspecified IP matches entire IPv4 space
                if prefix_len == 0 || prefix_len > 32 || ipv4.is_unspecified() {
                    return None;
                }
                let mask = !0u32 << (32 - prefix_len);
                let start = u32::from(ipv4) & mask;
                let end = start | !mask;
                return Some(CidrInterval::V4(start, end));
            }

            if let Ok(ipv6) = network.parse::<Ipv6Addr>() {
                // ::/0 protection: prefix_len == 0 or unspecified IP matches entire IPv6 space
                if prefix_len == 0 || prefix_len > 128 || ipv6.is_unspecified() {
                    return None;
                }
                let mask = !0u128 << (128 - prefix_len);
                let start = u128::from(ipv6) & mask;
                let end = start | !mask;
                return Some(CidrInterval::V6(start, end));
            }

            return None;
        }

        match cidr.parse::<IpAddr>().ok()? {
            IpAddr::V4(ipv4) => {
                if ipv4.is_unspecified() || ipv4.is_broadcast() {
                    return None;
                }
                let value = u32::from(ipv4);
                Some(CidrInterval::V4(value, value))
            }
            IpAddr::V6(ipv6) => {
                if ipv6.is_unspecified() {
                    return None;
                }
                let value = u128::from(ipv6);
                Some(CidrInterval::V6(value, value))
            }
        }
    }

    fn merge_intervals_u32(intervals: &mut Vec<(u32, u32)>) {
        intervals.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(intervals.len());

        for &(start, end) in intervals.iter() {
            let Some(last) = merged.last_mut() else {
                merged.push((start, end));
                continue;
            };

            if start > last.1.saturating_add(1) {
                merged.push((start, end));
            } else if end > last.1 {
                last.1 = end;
            }
        }

        *intervals = merged;
    }

    fn merge_intervals_u128(intervals: &mut Vec<(u128, u128)>) {
        intervals.sort_unstable();
        let mut merged: Vec<(u128, u128)> = Vec::with_capacity(intervals.len());

        for &(start, end) in intervals.iter() {
            let Some(last) = merged.last_mut() else {
                merged.push((start, end));
                continue;
            };

            if start > last.1.saturating_add(1) {
                merged.push((start, end));
            } else if end > last.1 {
                last.1 = end;
            }
        }

        *intervals = merged;
    }

    fn contains_value<T>(intervals: &[(T, T)], value: T) -> bool
    where
        T: Copy + Ord,
    {
        let index = intervals.partition_point(|&(start, _)| start <= value);
        index > 0 && intervals[index - 1].1 >= value
    }
}

enum CidrInterval {
    V4(u32, u32),
    V6(u128, u128),
}

fn kernel_block_message(path: &str) -> String {
    format!("KERNEL_BLOCK_PATH:{}\n", path)
}

fn is_unresolved_identity(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.is_empty() || trimmed.eq_ignore_ascii_case("unknown")
}

pub fn normalize_canonical_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(canon) = std::fs::canonicalize(trimmed) {
        let mut s = canon.to_string_lossy().to_string();
        if s.starts_with(r"\\?\") {
            s = s[4..].to_string();
        }
        return s.to_lowercase();
    }
    trimmed.replace('/', r"\").to_lowercase()
}

// ============================================================================
// DATA STRUCTURES
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Protocol {
    TCP,
    UDP,
    ICMP,
    Raw(u8),
}

impl Protocol {
    pub fn label(&self) -> &'static str {
        match self {
            Protocol::TCP => "TCP",
            Protocol::UDP => "UDP",
            Protocol::ICMP => "ICMP",
            Protocol::Raw(_) => "RAW",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PacketInfo {
    pub timestamp: u64,
    pub protocol: Protocol,
    /// Raw IP protocol number (6=TCP, 17=UDP, 1=ICMP, 58=ICMPv6, 41=6in4, ...)
    #[serde(default)]
    pub ip_proto: u8,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub size: usize,
    pub outbound: bool,
    pub process_id: u32,
    /// DNS question name if this packet carries a DNS query
    pub dns_query: Option<String>,
    /// Hostname extracted from HTTP Host header or TLS SNI
    pub hostname: Option<String>,
    /// Full URL (HTTP only, HTTPS only has hostname)
    pub full_url: Option<String>,
    /// Whether the packet looked like a TLS Client Hello (used to trigger HTTPS hooks)
    pub tls_handshake: bool,
    /// HTTP method when available
    pub http_method: Option<String>,
    /// HTTP path when available
    pub http_path: Option<String>,
    /// HTTP User-Agent when available
    pub http_user_agent: Option<String>,
    /// HTTP Content-Type header when available
    pub http_content_type: Option<String>,
    /// HTTP Referer header when available
    pub http_referer: Option<String>,
    /// Shannon entropy of the packet payload for entropy-based anomaly checks
    pub payload_entropy: Option<f64>,
    /// Hex preview of the first bytes of the payload for forensic visibility
    pub payload_sample: Option<String>,
    /// URLs discovered anywhere in the payload (helps catch malware beacons and C2s)
    pub payload_urls: Vec<String>,
    /// Domain-like tokens discovered in the payload for additional matching
    pub payload_domains: Vec<String>,
    /// Full image path of the process associated with this packet
    pub image_path: String,
    /// Detected file type from magic bytes (e.g. "exe", "zip", "pdf")
    pub detected_file_type: Option<String>,
    /// Decrypted HTTP request body captured by the Transparent TLS Proxy (UTF-8 text or hex)
    pub http_request_body: Option<String>,
    /// Decrypted HTTP response body captured by the Transparent TLS Proxy (UTF-8 text or hex)
    pub http_response_body: Option<String>,
    /// Raw TCP flags byte (SYN, ACK, FIN, RST, PSH, URG)
    pub tcp_flags: Option<u8>,
    /// TLS ClientHello JA3 fingerprint (MD5 hex)
    pub ja3: Option<String>,
    /// TLS ServerHello JA3S fingerprint (MD5 hex)
    pub ja3s: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsQuery {
    pub timestamp: u64,
    pub domain: String,
    pub blocked: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum LogLevel {
    Info,
    Success,
    Warning,
    Error,
}

impl LogLevel {
    /// A malicious/actionable event is one the operator must see: blocked traffic,
    /// rule matches, and failures. `Info`/`Success` are routine telemetry.
    fn is_actionable(&self) -> bool {
        matches!(self, Self::Warning | Self::Error)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogEntry {
    pub id: String,
    pub timestamp: u64,
    pub level: LogLevel,
    pub message: String,
}

fn default_true() -> bool {
    true
}

fn default_max_visible_logs() -> usize {
    2000
}

fn default_prune_http_history() -> bool {
    true
}

fn default_max_visible_http_history() -> usize {
    5000
}

fn default_unknown_hold_timeout_ms() -> u64 {
    1500
}

fn default_queue_position() -> usize {
    1
}

fn default_queue_total() -> usize {
    1
}

fn firewall_data_dir() -> PathBuf {
    PathBuf::from("C:\\ProgramData").join("edrsvc")
}

fn firewall_log_file_path() -> PathBuf {
    firewall_data_dir()
        .join("log")
        .join("firewall_activity.jsonl")
}

/// Filter-only decision: should this entry be written to firewall_activity.jsonl
/// at all? No I/O here — this stays cheap enough to run inline on the
/// WinDivert packet-worker threads.
fn should_persist_log_entry(entry: &LogEntry, settings: Option<&FirewallSettings>) -> bool {
    // save_all_logs only controls routine telemetry. Blocked/actionable events
    // (Warning/Error) are always persisted so the UI can show dropped traffic
    // even when verbose telemetry logging is disabled.
    if settings.is_some_and(|current| !current.save_all_logs) && !entry.level.is_actionable() {
        return false;
    }

    // When verbose logging is off, persist only actionable (malicious) events so
    // firewall_activity.jsonl stays small instead of writing every I/O event.
    if !crate::logging::is_verbose_logging_enabled() && !entry.level.is_actionable() {
        return false;
    }

    true
}

/// Actual disk write for one entry, given an already-open, buffered file
/// handle. Only ever called from the dedicated `firewall_log_writer` thread —
/// never from a WinDivert packet-worker thread.
fn write_log_entry_line(writer: &mut BufWriter<fs::File>, entry: &LogEntry) {
    let Ok(line) = serde_json::to_string(entry) else {
        return;
    };
    let _ = writeln!(writer, "{line}");
}

/// Sender half of the async log-write channel. Sending onto this channel is
/// just an in-memory push (no syscalls, no disk I/O), so it can never block
/// or stall a caller the way opening+writing the file inline used to.
fn log_writer_tx() -> &'static Mutex<mpsc::Sender<LogEntry>> {
    static LOG_TX: OnceLock<Mutex<mpsc::Sender<LogEntry>>> = OnceLock::new();
    LOG_TX.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<LogEntry>();
        std::thread::Builder::new()
            .name("firewall_log_writer".to_string())
            .spawn(move || firewall_log_writer_loop(rx))
            .expect("failed to spawn firewall_log_writer thread");
        Mutex::new(tx)
    })
}

/// Single dedicated thread that owns firewall_activity.jsonl. Keeps the file
/// handle open across writes (instead of a fresh CreateFile per line) and
/// flushes on a short interval, so slow/blocked disk I/O only ever delays
/// this one background thread — never the WinDivert recv()/send() loop on
/// the packet-worker threads. This mirrors the existing
/// net_event_telemetry_writer pattern used for the HydraNetEvent pipe.
fn firewall_log_writer_loop(rx: mpsc::Receiver<LogEntry>) {
    let mut open_path: Option<PathBuf> = None;
    let mut writer: Option<BufWriter<fs::File>> = None;
    let mut last_flush = Instant::now();
    const FLUSH_INTERVAL: Duration = Duration::from_millis(200);

    loop {
        match rx.recv_timeout(FLUSH_INTERVAL) {
            Ok(entry) => {
                let log_path = firewall_log_file_path();
                if writer.is_none() || open_path.as_deref() != Some(log_path.as_path()) {
                    if let Some(parent) = log_path.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    match fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&log_path)
                    {
                        Ok(file) => {
                            writer = Some(BufWriter::new(file));
                            open_path = Some(log_path);
                        }
                        Err(_) => {
                            // Couldn't open the log file (e.g. directory
                            // temporarily unavailable). Drop this entry and
                            // retry on the next one rather than blocking or
                            // panicking the writer thread.
                            continue;
                        }
                    }
                }

                if let Some(w) = writer.as_mut() {
                    write_log_entry_line(w, &entry);
                }

                if last_flush.elapsed() >= FLUSH_INTERVAL {
                    if let Some(w) = writer.as_mut() {
                        let _ = w.flush();
                    }
                    last_flush = Instant::now();
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Some(w) = writer.as_mut() {
                    let _ = w.flush();
                }
                last_flush = Instant::now();
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

/// Raise the calling thread to ABOVE_NORMAL so the traffic path keeps its
/// CPU slice when the box is saturated (e.g. a 50k-file copy storm pegging
/// every core with ML/ClamAV scan work at NORMAL priority).
///
/// Apply to the WinDivert packet workers, the FLOW tracker, and the tokio
/// workers hosting the embedded MITM proxy: under load these must preempt
/// scan workers, otherwise the divert kernel queue fills and ALL network
/// traffic dies (filter is "true" — everything is diverted).
/// ABOVE_NORMAL on purpose — never REALTIME/HIGH — so a runaway traffic
/// thread still cannot lock out the kernel or the scan pipeline itself.
pub(crate) fn prioritize_traffic_thread() {
    use windows::Win32::System::Threading::{
        GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_ABOVE_NORMAL,
    };
    unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    }
}

pub fn load_saved_logs(limit: Option<usize>) -> Vec<LogEntry> {
    let log_path = firewall_log_file_path();
    let Ok(file) = fs::File::open(log_path) else {
        return Vec::new();
    };

    let reader = BufReader::new(file);
    if let Some(limit) = limit {
        let keep = limit.max(1);
        let mut tail = VecDeque::with_capacity(keep);
        for line in reader.lines().map_while(Result::ok) {
            if let Ok(entry) = serde_json::from_str::<LogEntry>(&line) {
                if tail.len() == keep {
                    tail.pop_front();
                }
                tail.push_back(entry);
            }
        }
        return tail.into_iter().collect();
    }

    reader
        .lines()
        .map_while(Result::ok)
        .filter_map(|line| serde_json::from_str::<LogEntry>(&line).ok())
        .collect()
}

pub fn emit_log_event(entry: LogEntry) {
    let settings_snapshot =
        super::headless::engine().map(|engine| engine.settings.read().unwrap().clone());

    // Only the filter check runs inline (cheap: no I/O). The actual disk
    // write is handed off to firewall_log_writer_loop over an in-memory
    // channel. This function is called directly from the WinDivert
    // packet-worker threads (see FirewallEngine::start), so it must never
    // block on file I/O — a stalled/slow write there used to be able to
    // starve all 8 workers' divert.recv() calls simultaneously, filling the
    // WinDivert kernel queue and cutting off all network traffic on the
    // machine (filter is "true" — everything is diverted).
    if !should_persist_log_entry(&entry, settings_snapshot.as_ref()) {
        return;
    }

    if let Ok(tx) = log_writer_tx().lock() {
        // A closed receiver (writer thread died) is the only way this can
        // fail; silently drop rather than panic the caller.
        let _ = tx.send(entry);
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum AppDecision {
    Pending,
    Allow,
    Block,
    AllowOnce,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingApp {
    pub process_id: u32,
    pub name: String,
    pub path: String,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub protocol: Protocol,
    pub hostname: Option<String>,
    pub reason: Option<String>,
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default)]
    pub alert_source: Option<String>,
    #[serde(default)]
    pub alert_kind: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub decision_key: Option<String>,
    #[serde(default)]
    pub full_url: Option<String>,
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
    pub payload_sample: Option<String>,
    #[serde(default)]
    pub detected_file_type: Option<String>,
    #[serde(default)]
    pub packet_json: Option<String>,
    #[serde(default = "default_queue_position")]
    pub queue_position: usize,
    #[serde(default = "default_queue_total")]
    pub queue_total: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FirewallRule {
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub block: bool,
    pub protocol: Option<Protocol>,
    pub remote_ips: Vec<String>,
    pub remote_ports: Vec<u16>,
    pub app_name: Option<String>,
    /// Hostname pattern for URL-based filtering (supports wildcards like *.facebook.com)
    pub hostname_pattern: Option<String>,
    /// URL pattern for HTTP filtering (supports wildcards)
    pub url_pattern: Option<String>,
    /// File types to match (e.g. "exe", "zip") based on magic bytes
    #[serde(default)]
    pub file_types: Vec<String>,
    #[serde(default)]
    pub terminate: bool,
    #[serde(default)]
    pub quarantine: bool,
    #[serde(default)]
    pub kill_and_remove: bool,
    #[serde(default)]
    pub ask_user: bool,
    #[serde(default)]
    pub network_whitelist: Vec<String>,
}

impl FirewallRule {
    pub fn matches(&self, packet: &PacketInfo, app_name: &str) -> bool {
        if !self.enabled {
            return false;
        }

        for cidr in &self.network_whitelist {
            if ip_in_cidr(packet.src_ip, cidr) || ip_in_cidr(packet.dst_ip, cidr) {
                return false;
            }
        }

        if let Some(ref proto) = self.protocol {
            if proto != &packet.protocol {
                return false;
            }
        }

        // Direction-aware IP/Port matching
        let remote_ip = if packet.outbound {
            packet.dst_ip
        } else {
            packet.src_ip
        };
        let remote_port = if packet.outbound {
            packet.dst_port
        } else {
            packet.src_port
        };

        if !self.remote_ips.is_empty() {
            let mut matched_ip = false;
            let remote_ip_str = remote_ip.to_string();
            for pattern in &self.remote_ips {
                if pattern == "any" || pattern == "*" {
                    matched_ip = true;
                    break;
                }
                // Support inline port notation: "1.2.3.4:443" or "[::1]:443"
                let (ip_part, inline_port) = Self::split_ip_port(pattern);
                if ip_part == remote_ip_str || ip_part == "any" || ip_part == "*" {
                    if let Some(p) = inline_port {
                        if p == remote_port {
                            matched_ip = true;
                            break;
                        }
                        // IP matched but port didn't — keep looking
                    } else {
                        matched_ip = true;
                        break;
                    }
                }
            }
            if !matched_ip {
                return false;
            }
        }

        if !self.remote_ports.is_empty() {
            if !self.remote_ports.contains(&remote_port) {
                return false;
            }
        }

        if let Some(ref rule_app) = self.app_name {
            if !app_name.to_lowercase().contains(&rule_app.to_lowercase()) {
                return false;
            }
        }

        // Hostname pattern matching (for HTTPS SNI and HTTP Host)
        // Supports inline port: "example.com:443" or "*.example.com:8443"
        if let Some(ref pattern) = self.hostname_pattern {
            if let Some(ref hostname) = packet.hostname {
                let (host_part, inline_port) = Self::split_host_port(pattern);
                let host_matched = Self::wildcard_match(&host_part, hostname);
                let port_matched = inline_port.map_or(true, |p| p == remote_port);
                if !host_matched || !port_matched {
                    return false;
                }
            } else {
                return false;
            }
        }

        // URL pattern matching (for HTTP only)
        if let Some(ref pattern) = self.url_pattern {
            if let Some(ref url) = packet.full_url {
                if !Self::wildcard_match(pattern, url) {
                    return false;
                }
            } else {
                // No URL in packet but rule requires it
            }
        }

        // File Magic matching
        if !self.file_types.is_empty() {
            if let Some(ref ftype) = packet.detected_file_type {
                if !self.file_types.contains(ftype) {
                    return false;
                }
            } else {
                // Rule requires file type match, but packet has none
                return false;
            }
        }

        true
    }

    /// Simple wildcard matching (supports * for any characters)
    fn wildcard_match(pattern: &str, text: &str) -> bool {
        let pattern_lower = pattern.to_lowercase();
        let text_lower = text.to_lowercase();

        if pattern_lower == "*" || pattern_lower == "any" {
            return true;
        }

        // Handle *.example.com pattern
        if pattern_lower.starts_with("*.") {
            let suffix = &pattern_lower[1..]; // Keep the dot
            return text_lower.ends_with(suffix) || text_lower == &pattern_lower[2..];
        }

        // Handle *keyword* pattern
        if pattern_lower.starts_with('*') && pattern_lower.ends_with('*') {
            let keyword = &pattern_lower[1..pattern_lower.len() - 1];
            return text_lower.contains(keyword);
        }

        // Handle keyword* pattern
        if pattern_lower.ends_with('*') {
            let prefix = &pattern_lower[..pattern_lower.len() - 1];
            return text_lower.starts_with(prefix);
        }

        // Handle *keyword pattern
        if pattern_lower.starts_with('*') {
            let suffix = &pattern_lower[1..];
            return text_lower.ends_with(suffix);
        }

        // Exact match
        text_lower == pattern_lower
    }

    /// Split an IP entry that may carry an inline port.
    ///
    /// Handles:
    ///   "1.2.3.4"        → ("1.2.3.4", None)
    ///   "1.2.3.4:443"    → ("1.2.3.4", Some(443))
    ///   "[::1]"          → ("::1",     None)
    ///   "[::1]:443"      → ("::1",     Some(443))
    ///   "any" / "*"      → ("any"/"*", None)
    fn split_ip_port(s: &str) -> (String, Option<u16>) {
        let s = s.trim();
        // IPv6 bracketed form: [addr]:port or [addr]
        if s.starts_with('[') {
            if let Some(close) = s.find(']') {
                let addr = s[1..close].to_string();
                let rest = &s[close + 1..];
                if let Some(port_str) = rest.strip_prefix(':') {
                    if let Ok(p) = port_str.parse::<u16>() {
                        return (addr, Some(p));
                    }
                }
                return (addr, None);
            }
        }
        // IPv4 or plain string: split on the last ':'
        if let Some(colon) = s.rfind(':') {
            let maybe_port = &s[colon + 1..];
            if let Ok(p) = maybe_port.parse::<u16>() {
                // Make sure the left side isn't itself an IPv6 address
                // (bare IPv6 without brackets would have multiple colons).
                let left = &s[..colon];
                if !left.contains(':') {
                    return (left.to_string(), Some(p));
                }
            }
        }
        (s.to_string(), None)
    }

    /// Split a hostname pattern that may carry an inline port.
    ///
    /// Handles:
    ///   "example.com"         → ("example.com", None)
    ///   "example.com:443"     → ("example.com", Some(443))
    ///   "*.example.com:8443"  → ("*.example.com", Some(8443))
    fn split_host_port(s: &str) -> (String, Option<u16>) {
        let s = s.trim();
        if let Some(colon) = s.rfind(':') {
            let maybe_port = &s[colon + 1..];
            if let Ok(p) = maybe_port.parse::<u16>() {
                return (s[..colon].to_string(), Some(p));
            }
        }
        (s.to_string(), None)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct FirewallSettings {
    #[serde(default)]
    pub app_decisions: HashMap<String, String>,
    #[serde(default)]
    pub kernel_block_paths: Vec<String>,
    #[serde(default = "default_true")]
    pub default_deny: bool,
    pub late_blocking_mode: bool,
    #[serde(default)]
    pub headless_mode: bool,
    #[serde(default)]
    pub log_mode: bool,
    #[serde(default)]
    #[serde(alias = "show_blocked_only")]
    pub show_blocked_logs_only: bool,
    #[serde(default)]
    pub show_blocked_http_inspector_only: bool,
    #[serde(default)]
    pub show_blocked_graphics_only: bool,
    #[serde(default)]
    pub no_alert_mode: bool,
    #[serde(default = "default_true")]
    pub save_all_logs: bool,
    #[serde(default = "default_true")]
    pub prune_old_logs: bool,
    #[serde(default = "default_max_visible_logs")]
    pub max_visible_logs: usize,
    #[serde(default = "default_prune_http_history")]
    pub prune_http_history: bool,
    #[serde(default = "default_max_visible_http_history")]
    pub max_visible_http_events: usize,
    #[serde(default)]
    pub log_full_bodies: bool,
    #[serde(default = "default_true")]
    #[serde(alias = "risky_mode")]
    pub cloud_wait_mode: bool,
    #[serde(default = "default_unknown_hold_timeout_ms")]
    pub unknown_hold_timeout_ms: u64,
    pub tls_proxy: TlsProxyConfig,
    pub metadata: HashMap<String, String>,
}

impl Default for FirewallSettings {
    fn default() -> Self {
        let mut metadata = HashMap::new();
        metadata.insert("version".to_string(), "2.0.0".to_string());
        metadata.insert(
            "description".to_string(),
            "HydraDragon Next-Gen Firewall Configuration".to_string(),
        );

        // Seed the decision map with the product's own components. When
        // settings.json does not exist yet the engine auto-creates defaults
        // with an EMPTY map, and then its own unsigned binaries (edrsvc.exe,
        // edrgui.exe, edrcon.exe - and whatever else ships in the install
        // directory) fire HIPS prompts, including for their own loopback RPC -
        // the prompt that would answer being shown to the binary being asked
        // about. Standard shipped paths, short-name fallbacks, and every exe
        // found in the host process's own directory are seeded as Allow.
        let mut app_decisions = HashMap::new();
        // Short-name fallbacks only for the unambiguous core components;
        // Sanctum entries are full-path only ("app.exe" as a short name
        // would whitelist any unrelated binary of the same name).
        for name in ["edrsvc.exe", "edrgui.exe", "edrcon.exe"] {
            app_decisions.insert(
                format!(
                    "c:\\program files\\hydradragonantivirus\\openedr\\{}",
                    name
                ),
                "Allow".to_string(),
            );
            app_decisions.insert(name.to_string(), "Allow".to_string());
        }
        for rel in [
            "sanctum\\elam_installer.exe",
            "sanctum\\um_engine.exe",
            "sanctum\\appdata\\sanctum_ppl_runner.exe",
        ] {
            app_decisions.insert(
                format!(
                    "c:\\program files\\hydradragonantivirus\\openedr\\{}",
                    rel
                ),
                "Allow".to_string(),
            );
        }
        if let Ok(host_exe) = std::env::current_exe() {
            if let Some(dir) = host_exe.parent() {
                if let Ok(entries) = std::fs::read_dir(dir) {
                    for entry in entries.flatten() {
                        let is_exe = entry
                            .path()
                            .extension()
                            .map(|x| x.eq_ignore_ascii_case("exe"))
                            .unwrap_or(false);
                        if !is_exe {
                            continue;
                        }
                        if let Some(path) = entry.path().to_str() {
                            app_decisions
                                .insert(path.to_lowercase(), "Allow".to_string());
                        }
                        if let Some(name) = entry.file_name().to_str() {
                            app_decisions
                                .insert(name.to_lowercase(), "Allow".to_string());
                        }
                    }
                }
            }
        }

        Self {
            app_decisions,
            kernel_block_paths: Vec::new(),
            default_deny: true,
            late_blocking_mode: true,
            headless_mode: false,
            log_mode: false,
            show_blocked_logs_only: false,
            show_blocked_http_inspector_only: false,
            show_blocked_graphics_only: false,
            no_alert_mode: false,
            save_all_logs: true,
            prune_old_logs: true,
            max_visible_logs: default_max_visible_logs(),
            prune_http_history: default_prune_http_history(),
            max_visible_http_events: default_max_visible_http_history(),
            log_full_bodies: false,
            cloud_wait_mode: true,
            unknown_hold_timeout_ms: default_unknown_hold_timeout_ms(),
            tls_proxy: TlsProxyConfig::default(),
            metadata,
        }
    }
}

/// Last effective cloud-wait state, to detect transitions (log them once).
static CLOUD_WAIT_EFFECTIVE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// `cloud_wait_mode` folded with live cloud reachability: while the cloud is
/// unreachable (killchain upload failing repeatedly - the classic pre-attack
/// move of cutting the network first), waiting for a cloud verdict would leave
/// every pending application in limbo forever, since nothing can ever answer.
/// In that state cloud-wait semantics flip OFF: the engine falls back to strict
/// local decisions (default deny / behavior verdicts) until the cloud answers
/// again. The user's *setting* is untouched - only its effect is suspended
/// while the transport is provably down, and each transition is logged once.
fn effective_cloud_wait(cloud_wait_mode: bool) -> bool {
    let active = cloud_wait_mode && !crate::killchain_upload::cloud_seems_offline();
    let prev = CLOUD_WAIT_EFFECTIVE.swap(active, Ordering::Relaxed);
    if prev != active {
        let now = FirewallEngine::now_ts();
        emit_log_event(LogEntry {
            id: format!("{}-cloud-offline-{}", now, active),
            timestamp: now,
            level: if active {
                LogLevel::Info
            } else {
                LogLevel::Warning
            },
            message: if active {
                "Cloud reachable again: cloud-wait semantics restored (unknowns held for the cloud instead of denied outright)".to_string()
            } else {
                "Cloud unreachable - OFFLINE MODE: cloud-wait disabled, strict local decisions (default deny) until the cloud answers again".to_string()
            },
        });
    }
    active
}

pub struct Statistics {
    pub packets_total: AtomicU64,
    pub packets_blocked: AtomicU64,
    pub packets_allowed: AtomicU64,
    pub icmp_blocked: AtomicU64,
    pub dns_queries: AtomicU64,
    pub dns_blocked: AtomicU64,
    pub tcp_connections: AtomicU64,
    pub last_log_time: AtomicU64,         // Rate limiting for blocked
    pub last_allowed_log_time: AtomicU64, // Rate limiting for allowed
    /// Packets lost because BOTH the processed reinject and the raw
    /// fail-open fallback send failed (transport/queue/driver level).
    pub reinject_failed: AtomicU64,
    /// Rate limiting for the reinject-failed transport alarm below.
    pub last_reinject_fail_log: AtomicU64,
}

impl Default for Statistics {
    fn default() -> Self {
        Self {
            packets_total: AtomicU64::new(0),
            packets_blocked: AtomicU64::new(0),
            packets_allowed: AtomicU64::new(0),
            icmp_blocked: AtomicU64::new(0),
            dns_queries: AtomicU64::new(0),
            dns_blocked: AtomicU64::new(0),
            tcp_connections: AtomicU64::new(0),
            last_log_time: AtomicU64::new(0),
            last_allowed_log_time: AtomicU64::new(0),
            reinject_failed: AtomicU64::new(0),
            last_reinject_fail_log: AtomicU64::new(0),
        }
    }
}

pub fn cap_hashmap<K: Clone + Eq + std::hash::Hash, V>(map: &mut HashMap<K, V>, max: usize) {
    if map.len() < max {
        return;
    }
    let drop_n = (map.len() / 2).max(1);
    let keys: Vec<K> = map.keys().take(drop_n).cloned().collect();
    for k in keys {
        map.remove(&k);
    }
}

pub struct DnsHandler {
    queries: RwLock<VecDeque<DnsQuery>>,
    ip_map: RwLock<HashMap<String, (String, SystemTime)>>,
    /// Maps domain → (pid, app_name) so proxy-attributed packets can be
    /// re-attributed to the original app that queried the domain.
    domain_pid_map: RwLock<HashMap<String, (u32, String)>>,
}

impl DnsHandler {
    pub fn new() -> Self {
        Self {
            queries: RwLock::new(VecDeque::new()),
            ip_map: RwLock::new(HashMap::new()),
            domain_pid_map: RwLock::new(HashMap::new()),
        }
    }

    pub fn should_block(&self, _domain: &str, _settings: &FirewallSettings) -> bool {
        // DNS blocking is now handled by SDK signatures; the legacy keyword list has been removed.
        false
    }

    pub fn log_query(&self, domain: String, blocked: bool) {
        let mut queries = self.queries.write().unwrap();
        queries.push_back(DnsQuery {
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            domain,
            blocked,
        });
        if queries.len() > 500 {
            queries.pop_front();
        }
    }

    pub fn update_ip_map(&self, ip: String, domain: String) {
        let mut map = self.ip_map.write().unwrap();
        cap_hashmap(&mut map, 4096);
        map.insert(ip, (domain, SystemTime::now()));
    }

    pub fn resolve_ip(&self, ip: &str) -> Option<String> {
        let map = self.ip_map.read().unwrap();
        map.get(ip).map(|(domain, _)| domain.clone())
    }

    /// Record which app (pid + name) made an outbound DNS query for a domain.
    /// Only call this for non-proxy processes so the original requester is preserved.
    pub fn record_domain_pid(&self, domain: String, pid: u32, app_name: String) {
        let mut map = self.domain_pid_map.write().unwrap();
        cap_hashmap(&mut map, 4096);
        map.insert(domain.to_lowercase(), (pid, app_name));
    }

    /// Given a hostname, return the (pid, app_name) of the app that originally
    /// queried for it — used to re-attribute proxy upstream connections.
    pub fn resolve_domain_pid(&self, domain: &str) -> Option<(u32, String)> {
        let map = self.domain_pid_map.read().unwrap();
        map.get(&domain.to_lowercase()).cloned()
    }
}

// ============================================================================
// APP NAME CACHE - CRITICAL FIX #1
// ============================================================================
pub struct AppInfoCache {
    cache: RwLock<HashMap<u32, (AppInfoContext, SystemTime)>>,
    cache_duration: Duration,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppInfoContext {
    pub name: String,
    pub path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProcessInventoryEntry {
    pub pid: u32,
    pub parent_pid: u32,
    pub thread_count: u32,
    pub name: String,
    pub path: String,
    pub observed_by_firewall: bool,
    pub suspicious: bool,
    pub pending_alert: bool,
    pub decision: Option<String>,
    #[serde(default)]
    pub cloud_trusted: bool,
    #[serde(default)]
    pub openedr_verdict: Option<String>,
}

impl AppInfoCache {
    pub fn new() -> Self {
        Self {
            cache: RwLock::new(HashMap::new()),
            cache_duration: Duration::from_secs(300),
        }
    }

    pub fn get_info(&self, pid: u32) -> AppInfoContext {
        // Fast path: check cache first
        {
            let cache = self.cache.read().unwrap();
            if let Some((info, timestamp)) = cache.get(&pid) {
                if timestamp.elapsed().unwrap_or(Duration::MAX) < self.cache_duration {
                    return info.clone();
                }
            }
        }

        // Slow path: fetch and cache
        let (name, path) = Self::get_process_info_native(pid);
        let info = AppInfoContext { name, path };
        let mut cache = self.cache.write().unwrap();
        cache.insert(pid, (info.clone(), SystemTime::now()));

        // Limit cache size: retain unexpired entries instead of dropping all
        if cache.len() > 1000 {
            cache.retain(|_, (_, ts)| ts.elapsed().unwrap_or(Duration::MAX) < self.cache_duration);
            if cache.len() > 1500 {
                cache.clear();
            }
        }

        info
    }

    fn get_process_info_native(pid: u32) -> (String, String) {
        if pid == 0 || pid == 4 {
            return ("System".to_string(), "System".to_string());
        }

        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::ProcessStatus::GetModuleFileNameExA;
        use windows::Win32::System::Threading::{
            OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
            QueryFullProcessImageNameW,
        };
        use windows::core::PWSTR;

        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if let Ok(handle) = handle {
                let mut wide_buffer = vec![0u16; 1024];
                let mut wide_len = wide_buffer.len() as u32;
                let wide_ok = QueryFullProcessImageNameW(
                    handle,
                    PROCESS_NAME_WIN32,
                    PWSTR(wide_buffer.as_mut_ptr()),
                    &mut wide_len,
                )
                .as_bool();

                if wide_ok && wide_len > 0 {
                    let full_path = String::from_utf16_lossy(&wide_buffer[..wide_len as usize]);
                    let _ = CloseHandle(handle);
                    let name = Path::new(&full_path)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("Unknown")
                        .to_string();
                    return (name, full_path);
                }

                let mut ansi_buffer = [0u8; 1024];
                let ansi_len = GetModuleFileNameExA(handle, None, &mut ansi_buffer);
                let _ = CloseHandle(handle);

                if ansi_len > 0 {
                    let full_path =
                        String::from_utf8_lossy(&ansi_buffer[..ansi_len as usize]).to_string();
                    let name = Path::new(&full_path)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("Unknown")
                        .to_string();
                    return (name, full_path);
                }
            }
        }

        ("Unknown".to_string(), "Unknown".to_string())
    }
}

/// Local signer verdict. Answered by edrsvc's SignDataProvider through the
/// callback it registers with `owlyshield_set_signature_provider` (this DLL
/// runs inside edrsvc): the same verification and cache the enricher uses.
/// It used to come from a full openedr_cloud scan of the executable (hash,
/// cloud round trip, maybe an upload) just to read the report's signer.
#[derive(Debug, Clone, Default)]
pub struct SigInfo {
    pub is_trusted: bool,
    pub signer_name: Option<String>,
    pub status: String,
    pub is_catalog_signed: bool,
    /// edrsvc's cloud verdict (FLS first, then VirusKov): "safe",
    /// "malicious", "suspicious" or "unknown"; None = no answer yet.
    pub cloud_verdict: Option<String>,
    /// VirusKov's own word (Clean / Malicious / Suspicious / Unknown / Error),
    /// empty when FLS settled it alone. For the log line.
    pub viruskov: String,
    /// Set while the signer or the cloud verdict is missing: when to ask
    /// again (in the background; the cached entry is used meanwhile).
    pub retry_at: Option<std::time::Instant>,
}

/// `(path, viruskov_buf, viruskov_cap) -> verdict`: 1 clean, 2 malicious,
/// 3 suspicious, 0 unknown, -1 no answer yet.
pub type CloudVerdictProviderFn = unsafe extern "C" fn(*const u16, *mut u8, u32) -> i32;

static CLOUD_VERDICT_PROVIDER: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

pub fn set_cloud_verdict_provider(f: Option<CloudVerdictProviderFn>) {
    CLOUD_VERDICT_PROVIDER.store(
        f.map(|f| f as usize).unwrap_or(0),
        std::sync::atomic::Ordering::Release,
    );
}

/// edrsvc's cloud verdict for the executable: the enricher's own scan and
/// cache, so an app edrsvc already scanned costs no cloud request. Blocking
/// (a cloud round trip on a miss): only called from the verification thread.
fn query_cloud_verdict(app_path: &str) -> Option<(String, String)> {
    let raw = CLOUD_VERDICT_PROVIDER.load(std::sync::atomic::Ordering::Acquire);
    if raw == 0 {
        return None;
    }
    let provider: CloudVerdictProviderFn = unsafe { std::mem::transmute(raw) };
    let path = wide_null(app_path);
    let mut vk = [0u8; 64];
    let verdict = unsafe { provider(path.as_ptr(), vk.as_mut_ptr(), vk.len() as u32) };
    let len = vk.iter().position(|&c| c == 0).unwrap_or(vk.len());
    let viruskov = String::from_utf8_lossy(&vk[..len]).into_owned();
    let v = match verdict {
        1 => "safe",
        2 => "malicious",
        3 => "suspicious",
        0 => "unknown",
        _ => return None,
    };
    Some((v.to_string(), viruskov))
}

/// `(path, signer_buf, signer_cap, out_catalog) -> SignStatus`
/// (0 valid, 1 invalid, 2 unsigned, 3 untrusted, 4 undefined).
pub type SignatureProviderFn = unsafe extern "C" fn(*const u16, *mut u16, u32, *mut u32) -> i32;

static SIGNATURE_PROVIDER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub fn set_signature_provider(f: Option<SignatureProviderFn>) {
    SIGNATURE_PROVIDER.store(
        f.map(|f| f as usize).unwrap_or(0),
        std::sync::atomic::Ordering::Release,
    );
}

fn wide_null(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// `None` when the file could not be verified now (no provider registered
/// yet, file locked): the caller does not cache that, so it is asked again.
fn query_signer(app_path: &str) -> Option<SigInfo> {
    const UNDEFINED: i32 = 4;
    let raw = SIGNATURE_PROVIDER.load(std::sync::atomic::Ordering::Acquire);
    if raw == 0 {
        return None;
    }
    let provider: SignatureProviderFn = unsafe { std::mem::transmute(raw) };
    let path = wide_null(app_path);
    let mut signer = [0u16; 512];
    let mut catalog: u32 = 0;
    let status = unsafe {
        provider(
            path.as_ptr(),
            signer.as_mut_ptr(),
            signer.len() as u32,
            &mut catalog,
        )
    };
    if status == UNDEFINED {
        return None;
    }
    let len = signer.iter().position(|&c| c == 0).unwrap_or(signer.len());
    let name = String::from_utf16_lossy(&signer[..len]);
    Some(SigInfo {
        is_trusted: status == 0,
        signer_name: (!name.is_empty()).then_some(name),
        status: match status {
            0 => "valid",
            1 => "invalid",
            2 => "unsigned",
            3 => "untrusted",
            _ => "unknown",
        }
        .to_string(),
        is_catalog_signed: status == 0 && catalog != 0,
        ..SigInfo::default()
    })
}

pub(crate) fn query_signer_for_report(app_path: &str) -> Option<SigInfo> {
    query_signer(app_path)
}

pub struct AppManager {
    pub decisions: RwLock<HashMap<String, AppDecision>>,
    /// Hash-bound whitelist entries: full lowercase path -> expected SHA-256
    /// (hex). A decision for a path with a binding only counts as Allow while
    /// the file at that path still hashes to the recorded value; a replaced
    /// or tampered binary falls back to unknown/default-deny and prompts
    /// again. Populated from settings app_decisions values of the form
    /// "Allow|sha256:<hex>" and from firewall_rules.json lines carrying a
    /// "sha256" field, and updated when the user answers "Allow Always".
    pub hash_bindings: RwLock<HashMap<String, String>>,
    pub pending: RwLock<VecDeque<PendingApp>>,
    pub known_apps: RwLock<HashSet<String>>,
    pub port_map: RwLock<HashMap<u16, u32>>,
    pub info_cache: AppInfoCache,
    pub url_cache: RwLock<HashMap<u32, String>>,
    pub ghost_urls: RwLock<HashMap<u32, String>>,
    pub active_alert: RwLock<Option<PendingApp>>,
    pub suspicious_pids: RwLock<HashSet<u32>>,
    pub cloud_trusted_pids: RwLock<HashSet<u32>>,
    pub openedr_verdicts: RwLock<HashMap<u32, String>>,
    pub sig_cache: RwLock<HashMap<String, SigInfo>>,
    /// Paths whose signature verification is running on a background thread.
    pub sig_inflight: Mutex<HashSet<String>>,
    pub port_neg_cache: RwLock<HashMap<u16, Instant>>,
    /// Tracks which slot (0-based) the user is currently viewing, for the position counter.
    pub view_index: AtomicU64,
}

impl AppManager {
    pub fn new(initial_decisions: HashMap<String, AppDecision>) -> Self {
        Self {
            decisions: RwLock::new(initial_decisions),
            hash_bindings: RwLock::new(AppManager::load_hash_bindings()),
            pending: RwLock::new(VecDeque::new()),
            known_apps: RwLock::new(HashSet::new()),
            port_map: RwLock::new(HashMap::new()),
            info_cache: AppInfoCache::new(),
            url_cache: RwLock::new(HashMap::new()),
            ghost_urls: RwLock::new(HashMap::new()),
            active_alert: RwLock::new(None),
            suspicious_pids: RwLock::new(HashSet::new()),
            cloud_trusted_pids: RwLock::new(HashSet::new()),
            openedr_verdicts: RwLock::new(HashMap::new()),
            sig_cache: RwLock::new(HashMap::new()),
            sig_inflight: Mutex::new(HashSet::new()),
            port_neg_cache: RwLock::new(HashMap::new()),
            view_index: AtomicU64::new(0),
        }
    }

    pub fn is_port_neg_cached(&self, port: u16) -> bool {
        if let Ok(neg) = self.port_neg_cache.read() {
            if let Some(ts) = neg.get(&port) {
                if ts.elapsed() < Duration::from_millis(1000) {
                    return true;
                }
            }
        }
        false
    }

    pub fn set_port_neg_cache(&self, port: u16) {
        if let Ok(mut neg) = self.port_neg_cache.write() {
            if neg.len() > 1000 {
                neg.retain(|_, ts| ts.elapsed() < Duration::from_millis(1000));
            }
            neg.insert(port, Instant::now());
        }
    }

    pub fn get_or_verify_sig(&self, app_path: &str) -> SigInfo {
        if app_path.is_empty() {
            return SigInfo::default();
        }
        {
            let cache = self.sig_cache.read().unwrap();
            if let Some(info) = cache.get(app_path) {
                return info.clone();
            }
        }
        self.verify_sig_now(app_path)
    }

    /// Signer + cloud verdict, stored in `sig_cache` (replacing an earlier
    /// entry). What could not be answered now (file locked, cloud unreachable)
    /// is marked for a retry instead of being kept as the final word.
    fn verify_sig_now(&self, app_path: &str) -> SigInfo {
        const RETRY_AFTER: std::time::Duration = std::time::Duration::from_secs(60);
        let signer = query_signer(app_path);
        let signer_answered = signer.is_some();
        let mut info = signer.unwrap_or_default();
        if let Some((verdict, viruskov)) = query_cloud_verdict(app_path) {
            info.cloud_verdict = Some(verdict);
            info.viruskov = viruskov;
        }
        if !signer_answered || info.cloud_verdict.is_none() {
            info.retry_at = Some(std::time::Instant::now() + RETRY_AFTER);
        }
        let mut cache = self.sig_cache.write().unwrap();
        cap_hashmap(&mut cache, 4096);
        cache.insert(app_path.to_string(), info.clone());
        info
    }

    /// Non-blocking variant for the WinDivert packet path. Returns the cached
    /// signature info, or `None` after kicking off verification on a
    /// background thread (the result lands in `sig_cache`).
    pub fn try_get_sig(self: &Arc<Self>, app_path: &str) -> Option<SigInfo> {
        if app_path.is_empty() {
            return Some(SigInfo::default());
        }
        let cached = self.sig_cache.read().unwrap().get(app_path).cloned();
        if let Some(info) = &cached {
            // Complete, or not yet time to ask again: answer from the cache.
            if info.retry_at.is_none_or(|t| std::time::Instant::now() < t) {
                return cached;
            }
        }
        const MAX_INFLIGHT: usize = 8;
        let mut inflight = self.sig_inflight.lock().unwrap();
        if inflight.len() < MAX_INFLIGHT && inflight.insert(app_path.to_string()) {
            let am = Arc::clone(self);
            let path = app_path.to_string();
            let spawned = std::thread::Builder::new()
                .name("fw_sig_verify".to_string())
                .spawn(move || {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        am.verify_sig_now(&path);
                    }));
                    am.sig_inflight.lock().unwrap().remove(&path);
                });
            if spawned.is_err() {
                inflight.remove(app_path);
            }
        }
        // A retry runs in the background; the earlier answer stands meanwhile.
        cached
    }

    pub fn update_port_mapping(&self, port: u16, pid: u32) {
        if port == 0 || pid == 0 {
            return;
        }
        let mut map = self.port_map.write().unwrap();
        cap_hashmap(&mut map, 8192);
        map.insert(port, pid);
        if let Ok(mut neg) = self.port_neg_cache.write() {
            neg.remove(&port);
        }
    }

    pub fn get_pid_for_port(&self, port: u16) -> Option<u32> {
        self.port_map.read().unwrap().get(&port).cloned()
    }

    // OPTIMIZED: Now uses cache
    pub fn check_app(&self, packet: &PacketInfo) -> (AppDecision, String, String) {
        let mut pid = packet.process_id;

        if pid == 0 {
            if packet.outbound {
                if let Some(p) = self.get_pid_for_port(packet.src_port) {
                    pid = p;
                }
            } else {
                if let Some(p) = self.get_pid_for_port(packet.dst_port) {
                    pid = p;
                }
            }
        }

        let info = self.info_cache.get_info(pid);
        let app_name = info.name;
        let app_path = info.path;
        let app_name_lower = app_name.to_lowercase();

        // Hard-code only the immutable OS-level identifiers.
        // Everything else — firewall, AV, proxy processes — is driven exclusively
        // by app_decisions entries in settings.json (full paths).
        if pid == std::process::id()
            || pid == 0
            || pid == 4
            || app_name_lower == "system"
            || app_name_lower == "idle"
            || app_name_lower == "registry"
        {
            return (AppDecision::Allow, app_name, app_path);
        }

        // Check decision cache: full image path takes priority, short name as fallback.
        {
            let decisions = self.decisions.read().unwrap();
            let app_path_lower = app_path.to_lowercase();
            let allow_name_fallback = !is_unresolved_identity(&app_name_lower);
            if let Some((key_hit, decision)) = decisions
                .get(&app_path_lower)
                .map(|d| (true, d))
                .or_else(|| {
                    if allow_name_fallback {
                        decisions.get(&app_name_lower).map(|d| (false, d))
                    } else {
                        None
                    }
                })
            {
                // Hash-bound entries are only honored while the binary still
                // matches; name-fallback hits are never hash-bound.
                if !key_hit || self.hash_binding_ok(&app_path_lower) {
                    return (decision.clone(), app_name, app_path);
                }
            }
        }

        // Check if new
        {
            let known = self.known_apps.read().unwrap();
            if !known.contains(&app_name_lower) {
                return (AppDecision::Pending, app_name, app_path);
            }
        }

        (AppDecision::Allow, app_name, app_path)
    }
    pub fn resolve_decision(&self, name: &str, decision: AppDecision) {
        let name_lower = name.to_lowercase();
        let mut decisions = self.decisions.write().unwrap();
        decisions.insert(name_lower, decision);
    }

    pub fn get_decision(&self, key: &str) -> Option<AppDecision> {
        self.decisions
            .read()
            .unwrap()
            .get(&key.to_lowercase())
            .cloned()
    }

    pub fn remove_decision(&self, name_lower: &str) {
        let mut decisions = self.decisions.write().unwrap();
        decisions.remove(name_lower);
    }

    pub fn clear_decisions(&self) {
        let mut decisions = self.decisions.write().unwrap();
        decisions.clear();
    }

    fn pending_identity(app: &PendingApp) -> String {
        if let Some(request_id) = app.request_id.as_ref() {
            return format!("request:{}", request_id.to_lowercase());
        }

        if let Some(decision_key) = app.decision_key.as_ref() {
            return format!("decision:{}", decision_key.to_lowercase());
        }

        let path = app.path.trim();
        if !path.is_empty() && !path.eq_ignore_ascii_case("unknown") {
            format!("path:{}", path.to_lowercase())
        } else {
            format!("name:{}", app.name.to_lowercase())
        }
    }

    pub fn enqueue_pending_app(&self, app: PendingApp, remember_unknown_app: bool) -> bool {
        let app_name_lower = app.name.to_lowercase();

        if remember_unknown_app {
            let mut known = self.known_apps.write().unwrap();
            if known.contains(&app_name_lower) {
                return false;
            }
            known.insert(app_name_lower);
        }

        let app_identity = Self::pending_identity(&app);

        {
            let active = self.active_alert.read().unwrap();
            if let Some(current) = active.as_ref() {
                if Self::pending_identity(current) == app_identity
                    && current.dst_ip == app.dst_ip
                    && current.dst_port == app.dst_port
                    && current.protocol == app.protocol
                    && current.reason == app.reason
                {
                    return false;
                }
            }
        }

        let mut pending = self.pending.write().unwrap();
        if pending.iter().any(|existing| {
            Self::pending_identity(existing) == app_identity
                && existing.dst_ip == app.dst_ip
                && existing.dst_port == app.dst_port
                && existing.protocol == app.protocol
                && existing.reason == app.reason
        }) {
            return false;
        }

        pending.push_back(app);
        true
    }

    fn with_queue_state(&self, mut app: PendingApp) -> PendingApp {
        let queued_after_active = self.pending.read().unwrap().len();
        let total = queued_after_active.saturating_add(1);
        let idx = self.view_index.load(Ordering::Relaxed) as usize;
        app.queue_position = (idx % total) + 1;
        app.queue_total = total;
        app
    }

    pub fn get_active_alert(&self) -> Option<PendingApp> {
        let active = self.active_alert.read().unwrap().clone();
        active.map(|app| self.with_queue_state(app))
    }

    /// Rotate to the next or previous queued alert and immediately promote it
    /// to active so the caller can emit the event without waiting for the
    /// monitor thread's next polling cycle.  Returns the new active alert (with
    /// queue position/total filled in) or None when there is nothing to rotate
    /// (e.g. only one alert in the queue).
    pub fn rotate_alerts(&self, forward: bool) -> Option<PendingApp> {
        let mut active_lock = self.active_alert.write().unwrap();
        if let Some(current) = active_lock.take() {
            let mut pending_lock = self.pending.write().unwrap();
            if forward {
                // Next: Current goes to the back
                pending_lock.push_back(current);
            } else {
                // Prev: Current goes to the front, and the one from the back comes to the front
                pending_lock.push_front(current);
                if let Some(last) = pending_lock.pop_back() {
                    pending_lock.push_front(last);
                }
            }
            // Immediately promote the new front item so active_alert is never
            // None for longer than this critical section.  This prevents the
            // monitor thread from racing on an empty active slot and ensures
            // rapid repeated clicks still rotate correctly.
            if let Some(next) = pending_lock.pop_front() {
                let queue_total = pending_lock.len().saturating_add(1);
                // Update the view index so the position counter advances correctly.
                // Uses modular arithmetic that works for both directions.
                let old_idx = self.view_index.load(Ordering::Relaxed) as usize;
                let new_idx = if forward {
                    (old_idx + 1) % queue_total
                } else {
                    (old_idx + queue_total - 1) % queue_total
                };
                self.view_index.store(new_idx as u64, Ordering::Relaxed);
                let position = new_idx + 1;
                *active_lock = Some(next.clone());
                drop(pending_lock);
                let mut result = next;
                result.queue_position = position;
                result.queue_total = queue_total;
                return Some(result);
            }
        }
        None
    }

    /// Split an app_decisions value into its decision and optional SHA-256
    /// binding. Accepted forms: "Allow", "allow", "Block", ... and
    /// "Allow|sha256:<64 hex>" (hash-bound Allow written by the HIPS
    /// "Allow Always" flow).
    fn split_decision_value(raw: &str) -> (Option<AppDecision>, Option<String>) {
        let (dec_str, hash) = match raw.split_once('|') {
            Some((d, h)) => (d, h.strip_prefix("sha256:")),
            None => (raw, None),
        };
        let dec = match dec_str {
            "Allow" | "allow" | "allow_always" => Some(AppDecision::Allow),
            "AllowOnce" | "allow_once" => Some(AppDecision::AllowOnce),
            "Block" | "block" | "quarantine" => Some(AppDecision::Block),
            _ => None,
        };
        let hex_ok = |h: &str| {
            h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())
        };
        (dec, hash.filter(|h| hex_ok(h)).map(|h| h.to_lowercase()))
    }

    /// Load path -> SHA-256 bindings for hash-bound whitelist entries from
    /// the same sources as load_persisted_decisions.
    pub fn load_hash_bindings() -> HashMap<String, String> {
        let mut map = HashMap::new();
        let rules_path = PathBuf::from(r"C:\ProgramData\edrsvc\firewall_rules.json");
        let settings_path = FirewallEngine::pdata_settings_path();
        let local_settings_list = FirewallEngine::template_candidates();

        let mut try_load_file = |path: &PathBuf| {
            if let Ok(content) = fs::read_to_string(path) {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&content) {
                    if let Some(decisions_obj) =
                        v.get("app_decisions").and_then(|d| d.as_object())
                    {
                        for (app_key, dec_val) in decisions_obj {
                            if let Some(act) = dec_val.as_str() {
                                let (_, hash) = AppManager::split_decision_value(act);
                                if let Some(h) = hash {
                                    map.insert(app_key.to_lowercase(), h);
                                }
                            }
                        }
                    }
                }
                for line in content.lines() {
                    let line = line.trim();
                    if line.is_empty() {
                        continue;
                    }
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                        if let (Some(p), Some(h)) = (
                            v.get("path").and_then(|s| s.as_str()),
                            v.get("sha256").and_then(|s| s.as_str()),
                        ) {
                            map.insert(p.to_lowercase(), h.to_lowercase());
                        }
                    }
                }
            }
        };

        for local_settings in &local_settings_list {
            try_load_file(local_settings);
        }
        try_load_file(&settings_path);
        try_load_file(&rules_path);

        map
    }

    /// True when the decision for `path_lower` may be honored. Entries with
    /// no hash binding always pass; bound entries require the on-disk file
    /// to still hash to the recorded value (a swapped binary loses its
    /// whitelist status).
    fn hash_binding_ok(&self, path_lower: &str) -> bool {
        let expected = {
            let bindings = self.hash_bindings.read().unwrap();
            bindings.get(path_lower).cloned()
        };
        let Some(expected) = expected else {
            return true;
        };
        match super::quarantine::compute_sha256(std::path::Path::new(path_lower)) {
            Ok(actual) => actual.eq_ignore_ascii_case(&expected),
            Err(_) => false,
        }
    }
}

// ============================================================================
// TRANSPARENT NAT TABLE — maps client connections to their original destinations
// ============================================================================

/// Key: client source port (unique per connection on the local machine).
/// Value: (original_dst_ip, original_dst_port, original_src_ip).
/// Used to reverse-NAT inbound packets from the proxy back to the original IP
/// so the client's TCP stack accepts them. The interface index is never
/// touched: the return packet is loopback-born and WinDivert delivers it to
/// the local socket itself once loopback/outbound flags are cleared.
#[derive(Clone)]
pub struct TransparentNatTable {
    inner: Arc<std::sync::RwLock<HashMap<u16, (IpAddr, u16, IpAddr)>>>,

}

impl TransparentNatTable {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(std::sync::RwLock::new(HashMap::new())),
        }
    }

    pub fn insert(&self, client_src_port: u16, original_dst: (IpAddr, u16, IpAddr)) {
        self.inner
            .write()
            .unwrap()
            .insert(client_src_port, original_dst);
    }

    pub fn get(&self, client_src_port: u16) -> Option<(IpAddr, u16, IpAddr)> {
        self.inner.read().unwrap().get(&client_src_port).copied()
    }

    pub fn remove(&self, client_src_port: u16) {
        self.inner.write().unwrap().remove(&client_src_port);
    }

    /// Prune stale entries — call periodically.
    pub fn len(&self) -> usize {
        self.inner.read().unwrap().len()
    }
}

// ── IPv4 + TCP header rewrite helpers for transparent proxy NAT ─────────────

/// Rewrite the destination IPv4 address and TCP port in a raw packet.
/// Returns true if the rewrite was performed (IPv4 + TCP with enough bytes).
fn nat_rewrite_dst_ipv4(data: &mut [u8], new_ip: Ipv4Addr, new_port: u16) -> bool {
    if data.len() < 20 {
        return false;
    }
    let ip_version = (data[0] >> 4) & 0x0F;
    if ip_version != 4 {
        return false;
    }
    // Protocol must be TCP (6)
    if data[9] != 6 {
        return false;
    }
    let ihl = ((data[0] & 0x0F) as usize) * 4;
    if data.len() < ihl + 4 {
        return false;
    }
    // Overwrite dst IP (bytes 16..20)
    let octets = new_ip.octets();
    data[16] = octets[0];
    data[17] = octets[1];
    data[18] = octets[2];
    data[19] = octets[3];
    // Overwrite dst port (bytes ihl+2..ihl+4)
    let port_bytes = new_port.to_be_bytes();
    data[ihl + 2] = port_bytes[0];
    data[ihl + 3] = port_bytes[1];
    true
}

/// Rewrite the source IPv4 address and TCP port in a raw packet.
/// Used for reverse-NAT on inbound packets from the proxy.
fn nat_rewrite_src_ipv4(data: &mut [u8], new_ip: Ipv4Addr, new_port: u16) -> bool {
    if data.len() < 20 {
        return false;
    }
    let ip_version = (data[0] >> 4) & 0x0F;
    if ip_version != 4 {
        return false;
    }
    if data[9] != 6 {
        return false;
    }
    let ihl = ((data[0] & 0x0F) as usize) * 4;
    if data.len() < ihl + 4 {
        return false;
    }
    // Overwrite src IP (bytes 12..16)
    let octets = new_ip.octets();
    data[12] = octets[0];
    data[13] = octets[1];
    data[14] = octets[2];
    data[15] = octets[3];
    // Overwrite src port (bytes ihl..ihl+2)
    let port_bytes = new_port.to_be_bytes();
    data[ihl] = port_bytes[0];
    data[ihl + 1] = port_bytes[1];
    true
}

// ── IPv6 + TCP header rewrite helpers for transparent proxy NAT ─────────────

/// Rewrite the destination IPv6 address and TCP port in a raw packet.
fn nat_rewrite_dst_ipv6(data: &mut [u8], new_ip: std::net::Ipv6Addr, new_port: u16) -> bool {
    if data.len() < 40 {
        return false;
    }
    let ip_version = (data[0] >> 4) & 0x0F;
    if ip_version != 6 {
        return false;
    }
    // Protocol (Next Header) must be TCP (6)
    if data[6] != 6 {
        return false;
    }
    if data.len() < 44 {
        return false;
    }
    // Overwrite dst IP (bytes 24..40)
    let octets = new_ip.octets();
    data[24..40].copy_from_slice(&octets);
    // Overwrite dst port (bytes 42..44)
    let port_bytes = new_port.to_be_bytes();
    data[42] = port_bytes[0];
    data[43] = port_bytes[1];
    true
}

/// Rewrite the source IPv6 address and TCP port in a raw packet.
fn nat_rewrite_src_ipv6(data: &mut [u8], new_ip: std::net::Ipv6Addr, new_port: u16) -> bool {
    if data.len() < 40 {
        return false;
    }
    let ip_version = (data[0] >> 4) & 0x0F;
    if ip_version != 6 {
        return false;
    }
    // Next Header must be TCP (6)
    if data[6] != 6 {
        return false;
    }
    if data.len() < 42 {
        return false;
    }
    // Overwrite src IP (bytes 8..24)
    let octets = new_ip.octets();
    data[8..24].copy_from_slice(&octets);
    // Overwrite src port (bytes 40..42)
    let port_bytes = new_port.to_be_bytes();
    data[40] = port_bytes[0];
    data[41] = port_bytes[1];
    true
}

/// Check if the TCP FIN or RST flag is set (connection teardown).
fn tcp_is_fin_or_rst(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let ip_version = (data[0] >> 4) & 0x0F;
    match ip_version {
        4 => {
            if data.len() < 20 {
                return false;
            }
            if data[9] != 6 {
                return false;
            }
            let ihl = ((data[0] & 0x0F) as usize) * 4;
            if data.len() < ihl + 14 {
                return false;
            }
            let flags = data[ihl + 13];
            // FIN = 0x01, RST = 0x04
            (flags & 0x01) != 0 || (flags & 0x04) != 0
        }
        6 => {
            if data.len() < 40 {
                return false;
            }
            if data[6] != 6 {
                return false;
            }
            let tcp_header_start = 40;
            if data.len() < tcp_header_start + 14 {
                return false;
            }
            let flags = data[tcp_header_start + 13];
            // FIN = 0x01, RST = 0x04
            (flags & 0x01) != 0 || (flags & 0x04) != 0
        }
        _ => false,
    }
}

// ============================================================================
// PACKET PROCESSING RESULT - Using raw bytes for cross-thread safety
// ============================================================================
#[allow(dead_code)]
struct PacketDecision {
    packet_data: Vec<u8>,
    address_data: Vec<u8>, // Serialized address for cross-thread safety
    should_forward: bool,
    recalc_checksums: bool,
    outbound_override: Option<bool>,
    _reason: String,
}

pub struct FirewallEngine {
    pub stats: Arc<Statistics>,
    pub dns_handler: Arc<DnsHandler>,
    pub app_manager: Arc<AppManager>,
    pub settings: Arc<RwLock<FirewallSettings>>,
    pub stop_signal: Arc<AtomicBool>,
    pub sdk: Arc<RwLock<super::sdk::SdkRegistry>>,
    pub file_checker: Arc<FileMagicChecker>,
    pub tls_proxy_backend_child: Arc<Mutex<Option<oneshot::Sender<()>>>>,
    pub proxy_listener_alive: Arc<AtomicBool>,
    pub windows_root_trust_ready: Arc<AtomicBool>,
    pub browser_mitm_warning_cache: Arc<Mutex<HashSet<String>>>,
    network_whitelist_index: Arc<RwLock<CidrIndex>>,
    pub web_filter: Arc<super::web_filter::WebFilter>,
    /// Retained so stop() can call shutdown() and unblock all recv() threads.
    pub divert_handle: Arc<Mutex<Option<WinDivertArc<windivert::prelude::NetworkLayer>>>>,
    pub flow_divert_handle: Arc<Mutex<Option<WinDivertArc<windivert::prelude::FlowLayer>>>>,
    pub hydranet_tx: Arc<Mutex<Option<std::sync::mpsc::Sender<String>>>>,
    /// Transparent NAT table for WinDivert-based TLS proxy redirection.
    pub nat_table: TransparentNatTable,
    /// Set once start() has spawned workers and kicked the proxy runtime.
    /// Lets Start distinguish a live engine from a zombie registration.
    started: AtomicBool,
}

// RADICAL REFACTOR: Wrapper to make WinDivert Send + Sync (Safe for WinDivert handles)
pub struct WinDivertArc<L: windivert::layer::WinDivertLayerTrait>(pub Arc<WinDivert<L>>);
unsafe impl<L: windivert::layer::WinDivertLayerTrait> Send for WinDivertArc<L> {}
unsafe impl<L: windivert::layer::WinDivertLayerTrait> Sync for WinDivertArc<L> {}
impl<L: windivert::layer::WinDivertLayerTrait> Clone for WinDivertArc<L> {
    fn clone(&self) -> Self {
        WinDivertArc(Arc::clone(&self.0))
    }
}
impl<L: windivert::layer::WinDivertLayerTrait> std::ops::Deref for WinDivertArc<L> {
    type Target = WinDivert<L>;
    fn deref(&self) -> &Self::Target {
        self.0.as_ref()
    }
}

impl FirewallEngine {
    pub fn new() -> Self {
        let stats = Arc::new(Statistics::default());
        let dns_handler = Arc::new(DnsHandler::new());
        let stop_signal = Arc::new(AtomicBool::new(false));
        let file_checker = Arc::new(FileMagicChecker::new());

        let settings_data = Self::load_settings().unwrap_or_default();

        // Default allow rules are now handled in Default impl or loaded from disk.
        // We do NOT hardcode them here to allow user to override/remove them.

        let network_whitelist_index = Arc::new(RwLock::new(CidrIndex::from_cidrs(&[])));
        let web_filter = Arc::new(super::web_filter::WebFilter::load_default());
        let initial_decisions = Self::load_persisted_decisions(&settings_data);
        let app_manager = Arc::new(AppManager::new(initial_decisions));
        let settings = Arc::new(RwLock::new(settings_data));
        let sdk = Arc::new(RwLock::new(super::sdk::SdkRegistry::with_defaults()));

        // Sync monitored sites loaded from monitored_sites.yaml / rules.yaml into proxy config
        {
            let sdk_guard = sdk.read().unwrap();
            if !sdk_guard.monitored_sites.is_empty() {
                let mut s_guard = settings.write().unwrap();
                for site in &sdk_guard.monitored_sites {
                    if !s_guard.tls_proxy.monitored_hosts.contains(site) {
                        s_guard.tls_proxy.monitored_hosts.push(site.clone());
                    }
                }
            }
        }

        let tls_proxy_backend_child = Arc::new(Mutex::new(None));
        let proxy_listener_alive = Arc::new(AtomicBool::new(false));
        let windows_root_trust_ready = Arc::new(AtomicBool::new(false));
        let browser_mitm_warning_cache = Arc::new(Mutex::new(HashSet::new()));
        let divert_handle = Arc::new(Mutex::new(None));
        let flow_divert_handle = Arc::new(Mutex::new(None));
        let hydranet_tx = Arc::new(Mutex::new(None));
        let nat_table = TransparentNatTable::new();

        Self {
            stats,
            dns_handler,
            app_manager,
            web_filter,
            settings,
            stop_signal,
            sdk,
            file_checker,
            tls_proxy_backend_child,
            proxy_listener_alive,
            windows_root_trust_ready,
            browser_mitm_warning_cache,
            network_whitelist_index,
            divert_handle,
            flow_divert_handle,
            hydranet_tx,
            nat_table,
            started: AtomicBool::new(false),
        }
    }

    /// True once start() has spawned workers and kicked the proxy runtime.
    pub(crate) fn is_started(&self) -> bool {
        self.started.load(Ordering::SeqCst)
    }

    pub fn load_persisted_decisions(settings: &FirewallSettings) -> HashMap<String, AppDecision> {
        let mut map = HashMap::new();

        // Ingest app_decisions configured in settings (both canonical path and raw lowercase key)
        for (app_key, dec_val) in &settings.app_decisions {
            let (dec_parsed, _) = AppManager::split_decision_value(dec_val);
            let dec = dec_parsed.unwrap_or(AppDecision::Allow);
            map.insert(normalize_canonical_path(app_key), dec.clone());
            map.insert(app_key.to_lowercase(), dec);
        }

        let rules_path = PathBuf::from(r"C:\ProgramData\edrsvc\firewall_rules.json");
        let settings_path = Self::pdata_settings_path();
        let local_settings_list = Self::template_candidates();

        // Helper to ingest decisions from JSON files
        let mut try_load_file = |path: &PathBuf| {
            if let Ok(content) = fs::read_to_string(path) {
                // Try 1: Full JSON structure with "app_decisions": { "path": "Allow" }
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&content) {
                    if let Some(decisions_obj) = v.get("app_decisions").and_then(|d| d.as_object())
                    {
                        for (app_key, dec_val) in decisions_obj {
                            if let Some(act) = dec_val.as_str() {
                                let (dec_parsed, _) = AppManager::split_decision_value(act);
                                let dec = dec_parsed.unwrap_or(AppDecision::Allow);
                                map.insert(normalize_canonical_path(app_key), dec.clone());
                                map.insert(app_key.to_lowercase(), dec);
                            }
                        }
                    }
                }
                // Try 2: Line-by-line JSON format {"action":"allow","path":"..."}
                for line in content.lines() {
                    let line = line.trim();
                    if line.is_empty() {
                        continue;
                    }
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                        if let (Some(action), Some(p)) = (
                            v.get("action").and_then(|s| s.as_str()),
                            v.get("path").and_then(|s| s.as_str()),
                        ) {
                            let dec = match action {
                                "allow_always" | "allow" | "Allow" => AppDecision::Allow,
                                "allow_once" | "AllowOnce" => AppDecision::AllowOnce,
                                "block" | "quarantine" | "Block" => AppDecision::Block,
                                _ => AppDecision::Allow,
                            };
                            map.insert(p.to_lowercase(), dec);
                        }
                    }
                }
            }
        };

        for local_settings in &local_settings_list {
            try_load_file(local_settings);
        }
        try_load_file(&settings_path);
        try_load_file(&rules_path);

        map
    }

    fn pdata_settings_path() -> PathBuf {
        PathBuf::from(r"C:\ProgramData\edrsvc\firewall_settings.json")
    }

    /// All locations where the shipped "json/settings.json" template may live.
    /// Order matters: exe directory first (service install), then the canonical
    /// Program Files path, then the CWD-relative path (dev runs).
    /// A bare relative path alone breaks when running as a Windows service
    /// because the service CWD is System32, not the install dir.
    fn template_candidates() -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                out.push(dir.join("json").join("settings.json"));
            }
        }
        out.push(PathBuf::from(
            r"C:\Program Files\HydraDragonAntivirus\OpenEDR\json\settings.json",
        ));
        out.push(PathBuf::from("json/settings.json"));
        // Deduplicate while preserving order.
        let mut seen = HashSet::new();
        out.into_iter().filter(|p| seen.insert(p.clone())).collect()
    }

    /// Own-stack hosts merged into bypass_hosts at every settings load: the
    /// saved file, the template and the in-memory defaults all end up with
    /// them, so the GUI RPC, our own proxy listener, the EDR/FLS clouds and
    /// WinVerifyTrust's chain-building fetches never sit behind our own MITM.
    pub fn ensure_required_bypass_hosts(settings: &mut FirewallSettings) {
        for entry in default_bypass_hosts() {
            let _ = Self::add_proxy_bypass_entry(&mut settings.tls_proxy.bypass_hosts, &entry);
        }
    }

    pub fn load_settings() -> Option<FirewallSettings> {
        let mut settings = Self::load_settings_raw()?;
        Self::ensure_required_bypass_hosts(&mut settings);
        Some(settings)
    }

    fn load_settings_raw() -> Option<FirewallSettings> {
        let pdata = Self::pdata_settings_path();
        // 1. PRIORITY: template in Program Files / exe directory.
        //    If it exists and is valid JSON, read it, copy its contents
        //    verbatim to ProgramData (overwrite), and load it into memory.
        //    Never invent defaults here, never read the stale ProgramData file.
        for template in Self::template_candidates() {
            let Ok(template_content) = fs::read_to_string(&template) else {
                continue;
            };
            match serde_json::from_str::<FirewallSettings>(&template_content) {
                Ok(settings) => {
                    Self::ensure_pdata_settings(&template_content);
                    return Some(settings);
                }
                Err(e) => {
                    // Template exists but is not valid JSON: do not overwrite
                    // ProgramData; keep looking / fall through to fallback.
                    // Logged via emit_log_event (NOT eprintln): a Windows
                    // service has no console, so a stderr-only warning would
                    // be invisible and the silent fallback to a stale
                    // ProgramData file would look like "settings ignored".
                    let now = Self::now_ts();
                    emit_log_event(LogEntry {
                        id: format!("{}-settings-invalid", now),
                        timestamp: now,
                        level: LogLevel::Warning,
                        message: format!(
                            "Ignoring invalid settings template {}: {e} (falling back)",
                            template.display()
                        ),
                    });
                }
            }
        }
        // 2. FALLBACK: only if no template was found / valid,
        //    look at the ProgramData file.
        if let Ok(content) = fs::read_to_string(&pdata) {
            match serde_json::from_str::<FirewallSettings>(&content) {
                Ok(settings) => return Some(settings),
                Err(e) => {
                    // Previously swallowed: an unparsable ProgramData file fell
                    // through to the empty default silently, and the engine ran
                    // with no app decisions at all while every settings file
                    // "had" the entries on disk. Say it loudly.
                    let now = Self::now_ts();
                    emit_log_event(LogEntry {
                        id: format!("{}-settings-invalid-pdata", now),
                        timestamp: now,
                        level: LogLevel::Warning,
                        message: format!(
                            "Ignoring invalid settings file {}: {e} (falling back to empty defaults - all app decisions are GONE)",
                            pdata.display()
                        ),
                    });
                }
            }
        }
        // 3. Last resort: produce a default (in memory only, no disk write).
        //    This state means NO settings file anywhere parsed: the decision
        //    map will be empty and unsigned + cloud-unknown applications
        //    (the product's own components included) will prompt. Announced
        //    loudly by the reconciliation thread until a real file appears.
        Some(FirewallSettings::default())
    }

    /// Copies the verified contents of the "json/settings.json" template
    /// verbatim to "C:\ProgramData\edrsvc\firewall_settings.json" (overwrite).
    /// Never generates default settings, never reads the existing ProgramData
    /// file. `template_content` must have been validated as proper JSON beforehand.
    fn ensure_pdata_settings(template_content: &str) {
        // NOTE: diagnostics go through emit_log_event, never eprintln: a
        // Windows service has no console, so stderr text is lost.
        let now = Self::now_ts();
        let pdata = Self::pdata_settings_path();
        if let Some(parent) = pdata.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                emit_log_event(LogEntry {
                    id: format!("{}-pdata-mkdir", now),
                    timestamp: now,
                    level: LogLevel::Warning,
                    message: format!(
                        "[firewall] failed to create ProgramData dir {}: {e}",
                        parent.display()
                    ),
                });
                return;
            }
        }
        if let Err(e) = fs::write(&pdata, template_content) {
            emit_log_event(LogEntry {
                id: format!("{}-pdata-copy", now),
                timestamp: now,
                level: LogLevel::Warning,
                message: format!(
                    "[firewall] failed to copy template to {}: {e}",
                    pdata.display()
                ),
            });
        }
    }

    /// Reconciles the in-memory decision map with the settings on disk. The
    /// map is built once at engine creation; historically a settings file that
    /// was missing (fresh machine, restored VM snapshot) or written late left
    /// the map empty for the engine's whole lifetime, and every unsigned +
    /// cloud-unknown application - the product's own components included -
    /// fired HIPS prompts that nothing would ever clear. This re-merges
    /// entries from disk whenever it runs, as a UNION (or_insert): entries
    /// delivered interactively through prompts are never overwritten, disk
    /// entries only fill the gaps. Called by the reconciliation thread and
    /// after apply_settings.
    pub fn reconcile_decisions(&self) {
        if let Some(settings) = Self::load_settings() {
            let persisted = Self::load_persisted_decisions(&settings);
            let mut decisions = self.app_manager.decisions.write().unwrap();
            for (key, decision) in persisted {
                decisions.entry(key).or_insert(decision);
            }
            // Refresh hash bindings; overwrite so newer recorded hashes win.
            for (key, hash) in AppManager::load_hash_bindings() {
                self.app_manager
                    .hash_bindings
                    .write()
                    .unwrap()
                    .insert(key, hash);
            }
        }
    }

    /// True when a settings file could be found (pdata or templates).
    fn settings_available_now() -> bool {
        Self::load_settings_raw().is_some()
    }

    pub fn apply_settings(&self, new_settings: FirewallSettings) {
        let new_network_whitelist_index = CidrIndex::from_cidrs(&[]);

        // Sync Core Settings
        {
            let mut settings = self.settings.write().unwrap();
            *settings = new_settings;
        }

        // Heal the decision map with the settings' app_decisions. The map is
        // built ONCE at engine start; if the settings file did not exist (or
        // was not yet written) at that moment the engine ran with an empty map
        // for its whole lifetime, and every unsigned + cloud-unknown own
        // binary (edrgui.exe connecting to its own RPC) fired a HIPS prompt
        // that a settings file arriving later could never clear. The merge is
        // a union so interactive answers (allow/block given via the prompt)
        // are preserved; settings entries only FILL the gaps.
        {
            let persisted = Self::load_persisted_decisions(&{
                let settings = self.settings.read().unwrap();
                settings.clone()
            });
            let mut decisions = self.app_manager.decisions.write().unwrap();
            for (key, decision) in persisted {
                decisions.entry(key).or_insert(decision);
            }
            // Refresh hash bindings from the same sources; bindings merge by
            // overwrite so a newer recorded hash replaces an older one.
            for (key, hash) in AppManager::load_hash_bindings() {
                self.app_manager
                    .hash_bindings
                    .write()
                    .unwrap()
                    .insert(key, hash);
            }
        }

        {
            let mut network_whitelist_index = self.network_whitelist_index.write().unwrap();
            *network_whitelist_index = new_network_whitelist_index;
        }
    }

    fn proxy_addr_string(tls_proxy: &TlsProxyConfig) -> String {
        format!("{}:{}", tls_proxy.listen_host, tls_proxy.listen_port)
    }

    fn normalize_proxy_bypass_entry(entry: &str) -> Option<String> {
        let trimmed = entry.trim().trim_matches('"').trim_matches('\'');
        if trimmed.is_empty() {
            return None;
        }

        let without_scheme = trimmed
            .split_once("://")
            .map(|(_, remainder)| remainder)
            .unwrap_or(trimmed);
        let host_port = without_scheme
            .split(['/', '\\', '?', '#'])
            .next()
            .unwrap_or(without_scheme)
            .trim();
        let cleaned = host_port.trim_start_matches('.');

        if cleaned.is_empty() {
            None
        } else {
            Some(cleaned.to_string())
        }
    }

    /// Adds `raw` to a `bypass_hosts` list. The entry is normalized the same way
    /// the list is read (`normalize_proxy_bypass_entry`: scheme, path and quotes
    /// are dropped), so a pasted URL becomes its host. Returns the normalized
    /// entry and whether it was added (`false`: the list already has it).
    pub(crate) fn add_proxy_bypass_entry(
        list: &mut Vec<String>,
        raw: &str,
    ) -> Result<(String, bool), String> {
        let entry = Self::normalize_proxy_bypass_entry(raw)
            .ok_or_else(|| "The host is empty".to_string())?
            .to_ascii_lowercase();

        // A host name, an IP address, an optional port and the `*` wildcards the
        // matcher understands (`*.example.com`, `*example.com`). Nothing else.
        if entry.len() > 255
            || !entry.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '*' | '[' | ']')
            })
        {
            return Err(format!("Not a host name: {entry}"));
        }
        // "*" or "*." alone would bypass everything.
        if !entry.chars().any(|c| c.is_ascii_alphanumeric()) {
            return Err(format!("Not a host name: {entry}"));
        }

        let exists = list.iter().any(|existing| {
            Self::normalize_proxy_bypass_entry(existing)
                .is_some_and(|n| n.eq_ignore_ascii_case(&entry))
        });
        if !exists {
            list.push(entry.clone());
        }
        Ok((entry, !exists))
    }

    /// Adds a host to `tls_proxy.bypass_hosts` at run time (GUI "Add MITM bypass
    /// host"). The list is read from the settings on every decision, so the new
    /// entry applies to the next connection; it is persisted when it is new.
    pub fn add_proxy_bypass_host(&self, raw: &str) -> Result<(String, bool), String> {
        let result = {
            let mut settings = self.settings.write().unwrap();
            Self::add_proxy_bypass_entry(&mut settings.tls_proxy.bypass_hosts, raw)?
        };
        if result.1 {
            self.save_settings();
        }
        Ok(result)
    }

    fn proxy_bypass_entry_matches_target(entry: &str, target: &str) -> bool {
        let entry_lower = entry.to_ascii_lowercase();
        let target_lower = target.to_ascii_lowercase();

        if entry_lower == target_lower {
            return true;
        }

        if let Some(suffix) = entry_lower.strip_prefix("*.") {
            return target_lower == suffix || target_lower.ends_with(&format!(".{}", suffix));
        }

        if let Some(suffix) = entry_lower.strip_prefix('*') {
            return target_lower.ends_with(suffix);
        }

        !entry_lower.contains(':') && target_lower.ends_with(&format!(".{}", entry_lower))
    }

    fn select_proxy_bypass_target(
        hostname: Option<&str>,
        full_url: Option<&str>,
        bypass_target: Option<&str>,
    ) -> Option<String> {
        hostname
            .and_then(Self::normalize_proxy_bypass_entry)
            .or_else(|| full_url.and_then(Self::normalize_proxy_bypass_entry))
            .or_else(|| bypass_target.and_then(Self::normalize_proxy_bypass_entry))
    }

    /// Loopback (any port) and our own cloud endpoints: never intercepted,
    /// regardless of ignore_bypass_hosts. See the comment at the call site.
    fn is_non_negotiable_bypass_target(target: &str) -> bool {
        let t = target.trim().to_ascii_lowercase();
        if t.starts_with("127.0.0.1")
            || t.starts_with("localhost")
            || t.starts_with("[::1]")
            || t.starts_with("::1")
        {
            return true;
        }
        // Our own verdict/telemetry channels and the certificate chain mirrors
        // WinVerifyTrust needs: MITM in front of any of them breaks either the
        // EDR's cloud link or every Authenticode check on the machine.
        const OWN_LIFELINE_SUFFIXES: [&str; 5] = [
            "viruskov.com",
            "comodo.com",
            "comodoca.com",
            "sectigo.com",
            "windowsupdate.com",
        ];
        OWN_LIFELINE_SUFFIXES
            .iter()
            .any(|suffix| t.ends_with(suffix))
    }

    fn proxy_bypass_matches_target(
        tls_proxy: &TlsProxyConfig,
        hostname: Option<&str>,
        full_url: Option<&str>,
        bypass_target: Option<&str>,
    ) -> bool {
        let Some(target) = Self::select_proxy_bypass_target(hostname, full_url, bypass_target)
        else {
            return false;
        };

        // 1. Dynamic fallback cache for certificate pinning & custom cert apps (WFP Method A Fallback)
        if super::proxy::is_host_in_pinning_fallback(&target) {
            return true;
        }

        // 1.5. NON-NEGOTIABLE bypasses: loopback targets and the product's own
        // cloud lifeline. These win even when mitm_all_traffic +
        // ignore_bypass_hosts ignore the user's list, because intercepting
        // them is never a feature - the only possible outcomes are a proxy
        // loop on our own listener (127.0.0.1:8877 intercepting its own
        // upstream) and a severed verdict channel (WinHTTP to api.viruskov.com
        // dying with schannel 0x80090305), which the EDR then reads as "cloud
        // unreachable" and falls to offline mode. Found in the field exactly
        // that way: flow telemetry stream failing since the bypass-hosts
        // change reached a machine where the ignore flag was on.
        if Self::is_non_negotiable_bypass_target(&target) {
            return true;
        }

        // 2. User-configured bypass hosts - unless full interception explicitly
        // ignores them (mitm_all_traffic + ignore_bypass_hosts): then the list
        // never wins and every host is intercepted. In targeted mode (no
        // mitm_all_traffic) the bypass list is the opt-out, so there the flag
        // means nothing and the list always wins. The pinning fallback above is
        // honored either way so certificate-pinned apps keep working.
        !(tls_proxy.mitm_all_traffic && tls_proxy.ignore_bypass_hosts)
            && tls_proxy.bypass_hosts.iter().any(|entry| {
                Self::normalize_proxy_bypass_entry(entry).is_some_and(|normalized| {
                    Self::proxy_bypass_entry_matches_target(&normalized, &target)
                })
            })
    }

    /// Evaluates whether an outbound connection to port 443 should be intercepted by the TLS proxy.
    /// Returns false if host is bypassed or pinned.
    /// When mitm_all_traffic is false, ONLY targets matching monitored_hosts (or SDK rules/monitored_sites)
    /// are intercepted; all other traffic bypasses the proxy with zero overhead.
    /// NOTE: "false" mode still steers SDK-matched domains, so it is NOT a
    /// global no-touch switch — use the returned reason (see below) to audit.
    fn should_proxy_intercept(
        tls_proxy: &TlsProxyConfig,
        hostname: Option<&str>,
        full_url: Option<&str>,
        sdk: &super::sdk::SdkRegistry,
    ) -> bool {
        Self::intercept_reason(tls_proxy, hostname, full_url, sdk).is_some()
    }

    /// Same verdict as [`Self::should_proxy_intercept`], but names the cause
    /// ("mitm_all_traffic", "monitored_hosts:<pattern>", "sdk:<match>") so
    /// every steering decision can be audited in logs. None == bypass/direct.
    fn intercept_reason(
        tls_proxy: &TlsProxyConfig,
        hostname: Option<&str>,
        full_url: Option<&str>,
        sdk: &super::sdk::SdkRegistry,
    ) -> Option<String> {
        // 1. Dynamic fallback cache & explicit user bypass hosts
        if Self::proxy_bypass_matches_target(tls_proxy, hostname, full_url, None) {
            return None;
        }

        // 2. Full interception mode
        if tls_proxy.mitm_all_traffic {
            return Some("mitm_all_traffic".to_string());
        }

        // 3. Targeted mode: check against monitored_hosts and SDK monitored_sites
        let Some(target) = Self::select_proxy_bypass_target(hostname, full_url, None) else {
            return None;
        };

        if let Some(entry) = tls_proxy.monitored_hosts.iter().find(|entry| {
            Self::normalize_proxy_bypass_entry(entry).is_some_and(|normalized| {
                Self::proxy_bypass_entry_matches_target(&normalized, &target)
            })
        }) {
            return Some(format!("monitored_hosts:{entry}"));
        }

        sdk.monitored_site_match(&target)
            .map(|m| format!("sdk:{m}"))
    }

    pub fn sync_proxy_runtime(&self) {
        let tls_proxy_cfg = {
            let settings = self.settings.read().unwrap();
            settings.tls_proxy.clone()
        };

        if self.stop_signal.load(Ordering::SeqCst) {
            self.stop_embedded_proxy();
            return;
        }

        if tls_proxy_cfg.mode == TlsInspectionMode::TlsProxy && tls_proxy_cfg.auto_start {
            self.start_embedded_proxy(&tls_proxy_cfg);
        } else {
            self.stop_embedded_proxy();
        }
    }

    pub fn save_settings(&self) {
        let current_settings = self.settings.read().unwrap().clone();

        let settings = FirewallSettings {
            app_decisions: current_settings.app_decisions.clone(),
            kernel_block_paths: current_settings.kernel_block_paths.clone(),
            default_deny: current_settings.default_deny,
            late_blocking_mode: current_settings.late_blocking_mode,
            headless_mode: current_settings.headless_mode,
            log_mode: current_settings.log_mode,
            show_blocked_logs_only: current_settings.show_blocked_logs_only,
            show_blocked_graphics_only: current_settings.show_blocked_graphics_only,
            show_blocked_http_inspector_only: current_settings.show_blocked_http_inspector_only,
            no_alert_mode: current_settings.no_alert_mode,
            save_all_logs: current_settings.save_all_logs,
            prune_old_logs: current_settings.prune_old_logs,
            max_visible_logs: current_settings.max_visible_logs,
            prune_http_history: current_settings.prune_http_history,
            max_visible_http_events: current_settings.max_visible_http_events,
            log_full_bodies: current_settings.log_full_bodies,
            cloud_wait_mode: current_settings.cloud_wait_mode,
            unknown_hold_timeout_ms: current_settings.unknown_hold_timeout_ms,
            tls_proxy: current_settings.tls_proxy.clone(),
            metadata: current_settings.metadata.clone(),
        };

        if let Ok(content) = serde_json::to_string_pretty(&settings) {
            // Keep both files in sync: ProgramData and the local template.
            // Write to ProgramData plus every known template location so the
            // install-dir copy and the dev-relative copy stay identical.
            // Diagnostics go through emit_log_event, never eprintln (a
            // Windows service has no console).
            let now = Self::now_ts();
            let pdata = Self::pdata_settings_path();
            if let Some(parent) = pdata.parent() {
                if let Err(e) = fs::create_dir_all(parent) {
                    emit_log_event(LogEntry {
                        id: format!("{}-save-mkdir", now),
                        timestamp: now,
                        level: LogLevel::Warning,
                        message: format!(
                            "[firewall] save_settings: failed to create {}: {e}",
                            parent.display()
                        ),
                    });
                }
            }
            if let Err(e) = fs::write(&pdata, &content) {
                emit_log_event(LogEntry {
                    id: format!("{}-save-pdata", now),
                    timestamp: now,
                    level: LogLevel::Warning,
                    message: format!(
                        "[firewall] save_settings: failed to write {}: {e}",
                        pdata.display()
                    ),
                });
            }
            for template in Self::template_candidates() {
                if let Some(parent) = template.parent() {
                    if !parent.as_os_str().is_empty() {
                        let _ = fs::create_dir_all(parent);
                    }
                }
                if let Err(e) = fs::write(&template, &content) {
                    emit_log_event(LogEntry {
                        id: format!("{}-save-template", now),
                        timestamp: now,
                        level: LogLevel::Warning,
                        message: format!(
                            "[firewall] save_settings: failed to write {}: {e}",
                            template.display()
                        ),
                    });
                }
            }
        }
    }

    pub fn is_loopback(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => v6.is_loopback(),
        }
    }

    fn is_proxy_host(ip: IpAddr, tls_proxy: &TlsProxyConfig) -> bool {
        if tls_proxy.listen_host.eq_ignore_ascii_case("localhost")
            || tls_proxy.listen_host == "127.0.0.1"
            || tls_proxy.listen_host == "::1"
        {
            return Self::is_loopback(ip);
        }

        match tls_proxy.listen_host.parse::<IpAddr>() {
            Ok(proxy_ip) => ip == proxy_ip,
            Err(_) => Self::is_loopback(ip),
        }
    }

    fn is_proxy_destination(info: &PacketInfo, tls_proxy: &TlsProxyConfig) -> bool {
        if !matches!(info.protocol, Protocol::TCP) {
            return false;
        }

        if info.dst_port != tls_proxy.listen_port {
            return false;
        }

        Self::is_proxy_host(info.dst_ip, tls_proxy)
    }

    fn is_proxy_listener_flow(info: &PacketInfo, tls_proxy: &TlsProxyConfig) -> bool {
        if !matches!(info.protocol, Protocol::TCP) {
            return false;
        }

        (info.dst_port == tls_proxy.listen_port && Self::is_proxy_host(info.dst_ip, tls_proxy))
            || (info.src_port == tls_proxy.listen_port
                && Self::is_proxy_host(info.src_ip, tls_proxy))
    }

    fn enforce_tls_proxy_mode(
        info: &PacketInfo,
        outbound: bool,
        tls_proxy: &TlsProxyConfig,
        should_forward: &mut bool,
        reason: &mut Option<String>,
    ) {
        if tls_proxy.mode != TlsInspectionMode::TlsProxy || !outbound || !*should_forward {
            return;
        }

        // Block QUIC/UDP:443 ONLY when full MITM is explicitly enabled across all traffic.
        // Default mode is targeted; blocking QUIC globally breaks YouTube, Google, and Chrome.
        if matches!(info.protocol, Protocol::UDP)
            && info.dst_port == 443
            && tls_proxy.block_quic_udp_443
            && tls_proxy.mitm_all_traffic
        {
            *should_forward = false;
            // Always override reason — get_or_insert_with would silently retain a
            // stale "App Allowed: <name>" reason from the app-decision step and
            // make firewall activity logs misleading.
            *reason = Some(
                "Transparent TLS Proxy mode: blocked QUIC (UDP/443); the local proxy handles TCP only"
                    .to_string(),
            );
        }
    }

    fn is_tls_proxy_intercept_candidate(
        info: &PacketInfo,
        outbound: bool,
        tls_proxy: &TlsProxyConfig,
    ) -> bool {
        tls_proxy.mode == TlsInspectionMode::TlsProxy
            && outbound
            && matches!(info.protocol, Protocol::TCP)
            && info.dst_port == 443
            && info.process_id != std::process::id()
            && !http_mitm_proxy::is_registered_upstream_local_port(info.src_port)
            && !Self::is_loopback(info.dst_ip)
            && !info.dst_ip.is_unspecified()
            && !info.dst_ip.is_multicast()
            && !Self::is_proxy_listener_flow(info, tls_proxy)
    }

    fn emit_tls_proxy_intercept_probe(
        am: &Arc<AppManager>,
        dns_handler: &Arc<DnsHandler>,
        info: &PacketInfo,
        tls_proxy: &TlsProxyConfig,
        browser_mitm_warning_cache: &Arc<Mutex<HashSet<String>>>,
        sdk: &super::sdk::SdkRegistry,
    ) {
        let Some(why) = Self::intercept_reason(
            tls_proxy,
            info.hostname.as_deref(),
            info.full_url.as_deref(),
            sdk,
        ) else {
            return;
        };

        let host_label = info
            .hostname
            .clone()
            .or_else(|| dns_handler.resolve_ip(&info.dst_ip.to_string()))
            .unwrap_or_else(|| info.dst_ip.to_string());
        let app_info = am.info_cache.get_info(info.process_id);

        let cache_key = format!(
            "proxy-http:{}:{}:{}:{}:{}",
            info.process_id,
            info.src_ip,
            info.src_port,
            host_label.to_ascii_lowercase(),
            info.dst_port
        );
        {
            let mut cache = browser_mitm_warning_cache.lock().unwrap();
            if !cache.insert(cache_key) {
                return;
            }
        }

        let now = Self::now_ts();
        emit_log_event(LogEntry {
            id: format!("{}-proxy-intercept-{}", now, info.process_id),
            timestamp: now,
            level: LogLevel::Info,
            message: format!(
                "Proxy Intercept: {} (pid={}) -> {}:{} via transparent TLS proxy {} ({})",
                app_info.name,
                info.process_id,
                host_label,
                info.dst_port,
                Self::proxy_addr_string(tls_proxy),
                why
            ),
        });
    }

    fn start_embedded_proxy(&self, tls_proxy: &TlsProxyConfig) {
        if tls_proxy.mode != TlsInspectionMode::TlsProxy || !tls_proxy.auto_start {
            return;
        }

        // Already running?
        if self.tls_proxy_backend_child.lock().unwrap().is_some()
            || self.proxy_listener_alive.load(Ordering::SeqCst)
        {
            return;
        }

        let listen_port = tls_proxy.listen_port;
        // Bind the configured listen_host (0.0.0.0 for LAN-redirect delivery).
        // Was hardcoded 127.0.0.1, which silently ignored the setting.
        let addr_v4: std::net::SocketAddr = format!("{}:{}", tls_proxy.listen_host, listen_port)
            .parse()
            .unwrap_or_else(|_| "127.0.0.1:8877".parse().unwrap());
        let addr_string = format!("{}:{}", tls_proxy.listen_host, listen_port);

        // CA installation is performed only during the dedicated install step
        // (edrsvc.cfg installScript "installFirewallCa"). At proxy startup we
        // only verify that the CA is already trusted; we never re-install it.
        if Self::ca_certificate_installed() {
            self.windows_root_trust_ready.store(true, Ordering::SeqCst);
            let now = Self::now_ts();
            emit_log_event(LogEntry {
                id: format!("{}-ca-installed", now),
                timestamp: now,
                level: LogLevel::Success,
                message: "Certificate already present in Windows Root Trust Store.".to_string(),
            });
        } else {
            self.windows_root_trust_ready.store(false, Ordering::SeqCst);
            let now = Self::now_ts();
            emit_log_event(LogEntry {
                id: format!("{}-ca-install-failed", now),
                timestamp: now,
                level: LogLevel::Error,
                message: format!(
                    "HydraDragon Firewall CA is not installed in the trust store. Run the installer (installFirewallCa) to add it. Browsers will show certificate warnings. Manual installation: Open certmgr.msc, import '{}' to Trusted Root Certification Authorities.",
                    Self::proxy_ca_cert_path().display()
                ),
            });
        }

        // Generate CA FIRST before creating stop channels or marking anything as running!
        let Ok(ca_bundle) = super::proxy::generate_ca() else {
            let now = Self::now_ts();
            emit_log_event(LogEntry {
                id: format!("{}-ca-generation-failed", now),
                timestamp: now,
                level: LogLevel::Error,
                message:
                    "Failed to generate the HydraDragon firewall CA. The TLS proxy will not start."
                        .to_string(),
            });
            return;
        };

        let (stop_tx_main, stop_rx_main) = oneshot::channel::<()>();

        *self.tls_proxy_backend_child.lock().unwrap() = Some(stop_tx_main);
        self.browser_mitm_warning_cache.lock().unwrap().clear();

        let sdk = self.sdk.clone();
        let settings = self.settings.clone();

        super::headless::spawn(super::proxy::run_proxy(
            addr_v4,
            ca_bundle.issuer,
            sdk,
            settings,
            self.web_filter.clone(),
            self.proxy_listener_alive.clone(),
            stop_rx_main,
        ));

        let proxy_runtime = self.tls_proxy_backend_child.clone();
        let proxy_alive = self.proxy_listener_alive.clone();
        std::thread::Builder::new()
            .name("proxy_ready_waiter".to_string())
            .spawn(move || {
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                while std::time::Instant::now() < deadline {
                    if proxy_alive.load(Ordering::SeqCst) {
                        break;
                    }
                    if proxy_runtime.lock().unwrap().is_none() {
                        // Proxy was stopped externally (stop_embedded_proxy):
                        // exit quietly, there is nothing to report.
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }

                let still_running = proxy_runtime.lock().unwrap().is_some();
                let is_alive = proxy_alive.load(Ordering::SeqCst);
                let now = Self::now_ts();

                if is_alive && still_running {
                    emit_log_event(LogEntry {
                        id: format!("{}-proxy-ready", now),
                        timestamp: now,
                        level: LogLevel::Success,
                        message: format!(
                            "Transparent TLS Proxy/Inspector ready on {}; Windows proxy settings left unchanged",
                            addr_string
                        ),
                    });
                } else if still_running {
                    // NEVER kill the proxy here. The waiter is observe-only:
                    // taking the stop channel would drop stop_tx_main, fire
                    // stop_rx in run_proxy, and shut down a proxy that may be
                    // just about to finish binding (self-inflicted outage).
                    // Log and leave the runtime alone; workers fail open
                    // (no redirect) until proxy_alive flips true.
                    emit_log_event(LogEntry {
                        id: format!("{}-proxy-not-ready", now),
                        timestamp: now,
                        level: LogLevel::Warning,
                        message: format!(
                            "Transparent TLS Proxy/Inspector not ready yet on {} - traffic flows direct until the listener comes up",
                            addr_string
                        ),
                    });
                }
            })
            .expect("failed to spawn proxy_ready_waiter");
    }

    fn stop_embedded_proxy(&self) {
        self.proxy_listener_alive.store(false, Ordering::SeqCst);
        if let Some(tx) = self.tls_proxy_backend_child.lock().unwrap().take() {
            let _ = tx.send(());
        }
        self.browser_mitm_warning_cache.lock().unwrap().clear();
    }

    fn proxy_ca_cert_path() -> PathBuf {
        PathBuf::from(r"C:\ProgramData\edrsvc\ca").join("hydradragon_ca.der")
    }

    /// Check whether a certificate with the HydraDragon Firewall CA subject is
    /// already present in the Windows LocalMachine\Root trust store.
    pub fn ca_certificate_installed() -> bool {
        use windows::Win32::Security::Cryptography::{
            CERT_CONTEXT, CERT_NAME_SIMPLE_DISPLAY_TYPE, CertCloseStore,
            CertEnumCertificatesInStore, CertFreeCertificateContext, CertGetNameStringW,
            CertOpenSystemStoreA,
        };
        use windows::core::PCSTR;

        unsafe {
            let store = match CertOpenSystemStoreA(None, PCSTR(b"ROOT\0".as_ptr())) {
                Ok(s) => s,
                Err(_) => return false,
            };

            let mut found = false;
            let mut prev: Option<*const CERT_CONTEXT> = None;
            loop {
                let current = CertEnumCertificatesInStore(store, prev);
                if current.is_null() {
                    break;
                }
                let mut buf = [0u16; 256];
                let n = CertGetNameStringW(
                    current,
                    CERT_NAME_SIMPLE_DISPLAY_TYPE,
                    0,
                    None,
                    Some(&mut buf),
                );
                if n > 1 {
                    let name = String::from_utf16_lossy(&buf[..(n - 1) as usize])
                        .trim()
                        .to_string();
                    if name == "HydraDragon Firewall CA" {
                        found = true;
                    }
                }
                if found {
                    CertFreeCertificateContext(Some(current));
                    break;
                }
                prev = Some(current);
            }
            let _ = CertCloseStore(store, 0);
            found
        }
    }

    /// Install a raw DER certificate into the Windows LocalMachine\Root trust store.
    ///
    /// Idempotent: if a certificate with the same subject already exists in the
    /// ROOT store it is left untouched and `Ok(())` is returned.
    /// Install a raw DER certificate into the Windows LocalMachine\Root and CurrentUser\Root trust stores.
    pub fn install_ca_der(der: &[u8]) -> Result<(), String> {
        use windows::Win32::Security::Cryptography::{
            CERT_CONTEXT, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_OPEN_STORE_FLAGS,
            CERT_QUERY_ENCODING_TYPE, CERT_STORE_ADD_REPLACE_EXISTING_INHERIT_PROPERTIES,
            CERT_STORE_PROV_SYSTEM_A, CertAddCertificateContextToStore, CertCloseStore,
            CertCreateCertificateContext, CertDeleteCertificateFromStore,
            CertDuplicateCertificateContext, CertEnumCertificatesInStore,
            CertFreeCertificateContext, CertGetNameStringW, CertOpenStore, HCRYPTPROV_LEGACY,
        };

        const CERT_SYSTEM_STORE_LOCAL_MACHINE: u32 = 0x00020000;
        const X509_ASN_ENCODING: u32 = 0x00000001;
        const PKCS_7_ASN_ENCODING: u32 = 0x00010000;

        // Persist DER file to C:\ProgramData\edrsvc\ca\hydradragon_ca.der
        let ca_path = std::path::PathBuf::from(r"C:\ProgramData\edrsvc\ca\hydradragon_ca.der");
        if let Some(parent) = ca_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(&ca_path, der);

        let sync_to_store = |location_flags: u32, store_name: &str| -> Result<(), String> {
            unsafe {
                let cert = CertCreateCertificateContext(
                    CERT_QUERY_ENCODING_TYPE(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING),
                    der,
                );
                if cert.is_null() {
                    return Err(format!(
                        "CertCreateCertificateContext failed: {}",
                        windows::Win32::Foundation::GetLastError().0
                    ));
                }

                let mut name_bytes = store_name.as_bytes().to_vec();
                name_bytes.push(0);

                let store_res = CertOpenStore(
                    CERT_STORE_PROV_SYSTEM_A,
                    CERT_QUERY_ENCODING_TYPE(0),
                    HCRYPTPROV_LEGACY(0),
                    CERT_OPEN_STORE_FLAGS(location_flags),
                    Some(name_bytes.as_ptr() as *const _),
                );

                let store = match store_res {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = CertFreeCertificateContext(Some(cert));
                        return Err(format!("CertOpenStore failed for {}: {}", store_name, e));
                    }
                };

                if store.is_invalid() {
                    let _ = CertFreeCertificateContext(Some(cert));
                    return Err(format!(
                        "CertOpenStore returned invalid store for {}",
                        store_name
                    ));
                }

                // Remove old/stale "HydraDragon Firewall CA" certs that don't match the new DER bytes
                let mut prev: Option<*const CERT_CONTEXT> = None;
                while let Some(current) = {
                    let c = CertEnumCertificatesInStore(store, prev);
                    if c.is_null() { None } else { Some(c) }
                } {
                    let mut buf = [0u16; 256];
                    let n = CertGetNameStringW(
                        current,
                        CERT_NAME_SIMPLE_DISPLAY_TYPE,
                        0,
                        None,
                        Some(&mut buf),
                    );
                    if n > 1 {
                        let name = String::from_utf16_lossy(&buf[..(n - 1) as usize])
                            .trim()
                            .to_string();
                        if name == "HydraDragon Firewall CA" {
                            let is_identical = (*current).cbCertEncoded == (*cert).cbCertEncoded
                                && std::slice::from_raw_parts(
                                    (*current).pbCertEncoded,
                                    (*current).cbCertEncoded as usize,
                                ) == std::slice::from_raw_parts(
                                    (*cert).pbCertEncoded,
                                    (*cert).cbCertEncoded as usize,
                                );

                            if !is_identical {
                                let dup = CertDuplicateCertificateContext(Some(current));
                                let _ = CertDeleteCertificateFromStore(dup);
                                prev = None;
                                continue;
                            }
                        }
                    }
                    prev = Some(current);
                }

                let result = CertAddCertificateContextToStore(
                    store,
                    cert,
                    CERT_STORE_ADD_REPLACE_EXISTING_INHERIT_PROPERTIES,
                    None,
                );

                let _ = CertCloseStore(store, 0);
                let _ = CertFreeCertificateContext(Some(cert));

                if result.as_bool() {
                    Ok(())
                } else {
                    Err(format!(
                        "CertAddCertificateContextToStore failed for {}: {}",
                        store_name,
                        windows::Win32::Foundation::GetLastError().0
                    ))
                }
            }
        };

        // Install to System-Wide LocalMachine\Root store natively via CryptoAPI (covers all users & browsers with 0 prompts)
        let _ = sync_to_store(CERT_SYSTEM_STORE_LOCAL_MACHINE, "ROOT");

        Ok(())
    }

    fn remove_firewall_ca_from_windows_stores() -> Result<(), String> {
        use windows::Win32::Security::Cryptography::{
            CERT_CONTEXT, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_OPEN_STORE_FLAGS,
            CERT_QUERY_ENCODING_TYPE, CERT_STORE_PROV_SYSTEM_A, CertCloseStore,
            CertDeleteCertificateFromStore, CertDuplicateCertificateContext,
            CertEnumCertificatesInStore, CertGetNameStringW, CertOpenStore, HCRYPTPROV_LEGACY,
        };

        const CERT_SYSTEM_STORE_LOCAL_MACHINE: u32 = 0x00020000;
        const CERT_SYSTEM_STORE_CURRENT_USER: u32 = 0x00010000;

        let locations = [
            CERT_SYSTEM_STORE_LOCAL_MACHINE,
            CERT_SYSTEM_STORE_CURRENT_USER,
        ];
        let store_names = ["ROOT", "CA", "My", "TrustedPublisher"];

        unsafe {
            for loc in locations {
                for store_name in store_names {
                    let mut name_bytes = store_name.as_bytes().to_vec();
                    name_bytes.push(0);

                    let store_res = CertOpenStore(
                        CERT_STORE_PROV_SYSTEM_A,
                        CERT_QUERY_ENCODING_TYPE(0),
                        HCRYPTPROV_LEGACY(0),
                        CERT_OPEN_STORE_FLAGS(loc),
                        Some(name_bytes.as_ptr() as *const _),
                    );

                    let store = match store_res {
                        Ok(s) => s,
                        Err(_) => continue,
                    };

                    if store.is_invalid() {
                        continue;
                    }

                    let mut prev: Option<*const CERT_CONTEXT> = None;
                    while let Some(current) = {
                        let c = CertEnumCertificatesInStore(store, prev);
                        if c.is_null() { None } else { Some(c) }
                    } {
                        let mut buf = [0u16; 256];
                        let n = CertGetNameStringW(
                            current,
                            CERT_NAME_SIMPLE_DISPLAY_TYPE,
                            0,
                            None,
                            Some(&mut buf),
                        );
                        if n > 1 {
                            let name = String::from_utf16_lossy(&buf[..(n - 1) as usize])
                                .trim()
                                .to_string();
                            if name == "HydraDragon Firewall CA" {
                                let dup = CertDuplicateCertificateContext(Some(current));
                                let _ = CertDeleteCertificateFromStore(dup);
                                prev = None;
                                continue;
                            }
                        }
                        prev = Some(current);
                    }
                    let _ = CertCloseStore(store, 0);
                }
            }
        }
        Ok(())
    }

    pub fn install_firewall_certificate(&self) -> Result<String, String> {
        let ca_bundle = super::proxy::generate_ca()?;
        Self::install_ca_der(&ca_bundle.cert_der)?;
        self.windows_root_trust_ready.store(true, Ordering::SeqCst);

        let message = "HydraDragon Firewall CA installed into Windows trust store.".to_string();
        emit_log_event(LogEntry {
            id: format!("{}-certificate-installed-manual", Self::now_ts()),
            timestamp: Self::now_ts(),
            level: LogLevel::Success,
            message: message.clone(),
        });

        Ok(message)
    }

    pub fn remove_firewall_certificate(&self) -> Result<String, String> {
        let mut errors = Vec::new();
        if let Err(error) = Self::remove_firewall_ca_from_windows_stores() {
            errors.push(error);
        }

        self.windows_root_trust_ready.store(false, Ordering::SeqCst);

        if errors.is_empty() {
            let message = "HydraDragon Firewall CA removed from trust stores.".to_string();
            emit_log_event(LogEntry {
                id: format!("{}-certificate-removed-manual", Self::now_ts()),
                timestamp: Self::now_ts(),
                level: LogLevel::Success,
                message: message.clone(),
            });
            Ok(message)
        } else {
            let message = format!(
                "HydraDragon Firewall CA removal finished with warnings: {}",
                errors.join("; ")
            );
            emit_log_event(LogEntry {
                id: format!("{}-certificate-remove-warning", Self::now_ts()),
                timestamp: Self::now_ts(),
                level: LogLevel::Warning,
                message: message.clone(),
            });
            Err(message)
        }
    }

    // CA auto-trust is handled natively via `install_ca_der` during proxy startup
    // and can also be controlled manually from the firewall settings UI.

    pub fn send_hydranet_message(&self, message: String) {
        let tx_opt = self.hydranet_tx.lock().unwrap().clone();
        if let Some(tx) = tx_opt {
            let _ = tx.send(message);
        } else {
            // emit_log_event, never eprintln (no console on a service).
            let now = Self::now_ts();
            emit_log_event(LogEntry {
                id: format!("{}-hydranet-nowriter", now),
                timestamp: now,
                level: LogLevel::Warning,
                message: "[HydraNet] No active pipe writer available for outbound message"
                    .to_string(),
            });
        }
    }

    pub fn request_owlyshield_report(&self) {
        self.send_hydranet_message("GENERATE_REPORT\n".to_string());
    }

    pub fn get_process_inventory(&self) -> Vec<ProcessInventoryEntry> {
        self.get_process_inventory_windows()
    }

    pub fn get_settings(&self) -> FirewallSettings {
        self.settings.read().unwrap().clone()
    }

    pub fn get_saved_logs(&self) -> Vec<LogEntry> {
        let settings = self.settings.read().unwrap().clone();

        if settings.save_all_logs {
            // When showing only blocked, filter to actionables instead of returning
            // everything; otherwise return the whole saved log window.
            if !settings.show_blocked_logs_only {
                let limit = if settings.prune_old_logs {
                    Some(settings.max_visible_logs.max(1))
                } else {
                    None
                };
                return load_saved_logs(limit);
            }
        }

        // Surviving paths: save_all_logs on + show_blocked_logs_only, or
        // save_all_logs off. In both cases only actionable (blocked/threat/error)
        // entries are relevant — with save_all_logs off the file only contains
        // those anyway. Filtering by severity keeps the UI honest: never claim
        // "no traffic blocked" when dropped packets were recorded.
        let limit = if settings.prune_old_logs {
            Some(settings.max_visible_logs.max(1))
        } else {
            None
        };

        load_saved_logs(limit)
            .into_iter()
            .filter(|entry| entry.level.is_actionable())
            .collect()
    }

    fn get_process_inventory_windows(&self) -> Vec<ProcessInventoryEntry> {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        };

        fn process_name_from_entry(entry: &PROCESSENTRY32W) -> String {
            let len = entry
                .szExeFile
                .iter()
                .position(|ch| *ch == 0)
                .unwrap_or(entry.szExeFile.len());
            String::from_utf16_lossy(&entry.szExeFile[..len])
        }

        fn decision_label(decision: &AppDecision) -> &'static str {
            match decision {
                AppDecision::Allow => "allow",
                AppDecision::Block => "block",
                AppDecision::Pending => "pending",
                AppDecision::AllowOnce => "allow_once",
            }
        }

        let observed_pids: HashSet<u32> = self
            .app_manager
            .info_cache
            .cache
            .read()
            .unwrap()
            .keys()
            .copied()
            .collect();
        let suspicious_pids = self.app_manager.suspicious_pids.read().unwrap().clone();
        let active_alert_pid = self
            .app_manager
            .active_alert
            .read()
            .unwrap()
            .as_ref()
            .map(|alert| alert.process_id);
        let pending_pids: HashSet<u32> = self
            .app_manager
            .pending
            .read()
            .unwrap()
            .iter()
            .map(|alert| alert.process_id)
            .collect();
        let decisions = self.app_manager.decisions.read().unwrap().clone();
        let cloud_trusted_pids = self.app_manager.cloud_trusted_pids.read().unwrap().clone();
        let openedr_verdicts = self.app_manager.openedr_verdicts.read().unwrap().clone();

        let mut processes = Vec::new();
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        let Ok(snapshot) = snapshot else {
            return processes;
        };

        unsafe {
            let mut entry = PROCESSENTRY32W::default();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

            if Process32FirstW(snapshot, &mut entry).as_bool() {
                loop {
                    let pid = entry.th32ProcessID;
                    let fallback_name = process_name_from_entry(&entry);
                    let info = self.app_manager.info_cache.get_info(pid);
                    let name = if !is_unresolved_identity(&info.name) {
                        info.name.clone()
                    } else if !fallback_name.trim().is_empty() {
                        fallback_name
                    } else {
                        "Unknown".to_string()
                    };
                    let path = if !is_unresolved_identity(&info.path) {
                        info.path.clone()
                    } else {
                        name.clone()
                    };
                    let path_lower = path.to_ascii_lowercase();
                    let name_lower = name.to_ascii_lowercase();
                    let decision = decisions
                        .get(&path_lower)
                        .or_else(|| decisions.get(&name_lower))
                        .map(|decision| decision_label(decision).to_string());

                    processes.push(ProcessInventoryEntry {
                        pid,
                        parent_pid: entry.th32ParentProcessID,
                        thread_count: entry.cntThreads,
                        name,
                        path,
                        observed_by_firewall: observed_pids.contains(&pid),
                        suspicious: suspicious_pids.contains(&pid),
                        pending_alert: active_alert_pid == Some(pid) || pending_pids.contains(&pid),
                        decision,
                        cloud_trusted: cloud_trusted_pids.contains(&pid),
                        openedr_verdict: openedr_verdicts.get(&pid).cloned(),
                    });

                    if !Process32NextW(snapshot, &mut entry).as_bool() {
                        break;
                    }
                }
            }

            let _ = CloseHandle(snapshot);
        }

        processes.sort_by(|a, b| {
            b.pending_alert
                .cmp(&a.pending_alert)
                .then_with(|| b.suspicious.cmp(&a.suspicious))
                .then_with(|| b.observed_by_firewall.cmp(&a.observed_by_firewall))
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.pid.cmp(&b.pid))
        });
        processes
    }

    /// Resolve PID from port using Windows TCP/UDP extended tables
    pub fn resolve_pid_from_port(port: u16, is_tcp: bool) -> u32 {
        unsafe {
            // TCP lookup
            if is_tcp {
                let mut size: u32 = 0;
                // First call to get buffer size
                let _ = windows::Win32::NetworkManagement::IpHelper::GetExtendedTcpTable(
                    None,
                    &mut size,
                    false,
                    windows::Win32::Networking::WinSock::AF_INET.0 as u32,
                    windows::Win32::NetworkManagement::IpHelper::TCP_TABLE_OWNER_PID_ALL,
                    0,
                );

                if size > 0 {
                    let mut buffer = vec![0u8; size as usize];
                    if windows::Win32::NetworkManagement::IpHelper::GetExtendedTcpTable(
                        Some(buffer.as_mut_ptr() as *mut _),
                        &mut size,
                        false,
                        windows::Win32::Networking::WinSock::AF_INET.0 as u32,
                        windows::Win32::NetworkManagement::IpHelper::TCP_TABLE_OWNER_PID_ALL,
                        0,
                    ) == 0
                    {
                        let table = buffer.as_ptr() as *const windows::Win32::NetworkManagement::IpHelper::MIB_TCPTABLE_OWNER_PID;
                        let num_entries = (*table).dwNumEntries as usize;
                        let entries =
                            std::slice::from_raw_parts((*table).table.as_ptr(), num_entries);

                        for entry in entries {
                            let local_port = u16::from_be(entry.dwLocalPort as u16);
                            if local_port == port {
                                return entry.dwOwningPid;
                            }
                        }
                    }
                }

                // TCP IPv6 lookup fallback
                let mut size6: u32 = 0;
                let _ = windows::Win32::NetworkManagement::IpHelper::GetExtendedTcpTable(
                    None,
                    &mut size6,
                    false,
                    windows::Win32::Networking::WinSock::AF_INET6.0 as u32,
                    windows::Win32::NetworkManagement::IpHelper::TCP_TABLE_OWNER_PID_ALL,
                    0,
                );

                if size6 > 0 {
                    let mut buffer6 = vec![0u8; size6 as usize];
                    if windows::Win32::NetworkManagement::IpHelper::GetExtendedTcpTable(
                        Some(buffer6.as_mut_ptr() as *mut _),
                        &mut size6,
                        false,
                        windows::Win32::Networking::WinSock::AF_INET6.0 as u32,
                        windows::Win32::NetworkManagement::IpHelper::TCP_TABLE_OWNER_PID_ALL,
                        0,
                    ) == 0
                    {
                        let table = buffer6.as_ptr() as *const windows::Win32::NetworkManagement::IpHelper::MIB_TCP6TABLE_OWNER_PID;
                        let num_entries = (*table).dwNumEntries as usize;
                        let entries =
                            std::slice::from_raw_parts((*table).table.as_ptr(), num_entries);

                        for entry in entries {
                            let local_port = u16::from_be(entry.dwLocalPort as u16);
                            if local_port == port {
                                return entry.dwOwningPid;
                            }
                        }
                    }
                }
            } else {
                // UDP lookup
                let mut size: u32 = 0;
                let _ = windows::Win32::NetworkManagement::IpHelper::GetExtendedUdpTable(
                    None,
                    &mut size,
                    false,
                    windows::Win32::Networking::WinSock::AF_INET.0 as u32,
                    windows::Win32::NetworkManagement::IpHelper::UDP_TABLE_OWNER_PID,
                    0,
                );

                if size > 0 {
                    let mut buffer = vec![0u8; size as usize];
                    if windows::Win32::NetworkManagement::IpHelper::GetExtendedUdpTable(
                        Some(buffer.as_mut_ptr() as *mut _),
                        &mut size,
                        false,
                        windows::Win32::Networking::WinSock::AF_INET.0 as u32,
                        windows::Win32::NetworkManagement::IpHelper::UDP_TABLE_OWNER_PID,
                        0,
                    ) == 0
                    {
                        let table = buffer.as_ptr() as *const windows::Win32::NetworkManagement::IpHelper::MIB_UDPTABLE_OWNER_PID;
                        let num_entries = (*table).dwNumEntries as usize;
                        let entries =
                            std::slice::from_raw_parts((*table).table.as_ptr(), num_entries);

                        for entry in entries {
                            let local_port = u16::from_be(entry.dwLocalPort as u16);
                            if local_port == port {
                                return entry.dwOwningPid;
                            }
                        }
                    }
                }

                // UDP IPv6 lookup fallback
                let mut size6: u32 = 0;
                let _ = windows::Win32::NetworkManagement::IpHelper::GetExtendedUdpTable(
                    None,
                    &mut size6,
                    false,
                    windows::Win32::Networking::WinSock::AF_INET6.0 as u32,
                    windows::Win32::NetworkManagement::IpHelper::UDP_TABLE_OWNER_PID,
                    0,
                );

                if size6 > 0 {
                    let mut buffer6 = vec![0u8; size6 as usize];
                    if windows::Win32::NetworkManagement::IpHelper::GetExtendedUdpTable(
                        Some(buffer6.as_mut_ptr() as *mut _),
                        &mut size6,
                        false,
                        windows::Win32::Networking::WinSock::AF_INET6.0 as u32,
                        windows::Win32::NetworkManagement::IpHelper::UDP_TABLE_OWNER_PID,
                        0,
                    ) == 0
                    {
                        let table = buffer6.as_ptr() as *const windows::Win32::NetworkManagement::IpHelper::MIB_UDP6TABLE_OWNER_PID;
                        let num_entries = (*table).dwNumEntries as usize;
                        let entries =
                            std::slice::from_raw_parts((*table).table.as_ptr(), num_entries);

                        for entry in entries {
                            let local_port = u16::from_be(entry.dwLocalPort as u16);
                            if local_port == port {
                                return entry.dwOwningPid;
                            }
                        }
                    }
                }
            }
        }
        0 // Not found
    }
}

impl FirewallEngine {
    /// Opens the NETWORK-layer handle, retrying briefly before giving up.
    ///
    /// A single attempt is fragile in both directions: the driver service can
    /// still be starting when the service first calls in, and still unloading
    /// after a previous stop. Both surface as `CreateFile(L"\\\\.\\WinDivert")`
    /// failing and both clear on their own, so a few retries recover them.
    ///
    /// Worth knowing when reading a failure: the vendored driver never returns
    /// ERROR_ACCESS_DENIED (only INVALID_PARAMETER, INSUFFICIENT_RESOURCES and
    /// INVALID_DEVICE_STATE), so that error can only come from the CreateFile in
    /// the DLL - the device could not be opened at all. The usual cause is the
    /// caller not running elevated.
    fn open_network_divert_with_retry(
        filter: &str,
        priority: i16,
    ) -> Result<WinDivert<windivert::prelude::NetworkLayer>, WinDivertError> {
        const ATTEMPTS: u32 = 10;
        const DELAY_MS: u64 = 500;

        let mut last_err = None;
        for attempt in 1..=ATTEMPTS {
            match WinDivert::network(filter, priority, WinDivertFlags::new()) {
                Ok(d) => {
                    if attempt > 1 {
                        let ts = Self::now_ts();
                        emit_log_event(LogEntry {
                            id: format!("{}-divert-retry-ok", ts),
                            timestamp: ts,
                            level: LogLevel::Info,
                            message: format!(
                                "WinDivert Open succeeded on attempt {attempt}/{ATTEMPTS}"
                            ),
                        });
                    }
                    return Ok(d);
                }
                Err(e) => {
                    last_err = Some(e);
                    if attempt < ATTEMPTS {
                        std::thread::sleep(Duration::from_millis(DELAY_MS));
                    }
                }
            }
        }
        Err(last_err.expect("ATTEMPTS is non-zero, so the loop runs"))
    }

    pub fn start(&self) {
        // Late settings catch-up: the decision map is built once at engine
        // creation. On a freshly deployed machine the settings file may be
        // written AFTER the engine starts, which would leave the map empty for
        // the engine's whole lifetime (every unsigned + cloud-unknown app, own
        // components included, gets prompted). One delayed reload heals that.
        // The engine is fetched through the headless registry instead of
        // capturing `self`, so the thread holds a normal Arc, not a hand-made
        // one.
        std::thread::Builder::new()
            .name("settings-catchup".to_string())
            .spawn(move || {
                // Continuous reconciliation, not a one-shot: the decision map
                // must track the settings on disk for the engine's whole
                // lifetime. States it heals:
                // - settings written after the engine started (fresh install)
                // - a restored VM snapshot that dropped ProgramData wholesale
                // - the user adding Allow/Block entries by editing settings
                // The map itself is only ever unioned (reconcile_decisions),
                // so interactive prompt answers are never clobbered.
                let mut announced_broken = false;
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(15));
                    let Some(engine) = super::headless::engine() else {
                        return; // engine unregistered: follow it down
                    };
                    if !FirewallEngine::settings_available_now() {
                        if !announced_broken {
                            announced_broken = true;
                            emit_log_event(LogEntry {
                                id: format!("{}-settings-missing", FirewallEngine::now_ts()),
                                timestamp: FirewallEngine::now_ts(),
                                level: LogLevel::Warning,
                                message: "No settings file found - running with an empty decision map; unsigned + cloud-unknown applications will be prompted. Deploy json/settings.json to C:\\ProgramData\\edrsvc\\".to_string(),
                            });
                        }
                        continue;
                    }
                    if announced_broken {
                        announced_broken = false;
                    }
                    let was_empty = engine.app_manager.decisions.read().unwrap().is_empty();
                    engine.reconcile_decisions();
                    if was_empty {
                        emit_log_event(LogEntry {
                            id: format!("{}-settings-healed", FirewallEngine::now_ts()),
                            timestamp: FirewallEngine::now_ts(),
                            level: LogLevel::Info,
                            message: "Decision map was empty - settings appeared and were merged".to_string(),
                        });
                    }
                }
            })
            .ok();

        // Auto-install the proxy CA into Windows Trusted Root so browsers
        // CA generation and installation is now handled by start_embedded_proxy() on demand.

        let stats = Arc::clone(&self.stats);
        let dns = Arc::clone(&self.dns_handler);
        let am = Arc::clone(&self.app_manager);
        let stop = Arc::clone(&self.stop_signal);
        let settings_arc = Arc::clone(&self.settings);

        // OPEN WINDIVERT HANDLE ONCE
        // The embedded proxy uses http-mitm-proxy which operates at the TCP/HTTP layer,
        // not via WinDivert, so we don't need to compete with another WinDivert handle.
        // Priority 0 is fine.
        let divert_priority: i16 = 0;
        let filter = "true";
        let divert = match Self::open_network_divert_with_retry(filter, divert_priority) {
            Ok(d) => {
                // WINDIVERT_PARAM_QUEUE_LENGTH_MAX is 16384. The previous 32768
                // was rejected by the driver and the error discarded by `let _ =`,
                // so the queue silently stayed at its 4096 default.
                const QUEUE_LENGTH: u64 = 16384;
                let _ = d.set_param(WinDivertParam::QueueLength, QUEUE_LENGTH);
                let _ = d.set_param(WinDivertParam::QueueTime, 8000);
                let _ = d.set_param(WinDivertParam::QueueSize, 32 * 1024 * 1024);
                WinDivertArc(Arc::new(d))
            }
            Err(e) => {
                let ts = Self::now_ts();
                emit_log_event(LogEntry {
                    id: format!("{}-divert-fail", ts),
                    timestamp: ts,
                    level: LogLevel::Error,
                    // `{}` not `{:?}`: Display carries the actual explanation
                    // ("Running without elevated access rights"), while the
                    // derived Debug is just the variant name.
                    message: format!("WinDivert Open Failed: {e}"),
                });
                return;
            }
        };

        // Store a clone so stop() can call shutdown() and unblock all recv() threads.
        *self.divert_handle.lock().unwrap() = Some(divert.clone());

        let ts = Self::now_ts();
        let sdk_count = self.sdk.read().unwrap().rules.len();
        emit_log_event(LogEntry {
            id: format!("{}-sdk-init", ts),
            timestamp: ts,
            level: LogLevel::Info,
            message: format!("SDK Registry: {} rules active.", sdk_count),
        });

        emit_log_event(LogEntry {
            id: format!("{}-divert-active", ts),
            timestamp: ts,
            level: LogLevel::Success,
            message: "Firewall Engine ACTIVE (RADICAL Parallel Mode Enabled)".into(),
        });

        {
            let sdk_sites = Arc::clone(&self.sdk);
            let settings_sites = Arc::clone(&self.settings);
            let stop_sites = Arc::clone(&self.stop_signal);
            let _ = std::thread::Builder::new()
                .name("fw_cloud_sites".to_string())
                .spawn(move || {
                    let mut synced_once = false;
                    while !stop_sites.load(Ordering::Relaxed) {
                        if let Some(sites) =
                            super::web_filter::fetch_cloud_firewall_monitored_sites()
                        {
                            if !sites.is_empty() {
                                sdk_sites
                                    .write()
                                    .unwrap()
                                    .set_monitored_sites(sites.clone());
                                let mut s_guard = settings_sites.write().unwrap();
                                for site in &sites {
                                    if !s_guard.tls_proxy.monitored_hosts.contains(site) {
                                        s_guard.tls_proxy.monitored_hosts.push(site.clone());
                                    }
                                }
                                synced_once = true;
                            }
                        }
                        let wait_secs = if synced_once { 900 } else { 15 };
                        for _ in 0..wait_secs {
                            if stop_sites.load(Ordering::Relaxed) {
                                return;
                            }
                            std::thread::sleep(Duration::from_secs(1));
                        }
                    }
                });
        }

        let tls_proxy_cfg = {
            let settings = settings_arc.read().unwrap();
            settings.tls_proxy.clone()
        };
        if tls_proxy_cfg.mode == TlsInspectionMode::TlsProxy && tls_proxy_cfg.auto_start {
            let ts = Self::now_ts();
            emit_log_event(LogEntry {
                id: format!("{}-tls-proxy-mode", ts),
                timestamp: ts,
                level: LogLevel::Info,
                message: format!(
                    "TLS Proxy mode enabled (embedded): proxy={}:{}, block_quic_udp_443={}",
                    tls_proxy_cfg.listen_host,
                    tls_proxy_cfg.listen_port,
                    tls_proxy_cfg.block_quic_udp_443,
                ),
            });
        } else {
            let ts = Self::now_ts();
            emit_log_event(LogEntry {
                id: format!("{}-tls-proxy-disabled", ts),
                timestamp: ts,
                level: LogLevel::Info,
                message:
                    "TLS Proxy mode disabled or not auto-started - Windows proxy cleanup enforced"
                        .into(),
            });
        }

        // ── NETWORK EVENT PIPE WRITER ────────────────────────────────────────────
        // Sends real network I/O events to the AV behavior engine so it can track
        // actual network activity per process instead of guessing from DLL loads.
        //
        // Protocol (UTF-8, newline-delimited):
        //   NET_EVENT:<pid>:<dst_ip>:<dst_port>
        //
        // Behavior engine owns the pipe server (\\.\pipe\HydraNetEvent).
        // This thread is the persistent client; packet workers feed it via a channel.
        // One message is sent per new PID per session to avoid flooding the pipe.
        let (net_event_tx, net_event_rx) = std::sync::mpsc::channel::<String>();
        *self.hydranet_tx.lock().unwrap() = Some(net_event_tx.clone());
        if let Ok(mut guard) = global_hydranet_tx().lock() {
            *guard = Some(net_event_tx.clone());
        }
        let (flow_telemetry_tx, flow_telemetry_rx) =
            std::sync::mpsc::channel::<crate::edr_feedback::NetworkFlowRecord>();
        if let Ok(mut guard) = global_flow_tx().lock() {
            *guard = Some(flow_telemetry_tx.clone());
        }
        {
            let stop_flow_stream = Arc::clone(&stop);
            std::thread::Builder::new()
                .name("viruskov_flow_telemetry_streamer".to_string())
                .spawn(move || {
                    let mut batch: Vec<crate::edr_feedback::NetworkFlowRecord> =
                        Vec::with_capacity(200);
                    let mut last_flush = std::time::Instant::now();
                    const MAX_BATCH: usize = 200;
                    const FLUSH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(3);

                    while !stop_flow_stream.load(Ordering::Relaxed) {
                        match flow_telemetry_rx.recv_timeout(std::time::Duration::from_millis(200))
                        {
                            Ok(rec) => {
                                batch.push(rec);
                                if batch.len() >= MAX_BATCH
                                    || last_flush.elapsed() >= FLUSH_INTERVAL
                                {
                                    crate::edr_feedback::stream_network_flows_async(
                                        std::mem::take(&mut batch),
                                    );
                                    last_flush = std::time::Instant::now();
                                }
                            }
                            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                                if !batch.is_empty() && last_flush.elapsed() >= FLUSH_INTERVAL {
                                    crate::edr_feedback::stream_network_flows_async(
                                        std::mem::take(&mut batch),
                                    );
                                    last_flush = std::time::Instant::now();
                                }
                            }
                            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                        }
                    }
                    if !batch.is_empty() {
                        crate::edr_feedback::stream_network_flows_async(batch);
                    }
                })
                .expect("failed to spawn viruskov_flow_telemetry_streamer thread");
        }
        for blocked_path in self.settings.read().unwrap().kernel_block_paths.clone() {
            let _ = net_event_tx.send(kernel_block_message(&blocked_path));
        }
        {
            let stop_pipe = Arc::clone(&stop);
            std::thread::Builder::new()
                .name("net_event_telemetry_writer".to_string())
                .spawn(move || {
                    while !stop_pipe.load(Ordering::Relaxed) {
                        match net_event_rx.recv_timeout(Duration::from_millis(50)) {
                            Ok(msg) => {
                                crate::ffi::send_telemetry_line(
                                    crate::ffi::TelemetryLine::FirewallPackedData(msg),
                                );
                            }
                            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
                        }
                    }
                })
                .expect("failed to spawn net_event_telemetry_writer thread");
        }

        // WinDivert FLOW Layer Tracker:
        // Captures flow creation events directly from Windows kernel via WinDivert FLOW layer.
        // Immediately records local_port -> PID mappings so packet workers resolve PIDs in O(1).
        {
            let am_flow = Arc::clone(&am);
            let stop_flow = Arc::clone(&stop);
            let flow_divert_handle = Arc::clone(&self.flow_divert_handle);
            std::thread::Builder::new()
                .name("windivert_flow_tracker".to_string())
                .spawn(move || {
                    // Traffic path must preempt NORMAL-priority scan workers under load.
                    prioritize_traffic_thread();
                    match WinDivert::flow("true", 0, WinDivertFlags::new()) {
                        Ok(flow_divert) => {
                            let flow_arc = WinDivertArc(Arc::new(flow_divert));
                            *flow_divert_handle.lock().unwrap() = Some(flow_arc.clone());
                            let mut flow_buf = [0u8; 1024];
                            while !stop_flow.load(Ordering::Relaxed) {
                                match flow_arc.0.recv(Some(&mut flow_buf)) {
                                    Ok(flow_packet) => {
                                        let pid = flow_packet.address.process_id();
                                        let local_port = flow_packet.address.local_port();
                                        if pid != 0 && local_port != 0 {
                                            am_flow.update_port_mapping(local_port, pid);
                                        }
                                    }
                                    Err(_) => {
                                        if stop_flow.load(Ordering::Relaxed) {
                                            break;
                                        }
                                        std::thread::sleep(Duration::from_millis(5));
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            // Previously swallowed: `if let Ok(..)` with no else arm, so a
                            // FLOW-layer failure produced no log entry at all.
                            let ts = Self::now_ts();
                            emit_log_event(LogEntry {
                                id: format!("{}-divert-flow-fail", ts),
                                timestamp: ts,
                                level: LogLevel::Error,
                                message: format!("WinDivert FLOW open failed: {e}"),
                            });
                        }
                    }
                })
                .expect("failed to spawn windivert_flow_tracker thread");
        }

        // Start the proxy listener BEFORE packet workers, so 127.0.0.1:<port>
        // is already accepting by the time workers can redirect to it.
        // (Binding is async, so the proxy_alive gate in the workers still
        // covers the residual race: unready proxy => traffic flows direct.)
        self.sync_proxy_runtime();

        // Worker Pool - 8 workers for parallel packet processing (matching original firewall GUI engine)
        let num_workers = 8;
        for worker_id in 0..num_workers {
            let stats_w = Arc::clone(&stats);
            let am_w = Arc::clone(&am);
            let stop_w = Arc::clone(&stop);
            let settings_w = Arc::clone(&settings_arc);
            let dns_w = Arc::clone(&dns);
            let sdk_w = Arc::clone(&self.sdk);
            let fcheck_w = Arc::clone(&self.file_checker);
            let browser_mitm_warning_cache_w = Arc::clone(&self.browser_mitm_warning_cache);
            let network_whitelist_index_w = Arc::clone(&self.network_whitelist_index);
            let web_filter_w = Arc::clone(&self.web_filter);
            let divert_w = divert.clone();
            let net_ev_tx = net_event_tx.clone();
            let flow_tx = flow_telemetry_tx.clone();
            let nat_table_w = self.nat_table.clone();
            let proxy_alive_w = Arc::clone(&self.proxy_listener_alive);

            std::thread::Builder::new()
                .name(format!("packet_worker_{}", worker_id))
                .spawn(move || {
                    // Traffic path must preempt NORMAL-priority scan workers under load.
                    prioritize_traffic_thread();
                    let mut buffer = vec![0u8; 65535];
                    let mut packet_count = 0u64;
                    // Per-worker dedup: only send one NET_EVENT per PID per session
                    let mut notified_pids: HashSet<u32> = HashSet::new();
                    let mut notified_flows: HashSet<(u32, std::net::IpAddr, u16)> = HashSet::new();
                    while !stop_w.load(Ordering::Relaxed) {
                        // Each thread competition for packets on the shared handle
                        match divert_w.recv(Some(&mut buffer)) {
                            Ok(packet) => {
                                packet_count += 1;
                                let outbound = packet.address.outbound();

                                // Skip packets reinjected by the embedded proxy (or any other
                                // WinDivert handle). Impostor packets have wrong PID/port
                                // context and would cause double-processing and noise.
                                if packet.address.impostor() {
                                    let reinject = windivert::packet::WinDivertPacket {
                                        address: packet.address,
                                        data: std::borrow::Cow::Owned(packet.data.to_vec()),
                                    };
                                    let _ = divert_w.send(&reinject);
                                    continue;
                                }

                                // Serialize Address for Decision Logic
                                // (Still keep some structure from previous for compatibility)
                                let addr_bytes = unsafe {
                                    std::slice::from_raw_parts(
                                        &packet.address as *const _ as *const u8,
                                        std::mem::size_of_val(&packet.address),
                                    )
                                    .to_vec()
                                };

                                // PID RESOLUTION:
                                // 1. WinDivert native PID — most reliable, direct from kernel
                                // 2. Native Windows TCP/UDP table lookup
                                // 3. Hook DLL mapping fallback
                                // NetworkLayer addresses do NOT carry process_id;
                                // start at 0 and resolve via TCP/UDP table below.
                                let mut pid: u32 = 0;
                                let data_vec = packet.data.to_vec();
                                let mut pre_parsed =
                                    Self::parse_packet(&data_vec, outbound, 0, &am_w.info_cache);

                                if let Some((ref mut p_info, _)) = pre_parsed {
                                    let lookup_port = if outbound {
                                        p_info.src_port
                                    } else {
                                        p_info.dst_port
                                    };
                                    let is_tcp =
                                        matches!(p_info.protocol, super::engine::Protocol::TCP);

                                    // 1. Fast cache lookup: check mapped ports first (O(1), zero syscalls)
                                    if pid == 0 {
                                        if let Some(cached_pid) = am_w.get_pid_for_port(lookup_port) {
                                            pid = cached_pid;
                                        }
                                    }

                                    // 2. Fall through to Windows extended TCP/UDP table only for outbound traffic (matching connection origin)
                                    if pid == 0 && outbound && lookup_port != 0 && lookup_port != 53 {
                                        if !am_w.is_port_neg_cached(lookup_port) {
                                            pid = Self::resolve_pid_from_port(lookup_port, is_tcp);
                                            if pid == 0 {
                                                am_w.set_port_neg_cache(lookup_port);
                                            }
                                        }
                                    }

                                    // Cache the resolved port->PID mapping for future
                                    if pid != 0 {
                                        am_w.update_port_mapping(lookup_port, pid);
                                        p_info.process_id = pid;
                                        p_info.image_path = am_w.info_cache.get_info(pid).path;
                                    }
                                }

                                let worker_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    let decision = Self::process_packet_decision(
                                        &packet.data,
                                        &addr_bytes,
                                        outbound,
                                        &stats_w,
                                        &am_w,
                                        &settings_w,
                                        &dns_w,
                                        &sdk_w,
                                        &fcheck_w,
                                        pid,
                                        &pre_parsed,
                                        &browser_mitm_warning_cache_w,
                                        &network_whitelist_index_w,
                                        &web_filter_w,
                                    );

                                    // Firewall activity telemetry. Network blocks stay in the
                                    // firewall; they must not become Owlyshield process-kill alerts.
                                    let mut decision_info: Option<PacketInfo> = None;
                                    if let Some((ref p_info, _)) = pre_parsed {
                                        decision_info = Some(p_info.clone());
                                    }

                                    if let Some(ref parsed_info) = decision_info {
                                        let is_self_pid = pid != 0 && pid == std::process::id();
                                        if outbound && pid != 0 && !is_self_pid {
                                            // NET_EVENT records observed network activity only.
                                            if !notified_pids.contains(&pid) {
                                                let msg = format!(
                                                    "NET_EVENT:{}:{}:{}\n",
                                                    pid, parsed_info.dst_ip, parsed_info.dst_port
                                                );
                                                let _ = net_ev_tx.send(msg);
                                                notified_pids.insert(pid);
                                            }
                                            if let Some(ref dns) = parsed_info.dns_query {
                                                let msg = format!(
                                                    "DNS_REQ:{}|{}|{}|{}\n",
                                                    pid,
                                                    parsed_info.dst_ip,
                                                    parsed_info.dst_port,
                                                    sanitize_hydranet_field(dns).replace('|', "_"),
                                                );
                                                let _ = net_ev_tx.send(msg);
                                            }
                                            if let Some(ref url) = parsed_info.full_url {
                                                let method = parsed_info
                                                    .http_method
                                                    .as_deref()
                                                    .unwrap_or("GET");
                                                let msg = format!(
                                                    "HTTP_REQ:{}|{}|{}|0|{}|{}\n",
                                                    pid,
                                                    parsed_info.dst_ip,
                                                    parsed_info.dst_port,
                                                    sanitize_hydranet_field(method).replace('|', "_"),
                                                    sanitize_hydranet_field(url),
                                                );
                                                let _ = net_ev_tx.send(msg);
                                            }
                                        }

                                        let emit_outbound_flow = outbound && pid != 0 && !is_self_pid;
                                        let emit_inbound_ja3s = !outbound && parsed_info.ja3s.is_some();
                                        if emit_outbound_flow || emit_inbound_ja3s {
                                            // ML Flow Telemetry: Stream remote IP, port, protocol, DNS, URL, JA3, JA3S to VirusKov
                                            if notified_flows.len() > 10000 {
                                                notified_flows.clear();
                                            }
                                            let has_rich_metadata = parsed_info.dns_query.is_some()
                                                || parsed_info.full_url.is_some()
                                                || parsed_info.ja3.is_some()
                                                || parsed_info.ja3s.is_some();
                                            let flow_key = (pid, parsed_info.dst_ip, parsed_info.dst_port);
                                            if has_rich_metadata || notified_flows.insert(flow_key) {
                                                let p_path = if pid != 0 {
                                                    am_w.info_cache.get_info(pid).path
                                                } else {
                                                    String::new()
                                                };
                                                // Own service traffic (edrsvc.exe <-> VirusKov/FLS cloud, DNS queries,
                                                // and loopback IPC) has no detection value and generates telemetry noise.
                                                if !is_self_pid
                                                    && !crate::edr_feedback::is_own_install_image(&p_path)
                                                    && !crate::edr_feedback::is_own_loopback_flow(
                                                        &parsed_info.src_ip,
                                                        &parsed_info.dst_ip,
                                                        &p_path,
                                                    )
                                                {
                                                let proc_name = std::path::Path::new(&p_path)
                                                    .file_name()
                                                    .and_then(|s| s.to_str())
                                                    .unwrap_or("unknown")
                                                    .to_string();

                                                let resolved_host = parsed_info.hostname.clone()
                                                    .or_else(|| parsed_info.dns_query.clone())
                                                    .or_else(|| {
                                                        let lookup_ip = if outbound {
                                                            parsed_info.dst_ip.to_string()
                                                        } else {
                                                            parsed_info.src_ip.to_string()
                                                        };
                                                        dns_w.resolve_ip(&lookup_ip)
                                                    });

                                                let rec = crate::edr_feedback::NetworkFlowRecord {
                                                    timestamp: parsed_info.timestamp,
                                                    pid,
                                                    process_name: proc_name,
                                                    src_ip: parsed_info.src_ip.to_string(),
                                                    src_port: parsed_info.src_port,
                                                    dst_ip: parsed_info.dst_ip.to_string(),
                                                    dst_port: parsed_info.dst_port,
                                                    protocol: format!("{:?}", parsed_info.protocol),
                                                    hostname: resolved_host,
                                                    dns_query: parsed_info.dns_query.clone(),
                                                    url: parsed_info.full_url.clone(),
                                                    http_method: parsed_info.http_method.clone(),
                                                    ja3: parsed_info.ja3.clone(),
                                                    ja3s: parsed_info.ja3s.clone(),
                                                };
                                                let _ = flow_tx.send(rec);
                                                }
                                            }
                                        }
                                    }

                                    if decision.should_forward {
                                        let mut packet_data = decision.packet_data;
                                        let mut recalc_checksums = decision.recalc_checksums;
                                        let mut loopback_flag = None;
                                        let mut outbound_flag = decision.outbound_override;

                                        let tls_proxy_cfg =
                                            settings_w.read().unwrap().tls_proxy.clone();
                                        let proxy_alive = proxy_alive_w.load(Ordering::SeqCst);

                                        if tls_proxy_cfg.mode == TlsInspectionMode::TlsProxy
                                            && tls_proxy_cfg.auto_start
                                            && proxy_alive
                                        {
                                            let mut is_tcp = false;
                                            let mut src_port = 0;
                                            let mut dst_port = 0;
                                            let mut src_ip = None;
                                            let mut dst_ip = None;
                                            let mut p_hostname: Option<&str> = None;
                                            let mut p_full_url: Option<&str> = None;
                                            if let Some((ref p_info, _)) = pre_parsed {
                                                is_tcp = matches!(
                                                    p_info.protocol,
                                                    super::engine::Protocol::TCP
                                                );
                                                src_port = p_info.src_port;
                                                dst_port = p_info.dst_port;
                                                src_ip = Some(p_info.src_ip);
                                                dst_ip = Some(p_info.dst_ip);
                                                p_hostname = p_info.hostname.as_deref();
                                                p_full_url = p_info.full_url.as_deref();
                                            }

                                            if is_tcp {
                                                // Proxy return leg: ANY packet FROM listen_port
                                                // whose dst port has a NAT entry is the proxy
                                                // answering a steered client (LAN-redirect or
                                                // loopback). Un-rewrite src to the original
                                                // internet endpoint so the client's TCB matches;
                                                // without this the client RSTs the SYN-ACK
                                                // (SYN-ACK from an unexpected source) and the
                                                // handshake never completes.
                                                if src_port == tls_proxy_cfg.listen_port {
                                                    if let Some((orig_ip, orig_port, orig_src)) =
                                                        nat_table_w.get(dst_port)
                                                    {
                                                        let ok = match orig_ip {
                                                            IpAddr::V4(v4) => {
                                                                let ok_src = nat_rewrite_src_ipv4(
                                                                    &mut packet_data,
                                                                    v4,
                                                                    orig_port,
                                                                );
                                                                let ok_dst =
                                                                    if let IpAddr::V4(orig_client_ip) =
                                                                        orig_src
                                                                    {
                                                                        nat_rewrite_dst_ipv4(
                                                                            &mut packet_data,
                                                                            orig_client_ip,
                                                                            dst_port,
                                                                        )
                                                                    } else {
                                                                        false
                                                                    };
                                                                ok_src && ok_dst
                                                            }
                                                            IpAddr::V6(v6) => {
                                                                let ok_src = nat_rewrite_src_ipv6(
                                                                    &mut packet_data,
                                                                    v6,
                                                                    orig_port,
                                                                );
                                                                let ok_dst =
                                                                    if let IpAddr::V6(orig_client_ip) =
                                                                        orig_src
                                                                    {
                                                                        nat_rewrite_dst_ipv6(
                                                                            &mut packet_data,
                                                                            orig_client_ip,
                                                                            dst_port,
                                                                        )
                                                                    } else {
                                                                        false
                                                                    };
                                                                ok_src && ok_dst
                                                            }
                                                        };
                                                        if ok {
                                                            recalc_checksums = true;
                                                            loopback_flag = Some(false);
                                                            outbound_flag = Some(false);
                                                            if tcp_is_fin_or_rst(&packet_data) {
                                                                nat_table_w.remove(dst_port);
                                                            }
                                                        }
                                                    }
                                                } else if outbound
                                                    && dst_port == 443
                                                    && pid != 0
                                                    && pid != std::process::id()
                                                    && !http_mitm_proxy::is_registered_upstream_local_port(src_port)
                                                    // Own install binaries are never steered into
                                                    // the MITM proxy, even if DNS snooping missed
                                                    // their A/AAAA record and mitm_all_traffic is
                                                    // on: steering our own components breaks the
                                                    // telemetry/verdict channel (schannel
                                                    // 0x80090305) for zero gain.
                                                    && !crate::edr_feedback::is_own_install_image(
                                                        &am_w.info_cache.get_info(pid).path,
                                                    )
                                                    // Flow-sticky steering decision. The SYN has no
                                                    // payload, so hostname/SNI are absent there; two
                                                    // holes this closes:
                                                    // 1. On SYN, resolve the dst IP through the DNS
                                                    //    cache first - a bypassed host
                                                    //    (api.viruskov.com) must be recognized as
                                                    //    bypassed ALREADY at SYN time. Otherwise the
                                                    //    SYN is steered into the proxy and the
                                                    //    ClientHello (SNI now present -> bypass
                                                    //    matches) is released: a half-NATed flow whose
                                                    //    TLS is torn in two - schannel 0x80090305 on
                                                    //    the EDR's own telemetry stream.
                                                    // 2. Once a flow IS steered (nat entry exists),
                                                    //    it stays steered: the ClientHello must not
                                                    //    un-steer it mid-handshake.
                                                    && (nat_table_w.get(src_port).is_some() || {
                                                        let resolved_host: Option<String> = p_hostname
                                                            .map(str::to_string)
                                                            .or_else(|| {
                                                                dns_w.resolve_ip(
                                                                    &dst_ip
                                                                        .map(|i| i.to_string())
                                                                        .unwrap_or_default(),
                                                                )
                                                            })
                                                            .filter(|h| !h.is_empty());
                                                        Self::should_proxy_intercept(
                                                            &tls_proxy_cfg,
                                                            resolved_host.as_deref(),
                                                            p_full_url,
                                                            &sdk_w.read().unwrap(),
                                                        )
                                                    })
                                                {
                                                    // SYN-anchor: steer only a NEW SYN or an
                                                    // already-NATed flow. Hijacking mid-connection
                                                    // data the proxy never handshook draws an
                                                    // instant RST (this is also how the proxy's
                                                    // own upstream handshake with itself — the
                                                    // 502 "InvalidContentType" self-loop — is cut:
                                                    // a mid-stream packet is never steered).
                                                    let is_syn = pre_parsed.as_ref().map_or(false, |(p, _)| {
                                                        p.tcp_flags.is_some_and(|f| f & 0x02 != 0)
                                                    });
                                                    let already_routed =
                                                        nat_table_w.get(src_port).is_some();
                                                    // Direct-started flows stay direct.
                                                    if (is_syn || already_routed)
                                                        && let (Some(orig_dst), Some(orig_src)) =
                                                            (dst_ip, src_ip)
                                                    {
                                                        // Fresh owner check (new SYNs only): the cached
                                                        // port->pid map may still attribute the proxy's
                                                        // own brand-new upstream socket to a previous
                                                        // owner (stale entry) and loop the proxy into
                                                        // itself (502 "InvalidContentType" self-loop).
                                                        // A live table read returns 0 for not-yet-
                                                        // visible sockets (-> direct, safe) and the
                                                        // true owner otherwise. Already-NATed flows
                                                        // keep affinity without re-resolving.
                                                        let owner_ok = already_routed || {
                                                            let fresh_pid =
                                                                Self::resolve_pid_from_port(
                                                                    src_port, true,
                                                                );
                                                            fresh_pid != 0
                                                                && fresh_pid
                                                                    != std::process::id()
                                                        };
                                                        // LAN-redirect target: our own source IP.
                                                        // 127.0.0.1 delivery is broken both ways
                                                        // (SYN dies pre-TCP with LAN src; SYN-ACK
                                                        // strands with loopback src). LAN->LAN is
                                                        // ordinary local traffic; the proxy must
                                                        // bind 0.0.0.0:listen_port for this
                                                        // (tls_proxy.listen_host = "0.0.0.0").
                                                        let steer_dst = match orig_src {
                                                            IpAddr::V4(v4) => Some(v4),
                                                            _ => None,
                                                        };
                                                        if !Self::is_loopback(orig_dst)
                                                            && !orig_dst.is_unspecified()
                                                            && !orig_dst.is_multicast()
                                                            && orig_dst.is_ipv4()
                                                            && owner_ok
                                                            && steer_dst.is_some()
                                                        {
                                                            nat_table_w.insert(
                                                                src_port,
                                                                (orig_dst, 443, orig_src),
                                                            );
                                                            let ok = match steer_dst {
                                                                Some(ip) => nat_rewrite_dst_ipv4(
                                                                    &mut packet_data,
                                                                    ip,
                                                                    tls_proxy_cfg.listen_port,
                                                                ),
                                                                None => false,
                                                            };
                                                            if ok {
                                                                let steer_n = super::proxy::STEER_COUNT
                                                                    .fetch_add(1, Ordering::SeqCst)
                                                                    + 1;
                                                                if steer_n % 200 == 0 {
                                                                    let accept_n =
                                                                        super::proxy::ACCEPT_COUNT
                                                                            .load(Ordering::SeqCst);
                                                                    emit_log_event(LogEntry {
                                                                        id: format!(
                                                                            "{}-steer-stats",
                                                                            Self::now_ts()
                                                                        ),
                                                                        timestamp: Self::now_ts(),
                                                                        level: LogLevel::Warning,
                                                                        message: format!(
                                                                            "steer/accept stats: {} steers, {} parsed requests",
                                                                            steer_n, accept_n
                                                                        ),
                                                                    });
                                                                }
                                                                recalc_checksums = true;
                                                                // Leave loopback/outbound flags as captured:
                                                                // the driver ignores Loopback on reinject and
                                                                // outbound+local-dst delivers locally. Keep
                                                                // outbound=true (clearing it misroutes into
                                                                // the inbound path). IfIdx is ignored for
                                                                // outbound injection.
                                                                // Audit (SYN only => once per steered flow):
                                                                // name the exact cause so "false still
                                                                // touches traffic" cases are traceable
                                                                // to a rule instead of a mystery.
                                                                if is_syn {
                                                                    if let Some(why) =
                                                                        Self::intercept_reason(
                                                                            &tls_proxy_cfg,
                                                                            p_hostname,
                                                                            p_full_url,
                                                                            &sdk_w.read().unwrap(),
                                                                        )
                                                                    {
                                                                        let now = Self::now_ts();
                                                                        let target = p_hostname
                                                                            .unwrap_or("unknown");
                                                                        emit_log_event(LogEntry {
                                                                            id: format!(
                                                                                "{}-steer",
                                                                                now
                                                                            ),
                                                                            timestamp: now,
                                                                            level: LogLevel::Info,
                                                                            message: format!(
                                                                                "Proxy steer: {}:{} -> {}:{} ({}) [lan-redirect]",
                                                                                target,
                                                                                dst_port,
                                                                                steer_dst.unwrap_or(Ipv4Addr::new(0, 0, 0, 0)),
                                                                                tls_proxy_cfg
                                                                                    .listen_port,
                                                                                why
                                                                            ),
                                                                        });
                                                                    }
                                                                }
                                                                if tcp_is_fin_or_rst(&packet_data) {
                                                                    nat_table_w.remove(src_port);
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }

                                        // REINJECT IMMEDIATELY from the SAME thread
                                        // Legacy-proven packet reinjection: Always construct WinDivertPacket with cloned address
                                        let mut reinject_address = packet.address.clone();
                                        if let Some(val) = loopback_flag {
                                            reinject_address.as_mut().set_loopback(val);
                                        }
                                        if let Some(val) = outbound_flag {
                                            reinject_address.as_mut().set_outbound(val);
                                        }
                                        let mut reinject_packet = windivert::packet::WinDivertPacket {
                                            address: reinject_address,
                                            data: std::borrow::Cow::Owned(packet_data),
                                        };
                                        if recalc_checksums {
                                            let _ = reinject_packet
                                                .recalculate_checksums(Default::default());
                                        }
                                        if divert_w.send(&reinject_packet).is_err() {
                                            // CRITICAL FAIL-OPEN fallback
                                            if divert_w.send(&packet).is_err() {
                                                // Both sends failed: the packet is LOST
                                                // (queue overflow, handle teardown, driver
                                                // drop). Count it and alarm (5s budget) so
                                                // silent transport loss is visible instead
                                                // of a mystery timeout (e.g. dead DNS).
                                                let lost = stats_w
                                                    .reinject_failed
                                                    .fetch_add(1, Ordering::Relaxed)
                                                    + 1;
                                                let now = Self::now_ts();
                                                let last = stats_w
                                                    .last_reinject_fail_log
                                                    .load(Ordering::Relaxed);
                                                if now > last + 5000
                                                    && stats_w
                                                        .last_reinject_fail_log
                                                        .compare_exchange(
                                                            last,
                                                            now,
                                                            Ordering::Relaxed,
                                                            Ordering::Relaxed,
                                                        )
                                                        .is_ok()
                                                {
                                                    emit_log_event(LogEntry {
                                                        id: format!("{}-reinject-fail", now),
                                                        timestamp: now,
                                                        level: LogLevel::Error,
                                                        message: format!(
                                                            "Transport loss: WinDivert reinject failed (total lost: {})",
                                                            lost
                                                        ),
                                                    });
                                                }
                                            }
                                        }
                                    } else {
                                        // Packet is blocked - only if confirmed malicious
                                        if outbound && decision_info.as_ref().map(|p| matches!(p.protocol, super::engine::Protocol::TCP)).unwrap_or(false) {
                                            Self::try_send_tcp_rst(&divert_w, &packet.data, &packet.address);
                                        }
                                    }
                                }));

                                if worker_res.is_err() {
                                    // CRITICAL FAIL-OPEN GUARD: If any panic occurred in worker logic,
                                    // immediately reinject raw packet so internet connectivity NEVER drops!
                                    let _ = divert_w.send(&packet);
                                }
                            }
                            Err(_e) => {
                                let err_str = _e.to_string();
                                if err_str.contains("timeout") {
                                    // Ignore timeouts as they are expected
                                    std::thread::sleep(Duration::from_millis(1));
                                } else if stop_w.load(Ordering::Relaxed) {
                                    // shutdown() was called — exit the worker cleanly.
                                    break;
                                } else {
                                    let ts = Self::now_ts();
                                    emit_log_event(LogEntry {
                                        id: format!(
                                            "{}-worker-{}-err-{}",
                                            ts, worker_id, packet_count
                                        ),
                                        timestamp: ts,
                                        level: LogLevel::Error,
                                        message: format!(
                                            "Worker {} Recv Error: {} (count: {})",
                                            worker_id, err_str, packet_count
                                        ),
                                    });
                                    std::thread::sleep(Duration::from_millis(100));
                                }
                            }
                        }
                    }
                })
                .expect("failed to spawn packet worker");
        }

        // Mark started LAST: a registered-but-unstarted engine is a zombie
        // that blocks future Start calls, so this flag is the liveness proof.
        // (Proxy was already kicked above, before the workers.)
        self.started.store(true, Ordering::SeqCst);
    }

    fn try_send_tcp_rst(
        divert: &windivert::WinDivert<windivert::layer::NetworkLayer>,
        data: &[u8],
        addr: &windivert::address::WinDivertAddress<windivert::layer::NetworkLayer>,
    ) {
        if data.len() < 40 {
            return;
        }
        let version = data[0] >> 4;
        if version != 4 {
            return;
        }
        let ihl = ((data[0] & 0x0f) * 4) as usize;
        let protocol = data[9];
        if protocol != 6 || data.len() < ihl + 20 {
            return;
        }

        let tcp = &data[ihl..];
        let flags = tcp[13];
        // If it's already a RST, do not respond with RST to avoid loops
        if flags & 0x04 != 0 {
            return;
        }

        let src_ip = [data[12], data[13], data[14], data[15]];
        let dst_ip = [data[16], data[17], data[18], data[19]];
        let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
        let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
        let seq_num = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let ack_num = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);

        // Construct inbound TCP RST|ACK directed back to the local client
        let mut rst_pkt = vec![0u8; 40];
        rst_pkt[0] = 0x45; // IPv4, IHL 5 (20 bytes)
        rst_pkt[2..4].copy_from_slice(&40u16.to_be_bytes()); // Total length 40
        rst_pkt[8] = 64; // TTL
        rst_pkt[9] = 6; // Protocol TCP
        rst_pkt[12..16].copy_from_slice(&dst_ip); // Source = remote
        rst_pkt[16..20].copy_from_slice(&src_ip); // Dest = client

        let rst_tcp = &mut rst_pkt[20..40];
        rst_tcp[0..2].copy_from_slice(&dst_port.to_be_bytes()); // Source port = remote port
        rst_tcp[2..4].copy_from_slice(&src_port.to_be_bytes()); // Dest port = client port

        if flags & 0x01 != 0 || flags & 0x02 != 0 {
            // SYN or FIN: ACK = seq + 1
            rst_tcp[4..8].copy_from_slice(&0u32.to_be_bytes());
            rst_tcp[8..12].copy_from_slice(&(seq_num.wrapping_add(1)).to_be_bytes());
            rst_tcp[13] = 0x14; // RST | ACK
        } else {
            rst_tcp[4..8].copy_from_slice(&ack_num.to_be_bytes());
            rst_tcp[8..12].copy_from_slice(&0u32.to_be_bytes());
            rst_tcp[13] = 0x04; // RST
        }
        rst_tcp[12] = 0x50; // Data offset 5 (20 bytes)

        let mut rst_addr = addr.clone();
        rst_addr.set_outbound(false); // Inbound to client socket

        let _ = divert.send(&windivert::packet::WinDivertPacket {
            address: rst_addr,
            data: std::borrow::Cow::Borrowed(&rst_pkt),
        });
    }

    fn process_packet_decision(
        data: &[u8],
        address_data: &[u8],
        outbound: bool,
        stats: &Arc<Statistics>,
        am: &Arc<AppManager>,
        settings: &Arc<RwLock<FirewallSettings>>,
        dns_handler: &Arc<DnsHandler>,
        sdk: &Arc<RwLock<super::sdk::SdkRegistry>>,
        file_checker: &Arc<FileMagicChecker>,
        process_id: u32,
        pre_parsed: &Option<(PacketInfo, usize)>,
        browser_mitm_warning_cache: &Arc<Mutex<HashSet<String>>>,
        network_whitelist_index: &Arc<RwLock<CidrIndex>>,
        web_filter: &Arc<super::web_filter::WebFilter>,
    ) -> PacketDecision {
        let (mut info, mut payload_offset) = match pre_parsed {
            Some(p) => (p.0.clone(), p.1),
            None => {
                if let Some((p_info, offset)) =
                    Self::parse_packet(data, outbound, process_id, &am.info_cache)
                {
                    (p_info, offset)
                } else {
                    stats.packets_total.fetch_add(1, Ordering::Relaxed);
                    stats.packets_allowed.fetch_add(1, Ordering::Relaxed);
                    return PacketDecision {
                        packet_data: data.to_vec(),
                        address_data: address_data.to_vec(),
                        should_forward: true,
                        recalc_checksums: false,
                        outbound_override: None,
                        _reason: "Unparsed packet allowed (no default deny)".to_string(),
                    };
                }
            }
        };

        let mut data_vec = data.to_vec();
        let pid = info.process_id;

        // 1b. SELF-TRAFFIC EXCLUSION (must run before any interception logic,
        // SDK listeners, or event emission below).
        //
        // edrsvc.exe's own internal loopback IPC (e.g. control-channel
        // handshakes between its internal components) was previously falling
        // into the embedded-proxy fast path below, which:
        //   1. Logged a "Proxy Intercept" event for every such connection.
        //   2. Because each self-connection uses a fresh ephemeral port pair,
        //      the driver-side per-process de-dup filter (which hashes on
        //      connection.remote.id + protocol) never matched twice, so
        //      every single one became a *new* event.
        //   3. This flooded edrav2's Queue Manager "input" queue
        //      (maxSize: 20000 in edrsvc.cfg) faster than it could drain
        //      during service start, tripping CLSID_QueueManager's overflow
        //      protection (0xE0020006 "Limit is exceeded") and aborting the
        //      service start (SCM timeout).
        //
        // Fix: allow the firewall's own process traffic immediately, with no
        // further processing, so it never reaches the proxy-interception
        // path, SDK listeners, or the log/telemetry pipeline at all.
        if pid == std::process::id() {
            stats.packets_total.fetch_add(1, Ordering::Relaxed);
            stats.packets_allowed.fetch_add(1, Ordering::Relaxed);
            return PacketDecision {
                packet_data: data_vec,
                address_data: address_data.to_vec(),
                should_forward: true,
                recalc_checksums: false,
                outbound_override: None,
                _reason: "Self-traffic (edrsvc.exe) allowed, not intercepted".to_string(),
            };
        }

        // 1c. WPAD FAST-PATH INTERCEPTION & NEUTRALIZATION
        // When Windows boots/connects, WinHTTP and system services query "wpad" across DNS, LLMNR, and NetBIOS.
        // Intercept DNS (UDP 53) and craft an instant RFC 1035 NXDOMAIN in <0.1ms; drop LLMNR (5355) & NetBIOS (137).
        if outbound && matches!(info.protocol, Protocol::UDP) {
            if info.dst_port == 53 {
                let is_wpad = info.dns_query.as_deref().map_or(false, Self::is_wpad_query);
                if is_wpad {
                    if let Some(resp_packet) =
                        Self::craft_wpad_nxdomain_response(&data_vec, payload_offset)
                    {
                        stats.packets_total.fetch_add(1, Ordering::Relaxed);
                        stats.packets_allowed.fetch_add(1, Ordering::Relaxed);
                        return PacketDecision {
                            packet_data: resp_packet,
                            address_data: address_data.to_vec(),
                            should_forward: true,
                            recalc_checksums: true,
                            outbound_override: Some(false), // Reinject inbound to local stack in <0.1ms
                            _reason: "WPAD synthetic NXDOMAIN response injected (<0.1ms)"
                                .to_string(),
                        };
                    }
                }
            } else if info.dst_port == 5355 || info.dst_port == 137 {
                let is_wpad = info.dns_query.as_deref().map_or(false, Self::is_wpad_query)
                    || (payload_offset < data_vec.len() && {
                        let p = &data_vec[payload_offset..];
                        p.windows(4).any(|w| w.eq_ignore_ascii_case(b"wpad"))
                    });
                if is_wpad {
                    stats.packets_total.fetch_add(1, Ordering::Relaxed);
                    stats.packets_blocked.fetch_add(1, Ordering::Relaxed);
                    return PacketDecision {
                        packet_data: data_vec,
                        address_data: address_data.to_vec(),
                        should_forward: false,
                        recalc_checksums: false,
                        outbound_override: None,
                        _reason: "WPAD LLMNR/NetBIOS probe dropped".to_string(),
                    };
                }
            }
        }

        // 2. Resolve Process Metadata
        let app_info = am.info_cache.get_info(pid);
        let sdk_context = super::sdk::PacketContext {
            process_id: pid,
            process_name: app_info.name.clone(),
            process_path: app_info.path.clone(),
        };

        // Initialize decision state
        let mut should_forward = true;
        let mut reason: Option<String> = None;
        let (
            late_blocking_mode,
            tls_proxy_cfg,
            log_mode,
            show_blocked_only,
            cloud_wait_mode,
            _unknown_hold_timeout_ms,
        ) = {
            let s = settings.read().unwrap();
            (
                s.late_blocking_mode,
                s.tls_proxy.clone(),
                s.log_mode,
                s.show_blocked_logs_only && s.show_blocked_graphics_only,
                effective_cloud_wait(s.cloud_wait_mode),
                s.unknown_hold_timeout_ms,
            )
        };

        // --- NEW: Global Network Whitelist ---
        {
            let network_whitelist_index_guard = network_whitelist_index.read().unwrap();
            if network_whitelist_index_guard.contains(info.src_ip)
                || network_whitelist_index_guard.contains(info.dst_ip)
            {
                return PacketDecision {
                    packet_data: data.to_vec(),
                    address_data: address_data.to_vec(),
                    should_forward: true,
                    recalc_checksums: false,
                    outbound_override: None,
                    _reason: "Whitelisted network".to_string(),
                };
            }
        }

        // --- Cloud IP reputation (WebFilter; non-blocking, no local CIDR list) ---
        let remote_ip = if info.outbound {
            info.dst_ip
        } else {
            info.src_ip
        };
        let is_private_or_local = match remote_ip {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_broadcast()
                    || v4.is_unspecified()
            }
            IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
        };
        if !is_private_or_local {
            let flow_key = (info.src_ip, info.dst_ip, info.dst_port);
            if let Some(web_match) = web_filter.find_match_cached(flow_key, remote_ip) {
                stats.packets_total.fetch_add(1, Ordering::Relaxed);
                stats.packets_blocked.fetch_add(1, Ordering::Relaxed);

                let now = Self::now_ts();
                emit_log_event(LogEntry {
                    id: format!("{}-cidr-{}", now, pid),
                    timestamp: now,
                    level: LogLevel::Warning,
                    message: format!(
                        "Threat Intel Blocked: {} (pid={}) -> {}:{} ({})",
                        app_info.name, pid, remote_ip, info.dst_port, web_match.reason
                    ),
                });
                let threat_target = format!("{}:{}", remote_ip, info.dst_port);
                crate::edr_feedback::report_url_or_network_threat(
                    pid,
                    &app_info.name,
                    &app_info.path,
                    &threat_target,
                    "Firewall.ThreatIntelBlocked",
                    "firewall_threat_intel",
                    "block",
                    serde_json::json!({
                        "remote_ip": remote_ip.to_string(),
                        "remote_port": info.dst_port,
                        "reason": &web_match.reason,
                        "hostname": &info.hostname,
                    }),
                );

                return PacketDecision {
                    packet_data: data.to_vec(),
                    address_data: address_data.to_vec(),
                    should_forward: false,
                    recalc_checksums: false,
                    outbound_override: None,
                    _reason: web_match.reason,
                };
            }
        }

        // --- TLS Server Certificate Blacklist Scan (Abuse.ch SSLBL) ---
        // `data_vec` is the whole IP packet; the TLS record starts at the
        // transport payload, not at byte 0 (which is the IP header).
        let tls_payload: &[u8] = if !outbound
            && matches!(info.protocol, Protocol::TCP)
            && payload_offset < data_vec.len()
        {
            &data_vec[payload_offset..]
        } else {
            &[]
        };
        if super::tls_parser::is_tls_handshake(tls_payload) {
            if let Some(cert_sha1) = super::tls_parser::extract_server_certificate_sha1(tls_payload)
            {
                if web_filter.is_ssl_blacklisted(&cert_sha1) {
                    stats.packets_total.fetch_add(1, Ordering::Relaxed);
                    stats.packets_blocked.fetch_add(1, Ordering::Relaxed);
                    let now = Self::now_ts();
                    emit_log_event(LogEntry {
                        id: format!("{}-sslbl-{}", now, pid),
                        timestamp: now,
                        level: LogLevel::Warning,
                        message: format!(
                            "SSLBL Block: Certificate SHA-1 [{}] matched Abuse.ch Blacklist for {} (pid={}) -> Dropped",
                            cert_sha1, app_info.name, pid
                        ),
                    });
                    return PacketDecision {
                        packet_data: data.to_vec(),
                        address_data: address_data.to_vec(),
                        should_forward: false,
                        recalc_checksums: false,
                        outbound_override: None,
                        _reason: format!("Abuse.ch SSLBL Blacklisted Certificate: {}", cert_sha1),
                    };
                }
            }
        }

        // 3. DNS Snooping Enrichment (CRITICAL: Do this before rules!)
        if info.hostname.is_none() {
            if outbound {
                info.hostname = dns_handler.resolve_ip(&info.dst_ip.to_string());
            } else {
                info.hostname = dns_handler.resolve_ip(&info.src_ip.to_string());
            }
        }

        // 4. SDK PACKET CHANGERS & LISTENERS
        {
            let sdk_read = sdk.read().unwrap();
            for changer in &sdk_read.changers {
                if changer.modify(&mut data_vec, &info, &sdk_context) {
                    if let Some((new_info, new_offset)) =
                        Self::parse_packet(&data_vec, outbound, pid, &am.info_cache)
                    {
                        info = new_info;
                        payload_offset = new_offset;
                        // RE-ENRICH after change (Feature 12/Context)
                        if info.hostname.is_none() {
                            if outbound {
                                info.hostname = dns_handler.resolve_ip(&info.dst_ip.to_string());
                            } else {
                                info.hostname = dns_handler.resolve_ip(&info.src_ip.to_string());
                            }
                        }
                    }
                }
            }
            if !show_blocked_only {
                for listener in &sdk_read.listeners {
                    listener.on_packet(&data_vec, &info, &sdk_context);
                }
            }
        }

        // 5. Core Firewall Logic
        // Only the firewall's own embedded proxy listener is fast-allowed on
        // loopback so we do not interfere with the interception path itself.
        // All other localhost traffic must continue through normal rule and
        // app-decision evaluation. (edrsvc.exe's own traffic never reaches
        // this point at all — it's excluded above in step 1b.)
        if tls_proxy_cfg.mode == TlsInspectionMode::TlsProxy
            && Self::is_proxy_listener_flow(&info, &tls_proxy_cfg)
        {
            stats.packets_total.fetch_add(1, Ordering::Relaxed);
            stats.packets_allowed.fetch_add(1, Ordering::Relaxed);

            // Emit a dedicated event when an app connects to the proxy listener so
            // the user can see which apps are being intercepted by the embedded proxy.
            if outbound && Self::is_proxy_destination(&info, &tls_proxy_cfg) {
                let app_info_loopback = am.info_cache.get_info(pid);
                let host_label = info
                    .hostname
                    .clone()
                    .or_else(|| dns_handler.resolve_ip(&info.dst_ip.to_string()))
                    .unwrap_or_else(|| info.dst_ip.to_string());
                let now = Self::now_ts();
                if !show_blocked_only {
                    emit_log_event(LogEntry {
                        id: format!("{}-proxy-intercept-{}", now, pid),
                        timestamp: now,
                        level: LogLevel::Info,
                        message: format!(
                            "Proxy Intercept: {} (pid={}) → {} via embedded proxy",
                            app_info_loopback.name, pid, host_label
                        ),
                    });
                }
            }

            return PacketDecision {
                packet_data: data_vec,
                address_data: address_data.to_vec(),
                should_forward: true,
                recalc_checksums: false,
                outbound_override: None,
                _reason: "Embedded proxy listener".to_string(),
            };
        }

        // Cache URLs by PID for subsequent packets in the same flow.
        if let Some(ref url) = info.full_url {
            let mut urls = am.url_cache.write().unwrap();
            cap_hashmap(&mut urls, 2048);
            urls.insert(pid, url.clone());
        } else {
            if let Some(url) = am.url_cache.read().unwrap().get(&pid) {
                info.full_url = Some(url.clone());
            } else if let Some(url) = am.ghost_urls.read().unwrap().get(&pid) {
                info.full_url = Some(url.clone());
                let mut urls = am.url_cache.write().unwrap();
                cap_hashmap(&mut urls, 2048);
                urls.insert(pid, url.clone());
                if info.hostname.is_none()
                    && let Ok(parsed_url) = url::Url::parse(url)
                    && let Some(host) = parsed_url.host_str()
                {
                    info.hostname = Some(host.to_string());
                }
            }
        }

        // URL ML is handled in the cloud; telemetry streaming provides feed for cloud model.

        let payload = if payload_offset < data_vec.len() {
            &data_vec[payload_offset..]
        } else {
            &[][..]
        };
        let (sdk_needs_entropy, sdk_needs_file_type) = {
            let sdk_lock = sdk.read().unwrap();
            (sdk_lock.needs_entropy(), sdk_lock.needs_file_type())
        };

        // URL telemetry is derived from packet parsing and in-engine caching only.

        let is_dns_query =
            matches!(info.protocol, Protocol::UDP) && (info.src_port == 53 || info.dst_port == 53);
        let dns_domain = info.dns_query.clone();

        // SDK packet changers may require file type / entropy for their matching.
        let should_detect_file_type = !late_blocking_mode && sdk_needs_file_type;
        if should_detect_file_type && !payload.is_empty() {
            if let Some(dtype) = file_checker.check(payload) {
                {
                    let mut urls = am.url_cache.write().unwrap();
                    cap_hashmap(&mut urls, 2048);
                    urls.insert(pid, format!("FILESIG:{}", dtype));
                }
                info.detected_file_type = Some(dtype);
            }
        }

        if !late_blocking_mode
            && sdk_needs_entropy
            && info.payload_entropy.is_none()
            && !payload.is_empty()
        {
            info.payload_entropy = Some(Self::shannon_entropy(payload));
        }

        // 9. Cloud Firewall Rule Evaluation (non-blocking; rules live in the cloud)
        if !is_private_or_local
            && (!payload.is_empty()
                || info.hostname.is_some()
                || info.dns_query.is_some()
                || info.ja3.is_some()
                || info.ja3s.is_some())
        {
            let proto_str = match info.protocol {
                Protocol::TCP => "tcp",
                Protocol::UDP => "udp",
                Protocol::ICMP => "icmp",
                _ => "any",
            };
            let dom_or_dns = info.hostname.as_deref().or(info.dns_query.as_deref());
            let remote_port = if info.outbound {
                info.dst_port
            } else {
                info.src_port
            };
            let base_fw_key = format!(
                "{}:{}:{}:{}",
                proto_str,
                remote_ip,
                remote_port,
                dom_or_dns.unwrap_or("")
            );
            let (lookup_key, promote_key) = if let Some(ref j) = info.ja3 {
                (format!("{base_fw_key}:ja3:{j}"), Some(base_fw_key.as_str()))
            } else if let Some(ref js) = info.ja3s {
                (
                    format!("{base_fw_key}:ja3s:{js}"),
                    Some(base_fw_key.as_str()),
                )
            } else {
                (base_fw_key.clone(), None)
            };
            if let Some(finding) =
                web_filter.check_cloud_firewall_nonblocking(&lookup_key, promote_key, || {
                    use base64::Engine as _;
                    let sample = &payload[..payload.len().min(4096)];
                    let payload_b64 = (!sample.is_empty())
                        .then(|| base64::engine::general_purpose::STANDARD.encode(sample));
                    serde_json::json!({
                        "protocol": proto_str,
                        "ip_proto": info.ip_proto,
                        "src_ip": info.src_ip.to_string(),
                        "dst_ip": info.dst_ip.to_string(),
                        "src_port": info.src_port,
                        "dst_port": info.dst_port,
                        "domain": dom_or_dns,
                        "url": info.full_url.as_deref(),
                        "payload_b64": payload_b64,
                        "payload_len": info.size,
                        "tcp_flags": info.tcp_flags,
                        "ja3": info.ja3.as_deref(),
                        "ja3s": info.ja3s.as_deref(),
                    })
                })
            {
                match finding.action.as_str() {
                    "block" => {
                        should_forward = false;
                        reason = Some(format!(
                            "Cloud Firewall Rule [{}]: {}",
                            finding.rule_name, finding.description
                        ));
                    }
                    "allow" => {
                        should_forward = true;
                        reason = Some(format!(
                            "Cloud Firewall Rule [{}]: Allowed",
                            finding.rule_name
                        ));
                    }
                    "traffic_attack" => {
                        // Logged once by background worker when verdict resolves.
                    }
                    "terminate" => {
                        should_forward = false;
                        Self::terminate_process(pid);
                        reason = Some(format!(
                            "Cloud Firewall Rule [{}]: Terminated",
                            finding.rule_name
                        ));
                    }
                    "quarantine" => {
                        should_forward = false;
                        let quarantine_reason = format!(
                            "Cloud Firewall Rule [{}]: {}",
                            finding.rule_name, finding.description
                        );
                        Self::quarantine_file(&app_info.path, &quarantine_reason);
                        reason = Some(format!(
                            "Cloud Firewall Rule [{}]: Quarantined",
                            finding.rule_name
                        ));
                    }
                    "kill_and_remove" => {
                        should_forward = false;
                        Self::terminate_process(pid);
                        let quarantine_reason = format!(
                            "Cloud Firewall Rule [{}]: {}",
                            finding.rule_name, finding.description
                        );
                        Self::quarantine_file(&app_info.path, &quarantine_reason);
                        reason = Some(format!(
                            "Cloud Firewall Rule [{}]: Killed and Removed",
                            finding.rule_name
                        ));
                    }
                    _ => {}
                }
                if matches!(
                    finding.action.as_str(),
                    "block" | "terminate" | "quarantine" | "kill_and_remove"
                ) {
                    let target = info
                        .full_url
                        .clone()
                        .or_else(|| dom_or_dns.map(str::to_string))
                        .unwrap_or_else(|| format!("{remote_ip}:{remote_port}"));
                    crate::edr_feedback::report_url_or_network_threat(
                        pid,
                        &app_info.name,
                        &app_info.path,
                        &target,
                        &finding.rule_name,
                        "firewall_cloud_rule",
                        finding.action.as_str(),
                        serde_json::json!({
                            "remote_ip": remote_ip.to_string(),
                            "remote_port": remote_port,
                            "domain": dom_or_dns,
                            "url": info.full_url.as_deref(),
                            "rule": &finding.rule_name,
                            "description": &finding.description,
                            "action": &finding.action,
                        }),
                    );
                }
            }
        }

        // 10c. TLS PROXY ENFORCEMENT (QUIC blocking)
        // The embedded proxy handles its own packet capture — no redirection needed here.
        Self::enforce_tls_proxy_mode(
            &info,
            outbound,
            &tls_proxy_cfg,
            &mut should_forward,
            &mut reason,
        );

        stats.packets_total.fetch_add(1, Ordering::Relaxed);
        if is_dns_query {
            if let Some(domain) = dns_domain.clone().or_else(|| info.hostname.clone()) {
                dns_handler.log_query(domain.clone(), !should_forward);

                // Record which app queried this domain — skip proxy-originated DNS
                // (src_port == listen_port) so we preserve the original requester.
                if outbound && pid != 0 {
                    let is_proxy_dns = tls_proxy_cfg.mode == TlsInspectionMode::TlsProxy
                        && info.src_port == tls_proxy_cfg.listen_port;
                    if !is_proxy_dns {
                        dns_handler.record_domain_pid(domain.clone(), pid, app_info.name.clone());
                    }
                }

                // DNS Snooping: extract IP addresses from the answer if this is a response
                if info.src_port == 53 && payload_offset < data_vec.len() {
                    let dns_payload = &data_vec[payload_offset..];
                    let ips = Self::parse_dns_answers(dns_payload);
                    for (ip, _) in ips {
                        dns_handler.update_ip_map(ip, domain.clone());
                    }
                }
            }
        }

        // --- 11. DEFAULT DENY & INTERACTIVE USER PROMPTING ---
        // 1. Guard critical system processes & essential network protocols (DNS, DHCP, NTP, NCSI)
        let is_dns_query = info.dst_port == 53 || info.src_port == 53;
        let is_dhcp = info.dst_port == 67
            || info.src_port == 67
            || info.dst_port == 68
            || info.src_port == 68;
        let is_ntp = info.dst_port == 123 || info.src_port == 123;
        let is_ncsi = info.hostname.as_deref().map_or(false, |h| {
            h.contains("msftconnecttest") || h.contains("msftncsi")
        }) || info.full_url.as_deref().map_or(false, |u| {
            u.contains("msftconnecttest") || u.contains("msftncsi")
        });
        let is_essential_net = is_dns_query || is_dhcp || is_ntp || is_ncsi;

        let default_deny = settings.read().map(|s| s.default_deny).unwrap_or(true);
        if default_deny
            && should_forward
            && outbound
            && pid != 0
            && pid != std::process::id()
            && !is_essential_net
        {
            let app_path = app_info.path.clone();
            let app_name = app_info.name.clone();
            let app_name_lower = app_name.to_lowercase();
            let app_path_lower = app_path.to_lowercase();

            let is_system_essential_proc = pid == 4
                || app_name_lower == "system"
                || app_name_lower == "idle"
                || app_name_lower == "registry"
                || ((app_name_lower == "svchost.exe"
                    || app_name_lower == "services.exe"
                    || app_name_lower == "lsass.exe"
                    || app_name_lower == "smss.exe"
                    || app_name_lower == "csrss.exe")
                    && (app_path_lower.starts_with(r"c:\windows\system32")
                        || app_path_lower.starts_with(r"c:\windows\syswow64")));

            if is_system_essential_proc {
                // Inherent OS kernel/pseudo-processes and core Windows network services, allowed
            } else if crate::edr_feedback::is_own_install_image(&app_path) {
                // The product's own binaries (edrsvc.exe, edrgui.exe, anything
                // under the install directory) are part of the firewall. They
                // are unsigned by build and unknown to the cloud, so on any
                // deployment where the decision map starts without settings
                // (fresh machine, restored VM snapshot, late settings file)
                // each of them fires a HIPS prompt - including for their own
                // loopback RPC - and the process that would answer the prompt
                // is the one being asked about. This arm takes the product
                // out of its own threat model; it widens nothing against
                // malware: a sample dropped into the install dir still gets
                // its cloud verdict and behavior judged, only the redundant
                // "is this our own component?" question is skipped.
            } else if !is_unresolved_identity(&app_path_lower)
                && !is_unresolved_identity(&app_name_lower)
            {
                let existing_decision = {
                    let decisions = am.decisions.read().unwrap();
                    decisions
                        .get(&app_path_lower)
                        .cloned()
                        .filter(|_| am.hash_binding_ok(&app_path_lower))
                };

                match existing_decision {
                    Some(AppDecision::Allow) | Some(AppDecision::AllowOnce) => {
                        // Allowed by user decision
                    }
                    Some(AppDecision::Block) => {
                        should_forward = false;
                        reason = Some(format!("Blocked by user decision for {}", app_name));
                    }
                    Some(AppDecision::Pending) => {
                        if cloud_wait_mode {
                            // Cloud Wait Mode: Kesmeden bekletme/izleme modu - don't sever connection while pending
                            should_forward = true;
                            reason = Some(format!(
                                "Cloud Wait Mode: awaiting authorization for {} | traffic kept alive",
                                app_name
                            ));
                        } else {
                            // Strict Default Deny: block network traffic while prompt is evaluated
                            should_forward = false;
                            reason = Some(format!(
                                "Default Deny: awaiting authorization for {}",
                                app_name
                            ));
                        }
                    }
                    None if am.try_get_sig(&app_path).is_none() => {
                        // Signature / cloud file verdict is still being
                        // computed on a background thread. Never wait for it
                        // here: it is a file hash + cloud round-trip, and a
                        // blocked packet worker starves the WinDivert queue
                        // (including the cloud query's own packets).
                        if !cloud_wait_mode {
                            should_forward = false;
                            reason = Some(format!("Default Deny: verifying {}", app_name));
                        }
                    }
                    None => {
                        // Evaluate criteria for interactive HIPS prompting:
                        // (cached by try_get_sig above, so this does not block)
                        let sig_info = am.get_or_verify_sig(&app_path);
                        let mut is_sig_untrusted = !sig_info.is_trusted;
                        if let Some(ref signer) = sig_info.signer_name {
                            if crate::ffi::static_is_malicious_signer(signer)
                                || crate::ffi::static_is_pua_signer(signer)
                            {
                                is_sig_untrusted = true;
                            } else if crate::ffi::static_is_trusted_signer(signer) {
                                is_sig_untrusted = false;
                            }
                        }

                        // OpenEDR cloud verdict (edrsvc's FLS-then-VirusKov scan and cache).
                        // It used to come from an openedr_cloud scan whose "Clean" /
                        // "Malicious" never matched the "safe" / "malicious" compared here.
                        let is_viruskov_safe = sig_info.cloud_verdict.as_deref() == Some("safe");
                        let is_viruskov_malicious =
                            sig_info.cloud_verdict.as_deref() == Some("malicious");

                        // Non-blocking verdict check: NEVER sleep inside the WinDivert packet worker loop!
                        // Sleeping in worker threads starves the shared WinDivert handle (max 16384 pkts) and causes dropped packets / internet cuts.
                        let verdict_raw = am.openedr_verdicts.read().unwrap().get(&pid).cloned();

                        let is_comodo_safe = match verdict_raw.as_deref() {
                            Some("1") | Some("0x1") | Some("safe") => true,
                            _ => false,
                        };
                        let is_comodo_malicious = match verdict_raw.as_deref() {
                            Some("2") | Some("0x2") | Some("malicious") => true,
                            _ => false,
                        };

                        let is_confirmed_malicious = is_comodo_malicious || is_viruskov_malicious;
                        let is_verified_safe =
                            !is_sig_untrusted || is_comodo_safe || is_viruskov_safe;

                        if is_confirmed_malicious {
                            should_forward = false;
                            reason =
                                Some(format!("Blocked: Malicious cloud verdict for {}", app_name));
                            am.resolve_decision(&app_path_lower, AppDecision::Block);
                        } else if is_verified_safe {
                            // Verified/signed application: auto-cache as Allow
                            am.resolve_decision(&app_path_lower, AppDecision::Allow);
                            should_forward = true;
                        } else {
                            // Both Viruskov and Comodo are UNKNOWN:
                            let raw_verdict = verdict_raw.unwrap_or_else(|| "unknown".to_string());
                            let target_str = if let Some(ref url) = info.full_url {
                                url.clone()
                            } else if let Some(ref host) = info.hostname {
                                format!("{}:{} ({})", host, info.dst_port, info.dst_ip)
                            } else if let Some(host) =
                                dns_handler.resolve_ip(&info.dst_ip.to_string())
                            {
                                format!("{}:{} ({})", host, info.dst_port, info.dst_ip)
                            } else {
                                format!("{}:{}", info.dst_ip, info.dst_port)
                            };
                            let signer_desc = match &sig_info.signer_name {
                                Some(s) if !s.is_empty() => format!(" (Signer: {})", s),
                                _ => String::new(),
                            };
                            let sig_label = format!("{}{}", sig_info.status.as_str(), signer_desc);
                            let ask_reason = "Unsigned/unknown binary under evaluation".to_string();

                            // Cache as Pending so we only send one prompt for this executable
                            am.resolve_decision(&app_path_lower, AppDecision::Pending);

                            let req_id = format!("ask_{}_{}", pid, Self::now_ts());
                            // Diagnostic: exactly why this prompt fired. One line
                            // in firewall_activity (or the console log) that names
                            // every input of the decision, so a recurring prompt
                            // is explainable from evidence instead of guessing:
                            // did the decision map miss the path (settings
                            // problem), or was the trust data unknown (cloud/
                            // signature problem)?
                            let had_decision = am.get_decision(&app_path_lower).is_some();
                            emit_log_event(LogEntry {
                                id: format!("{}-hips-ask-diag-{}", Self::now_ts(), pid),
                                timestamp: Self::now_ts(),
                                level: LogLevel::Info,
                                message: format!(
                                    "HIPS ASK DIAG: {} | pid={} | path={:?} | decisions_hit={} | sig={} | cloud_verdict={:?} | openedr_verdict={} | cloud_wait={} | offline={}",
                                    app_name,
                                    pid,
                                    app_path,
                                    had_decision,
                                    sig_info.status.as_str(),
                                    sig_info.cloud_verdict,
                                    raw_verdict,
                                    cloud_wait_mode,
                                    crate::killchain_upload::cloud_seems_offline(),
                                ),
                            });
                            Self::send_hips_ask_prompt(
                                req_id,
                                pid,
                                app_name.clone(),
                                app_path.clone(),
                                target_str,
                                raw_verdict,
                                sig_label,
                                ask_reason,
                                Arc::clone(am),
                            );

                            if cloud_wait_mode {
                                // Cloud Wait Mode (Kesmeden Bekletme):
                                // Cloud verdict unknown (not malicious). Allow traffic without cutting connection.
                                should_forward = true;
                                reason = Some(format!(
                                    "Cloud Wait Mode: Cloud verdict unknown (Cloud: {}, Viruskov: {}, Comodo: {}) for {} | Monitored, connection kept alive",
                                    sig_info.cloud_verdict.as_deref().unwrap_or("pending"),
                                    if sig_info.viruskov.is_empty() {
                                        "-"
                                    } else {
                                        sig_info.viruskov.as_str()
                                    },
                                    am.openedr_verdicts
                                        .read()
                                        .unwrap()
                                        .get(&pid)
                                        .cloned()
                                        .unwrap_or_else(|| "unknown".to_string()),
                                    app_name
                                ));
                                emit_log_event(LogEntry {
                                    id: format!("{}-cloud-wait-allow-{}", Self::now_ts(), pid),
                                    timestamp: Self::now_ts(),
                                    level: LogLevel::Info,
                                    message: format!(
                                        "Firewall activity: Cloud Wait Mode allow | Cloud verdict unknown for {} (pid={}) | Connection held & kept alive without cutting",
                                        app_name, pid
                                    ),
                                });
                            } else {
                                // Strict Default Deny: block network traffic while prompt is evaluated
                                should_forward = false;
                                reason = Some(format!(
                                    "Default Deny: awaiting authorization for {}",
                                    app_name
                                ));
                            }
                        }
                    }
                }
            }
        }

        if should_forward {
            stats.packets_allowed.fetch_add(1, Ordering::Relaxed);

            if Self::is_tls_proxy_intercept_candidate(&info, outbound, &tls_proxy_cfg) {
                Self::emit_tls_proxy_intercept_probe(
                    am,
                    dns_handler,
                    &info,
                    &tls_proxy_cfg,
                    browser_mitm_warning_cache,
                    &sdk.read().unwrap(),
                );
            }

            // The embedded proxy makes upstream connections from registered
            // ephemeral source ports.
            let is_proxy_traffic = outbound
                && tls_proxy_cfg.mode == TlsInspectionMode::TlsProxy
                && http_mitm_proxy::is_registered_upstream_local_port(info.src_port);

            // Proxy-originated upstream connections bypass the rate limiter so every
            // intercepted flow is visible. All other traffic stays rate-limited to 500ms.
            let now = Self::now_ts();
            let last = stats.last_allowed_log_time.load(Ordering::Relaxed);

            let should_log = is_proxy_traffic || {
                now > last + 500
                    && stats
                        .last_allowed_log_time
                        .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                        .is_ok()
            };

            if should_log && !show_blocked_only {
                let mut context = Self::format_packet_context(&info);

                // DNS Snooping context enrichment
                if let Some(domain) = dns_handler.resolve_ip(&info.dst_ip.to_string()) {
                    if !context.contains(&domain) {
                        context = format!("host={} | {}", domain, context);
                    }
                } else if let Some(domain) = dns_handler.resolve_ip(&info.src_ip.to_string()) {
                    if !context.contains(&domain) {
                        context = format!("host={} | {}", domain, context);
                    }
                }

                // For proxy-originated traffic, look up which app originally queried
                // this hostname so the log shows the real requester, not the engine PID.
                let allow_reason = if is_proxy_traffic {
                    let attributed = info
                        .hostname
                        .as_deref()
                        .and_then(|h| dns_handler.resolve_domain_pid(h))
                        .or_else(|| {
                            dns_handler
                                .resolve_ip(&info.dst_ip.to_string())
                                .and_then(|h| dns_handler.resolve_domain_pid(&h))
                        });
                    match attributed {
                        Some((orig_pid, orig_name)) => format!(
                            "App Allowed: {} (pid={}, via embedded proxy)",
                            orig_name, orig_pid
                        ),
                        None => "App Allowed: (via embedded proxy)".to_string(),
                    }
                } else {
                    reason
                        .clone()
                        .unwrap_or_else(|| "Allowed (no matching rule)".to_string())
                };

                emit_log_event(LogEntry {
                    id: format!("{}-allow", now),
                    timestamp: now,
                    level: LogLevel::Success,
                    message: format!("{} | {}", allow_reason, context),
                });
            }
        } else {
            stats.packets_blocked.fetch_add(1, Ordering::Relaxed);

            let now = Self::now_ts();
            let last = stats.last_log_time.load(Ordering::Relaxed);

            if now > last + 50 {
                if stats
                    .last_log_time
                    .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
                {
                    let mut context = Self::format_packet_context(&info);

                    if let Some(domain) = dns_handler.resolve_ip(&info.dst_ip.to_string()) {
                        if !context.contains(&domain) {
                            context = format!("host={} | {}", domain, context);
                        }
                    } else if let Some(domain) = dns_handler.resolve_ip(&info.src_ip.to_string()) {
                        if !context.contains(&domain) {
                            context = format!("host={} | {}", domain, context);
                        }
                    }

                    let log_reason = reason
                        .clone()
                        .map(|r| {
                            if r.starts_with("App Allowed") {
                                r.replacen("App Allowed", "App Blocked", 1)
                            } else {
                                r
                            }
                        })
                        .unwrap_or_else(|| "Blocked".to_string());
                    emit_log_event(LogEntry {
                        id: format!("{}-blocked", now),
                        timestamp: now,
                        level: LogLevel::Warning,
                        message: format!(
                            "Firewall activity: blocked network | {} | {}",
                            log_reason, context
                        ),
                    });
                }
            }
        }

        let mut final_forward = should_forward;
        let mut final_reason = reason.unwrap_or_else(|| "Allowed (no matching rule)".to_string());

        if log_mode && !final_forward {
            final_forward = true;
            final_reason = format!("[LOG-ONLY] {}", final_reason);
            // Make the mode's effect directly visible: without this line the
            // flip is silent (only the reason string changes) and the flag
            // looks dead. Shares the 50ms blocked-log budget so a scan
            // cannot flood the log.
            let now = Self::now_ts();
            let last = stats.last_log_time.load(Ordering::Relaxed);
            if now > last + 50
                && stats
                    .last_log_time
                    .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                emit_log_event(LogEntry {
                    id: format!("{}-logonly", now),
                    timestamp: now,
                    level: LogLevel::Warning,
                    message: format!(
                        "Firewall log-only mode: allowed (not blocked) | {}",
                        final_reason
                    ),
                });
            }
        }

        PacketDecision {
            packet_data: data_vec,
            address_data: address_data.to_vec(),
            should_forward: final_forward,
            recalc_checksums: false,
            outbound_override: None,
            _reason: final_reason,
        }
    }

    pub fn get_sdk_rules(&self) -> Vec<super::sdk::SdkRule> {
        let sdk = self.sdk.read().unwrap();
        sdk.rules.clone()
    }

    pub fn get_rules_raw(&self) -> String {
        String::new()
    }

    pub fn save_rules_raw(&self, _content: String) -> Result<(), String> {
        Err("Firewall rules are managed in the cloud.".to_string())
    }

    pub fn validate_rules_raw(&self, content: String) -> Result<String, String> {
        match serde_yaml::from_str::<super::sdk::SdkRuleFile>(&content) {
            Ok(_) => Ok("YAML Syntax is Valid.".to_string()),
            Err(e) => Err(format!("Syntax Error: {}", e)),
        }
    }

    fn now_ts() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }

    fn terminate_process(pid: u32) {
        if pid == 0 || pid == 4 || pid == std::process::id() {
            return;
        }

        // PURE RING-0 KERNEL DRIVER KILL ONLY (Bans usermode TerminateProcess/OpenProcess)
        // Dispatches MESSAGE_KILL_ONLY_GID directly via edrdrv.sys IOCTL device.
        if let Ok(driver) = crate::windows::edrsvc_client::Driver::open_kernel_driver_com() {
            let gid_with_mask = (pid as u64) | 0x8000_0000_0000_0000;
            let _ = driver.try_kill(gid_with_mask);
        }
    }

    fn build_quarantine_destination(src: &Path, qdir: &Path) -> PathBuf {
        let filename = src
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|name| !name.is_empty())
            .unwrap_or("quarantined_file");
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let prefix = format!("{}_{}", ts.as_secs(), ts.subsec_nanos());

        let mut counter = 0_u32;
        loop {
            let suffix = if counter == 0 {
                String::new()
            } else {
                format!("_{counter}")
            };
            let dst = qdir.join(format!("{prefix}_{filename}{suffix}.hqf"));
            if !dst.exists() {
                return dst;
            }
            counter = counter.saturating_add(1);
        }
    }

    fn quarantine_file(path: &str, detection: &str) {
        if path.is_empty() || path.to_lowercase() == "unknown" || path.to_lowercase() == "system" {
            return;
        }
        let src = Path::new(path);
        if !src.exists() {
            return;
        }

        let qdir = PathBuf::from(QUARANTINE_PATH);
        let _ = fs::create_dir_all(&qdir);
        let dst = Self::build_quarantine_destination(src, &qdir);
        let sha256 = compute_sha256(src).unwrap_or_else(|_| "unknown".to_string());

        // Keep a copy for the cloud report: the source file is deleted below,
        // and the firewall's quarantine writer (unlike windows::quarantine)
        // does not report on its own — so a file quarantined from a HIPS
        // prompt or an SDK rule never showed up on the server.
        let sample = fs::read(src)
            .ok()
            .filter(|b| b.len() <= crate::edr_feedback::MAX_SAMPLE_BYTES);

        if write_quarantine_file(src, &dst, detection, &sha256).is_ok() {
            if sha256 != "unknown" {
                let report = crate::edr_feedback::ThreatReport {
                    sha256: sha256.clone(),
                    file_name: src
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| "sample.bin".to_string()),
                    original_path: src.to_string_lossy().to_string(),
                    detection: detection.to_string(),
                    source: "firewall_quarantine".to_string(),
                    pid: None,
                    details: serde_json::json!({
                        "original_size": sample.as_ref().map(|b| b.len()),
                        "timestamp": Self::now_ts(),
                    }),
                };
                crate::edr_feedback::report_threat_async(report, sample);
            }
            if let Ok(metadata) = fs::metadata(src) {
                let mut permissions = metadata.permissions();
                if permissions.readonly() {
                    permissions.set_readonly(false);
                    let _ = fs::set_permissions(src, permissions);
                }
            }
            let _ = fs::remove_file(src);
        }
    }

    pub fn send_hips_ask_prompt(
        request_id: String,
        pid: u32,
        app_name: String,
        exe_path: String,
        target: String,
        raw_verdict: String,
        sig_status: String,
        reason: String,
        am: Arc<AppManager>,
    ) {
        std::thread::Builder::new()
            .name(format!("hips_ask_{}", pid))
            .spawn(move || {
                use windows::Win32::Foundation::{CloseHandle, HANDLE};
                use windows::Win32::Storage::FileSystem::{
                    CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL,
                    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_NONE, OPEN_EXISTING,
                };
                use windows::Win32::System::Pipes::WaitNamedPipeW;
                use windows::core::PCWSTR;

                // Static file verdicts live in openedr_static.dll now; the
                // firewall keeps the cloud verdict for the HIPS prompt.
                let ml_desc = "ML: via openedr_static.dll".to_string();
                let verdict = format!("{} - {}", raw_verdict, ml_desc);

                const PIPE: &str = r"\\.\pipe\HydraHipEvent";
                let mut pipe_wide: Vec<u16> = PIPE.encode_utf16().collect();
                pipe_wide.push(0);

                let message = format!(
                    "HIPS_ASK:{}|{}|{}|{}|{}|{}|{}|{}\n",
                    request_id, pid, app_name, exe_path, target, verdict, sig_status, reason
                );

                let mut wait_ok = unsafe { WaitNamedPipeW(PCWSTR(pipe_wide.as_ptr()), 1000) };
                if !wait_ok.as_bool() {
                    let candidates = [
                        r"C:\Program Files\HydraDragonAntivirus\OpenEDR\edrgui.exe",
                        r".\OpenEDR\edrgui\edrgui.exe",
                        r".\edrgui.exe",
                    ];
                    for cand in &candidates {
                        if std::path::Path::new(cand).exists() {
                            let _ = std::process::Command::new(cand).spawn();
                            break;
                        }
                    }
                    wait_ok = unsafe { WaitNamedPipeW(PCWSTR(pipe_wide.as_ptr()), 3000) };
                    if !wait_ok.as_bool() {
                        return;
                    }
                }

                let handle = match unsafe {
                    CreateFileW(
                        PCWSTR(pipe_wide.as_ptr()),
                        (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
                        FILE_SHARE_NONE,
                        None,
                        OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL,
                        HANDLE::default(),
                    )
                } {
                    Ok(h) if !h.is_invalid() => h,
                    _ => return,
                };

                let mut written = 0u32;
                let msg_bytes = message.as_bytes();
                let _ = unsafe {
                    WriteFile(
                        handle,
                        Some(msg_bytes),
                        Some(&mut written as *mut u32),
                        None,
                    )
                };
                let _ = unsafe { FlushFileBuffers(handle) };

                let mut read_buf = [0u8; 1024];
                let mut bytes_read = 0u32;
                let read_ok = unsafe {
                    ReadFile(
                        handle,
                        Some(read_buf.as_mut_ptr() as *mut _),
                        read_buf.len() as u32,
                        Some(&mut bytes_read as *mut u32),
                        None,
                    )
                };
                let _ = unsafe { CloseHandle(handle) };

                if read_ok.as_bool() && bytes_read > 0 {
                    let response = String::from_utf8_lossy(&read_buf[..bytes_read as usize]);
                    if let Some(rest) = response.trim().strip_prefix("HIPS_DECISION:") {
                        let mut parts = rest.splitn(2, '|');
                        let _rid = parts.next().unwrap_or("");
                        let decision = parts.next().unwrap_or("").trim();
                        let path_lower = exe_path.to_lowercase();
                        match decision {
                            "allow_always" => {
                                am.resolve_decision(&path_lower, AppDecision::Allow);
                                // Bind the whitelist entry to the exact binary:
                                // record its SHA-256 so a later replacement at
                                // the same path loses its Allow status.
                                let sha256 =
                                    super::quarantine::compute_sha256(std::path::Path::new(&exe_path))
                                        .ok();
                                if let Some(ref h) = sha256 {
                                    am.hash_bindings
                                        .write()
                                        .unwrap()
                                        .insert(path_lower.clone(), h.to_lowercase());
                                }
                                let rules_file = PathBuf::from(r"C:\ProgramData\edrsvc\firewall_rules.json");
                                if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(rules_file) {
                                    use std::io::Write;
                                    let sha_field = sha256
                                        .as_ref()
                                        .map(|h| format!(",\"sha256\":\"{}\"", h))
                                        .unwrap_or_default();
                                    let _ = writeln!(file, r#"{{"action":"allow_always","path":"{}"{},"time":"{}"}}"#,
                                        path_lower.replace('\\', "\\\\"), sha_field, Self::now_ts());
                                }
                            }
                            "allow_once" => {
                                am.resolve_decision(&path_lower, AppDecision::AllowOnce);
                            }
                            "block" => {
                                am.resolve_decision(&path_lower, AppDecision::Block);
                                Self::terminate_process(pid);
                                let rules_file = PathBuf::from(r"C:\ProgramData\edrsvc\firewall_rules.json");
                                if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(rules_file) {
                                    use std::io::Write;
                                    let _ = writeln!(file, r#"{{"action":"block","path":"{}","time":"{}"}}"#,
                                        path_lower.replace('\\', "\\\\"), Self::now_ts());
                                }
                            }
                            "quarantine" => {
                                am.resolve_decision(&path_lower, AppDecision::Block);
                                Self::terminate_process(pid);
                                Self::quarantine_file(&exe_path, "Quarantined by User via EDRGUI");
                            }
                            "restricted" => {
                                am.resolve_decision(&path_lower, AppDecision::Block);
                                let rules_file = PathBuf::from(r"C:\ProgramData\edrsvc\firewall_rules.json");
                                if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(rules_file) {
                                    use std::io::Write;
                                    let _ = writeln!(file, r#"{{"action":"restricted_no_network","path":"{}","time":"{}"}}"#,
                                        path_lower.replace('\\', "\\\\"), Self::now_ts());
                                }
                                eprintln!("[FIREWALL] Applied VirusKov Restricted Mode (Network Blocked) for {}", path_lower);
                            }
                            _ => {}
                        }
                    }
                }
            })
            .expect("failed to spawn hips_ask thread");
    }

    pub fn send_behavior_event(app_path: &str, details: &str) {
        if app_path.is_empty() {
            return;
        }
        let path = app_path.to_string();
        let det = details.to_string();
        std::thread::Builder::new()
            .name("behavior_event_sender".to_string())
            .spawn(move || {
                use windows::Win32::Foundation::CloseHandle;
                use windows::Win32::Storage::FileSystem::{
                    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE, FILE_SHARE_NONE,
                    FlushFileBuffers, OPEN_EXISTING, WriteFile,
                };
                use windows::Win32::System::Pipes::WaitNamedPipeW;
                use windows::core::PCWSTR;

                const PIPE: &str = r"\\.\pipe\HydraHipEvent";
                let mut pipe_wide: Vec<u16> = PIPE.encode_utf16().collect();
                pipe_wide.push(0);
                let pcwstr = PCWSTR(pipe_wide.as_ptr());
                let message = format!("BEHAVIOR_EVENT:{}|{}\n", path, det);
                let wait_ok = unsafe { WaitNamedPipeW(pcwstr, 100) };
                if wait_ok.as_bool() {
                    if let Ok(handle) = unsafe {
                        CreateFileW(
                            pcwstr,
                            FILE_GENERIC_WRITE.0,
                            FILE_SHARE_NONE,
                            None,
                            OPEN_EXISTING,
                            FILE_ATTRIBUTE_NORMAL,
                            windows::Win32::Foundation::HANDLE::default(),
                        )
                    } {
                        if !handle.is_invalid() {
                            let mut written = 0u32;
                            let _ = unsafe {
                                WriteFile(
                                    handle,
                                    Some(message.as_bytes()),
                                    Some(&mut written as *mut u32),
                                    None,
                                )
                            };
                            let _ = unsafe { FlushFileBuffers(handle) };
                            let _ = unsafe { CloseHandle(handle) };
                        }
                    }
                }
            })
            .ok();
    }

    fn extract_payload_text(bytes: &[u8]) -> Option<String> {
        if bytes.is_empty() {
            return None;
        }
        match std::str::from_utf8(bytes) {
            Ok(s) => Some(s.to_string()),
            Err(_) => Some(String::from_utf8_lossy(bytes).to_string()),
        }
    }

    fn discover_urls_and_domains(bytes: &[u8]) -> (Vec<String>, Vec<String>) {
        let mut urls = Vec::new();
        let mut domains = Vec::new();

        if let Some(text) = Self::extract_payload_text(bytes) {
            let mut seen = HashSet::new();
            for m in URL_REGEX.find_iter(&text) {
                let url = m.as_str().trim_matches(|c: char| c == '"' || c == '\'');
                if seen.insert(url.to_string()) {
                    urls.push(url.to_string());
                }
                if urls.len() >= 8 {
                    break;
                }
            }

            for m in DOMAIN_TOKEN_REGEX.find_iter(&text) {
                let domain = m
                    .as_str()
                    .trim_matches(|c: char| c == '.' || c == '[' || c == ']');
                if seen.insert(domain.to_string()) {
                    domains.push(domain.to_string());
                }
                if domains.len() >= 8 {
                    break;
                }
            }
        }

        (urls, domains)
    }

    fn parse_packet(
        data: &[u8],
        outbound: bool,
        process_id: u32,
        cache: &AppInfoCache,
    ) -> Option<(PacketInfo, usize)> {
        if data.is_empty() {
            return None;
        }
        let ip_version = (data[0] >> 4) & 0x0F;
        let ip_proto = match ip_version {
            4 if data.len() >= 20 => data[9],
            6 if data.len() >= 40 => data[6],
            _ => 0,
        };

        let (protocol, src_ip, dst_ip, header_len) = match ip_version {
            4 => {
                if data.len() < 20 {
                    // println!("DEBUG: Packet too short for IPv4: {}", data.len());
                    return None;
                }
                let protocol = match data[9] {
                    6 => Protocol::TCP,
                    17 => Protocol::UDP,
                    1 => Protocol::ICMP,
                    n => Protocol::Raw(n),
                };

                let src_ip = IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15]));
                let dst_ip = IpAddr::V4(Ipv4Addr::new(data[16], data[17], data[18], data[19]));
                let header_len = ((data[0] & 0x0F) as usize) * 4;
                (protocol, src_ip, dst_ip, header_len)
            }
            6 => {
                if data.len() < 40 {
                    // println!("DEBUG: Packet too short for IPv6: {}", data.len());
                    return None;
                }
                let protocol = match data[6] {
                    6 => Protocol::TCP,
                    17 => Protocol::UDP,
                    58 => Protocol::ICMP,
                    n => Protocol::Raw(n),
                };

                let src_bytes: [u8; 16] = data[8..24].try_into().ok()?;
                let dst_bytes: [u8; 16] = data[24..40].try_into().ok()?;
                let src_ip = IpAddr::V6(Ipv6Addr::from(src_bytes));
                let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_bytes));
                (protocol, src_ip, dst_ip, 40)
            }
            _ => {
                // println!("DEBUG: Unknown IP version: {}", ip_version);
                return None;
            }
        };

        let (src_port, dst_port) = if header_len + 4 <= data.len() {
            match protocol {
                Protocol::TCP | Protocol::UDP => (
                    u16::from_be_bytes([data[header_len], data[header_len + 1]]),
                    u16::from_be_bytes([data[header_len + 2], data[header_len + 3]]),
                ),
                _ => (0, 0),
            }
        } else {
            (0, 0)
        };

        let mut tcp_flags_byte = None;
        let mut payload_start = header_len;
        if matches!(protocol, Protocol::TCP) {
            let tcp_header_start = header_len;
            if tcp_header_start + 13 < data.len() {
                tcp_flags_byte = Some(data[tcp_header_start + 13]);
            }
            let tcp_data_offset = if tcp_header_start + 12 < data.len() {
                ((data[tcp_header_start + 12] >> 4) as usize) * 4
            } else {
                20
            };
            payload_start = header_len + tcp_data_offset;
        } else if matches!(protocol, Protocol::UDP) {
            payload_start = header_len + 8;
        }

        let mut hostname = None;
        let mut full_url = None;
        let mut dns_query = None;
        let mut tls_handshake = false;
        let mut ja3 = None;
        let mut ja3s = None;
        let mut http_method = None;
        let mut http_path = None;
        let mut http_user_agent = None;
        let mut http_content_type = None;
        let mut http_referer = None;
        let payload_entropy = None;
        let mut payload_sample = None;
        let mut payload_bytes: Option<&[u8]> = None;
        let mut payload_urls: Vec<String> = Vec::new();
        let mut payload_domains: Vec<String> = Vec::new();

        // Extract hostname, URL, and TLS JA3/JA3S fingerprints from TCP payloads
        if matches!(protocol, Protocol::TCP) && payload_start < data.len() {
            if payload_start < data.len() {
                let payload = &data[payload_start..];
                payload_bytes = Some(payload);

                // Inspect TLS handshakes regardless of port (SNI + JA3 + JA3S)
                if super::tls_parser::is_tls_handshake(payload) {
                    tls_handshake = true;
                    if let Some(sni_host) = super::tls_parser::extract_sni(payload) {
                        // Treat HTTPS SNI as a URL root so downstream hostname/url
                        // checks work the same way they do for HTTP payloads.
                        full_url.get_or_insert_with(|| format!("https://{}/", sni_host));
                        hostname.get_or_insert(sni_host);
                    }
                    ja3 = super::tls_parser::extract_ja3(payload);
                    if ja3.is_none() {
                        ja3s = super::tls_parser::extract_ja3s(payload);
                    }
                }

                // Check for HTTP regardless of port if the payload looks like HTTP traffic
                if super::http_parser::is_http_request(payload) || dst_port == 80 || src_port == 80
                {
                    let hinted_port = if outbound { dst_port } else { src_port };
                    if let Some(http_info) =
                        super::http_parser::extract_http_info(payload, Some(hinted_port))
                    {
                        hostname = http_info.host.clone().or(hostname);
                        full_url = http_info.full_url.or(full_url);
                        http_method = Some(http_info.method);
                        http_path = Some(http_info.path);
                        http_user_agent = http_info.user_agent;
                        http_content_type = http_info.content_type;
                        http_referer = http_info.referer;
                    }
                }
            }
        }

        // Extract DNS question names from UDP DNS traffic
        if matches!(protocol, Protocol::UDP)
            && (src_port == 53 || dst_port == 53)
            && payload_start <= data.len()
        {
            let dns_payload = &data[payload_start..];
            dns_query = Self::parse_dns_query(dns_payload);
            payload_bytes = Some(dns_payload);
        }

        if payload_bytes.is_none() {
            // For non-TCP/UDP payloads, fall back to bytes after the IP header when possible
            if header_len < data.len() {
                payload_bytes = Some(&data[header_len..]);
            }
        }

        if let Some(bytes) = payload_bytes {
            if !bytes.is_empty() {
                // Only inspect payload for URLs/domains if it looks like plaintext HTTP text protocol,
                // and NEVER on encrypted TLS Application Data (0x17 0x03) or pure binary payloads.
                let is_tls_encrypted = bytes.len() >= 3 && bytes[0] == 0x17 && bytes[1] == 0x03;

                // Hex preview of the first payload bytes (forensic visibility).
                // Encrypted TLS application data is skipped: its bytes say
                // nothing and it is the bulk of the traffic.
                if !is_tls_encrypted {
                    payload_sample = Some(Self::payload_hex_sample(bytes));
                }
                let is_http_text = bytes.starts_with(b"GET ")
                    || bytes.starts_with(b"POST ")
                    || bytes.starts_with(b"HEAD ")
                    || bytes.starts_with(b"PUT ")
                    || bytes.starts_with(b"HTTP/");

                if is_http_text && !is_tls_encrypted {
                    let (urls, domains) = Self::discover_urls_and_domains(bytes);
                    payload_urls = urls;
                    payload_domains = domains;
                }
            }
        }

        if hostname.is_none() {
            hostname = dns_query.clone();
        }

        if hostname.is_none() {
            if let Some(domain) = payload_domains.first() {
                hostname = Some(domain.clone());
            }
        }

        Some((
            PacketInfo {
                timestamp: Self::now_ts(),
                protocol,
                ip_proto,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                size: data.len(),
                outbound,
                process_id,
                dns_query,
                hostname,
                full_url,
                tls_handshake,
                http_method,
                http_path,
                http_user_agent,
                http_content_type,
                http_referer,
                payload_entropy,
                payload_sample,
                payload_urls,
                payload_domains,
                image_path: cache.get_info(process_id).path,
                detected_file_type: None,
                http_request_body: None,
                http_response_body: None,
                tcp_flags: tcp_flags_byte,
                ja3,
                ja3s,
            },
            payload_start,
        ))
    }

    fn format_packet_context(info: &PacketInfo) -> String {
        let mut parts = vec![format!(
            "{}:{} -> {}:{}",
            info.src_ip, info.src_port, info.dst_ip, info.dst_port
        )];

        parts.push(format!(
            "proto={}{}",
            info.protocol.label(),
            if info.outbound {
                " outbound"
            } else {
                " inbound"
            }
        ));
        parts.push(format!("pid={}", info.process_id));
        parts.push(format!("bytes={}", info.size));

        if let Some(ref host) = info.hostname {
            parts.push(format!("host={}", host));
        }
        if let Some(ref url) = info.full_url {
            parts.push(format!("url={}", url));
        }
        if let Some(ref method) = info.http_method {
            parts.push(format!("method={}", method));
        }
        if let Some(ref path) = info.http_path {
            parts.push(format!("path={}", path));
        }
        if let Some(ref ua) = info.http_user_agent {
            parts.push(format!("ua={}", ua));
        }
        if let Some(ref ct) = info.http_content_type {
            parts.push(format!("ctype={}", ct));
        }
        if let Some(ref referer) = info.http_referer {
            parts.push(format!("referer={}", referer));
        }
        if let Some(ref dns) = info.dns_query {
            parts.push(format!("dns={}", dns));
        }
        if let Some(entropy) = info.payload_entropy {
            parts.push(format!("H={:.2}", entropy));
        }
        if let Some(ref sample) = info.payload_sample {
            parts.push(format!("hex={}", sample));
        }
        if !info.payload_urls.is_empty() {
            let summary: Vec<String> = info.payload_urls.iter().take(3).cloned().collect();
            parts.push(format!("urls={}", summary.join(",")));
        }
        if !info.payload_domains.is_empty() {
            let summary: Vec<String> = info.payload_domains.iter().take(3).cloned().collect();
            parts.push(format!("domains={}", summary.join(",")));
        }

        parts.join(" | ")
    }

    /// Number of leading payload bytes kept in `PacketInfo::payload_sample`.
    const PAYLOAD_SAMPLE_BYTES: usize = 32;

    /// Lower-case hex of the first `PAYLOAD_SAMPLE_BYTES` bytes of a payload.
    /// Runs for every packet with a payload: one small allocation, no formatting.
    fn payload_hex_sample(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let n = bytes.len().min(Self::PAYLOAD_SAMPLE_BYTES);
        let mut out = String::with_capacity(n * 2);
        for &b in &bytes[..n] {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    fn shannon_entropy(bytes: &[u8]) -> f64 {
        let mut counts = [0usize; 256];
        for &b in bytes {
            counts[b as usize] += 1;
        }

        let len = bytes.len() as f64;
        counts
            .iter()
            .filter(|&&c| c > 0)
            .map(|&c| {
                let p = c as f64 / len;
                -p * p.log2()
            })
            .sum()
    }

    fn is_wpad_query(name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        lower == "wpad"
            || lower.starts_with("wpad.")
            || lower.contains(".wpad.")
            || lower.ends_with(".wpad")
    }

    fn craft_wpad_nxdomain_response(data: &[u8], payload_offset: usize) -> Option<Vec<u8>> {
        if payload_offset < 28 || data.len() < payload_offset + 12 {
            return None;
        }

        let mut resp = data.to_vec();
        let version = resp[0] >> 4;
        let udp_offset = payload_offset.checked_sub(8)?;

        if version == 4 {
            if udp_offset < 20 || resp.len() < 20 {
                return None;
            }
            // Swap IPv4 Source (12..16) and Destination (16..20)
            for i in 0..4 {
                resp.swap(12 + i, 16 + i);
            }
        } else if version == 6 {
            if udp_offset < 40 || resp.len() < 40 {
                return None;
            }
            // Swap IPv6 Source (8..24) and Destination (24..40)
            for i in 0..16 {
                resp.swap(8 + i, 24 + i);
            }
        } else {
            return None;
        }

        // Swap UDP Source and Destination Ports
        resp.swap(udp_offset, udp_offset + 2);
        resp.swap(udp_offset + 1, udp_offset + 3);

        // DNS Header (RFC 1035):
        // Flags: QR=1 (response), Opcode=0, AA=0, TC=0, RD=1, RA=1, RCODE=3 (NXDOMAIN) -> 0x8183
        resp[payload_offset + 2] = 0x81;
        resp[payload_offset + 3] = 0x83;

        // Clear ANCOUNT, NSCOUNT, ARCOUNT
        resp[payload_offset + 6] = 0;
        resp[payload_offset + 7] = 0;
        resp[payload_offset + 8] = 0;
        resp[payload_offset + 9] = 0;
        resp[payload_offset + 10] = 0;
        resp[payload_offset + 11] = 0;

        Some(resp)
    }

    fn parse_dns_query(payload: &[u8]) -> Option<String> {
        // Basic DNS header is 12 bytes, bail out if shorter
        if payload.len() < 12 {
            return None;
        }

        let qd_count = u16::from_be_bytes([payload[4], payload[5]]);
        if qd_count == 0 {
            return None;
        }

        let mut offset = 12usize;
        let mut labels = Vec::new();

        // Parse a single question name (ignoring compression for simplicity)
        while offset < payload.len() {
            let len = payload[offset] as usize;
            offset += 1;

            if len == 0 {
                break;
            }
            if offset + len > payload.len() {
                return None;
            }

            labels.push(String::from_utf8_lossy(&payload[offset..offset + len]).to_string());
            offset += len;
        }

        if labels.is_empty() {
            None
        } else {
            Some(labels.join("."))
        }
    }

    fn parse_dns_answers(payload: &[u8]) -> Vec<(String, String)> {
        if payload.len() < 12 {
            return Vec::new();
        }

        let qd_count = u16::from_be_bytes([payload[4], payload[5]]) as usize;
        let an_count = u16::from_be_bytes([payload[6], payload[7]]) as usize;
        if an_count == 0 {
            return Vec::new();
        }

        // Helper to skip a name in DNS format
        fn skip_name(payload: &[u8], mut offset: usize) -> Option<usize> {
            while offset < payload.len() {
                let len = payload[offset] as usize;
                if len == 0 {
                    return Some(offset + 1);
                }
                if (len & 0xC0) == 0xC0 {
                    // Pointer
                    return Some(offset + 2);
                }
                offset += 1 + len;
            }
            None
        }

        let mut offset = 12usize;
        let mut results = Vec::new();

        // 1. Skip Questions
        for _ in 0..qd_count {
            offset = match skip_name(payload, offset) {
                Some(o) => o,
                None => break,
            };
            offset += 4; // Type (2) + Class (2)
        }

        // 2. Parse Answers
        for _ in 0..an_count {
            if offset >= payload.len() {
                break;
            }

            // Skip Name
            offset = match skip_name(payload, offset) {
                Some(o) => o,
                None => break,
            };

            if offset + 10 > payload.len() {
                break;
            }

            let rtype = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
            let rdlen = u16::from_be_bytes([payload[offset + 8], payload[offset + 9]]) as usize;
            offset += 10;

            if offset + rdlen > payload.len() {
                break;
            }

            if rtype == 1 && rdlen == 4 {
                // A Record (IPv4)
                let ip = format!(
                    "{}.{}.{}.{}",
                    payload[offset],
                    payload[offset + 1],
                    payload[offset + 2],
                    payload[offset + 3]
                );
                results.push(ip);
            } else if rtype == 28 && rdlen == 16 {
                // AAAA Record (IPv6)
                let mut parts = Vec::new();
                for i in 0..8 {
                    parts.push(format!(
                        "{:x}",
                        u16::from_be_bytes([payload[offset + i * 2], payload[offset + i * 2 + 1]])
                    ));
                }
                results.push(parts.join(":"));
            }

            offset += rdlen;
        }

        results.into_iter().map(|ip| (ip, String::new())).collect()
    }
    /// Cleanly shuts down the firewall engine.
    ///
    /// 1. Sets stop_signal so all worker loops know to exit.
    /// 2. Calls WinDivertShutdown(Both) which immediately unblocks every
    ///    thread that is blocked in recv() — they will return an error,
    ///    see stop_signal == true, and break out of their loops.
    /// 3. Kills the embedded proxy backend process if running.
    ///
    /// Safe to call more than once; subsequent calls are no-ops.
    pub fn stop(&self) {
        // Signal all worker loops to exit after their current recv() returns.
        self.stop_signal.store(true, Ordering::SeqCst);
        *self.hydranet_tx.lock().unwrap() = None;
        if let Ok(mut guard) = global_hydranet_tx().lock() {
            *guard = None;
        }
        if let Ok(mut guard) = global_flow_tx().lock() {
            *guard = None;
        }

        // Calling shutdown() unblocks all recv() calls immediately with an error.
        // shutdown() takes &mut self but Arc only yields &T via Deref.
        // Safety: stop_signal is already true so workers will exit on their next
        // loop check. WinDivert shutdown() is specifically designed to be called
        // concurrently from a different thread — that is its entire purpose.
        if let Some(d) = self.divert_handle.lock().unwrap().take() {
            let ptr =
                Arc::as_ptr(&d.0) as *mut windivert::WinDivert<windivert::prelude::NetworkLayer>;
            unsafe {
                let _ = (*ptr).shutdown(WinDivertShutdownMode::Both);
            }
        }

        if let Some(d) = self.flow_divert_handle.lock().unwrap().take() {
            let ptr = Arc::as_ptr(&d.0) as *mut windivert::WinDivert<windivert::prelude::FlowLayer>;
            unsafe {
                let _ = (*ptr).shutdown(WinDivertShutdownMode::Both);
            }
        }

        self.stop_embedded_proxy();
    }
}

impl Drop for FirewallEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let parts: Vec<&str> = cidr.split('/').collect();
    if parts.len() != 2 {
        if let Ok(target_ip) = cidr.parse::<IpAddr>() {
            return ip == target_ip;
        }
        return false;
    }
    let Ok(prefix_len) = parts[1].parse::<u32>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => {
            let Ok(net) = parts[0].parse::<Ipv4Addr>() else {
                return false;
            };
            if prefix_len > 32 {
                return false;
            }
            let mask = if prefix_len == 0 {
                0
            } else {
                let shift = 32u32.checked_sub(prefix_len).unwrap_or(0);
                if shift >= 32 { 0 } else { !0u32 << shift }
            };
            (u32::from(v4) & mask) == (u32::from(net) & mask)
        }
        IpAddr::V6(v6) => {
            let Ok(net) = parts[0].parse::<Ipv6Addr>() else {
                return false;
            };
            if prefix_len > 128 {
                return false;
            }
            let mask = if prefix_len == 0 {
                0
            } else {
                let shift = 128u32.checked_sub(prefix_len).unwrap_or(0);
                if shift >= 128 { 0 } else { !0u128 << shift }
            };
            (u128::from(v6) & mask) == (u128::from(net) & mask)
        }
    }
}

#[cfg(test)]
mod bypass_host_tests {
    use super::FirewallEngine;

    #[test]
    fn payload_hex_sample_is_the_first_bytes_in_lower_case_hex() {
        assert_eq!(FirewallEngine::payload_hex_sample(b"GET /"), "474554202f");
        assert_eq!(
            FirewallEngine::payload_hex_sample(&[0x00, 0xff, 0x0a]),
            "00ff0a"
        );
        assert_eq!(FirewallEngine::payload_hex_sample(&[]), "");
        // Only the first PAYLOAD_SAMPLE_BYTES bytes are kept.
        let long = vec![0xabu8; 100];
        let sample = FirewallEngine::payload_hex_sample(&long);
        assert_eq!(sample.len(), FirewallEngine::PAYLOAD_SAMPLE_BYTES * 2);
        assert!(sample.bytes().all(|c| c == b'a' || c == b'b'));
    }

    #[test]
    fn add_proxy_bypass_entry_normalizes_dedupes_and_rejects_non_hosts() {
        let mut list = vec!["api.viruskov.com".to_string()];

        // A pasted URL becomes its host; the entry is stored lower-case.
        let (entry, added) = FirewallEngine::add_proxy_bypass_entry(
            &mut list,
            " https://Bank.Example.com/login?x=1 ",
        )
        .unwrap();
        assert_eq!(entry, "bank.example.com");
        assert!(added);
        assert_eq!(list.last().unwrap(), "bank.example.com");

        // Already present (any case, any form): not added twice.
        let (_, added) =
            FirewallEngine::add_proxy_bypass_entry(&mut list, "BANK.example.com").unwrap();
        assert!(!added);
        let (_, added) =
            FirewallEngine::add_proxy_bypass_entry(&mut list, "http://api.viruskov.com/").unwrap();
        assert!(!added);
        assert_eq!(list.len(), 2);

        // Wildcards and host:port are the forms the matcher understands.
        assert!(
            FirewallEngine::add_proxy_bypass_entry(&mut list, "*.example.org")
                .unwrap()
                .1
        );
        assert!(
            FirewallEngine::add_proxy_bypass_entry(&mut list, "127.0.0.1:9440")
                .unwrap()
                .1
        );

        // Not hosts.
        assert!(FirewallEngine::add_proxy_bypass_entry(&mut list, "").is_err());
        assert!(FirewallEngine::add_proxy_bypass_entry(&mut list, "   ").is_err());
        assert!(FirewallEngine::add_proxy_bypass_entry(&mut list, "*").is_err());
        assert!(FirewallEngine::add_proxy_bypass_entry(&mut list, "*.").is_err());
        assert!(FirewallEngine::add_proxy_bypass_entry(&mut list, "two words.com").is_err());
        assert!(FirewallEngine::add_proxy_bypass_entry(&mut list, "a\"b.com").is_err());
        assert_eq!(list.len(), 4);
    }
}
