use super::engine::{LogEntry, LogLevel, emit_log_event};
use moka::sync::Cache;
use serde::Deserialize;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Deserialize, Default)]
pub struct CloudFirewallVerdict {
    #[serde(default)]
    pub matched: bool,
    #[serde(default)]
    pub rule_name: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub change_request_body: Option<String>,
    #[serde(default)]
    pub change_response_body: Option<String>,
}

#[derive(Clone)]
pub struct WebFilter {
    clean_flow_cache: Cache<(IpAddr, IpAddr, u16), ()>,
    ssl_blacklist: Arc<RwLock<std::collections::HashSet<String>>>,
    /// Resolved cloud verdicts (target -> is_malicious). Filled ONLY by the
    /// background `fw_cloud_intel` thread, read lock-free by packet workers.
    cloud_verdicts: Cache<String, bool>,
    /// Targets already queued for a cloud lookup (dedupe; short TTL so a
    /// lost lookup is retried).
    cloud_inflight: Cache<String, ()>,
    cloud_tx: crossbeam_channel::Sender<String>,
    /// Resolved cloud firewall rule verdicts (flow key -> Some(verdict) | None).
    cloud_fw_verdicts: Cache<String, Option<CloudFirewallVerdict>>,
    cloud_fw_inflight: Cache<String, ()>,
    cloud_fw_tx: crossbeam_channel::Sender<(String, Option<String>, serde_json::Value)>,
}

impl Default for WebFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl WebFilter {
    pub fn new() -> Self {
        let cloud_verdicts: Cache<String, bool> = Cache::builder()
            .max_capacity(8192)
            .time_to_live(Duration::from_secs(300))
            .build();
        let cloud_inflight: Cache<String, ()> = Cache::builder()
            .max_capacity(4096)
            .time_to_live(Duration::from_secs(30))
            .build();
        let (cloud_tx, cloud_rx) = crossbeam_channel::bounded::<String>(1024);

        // The cloud query is a synchronous WebSocket round-trip (seconds, and
        // serialized on one global session mutex). It must NEVER run on a
        // WinDivert packet worker: the query's own packets need a free worker
        // to be reinjected, so workers blocked on it deadlock the whole
        // network. This thread is the only caller on the packet path's behalf.
        {
            let verdicts = cloud_verdicts.clone();
            let inflight = cloud_inflight.clone();
            let _ = std::thread::Builder::new()
                .name("fw_cloud_intel".to_string())
                .spawn(move || {
                    for target in cloud_rx {
                        let hit = std::panic::catch_unwind(|| {
                            query_cloud_threat_target(&target).is_some()
                        })
                        .unwrap_or(false);
                        verdicts.insert(target.clone(), hit);
                        inflight.invalidate(&target);
                    }
                });
        }

        let cloud_fw_verdicts: Cache<String, Option<CloudFirewallVerdict>> = Cache::builder()
            .max_capacity(4096)
            .time_to_live(Duration::from_secs(120))
            .build();
        let cloud_fw_inflight: Cache<String, ()> = Cache::builder()
            .max_capacity(4096)
            .time_to_live(Duration::from_secs(30))
            .build();
        let (cloud_fw_tx, cloud_fw_rx) =
            crossbeam_channel::bounded::<(String, Option<String>, serde_json::Value)>(256);

        {
            let verdicts = cloud_fw_verdicts.clone();
            let inflight = cloud_fw_inflight.clone();
            let _ = std::thread::Builder::new()
                .name("fw_cloud_rules".to_string())
                .spawn(move || {
                    for (key, promote_key, payload) in cloud_fw_rx {
                        let hit = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            query_cloud_firewall(&payload)
                        }))
                        .ok()
                        .flatten()
                        .filter(|v| v.matched);
                        if let Some(ref v) = hit {
                            if v.action == "traffic_attack" {
                                let is_info = v
                                    .severity
                                    .as_deref()
                                    .is_some_and(|s| s.eq_ignore_ascii_case("informational"));
                                if !is_info {
                                    let now = SystemTime::now()
                                        .duration_since(UNIX_EPOCH)
                                        .unwrap_or_default()
                                        .as_millis()
                                        as u64;
                                    emit_log_event(LogEntry {
                                        id: format!("{}-attack", now),
                                        timestamp: now,
                                        level: LogLevel::Warning,
                                        message: format!(
                                            "Attack detected by [{}]: {}",
                                            v.rule_name, v.description
                                        ),
                                    });
                                }
                            }
                        }
                        verdicts.insert(key.clone(), hit.clone());
                        if hit.is_some() {
                            if let Some(flow_key) = promote_key {
                                verdicts.insert(flow_key, hit);
                            }
                        }
                        inflight.invalidate(&key);
                    }
                });
        }

        Self {
            cloud_verdicts,
            cloud_inflight,
            cloud_tx,
            cloud_fw_verdicts,
            cloud_fw_inflight,
            cloud_fw_tx,
            clean_flow_cache: Cache::builder()
                .max_capacity(8192)
                .time_to_live(Duration::from_secs(300))
                .build(),
            ssl_blacklist: Arc::new(RwLock::new(std::collections::HashSet::new())),
        }
    }

    /// Check if an SSL certificate SHA-1 fingerprint (Abuse.ch SSLBL) is blacklisted.
    pub fn is_ssl_blacklisted(&self, sha1: &str) -> bool {
        let clean = sha1.trim().replace(':', "").to_ascii_lowercase();
        if clean.len() != 40 {
            return false;
        }
        if self.ssl_blacklist.read().unwrap().contains(&clean) {
            return true;
        }
        // Also check cloud threat intel (non-blocking: resolved in background)
        if self.cloud_verdict_nonblocking(&clean) == Some(true) {
            self.ssl_blacklist.write().unwrap().insert(clean);
            return true;
        }
        false
    }

    /// Cloud verdict for `target` without ever blocking the caller.
    /// `Some(malicious)` once resolved; `None` while the lookup is queued or
    /// in flight (callers fail open until the verdict lands).
    fn cloud_verdict_nonblocking(&self, target: &str) -> Option<bool> {
        if let Some(v) = self.cloud_verdicts.get(target) {
            return Some(v);
        }
        if !self.cloud_inflight.contains_key(target)
            && self.cloud_tx.try_send(target.to_string()).is_ok()
        {
            self.cloud_inflight.insert(target.to_string(), ());
        }
        None
    }

    /// Non-blocking cloud rule lookup for WinDivert packet workers.
    /// Returns `Some(verdict)` once cached; queues a background lookup and returns `None` otherwise.
    pub fn check_cloud_firewall_nonblocking(
        &self,
        lookup_key: &str,
        promote_flow_key: Option<&str>,
        build_payload: impl FnOnce() -> serde_json::Value,
    ) -> Option<CloudFirewallVerdict> {
        if let Some(base) = promote_flow_key {
            if let Some(Some(v)) = self.cloud_fw_verdicts.get(base) {
                return Some(v);
            }
        }
        if let Some(v) = self.cloud_fw_verdicts.get(lookup_key) {
            return v;
        }
        if !self.cloud_fw_inflight.contains_key(lookup_key)
            && self
                .cloud_fw_tx
                .try_send((
                    lookup_key.to_string(),
                    promote_flow_key.map(str::to_string),
                    build_payload(),
                ))
                .is_ok()
        {
            self.cloud_fw_inflight.insert(lookup_key.to_string(), ());
        }
        None
    }

    pub fn add_ssl_blacklist_entry(&self, sha1: &str) {
        let clean = sha1.trim().replace(':', "").to_ascii_lowercase();
        if clean.len() == 40 {
            self.ssl_blacklist.write().unwrap().insert(clean);
        }
    }

    pub fn find_match_cached(
        &self,
        flow_key: (IpAddr, IpAddr, u16),
        remote_ip: IpAddr,
    ) -> Option<WebThreatMatch> {
        if self.clean_flow_cache.contains_key(&flow_key) {
            return None;
        }
        let (hit, resolved) = self.find_match_state(remote_ip);
        // Only cache the flow as clean once the cloud verdict is actually
        // known; a still-pending lookup must be re-checked on later packets
        // so a malicious verdict takes effect as soon as it lands.
        if hit.is_none() && resolved {
            self.clean_flow_cache.insert(flow_key, ());
        }
        hit
    }

    /// Returns `(match, resolved)`. Never blocks: the cloud part is answered
    /// from the verdict cache, and `resolved == false` means the lookup is
    /// still pending in the background.
    fn find_match_state(&self, remote_ip: IpAddr) -> (Option<WebThreatMatch>, bool) {
        if remote_ip.is_unspecified() || remote_ip.is_loopback() {
            return (None, true);
        }

        // viruskov.com cloud threat intel (background-resolved)
        let ip_str = remote_ip.to_string();
        match self.cloud_verdict_nonblocking(&ip_str) {
            Some(true) => {
                let reason = format!("VirusKov Cloud Threat Intelligence: {}", ip_str);
                (Some(WebThreatMatch::ip(ip_str, reason)), true)
            }
            Some(false) => (None, true),
            None => (None, false),
        }
    }

    /// No local rule or blacklist files are loaded: IP reputation, SSLBL, and
    /// all firewall YAML rules live in the cloud (`openedr_cloud`).
    pub fn load_default() -> Self {
        Self::new()
    }

    pub fn is_blocked_ip(&self, ip: IpAddr) -> bool {
        // Never block unspecified (0.0.0.0, ::) or loopback addresses via CIDR blacklist
        if ip.is_unspecified() || ip.is_loopback() {
            return false;
        }
        query_cloud_threat_target(&ip.to_string()).is_some()
    }

    pub fn find_match(&self, remote_ip: IpAddr) -> Option<WebThreatMatch> {
        self.find_match_state(remote_ip).0
    }
}

pub fn query_cloud_threat_target(target: &str) -> Option<WebThreatMatch> {
    #[cfg(target_os = "windows")]
    {
        use windows::Win32::System::LibraryLoader::{
            GetModuleHandleW, GetProcAddress, LoadLibraryW,
        };
        use windows::core::{PCSTR, PCWSTR};

        if target.is_empty() || target == "127.0.0.1" || target == "localhost" || target == "::1" {
            return None;
        }

        // Preferred path: the cloud DLL's lightweight `intel` lookup (own
        // connection, answered from server-side lists in milliseconds). The
        // full URL scan below is only the fallback for an older DLL: it costs
        // the server a DNS probe + page fetch per target (seconds) and shares
        // the file-scan connection, which made file verdicts time out.
        type CheckIntelFn = unsafe extern "C" fn(*const std::os::raw::c_char) -> i32;
        static INTEL_FN: std::sync::OnceLock<Option<CheckIntelFn>> = std::sync::OnceLock::new();
        let intel_fn = INTEL_FN.get_or_init(|| unsafe {
            let wide: Vec<u16> = "openedr_cloud.dll\0".encode_utf16().collect();
            let h = GetModuleHandleW(PCWSTR(wide.as_ptr()))
                .or_else(|_| LoadLibraryW(PCWSTR(wide.as_ptr())))
                .ok()?;
            let p = GetProcAddress(h, PCSTR(b"openedr_cloud_check_intel\0".as_ptr()))?;
            Some(std::mem::transmute::<_, CheckIntelFn>(p))
        });
        if let Some(check) = *intel_fn {
            let c_target = std::ffi::CString::new(target).ok()?;
            return (unsafe { check(c_target.as_ptr()) } == 1).then(|| {
                WebThreatMatch::ip(
                    target.to_string(),
                    format!("VirusKov Cloud Threat Intelligence: {}", target),
                )
            });
        }

        type ScanUrlFn =
            unsafe extern "C" fn(*const std::os::raw::c_char) -> *mut std::os::raw::c_char;
        type FreeFn = unsafe extern "C" fn(*mut std::os::raw::c_char);

        static SCAN_PAIR: std::sync::OnceLock<Option<(ScanUrlFn, FreeFn)>> =
            std::sync::OnceLock::new();
        let pair = SCAN_PAIR.get_or_init(|| unsafe {
            for name in &["openedr_cloud.dll\0", "openedr_static.dll\0"] {
                let wide: Vec<u16> = name.encode_utf16().collect();
                let h = GetModuleHandleW(PCWSTR(wide.as_ptr()))
                    .or_else(|_| LoadLibraryW(PCWSTR(wide.as_ptr())))
                    .ok();
                if let Some(mod_handle) = h {
                    let scan_proc =
                        GetProcAddress(mod_handle, PCSTR(b"openedr_cloud_scan_url\0".as_ptr()))
                            .or_else(|| {
                                GetProcAddress(
                                    mod_handle,
                                    PCSTR(b"openedr_static_scan_url\0".as_ptr()),
                                )
                            });
                    let free_proc =
                        GetProcAddress(mod_handle, PCSTR(b"openedr_cloud_free_string\0".as_ptr()))
                            .or_else(|| {
                                GetProcAddress(
                                    mod_handle,
                                    PCSTR(b"openedr_static_free_string\0".as_ptr()),
                                )
                            });
                    if let (Some(s_proc), Some(f_proc)) = (scan_proc, free_proc) {
                        return Some((std::mem::transmute(s_proc), std::mem::transmute(f_proc)));
                    }
                }
            }
            None
        });

        let (scan_fn, free_fn) = (*pair)?;
        let c_target = std::ffi::CString::new(target).ok()?;
        let ptr = unsafe { scan_fn(c_target.as_ptr()) };
        if ptr.is_null() {
            return None;
        }
        let json_str = unsafe {
            let s = std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned();
            free_fn(ptr);
            s
        };

        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&json_str) {
            let is_mal = val
                .get("is_malicious")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let is_black = val
                .get("blacklisted")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let verdict = val.get("verdict").and_then(|v| v.as_str()).unwrap_or("");
            if is_mal || is_black || verdict.eq_ignore_ascii_case("malicious") {
                return Some(WebThreatMatch::ip(
                    target.to_string(),
                    format!("VirusKov Cloud Threat Intelligence: {}", target),
                ));
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct DownloadScanMatch {
    pub verdict: String,
    pub threat_name: String,
    pub sha256: String,
    pub detections: Vec<String>,
    pub score: u32,
    pub reason: String,
}

/// Scans in-memory bytes via `openedr_cloud_scan_bytes` (or `openedr_static_scan_bytes`).
/// Returns `Some(DownloadScanMatch)` when the payload is convicted `"Malicious"` or
/// `"Suspicious"`, or `None` otherwise.
pub fn scan_bytes_with_cloud(data: &[u8], file_name: &str) -> Option<DownloadScanMatch> {
    if data.is_empty() {
        return None;
    }
    #[cfg(target_os = "windows")]
    {
        use windows::Win32::System::LibraryLoader::{
            GetModuleHandleW, GetProcAddress, LoadLibraryW,
        };
        use windows::core::{PCSTR, PCWSTR};

        type ScanBytesFn = unsafe extern "C" fn(
            *const u8,
            usize,
            *const std::os::raw::c_char,
        ) -> *mut std::os::raw::c_char;
        type FreeFn = unsafe extern "C" fn(*mut std::os::raw::c_char);

        static SCAN_BYTES_PAIR: std::sync::OnceLock<Option<(ScanBytesFn, FreeFn)>> =
            std::sync::OnceLock::new();
        let pair = SCAN_BYTES_PAIR.get_or_init(|| unsafe {
            for name in &["openedr_cloud.dll\0", "openedr_static.dll\0"] {
                let wide: Vec<u16> = name.encode_utf16().collect();
                let h = GetModuleHandleW(PCWSTR(wide.as_ptr()))
                    .or_else(|_| LoadLibraryW(PCWSTR(wide.as_ptr())))
                    .ok();
                if let Some(mod_handle) = h {
                    let scan_proc =
                        GetProcAddress(mod_handle, PCSTR(b"openedr_cloud_scan_bytes\0".as_ptr()))
                            .or_else(|| {
                                GetProcAddress(
                                    mod_handle,
                                    PCSTR(b"openedr_static_scan_bytes\0".as_ptr()),
                                )
                            });
                    let free_proc =
                        GetProcAddress(mod_handle, PCSTR(b"openedr_cloud_free_string\0".as_ptr()))
                            .or_else(|| {
                                GetProcAddress(
                                    mod_handle,
                                    PCSTR(b"openedr_static_free_string\0".as_ptr()),
                                )
                            });
                    if let (Some(s_proc), Some(f_proc)) = (scan_proc, free_proc) {
                        return Some((std::mem::transmute(s_proc), std::mem::transmute(f_proc)));
                    }
                }
            }
            None
        });

        let (scan_fn, free_fn) = (*pair)?;
        let c_name = std::ffi::CString::new(file_name)
            .unwrap_or_else(|_| std::ffi::CString::new("download.bin").unwrap());
        let ptr = unsafe { scan_fn(data.as_ptr(), data.len(), c_name.as_ptr()) };
        if ptr.is_null() {
            return None;
        }
        let json_str = unsafe {
            let s = std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned();
            free_fn(ptr);
            s
        };

        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&json_str) {
            let verdict = val.get("verdict").and_then(|v| v.as_str()).unwrap_or("");
            if verdict.eq_ignore_ascii_case("malicious")
                || verdict.eq_ignore_ascii_case("suspicious")
            {
                let mut detections = Vec::new();
                if let Some(arr) = val.get("detections").and_then(|d| d.as_array()) {
                    for item in arr {
                        let label = item
                            .as_str()
                            .or_else(|| item.get("name").and_then(|v| v.as_str()))
                            .or_else(|| item.get("title").and_then(|v| v.as_str()))
                            .or_else(|| item.get("rule_id").and_then(|v| v.as_str()))
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        if let Some(l) = label {
                            if !detections.iter().any(|existing: &String| existing == l) {
                                detections.push(l.to_string());
                            }
                        }
                    }
                }
                let fallback = if verdict.eq_ignore_ascii_case("malicious") {
                    "Malware.UrlDownload"
                } else {
                    "Suspicious.UrlDownload"
                };
                let threat_name = detections
                    .first()
                    .cloned()
                    .unwrap_or_else(|| fallback.to_string());
                let sha256 = val
                    .get("sha256")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let score = val
                    .get("score")
                    .or_else(|| val.get("risk_score"))
                    .and_then(|v| v.as_u64())
                    .map(|n| n.min(100) as u32)
                    .unwrap_or_else(|| {
                        if verdict.eq_ignore_ascii_case("malicious") {
                            95
                        } else {
                            60
                        }
                    });
                let reason = val
                    .get("reason")
                    .or_else(|| val.get("verdict_reason"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        format!(
                            "Blocked malicious download payload ({threat_name}, detections: {})",
                            detections.len().max(1)
                        )
                    });
                return Some(DownloadScanMatch {
                    verdict: verdict.to_string(),
                    threat_name,
                    sha256,
                    detections,
                    score,
                    reason,
                });
            }
        }
    }
    None
}

/// Fetches `monitored_sites` from `openedr_cloud.dll` for proxy steering.
pub fn fetch_cloud_firewall_monitored_sites() -> Option<Vec<String>> {
    #[cfg(target_os = "windows")]
    {
        use windows::Win32::System::LibraryLoader::{
            GetModuleHandleW, GetProcAddress, LoadLibraryW,
        };
        use windows::core::{PCSTR, PCWSTR};

        type FetchSitesFn = unsafe extern "C" fn() -> *mut std::os::raw::c_char;
        type FreeFn = unsafe extern "C" fn(*mut std::os::raw::c_char);

        static SITES_PAIR: std::sync::OnceLock<Option<(FetchSitesFn, FreeFn)>> =
            std::sync::OnceLock::new();
        let pair = SITES_PAIR.get_or_init(|| unsafe {
            let wide: Vec<u16> = "openedr_cloud.dll\0".encode_utf16().collect();
            let h = GetModuleHandleW(PCWSTR(wide.as_ptr()))
                .or_else(|_| LoadLibraryW(PCWSTR(wide.as_ptr())))
                .ok()?;
            let get_proc = GetProcAddress(
                h,
                PCSTR(b"openedr_cloud_get_firewall_monitored_sites\0".as_ptr()),
            )?;
            let free_proc = GetProcAddress(h, PCSTR(b"openedr_cloud_free_string\0".as_ptr()))?;
            Some((
                std::mem::transmute::<_, FetchSitesFn>(get_proc),
                std::mem::transmute::<_, FreeFn>(free_proc),
            ))
        });

        let (fetch_fn, free_fn) = (*pair)?;
        let ptr = unsafe { fetch_fn() };
        if ptr.is_null() {
            return None;
        }
        let json_str = unsafe {
            let s = std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned();
            free_fn(ptr);
            s
        };
        return serde_json::from_str::<Vec<String>>(&json_str).ok();
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

/// Evaluates one packet or HTTP proxy payload against cloud firewall rules via `openedr_cloud.dll`.
pub fn query_cloud_firewall(packet: &serde_json::Value) -> Option<CloudFirewallVerdict> {
    #[cfg(target_os = "windows")]
    {
        use windows::Win32::System::LibraryLoader::{
            GetModuleHandleW, GetProcAddress, LoadLibraryW,
        };
        use windows::core::{PCSTR, PCWSTR};

        type CheckFwFn =
            unsafe extern "C" fn(*const std::os::raw::c_char) -> *mut std::os::raw::c_char;
        type FreeFn = unsafe extern "C" fn(*mut std::os::raw::c_char);

        static FW_PAIR: std::sync::OnceLock<Option<(CheckFwFn, FreeFn)>> =
            std::sync::OnceLock::new();
        let pair = FW_PAIR.get_or_init(|| unsafe {
            let wide: Vec<u16> = "openedr_cloud.dll\0".encode_utf16().collect();
            let h = GetModuleHandleW(PCWSTR(wide.as_ptr()))
                .or_else(|_| LoadLibraryW(PCWSTR(wide.as_ptr())))
                .ok()?;
            let check_proc = GetProcAddress(h, PCSTR(b"openedr_cloud_check_firewall\0".as_ptr()))?;
            let free_proc = GetProcAddress(h, PCSTR(b"openedr_cloud_free_string\0".as_ptr()))?;
            Some((
                std::mem::transmute::<_, CheckFwFn>(check_proc),
                std::mem::transmute::<_, FreeFn>(free_proc),
            ))
        });

        let (check_fn, free_fn) = (*pair)?;
        let req_str = serde_json::to_string(packet).ok()?;
        let c_req = std::ffi::CString::new(req_str).ok()?;
        let ptr = unsafe { check_fn(c_req.as_ptr()) };
        if ptr.is_null() {
            return None;
        }
        let json_str = unsafe {
            let s = std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned();
            free_fn(ptr);
            s
        };
        return serde_json::from_str::<CloudFirewallVerdict>(&json_str).ok();
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = packet;
        None
    }
}

#[derive(Clone, Debug)]
pub enum WebThreatTargetKind {
    Url,
    Hostname,
    Ip,
}

#[derive(Clone, Debug)]
pub struct WebThreatMatch {
    pub kind: WebThreatTargetKind,
    pub target: String,
    pub reason: String,
}

impl WebThreatMatch {
    pub fn ip(target: String, reason: String) -> Self {
        Self {
            kind: WebThreatTargetKind::Ip,
            target,
            reason,
        }
    }

    pub fn url(target: String, reason: String) -> Self {
        Self {
            kind: WebThreatTargetKind::Url,
            target,
            reason,
        }
    }

    pub fn decision_key(&self) -> String {
        match self.kind {
            WebThreatTargetKind::Ip => format!("website:ip:{}", self.target.trim().to_lowercase()),
            WebThreatTargetKind::Url => {
                format!("website:url:{}", self.target.trim().to_lowercase())
            }
            WebThreatTargetKind::Hostname => {
                format!("website:host:{}", self.target.trim().to_lowercase())
            }
        }
    }
}
