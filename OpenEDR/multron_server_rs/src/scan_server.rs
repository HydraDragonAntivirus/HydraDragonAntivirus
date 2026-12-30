use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use hex::ToHex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{RwLock, Semaphore, mpsc, oneshot};
use tower_http::cors::{Any, CorsLayer};

use crate::budget::ByteBudget;
use crate::cache::{CachedVerdict, Sha, VerdictCache, now_secs, parse_sha};
use crate::config::{CliArgs, app_dir};
use crate::engine_adapter::{ENGINE_NAME, EngineAdapter, ResultMessage};
use crate::events::{Event, EventLog};
use crate::limits::{LimitSettings, LiveLimits};
use crate::ratelimit::{Bucket, RateLimiter};
use crate::scheduler::FairScheduler;
use crate::threat_intel::{RestRateLimiter, ThreatIntelStore};

/// Largest single WebSocket message. Files arrive in 256 KiB chunks and JSON stays small,
/// so nobody can make the server buffer a 100 MB frame.
const MAX_WS_MESSAGE: usize = 1024 * 1024;
/// Uploads slower than this are cut off (stops connections that trickle bytes to hold memory).
const MIN_UPLOAD_BYTES_PER_SEC: i64 = 64 * 1024;
/// Upload window per client = pipeline × this (see `session_loop`).
const UPLOAD_WINDOW_FACTOR: usize = 4;
/// Inline decompression ceiling: small compressed uploads (<= 256 KB) decode
/// directly without competing for `spawn_blocking` threads under heavy load.
const INLINE_DECOMPRESS_MAX: i64 = 256 * 1024;
const REPORT_QUEUE_CAPACITY: usize = 32;
const MAX_REPORT_QUEUE_BYTES: usize = 128 * 1024 * 1024;
const LZMA_UPLOAD_MEM_LIMIT_KB: u32 = 64 * 1024;
const EDR_MAX_REPORT_BYTES: usize = 10 * 1024 * 1024;
const EDR_MAX_SAMPLE_BYTES: usize = 100 * 1024 * 1024;
/// Body limits of the EDR telemetry posts (one behavior record; a flow batch of
/// at most 200 flows; a system report with its process list; lossless event batch).
const EDR_MAX_BEHAVIOR_BYTES: usize = 256 * 1024;
const EDR_MAX_FLOWS_BYTES: usize = 4 * 1024 * 1024;
const EDR_MAX_SYSTEM_BYTES: usize = 2 * 1024 * 1024;
const EDR_MAX_EVENTS_BYTES: usize = 32 * 1024 * 1024;
/// A compressed kill chain upload (decompressed it may reach
/// `edr_telemetry::KILLCHAIN_MAX_JSON_BYTES`).
const EDR_MAX_KILLCHAIN_BYTES: usize = 16 * 1024 * 1024;
/// Per-IP EDR telemetry budgets, one per route. They used to be one shared bucket
/// (30 at once, one every 2 s), but flow batches alone come every 3 s, so flows plus
/// the kill chain uploads used it up and behavior posts got 429: the EDR Telemetry
/// list stayed empty while the client was busy.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum EdrRoute {
    Behavior,
    Flows,
    System,
    Killchain,
    Events,
    ConsoleUi,
    ConsoleAgent,
}

impl EdrRoute {
    /// (burst, refill per second).
    fn budget(self) -> (f64, f64) {
        match self {
            // One post per detection; bursts when a detection storm hits.
            EdrRoute::Behavior => (60.0, 1.0),
            // The client flushes flows every 3 s or on DNS/URL spikes.
            EdrRoute::Flows => (120.0, 2.0),
            // Rare diagnostic reports.
            EdrRoute::System => (5.0, 0.1),
            // A round every 30 min, batches 3 s apart; a 429 only delays it.
            EdrRoute::Killchain => (30.0, 0.5),
            // Continuous lossless EDR/SysOps stream (flushes every 2s or 500 events).
            EdrRoute::Events => (120.0, 4.0),
            // Signed Web Console UI polling & actions (120 req/min sustained, 60 burst).
            EdrRoute::ConsoleUi => (60.0, 2.0),
            // OpenEDR agent console heartbeat (8s interval) & command result posts.
            EdrRoute::ConsoleAgent => (60.0, 2.0),
        }
    }
}

/// 3 = hash-first: the client sends `check` batches of SHA-256s and uploads only the
/// files the server answers with `need_upload`. Version 2 clients (scan only) still work.
pub const PROTOCOL_VERSION: i32 = 3;
const MIN_PROTOCOL_VERSION: i32 = 2;
const REPORT_BURST: f64 = 20.0;
const REPORTS_PER_SEC: f64 = 0.2;

#[derive(Debug, Deserialize)]
struct ClientMessage {
    pub r#type: String,
    #[serde(default)]
    pub version: i32,
    #[serde(default)]
    pub client: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub size: i64,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub items: Vec<CheckItem>,
    /// Client asked for a fresh scan: skip the shared verdict cache.
    #[serde(default)]
    pub rescan: bool,
    /// Upload encoding: "" (raw), "br" (Brotli) or "lzma" (.lzma format). Only sent when hello_ok listed it.
    #[serde(default)]
    pub encoding: String,
    /// Bytes on the wire when `encoding` is set; `size` stays the original size.
    #[serde(default)]
    pub csize: i64,
    #[serde(default)]
    pub note: String,
    /// `report_url`: verdict of the file the download came from
    /// ("malicious" or "suspicious").
    #[serde(default)]
    pub verdict: String,
    /// `report_url`: the page the malicious download was started from.
    #[serde(default)]
    pub page: Option<String>,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub path: String,
    /// `check_registry_content`: the value name under `path` (the key).
    #[serde(default)]
    pub value_name: String,
    /// `check_registry_content`: the value's data, as the EDR client
    /// stringified it (REG_SZ as-is, REG_DWORD/QWORD as decimal text).
    #[serde(default)]
    pub value_data: String,
    /// `check_firewall`: serialized `FirewallCheckRequest`.
    #[serde(default)]
    pub packet: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct CheckItem {
    pub id: i64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub size: i64,
    #[serde(default)]
    pub sha256: String,
    /// Skip the shared verdict cache for this file (client "Rescan").
    #[serde(default)]
    pub rescan: bool,
    /// Folder the file is in, normalized by the client (%USERPROFILE%\...). Optional;
    /// stored for analysts only (see `ThreatInsight::folders`).
    #[serde(default)]
    pub folder: String,
    /// The same folder in full, exactly as on the client (user name included, EULA
    /// version 3), so several user profiles on one computer stay apart. Analysts only.
    #[serde(default)]
    pub path: String,
}

#[derive(Debug, Deserialize)]
pub struct UrlScanRequest {
    pub url: String,
    #[serde(default)]
    pub content: Option<String>,
    /// HTTP status the client saw when it fetched the content (if it did).
    /// Used as a gate: difference rules only run when both sides agree.
    #[serde(default)]
    pub content_status: Option<u16>,
}

#[derive(Debug, Deserialize)]
pub struct UrlScanQuery {
    pub url: String,
}

#[derive(Debug, Serialize)]
struct ErrorMessage<'a> {
    pub r#type: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
    pub message: &'a str,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClientInfo {
    pub id: i64,
    pub address: String,
    pub app: String,
    #[serde(rename = "connectedAt")]
    pub connected_at: chrono::DateTime<Utc>,
    pub scanned: i64,
    pub threats: i64,
    #[serde(rename = "inFlight")]
    pub in_flight: usize,
    pub uploads: i64,
}

type Out = mpsc::UnboundedSender<Message>;

/// A client that asked about a file another client is uploading right now.
/// It gets the verdict when that scan finishes instead of uploading the same bytes.
struct Waiter {
    tx: Out,
    id: i64,
    session: Arc<SessionHandle>,
    name: String,
    size: i64,
}

struct InflightEntry {
    token: u64,
    waiters: Vec<Waiter>,
}

enum Outcome {
    Done(ResultMessage),
    EngineError(String),
    UploadFailed,
}

#[derive(Default)]
pub struct Stats {
    pub checked: AtomicI64,
    pub cache_hits: AtomicI64,
    pub whitelist_hits: AtomicI64,
    pub hash_sig_hits: AtomicI64,
    pub shared_hits: AtomicI64,
    pub uploads: AtomicI64,
    pub bytes_uploaded: AtomicI64,
    /// Upload bytes saved by Brotli (original size - bytes on the wire).
    pub bytes_saved_compression: AtomicI64,
    pub engine_scans: AtomicI64,
    pub engine_crashes: AtomicI64,
    pub rejected_auth: AtomicI64,
}

pub struct ScanServer {
    pub cfg: CliArgs,
    pub engine: Arc<EngineAdapter>,
    pub scheduler: Arc<FairScheduler>,
    pub budget: Arc<ByteBudget>,
    decomp_slots: Arc<Semaphore>,
    pub events: Arc<EventLog>,
    pub cache: VerdictCache,
    pub stats: Stats,
    pub limiter: RateLimiter,
    pub limits: Arc<LiveLimits>,
    pub threat_intel: Arc<ThreatIntelStore>,
    pub rest_limiter: RestRateLimiter,
    /// Analyst IP bans (dashboard, Sources tab).
    pub ip_bans: crate::ip_bans::BanList,
    /// Accepted compressed upload encodings advertised in `hello_ok`.
    pub allow_brotli_upload: std::sync::atomic::AtomicBool,
    pub allow_lzma_upload: std::sync::atomic::AtomicBool,

    inflight: StdMutex<HashMap<Sha, InflightEntry>>,
    next_token: AtomicU64,
    per_ip: StdMutex<HashMap<String, usize>>,
    pub sessions: RwLock<HashMap<i64, Arc<SessionHandle>>>,

    pub next_session_id: AtomicI64,
    pub total_connections: AtomicI64,
    pub total_scanned: AtomicI64,
    pub total_threats: AtomicI64,
    pub total_errors: AtomicI64,
    pub active_connections: AtomicUsize,
    /// Maintenance mode: the listener stays up (health answers), but new
    /// scans are refused with a message while in-flight work finishes.
    /// Unlike stop, clients get an answer instead of a refused connection.
    /// 0 = off, 1 = maintenance, 2 = updating (set by Multron Updater before it
    /// replaces the exe; not saved, so the updated server starts without it),
    /// 3 = getting updated (seamless update: the new version loads next to this one,
    /// scans go on as usual), 4 = switching (the last seconds of a seamless update:
    /// in-flight work finishes, then the new version takes over).
    pub maintenance: std::sync::atomic::AtomicU8,
    /// Seamless update: the new version waiting to take over (see `handoff`).
    pub handoff: crate::handoff::OldSide,
    /// Process boot time for uptime reporting.
    pub boot_time: std::time::Instant,
    /// Background rescan of kept files (dashboard).
    pub rescan: crate::rescan::BulkRescan,
    /// Retrohunt of saved analyst signatures over the kept files (signature room).
    pub retrohunt: crate::retrohunt::RetroHunt,
    /// Moving kept files to another disk or network share (dashboard).
    pub offload: Arc<crate::offload::Offload>,
    /// Copies the database and kept files to the backup archive (main server).
    pub mirror: Arc<crate::archive::Mirror>,
    /// Uploaded files waiting for or inside the engine (dashboard "Scan queue").
    pub scan_queue: Arc<ScanQueueList>,
    /// EDR telemetry (behaviors, flows, threats) posted by OpenEDR clients on the
    /// public API; the dashboard's "EDR Telemetry" tab reads the same store.
    pub edr_telemetry: Arc<crate::edr_telemetry::EdrTelemetryStore>,
    /// Per-IP budget for the EDR telemetry posts (kept apart from `rest_limiter`:
    /// flow batches arrive every few seconds and must not eat the lookup quota).
    edr_telemetry_buckets: StdMutex<HashMap<(String, EdrRoute), Bucket>>,
}

/// One uploaded file waiting for, or inside, the engine (dashboard list).
#[derive(Clone, serde::Serialize)]
pub struct QueuedScan {
    pub id: u64,
    pub file: String,
    pub size: i64,
    pub sha256: String,
    pub client: String,
    pub session: i64,
    pub queued_at: chrono::DateTime<Utc>,
    /// Set when an engine thread picked the file up.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<chrono::DateTime<Utc>>,
}

/// Files received in full and not answered yet: waiting for a scan slot or an engine
/// thread, or being scanned. Entries leave the list when their guard is dropped.
#[derive(Default)]
pub struct ScanQueueList {
    next: AtomicU64,
    map: StdMutex<std::collections::BTreeMap<u64, QueuedScan>>,
}

pub struct ScanQueueGuard {
    list: Arc<ScanQueueList>,
    pub id: u64,
}

impl Drop for ScanQueueGuard {
    fn drop(&mut self) {
        self.list.map.lock().unwrap().remove(&self.id);
    }
}

impl ScanQueueList {
    pub fn add(
        self: &Arc<Self>,
        file: &str,
        size: i64,
        sha256: &str,
        client: &str,
        session: i64,
    ) -> ScanQueueGuard {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.map.lock().unwrap().insert(
            id,
            QueuedScan {
                id,
                file: file.to_string(),
                size,
                sha256: sha256.to_ascii_lowercase(),
                client: client.to_string(),
                session,
                queued_at: Utc::now(),
                started_at: None,
            },
        );
        ScanQueueGuard {
            list: Arc::clone(self),
            id,
        }
    }

    pub fn mark_started(&self, id: u64) {
        if let Some(e) = self.map.lock().unwrap().get_mut(&id) {
            e.started_at = Some(Utc::now());
        }
    }

    /// (being scanned, waiting) — oldest first, at most `limit` of each, plus the totals.
    pub fn snapshot(&self, limit: usize) -> (Vec<QueuedScan>, Vec<QueuedScan>, usize, usize) {
        let g = self.map.lock().unwrap();
        let (mut scanning, mut waiting) = (Vec::new(), Vec::new());
        let (mut ns, mut nw) = (0usize, 0usize);
        for e in g.values() {
            if e.started_at.is_some() {
                ns += 1;
                if scanning.len() < limit {
                    scanning.push(e.clone());
                }
            } else {
                nw += 1;
                if waiting.len() < limit {
                    waiting.push(e.clone());
                }
            }
        }
        (scanning, waiting, ns, nw)
    }
}

pub struct SessionHandle {
    pub id: i64,
    pub address: String,
    pub app: RwLock<String>,
    pub connected_at: chrono::DateTime<Utc>,
    pub scanned: AtomicI64,
    pub threats: AtomicI64,
    pub uploads: AtomicI64,
    pub in_flight: AtomicUsize,
    pub abort_tx: mpsc::Sender<()>,
    pub end_status: RwLock<Option<String>>,
}

impl ScanServer {
    pub fn new_deferred_cache(cfg: &CliArgs) -> VerdictCache {
        let cache_file: Option<PathBuf> = if cfg.cache() && !cfg.no_cache_file {
            Some(app_dir().join("multron_cache.jsonl"))
        } else {
            None
        };
        VerdictCache::new_deferred(
            cfg.cache_entries,
            cfg.cache_days,
            cfg.unknown_cache_hours,
            cache_file,
        )
    }

    pub fn load_cache(cfg: &CliArgs) -> VerdictCache {
        let cache = Self::new_deferred_cache(cfg);
        cache.load_from_disk_now();
        cache
    }

    pub fn new(
        cfg: CliArgs,
        engine: Arc<EngineAdapter>,
        events: Arc<EventLog>,
        threat_intel: Arc<ThreatIntelStore>,
        preloaded_cache: Option<VerdictCache>,
    ) -> Arc<Self> {
        hydradragonclamav::cpu_budget::set_limit(cfg.cpu_budget);
        let scheduler = FairScheduler::new(cfg.workers, cfg.worker_stack_mb);
        let budget = ByteBudget::new(cfg.max_inflight_mb * 1024 * 1024);
        let decomp_slots = Arc::new(Semaphore::new(cfg.workers.max(4)));
        let cache = preloaded_cache.unwrap_or_else(|| Self::load_cache(&cfg));

        let limits = Arc::new(LiveLimits::new(LimitSettings::from_args(&cfg)));
        let limiter = RateLimiter::new(Arc::clone(&limits));
        let rest_limiter = RestRateLimiter::new();

        let allow_brotli_upload = std::sync::atomic::AtomicBool::new(!cfg.no_brotli_upload);
        let allow_lzma_upload =
            std::sync::atomic::AtomicBool::new(cfg.lzma_upload_flag().unwrap_or(false));

        Arc::new(Self {
            limiter,
            limits,
            threat_intel,
            rest_limiter,
            ip_bans: crate::ip_bans::BanList::load(),
            allow_brotli_upload,
            allow_lzma_upload,
            cfg,
            engine,
            scheduler,
            budget,
            decomp_slots,
            events,
            cache,
            stats: Stats::default(),
            inflight: StdMutex::new(HashMap::new()),
            next_token: AtomicU64::new(1),
            per_ip: StdMutex::new(HashMap::new()),
            sessions: RwLock::new(HashMap::new()),
            next_session_id: AtomicI64::new(0),
            total_connections: AtomicI64::new(0),
            total_scanned: AtomicI64::new(0),
            total_threats: AtomicI64::new(0),
            total_errors: AtomicI64::new(0),
            active_connections: AtomicUsize::new(0),
            maintenance: std::sync::atomic::AtomicU8::new(0),
            handoff: crate::handoff::OldSide::default(),
            boot_time: std::time::Instant::now(),
            rescan: crate::rescan::BulkRescan::default(),
            retrohunt: crate::retrohunt::RetroHunt::default(),
            offload: Arc::new(crate::offload::Offload::default()),
            mirror: Arc::new(crate::archive::Mirror::default()),
            scan_queue: Arc::new(ScanQueueList::default()),
            edr_telemetry: crate::edr_telemetry::EdrTelemetryStore::open_unwarmed(&app_dir().join(
                if crate::config::is_archive() {
                    "edr_telemetry.archive.db"
                } else {
                    "edr_telemetry.db"
                },
            )),
            edr_telemetry_buckets: StdMutex::new(HashMap::new()),
        })
    }

    /// One EDR telemetry post to `route` from `ip` allowed? (that route's budget.)
    fn edr_telemetry_allowed(&self, ip: &str, route: EdrRoute) -> bool {
        let (burst, per_sec) = route.budget();
        let mut map = self.edr_telemetry_buckets.lock().unwrap();
        map.entry((ip.to_string(), route))
            .or_insert_with(|| Bucket::full(burst))
            .take(1.0, burst, per_sec)
    }

    /// Seconds since the server process started.
    pub fn uptime_secs(&self) -> u64 {
        self.boot_time.elapsed().as_secs()
    }

    /// True while new scans are refused (maintenance, updating, switching). The
    /// "getting updated" mode of a seamless update does NOT refuse scans.
    pub fn maintenance(&self) -> bool {
        matches!(self.maintenance.load(Ordering::Relaxed), 1 | 2 | 4)
    }

    /// The server is being updated (classic or seamless).
    pub fn updating(&self) -> bool {
        matches!(self.maintenance.load(Ordering::Relaxed), 2..=4)
    }

    /// "off", "maintenance", "updating", "getting_updated" or "switching".
    pub fn maintenance_mode(&self) -> &'static str {
        match self.maintenance.load(Ordering::Relaxed) {
            0 => "off",
            2 => "updating",
            3 => "getting_updated",
            4 => "switching",
            _ => "maintenance",
        }
    }

    /// What clients are told (scans refused, or the seamless update notice).
    pub fn maintenance_message(&self) -> &'static str {
        match self.maintenance.load(Ordering::Relaxed) {
            2 => "Under maintenance: the server is being updated. Try again in a few minutes.",
            3 => "The server is being updated in the background; scans continue as usual.",
            4 => "The server is switching to its updated version. Try again in a few seconds.",
            _ => "Under maintenance. Try again later.",
        }
    }

    /// Flip maintenance mode. In-flight scans finish; new ones are refused
    /// with a message until it is switched back off ("getting_updated" refuses nothing).
    pub fn set_maintenance(&self, mode: &str) {
        self.maintenance
            .store(Self::maintenance_code(mode), Ordering::Relaxed);
    }

    pub fn router(self: &Arc<Self>, path: &str) -> Router {
        let normalized_path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{}", path)
        };

        let cors = CorsLayer::new()
            .allow_origin(Any)
            .allow_methods(Any)
            .allow_headers(Any);

        Router::new()
            .route(&normalized_path, get(ws_handler))
            .route("/health", get(Self::handle_health))
            .route("/api/v1/insights/:sha256", get(handle_hash_insights))
            .route("/api/v1/insights/stats", get(handle_insights_stats))
            .route("/api/v1/dataset/stats", get(handle_dataset_stats))
            .route(
                "/api/v1/stats/ping",
                post(crate::app_stats::handle_app_stats_ping),
            )
            .route(
                "/api/v1/stats/apps",
                get(crate::app_stats::handle_app_stats_get),
            )
            .route("/api/v1/reviews", get(handle_public_reviews))
            .route("/api/v1/report/:sha256", get(handle_file_report))
            .route("/api/v1/similar/:sha256", get(handle_similar))
            .route("/api/v1/feed/daily", get(handle_daily_feed))
            .route("/api/v1/sample/:sha256", get(handle_sample_download))
            .route(
                "/api/v1/disinfect",
                post(handle_disinfect).route_layer(DefaultBodyLimit::max(DISINFECT_MAX_BYTES)),
            )
            .route(
                "/api/v1/client-disinfect",
                post(handle_client_disinfect)
                    .route_layer(DefaultBodyLimit::max(DISINFECT_MAX_BYTES)),
            )
            .route("/api/v1/restore/:sha256", get(handle_restore_download))
            .route(
                "/api/v1/reviews/request/:sha256",
                post(handle_review_request),
            )
            .route(
                "/api/v1/scan/url",
                post(handle_scan_url).get(handle_scan_url_get),
            )
            .route(
                "/api/v1/edr/report",
                post(handle_edr_report).route_layer(DefaultBodyLimit::max(EDR_MAX_REPORT_BYTES)),
            )
            .route(
                "/api/v1/edr/upload/:sha256",
                post(handle_edr_upload).route_layer(DefaultBodyLimit::max(EDR_MAX_SAMPLE_BYTES)),
            )
            // EDR telemetry from OpenEDR clients (the dashboard reads it on its own port).
            .route(
                "/api/v1/edr/telemetry/behavior",
                post(handle_public_edr_behavior)
                    .route_layer(DefaultBodyLimit::max(EDR_MAX_BEHAVIOR_BYTES)),
            )
            .route(
                "/api/v1/edr/telemetry/network-flows",
                post(handle_public_edr_flows)
                    .route_layer(DefaultBodyLimit::max(EDR_MAX_FLOWS_BYTES)),
            )
            .route(
                "/api/v1/edr/telemetry/system",
                post(handle_public_edr_system)
                    .route_layer(DefaultBodyLimit::max(EDR_MAX_SYSTEM_BYTES)),
            )
            .route(
                "/api/v1/edr/telemetry/killchain",
                post(handle_public_edr_killchain)
                    .route_layer(DefaultBodyLimit::max(EDR_MAX_KILLCHAIN_BYTES)),
            )
            .route(
                "/api/v1/edr/telemetry/events",
                post(handle_public_edr_events)
                    .route_layer(DefaultBodyLimit::max(EDR_MAX_EVENTS_BYTES)),
            )
            // Zero-Trust ECDSA P-256 Remote Management Console (viruskov.com/console/)
            .route(
                "/api/v1/edr/console/workspaces",
                post(handle_console_register_workspace),
            )
            .route(
                "/api/v1/edr/console/workspace",
                get(handle_console_get_workspace),
            )
            .route(
                "/api/v1/edr/console/devices/:machine_id/telemetry",
                get(handle_console_device_telemetry),
            )
            .route(
                "/api/v1/edr/console/devices/:machine_id/command",
                post(handle_console_device_command),
            )
            .route(
                "/api/v1/edr/console/devices/:machine_id",
                delete(handle_console_remove_device),
            )
            .route(
                "/api/v1/edr/console/agent/heartbeat",
                post(handle_console_agent_heartbeat),
            )
            .route(
                "/api/v1/edr/console/agent/command-result",
                post(handle_console_agent_result),
            )
            .layer(axum::middleware::from_fn_with_state(
                Arc::clone(self),
                ban_guard,
            ))
            .layer(axum::middleware::from_fn(
                crate::app_stats::track_public_http,
            ))
            .layer(cors)
            .with_state(Arc::clone(self))
    }

    /// Numeric code of a maintenance mode name (unknown names = off).
    pub fn maintenance_code(mode: &str) -> u8 {
        match mode {
            "maintenance" => 1,
            "updating" => 2,
            "getting_updated" => 3,
            "switching" => 4,
            _ => 0,
        }
    }

    /// Liveness: `{status: ok | maintenance, maintenance, maintenanceMode, ...}`.
    async fn handle_health(State(server): State<Arc<ScanServer>>) -> impl IntoResponse {
        axum::Json(serde_json::json!({
            "status": if server.maintenance() { "maintenance" } else { "ok" },
            "maintenance": server.maintenance(),
            "maintenanceMode": server.maintenance_mode(),
            "updating": server.updating(),
            "message": if server.maintenance_mode() != "off" { server.maintenance_message() } else { "" },
            "uptimeSecs": server.uptime_secs(),
            "uptimeTotal": crate::uptime::json(),
            "engine": ENGINE_NAME,
            "protocol": PROTOCOL_VERSION,
            "archive": crate::config::is_archive(),
        }))
    }

    pub async fn get_clients(&self) -> Vec<ClientInfo> {
        let guard = self.sessions.read().await;
        let mut list = Vec::with_capacity(guard.len());
        for sess in guard.values() {
            let app_name = sess.app.read().await.clone();
            list.push(ClientInfo {
                id: sess.id,
                address: sess.address.clone(),
                app: app_name,
                connected_at: sess.connected_at,
                scanned: sess.scanned.load(Ordering::Relaxed),
                threats: sess.threats.load(Ordering::Relaxed),
                in_flight: sess.in_flight.load(Ordering::Relaxed),
                uploads: sess.uploads.load(Ordering::Relaxed),
            });
        }
        list.sort_by_key(|c| c.id);
        list
    }

    /// Closes the open sessions of every address the ban list now covers. Returns how many.
    pub async fn close_banned_sessions(&self) -> usize {
        let guard = self.sessions.read().await;
        let mut n = 0;
        for sess in guard.values() {
            if self.ip_bans.is_banned(&sess.address) {
                let _ = sess.abort_tx.try_send(());
                n += 1;
            }
        }
        n
    }

    pub async fn close_all_sessions(&self) {
        let guard = self.sessions.read().await;
        for sess in guard.values() {
            let _ = sess.abort_tx.try_send(());
        }
    }

    pub fn inflight_files(&self) -> usize {
        self.inflight.lock().unwrap().len()
    }

    pub fn log_info(&self, message: String) {
        self.events
            .add(simple_event("info", None, None, Some(message)));
    }

    /// Verdict without the file: human review, shared verdict cache, then hash
    /// signatures / whitelist. `skip_cache`: client "Rescan" — the human verdict and hash signatures still
    /// apply, the shared cache does not.
    fn known_opts(&self, sha: &Sha, sha_hex: &str, skip_cache: bool) -> Option<ResultMessage> {
        // A completed human review wins over the cache and the engine.
        if let Some(rv) = self.threat_intel.reviews.completed(sha_hex) {
            let verdict = rv.verdict.clone().unwrap_or_else(|| "unknown".into());
            let score = match verdict.as_str() {
                "malicious" => 100.0,
                "suspicious" => 60.0,
                _ => 0.0,
            };
            let detail = if rv.note.is_empty() {
                "Human analysis".to_string()
            } else {
                format!("Human analysis: {}", rv.note)
            };
            let v = CachedVerdict {
                verdict,
                threat: rv.threat_name.clone(),
                detail: Some(detail),
                score,
                at: now_secs(),
            };
            return Some(verdict_message(sha_hex, v, "human_review", "human"));
        }
        if self.cfg.cache() && !skip_cache {
            if let Some(v) = self.cache.get(sha) {
                // Stale: the telemetry says the file has to be scanned again, or a
                // dashboard blacklist override (remove / restore) happened since.
                if (v.verdict != "unknown" && self.threat_intel.needs_new_scan(sha))
                    || self.engine.stale_for_blacklist_overrides(sha_hex, &v)
                {
                    self.cache.forget(&[*sha].into_iter().collect());
                } else {
                    self.stats.cache_hits.fetch_add(1, Ordering::Relaxed);
                    return Some(verdict_message(sha_hex, v, "cache_lookup", "cache"));
                }
            }
        }
        let r = self.engine.hash_lookup(sha, sha_hex)?;
        if r.source == "whitelist" {
            self.stats.whitelist_hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.stats.hash_sig_hits.fetch_add(1, Ordering::Relaxed);
        }
        Some(r)
    }

    pub fn remember(&self, sha: Sha, res: &ResultMessage) {
        if !self.cfg.cache() {
            return;
        }
        self.cache.put(
            sha,
            CachedVerdict {
                verdict: res.verdict.clone(),
                threat: res.threat.clone(),
                detail: res.detail.clone(),
                score: res.score,
                at: now_secs(),
            },
        );
    }

    /// Called once by the session that uploaded a file; answers every client waiting on it.
    fn finish_inflight(&self, sha: &Sha, token: u64, outcome: &Outcome) {
        let waiters = {
            let mut g = self.inflight.lock().unwrap();
            match g.get(sha) {
                Some(e) if e.token == token => g.remove(sha).map(|e| e.waiters).unwrap_or_default(),
                _ => return,
            }
        };
        for w in waiters {
            w.session.in_flight.fetch_sub(1, Ordering::Relaxed);
            match outcome {
                Outcome::Done(res) => {
                    let mut r = res.clone();
                    r.id = w.id;
                    r.scan_ms = 0;
                    r.source = "shared".into();
                    self.stats.shared_hits.fetch_add(1, Ordering::Relaxed);
                    send_json(&w.tx, &r);
                    record_result(self, &w.session, &r, &w.name, w.size);
                }
                Outcome::EngineError(msg) => {
                    send_error(&w.tx, Some(w.id), &format!("scan failed: {msg}"));
                }
                Outcome::UploadFailed => {
                    send_json(
                        &w.tx,
                        &serde_json::json!({"type": "need_upload", "id": w.id}),
                    );
                }
            }
        }
    }

    /// Applies limits edited in the dashboard; returns them as stored (clamped).
    pub fn apply_limits(&self, s: LimitSettings) -> LimitSettings {
        let s = self.limits.set(s);
        self.budget.resize(s.max_inflight_mb * 1024 * 1024);
        s
    }

    fn acquire_ip(&self, ip: &str) -> bool {
        let max = self.limits.max_per_ip();
        let mut g = self.per_ip.lock().unwrap();
        let n = g.entry(ip.to_string()).or_insert(0);
        if max > 0 && *n >= max {
            return false;
        }
        *n += 1;
        true
    }

    fn release_ip(&self, ip: &str) {
        let mut g = self.per_ip.lock().unwrap();
        if let Some(n) = g.get_mut(ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                g.remove(ip);
            }
        }
    }
}

/// Marks a file as "being uploaded/scanned" so identical checks from other clients wait
/// for it. Dropping it without `complete` (disconnect, bad upload) tells them to upload.
struct InflightGuard {
    server: Arc<ScanServer>,
    sha: Sha,
    token: u64,
    owner: bool,
    done: bool,
}

impl InflightGuard {
    fn claim(server: &Arc<ScanServer>, sha: Sha) -> Self {
        let token = server.next_token.fetch_add(1, Ordering::Relaxed);
        let owner = {
            let mut g = server.inflight.lock().unwrap();
            if g.contains_key(&sha) {
                false
            } else {
                g.insert(
                    sha,
                    InflightEntry {
                        token,
                        waiters: Vec::new(),
                    },
                );
                true
            }
        };
        Self {
            server: Arc::clone(server),
            sha,
            token,
            owner,
            done: false,
        }
    }

    fn complete(mut self, outcome: Outcome) {
        self.done = true;
        if self.owner {
            self.server.finish_inflight(&self.sha, self.token, &outcome);
        }
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if !self.done && self.owner {
            self.server
                .finish_inflight(&self.sha, self.token, &Outcome::UploadFailed);
        }
    }
}

/// Refuses analyst-banned addresses on every public route (WebSocket included).
async fn ban_guard(
    State(server): State<Arc<ScanServer>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    // Archive server: read-only, no scans (WebSocket) and no submissions.
    if crate::config::is_archive() {
        let upgrade = req
            .headers()
            .get("upgrade")
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
        if upgrade
            || (req.method() != axum::http::Method::GET
                && req.method() != axum::http::Method::OPTIONS)
        {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [("Content-Type", "application/json"), ("Access-Control-Allow-Origin", "*")],
                r#"{"status":"error","error":"this is the read-only VirusKov archive; scans go to viruskov.com"}"#,
            )
                .into_response();
        }
    }
    let ip = extract_client_ip(addr, req.headers());
    if server.ip_bans.check(&ip).is_some() {
        return (StatusCode::FORBIDDEN, "blocked").into_response();
    }
    next.run(req).await
}

pub(crate) fn extract_client_ip(addr: SocketAddr, headers: &HeaderMap) -> String {
    let mut client_ip = addr.ip().to_string();
    if addr.ip().is_loopback() {
        let header_ip = |name: &str| -> Option<String> {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(',').next())
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.len() <= 64)
                .filter(|s| s.parse::<std::net::IpAddr>().is_ok())
                .map(str::to_string)
        };
        for name in ["cf-connecting-ip", "x-real-ip", "x-forwarded-for"] {
            if let Some(ip) = header_ip(name) {
                client_ip = ip;
                break;
            }
        }
    }
    client_ip
}

/// Public telemetry for one SHA-256 (verdict, prevalence, first/last seen). No folders,
/// names of users or IPs.
async fn handle_hash_insights(
    Path(sha256): Path<String>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(server): State<Arc<ScanServer>>,
) -> Response {
    let client_ip = extract_client_ip(addr, &headers);
    let api_key = headers
        .get("x-api-key")
        .or_else(|| headers.get("authorization"))
        .and_then(|v| v.to_str().ok());

    match server.rest_limiter.check(&client_ip, api_key) {
        Ok(header) => {
            let sha_clean = sha256.trim().to_lowercase();
            if sha_clean.len() != 64 || !sha_clean.chars().all(|c| c.is_ascii_hexdigit()) {
                let err = serde_json::json!({
                    "status": "error",
                    "error": "Invalid SHA-256 hash format. Expected 64 hexadecimal characters."
                });
                return (
                    StatusCode::BAD_REQUEST,
                    [
                        ("Content-Type", "application/json"),
                        ("Access-Control-Allow-Origin", "*"),
                    ],
                    serde_json::to_string(&err).unwrap(),
                )
                    .into_response();
            }

            let review = server.threat_intel.reviews.get(&sha_clean);
            let sha_hist = sha_clean.clone();
            let human = review.as_ref().map(|r| r.to_public_json());
            let human_verdict = review
                .as_ref()
                .filter(|r| r.is_completed())
                .and_then(|r| r.verdict.clone());
            let human_threat = review
                .as_ref()
                .filter(|r| r.is_completed())
                .and_then(|r| r.threat_name.clone());
            let vt = crate::human_review::virustotal_url(&sha_clean);

            if let Some(insight) = server.threat_intel.get(&sha_clean) {
                let private = crate::private_samples::is_private(&sha_clean);
                let not_scanned = human_verdict.is_none() && insight.not_scanned_since.is_some();
                let engine_verdict = if not_scanned {
                    "unknown"
                } else {
                    insight.verdict.as_str()
                };
                let final_verdict = human_verdict
                    .clone()
                    .unwrap_or_else(|| engine_verdict.to_string());
                let threat_name = if not_scanned {
                    None
                } else if human_verdict.is_some() {
                    human_threat.clone()
                } else {
                    insight.threat_name.as_ref().map(|t| t.to_string())
                };
                let response = serde_json::json!({
                    "status": "success",
                    "sha256": insight.sha256,
                    // Final verdict: the human one when an analyst has answered.
                    "verdict": final_verdict,
                    "verdict_source": if human_verdict.is_some() { "human" } else { "engine" },
                    "scan_status": if not_scanned { "not_scanned" } else { "scanned" },
                    "history": crate::verdict_history::public_json(&crate::verdict_history::get(&sha_hist)),
                    "engine_verdict": engine_verdict,
                    "human_analysis": human,
                    "virustotal": vt,
                    "classification": classification_json(&final_verdict, threat_name.as_deref()),
                    // A human verdict replaces the engine name too: a clean review must not keep the engine detection name.
                    "threat_name": threat_name,
                    "first_seen": insight.first_seen,
                    "last_seen": insight.last_seen,
                    "seen_count": insight.seen_count,
                    "prevalence": insight.prevalence(),
                    "file_names": if private { Vec::new() } else { insight.file_names.clone() },
                    "file_size": insight.file_size,
                    "score": if not_scanned { 0.0 } else { insight.score },
                    "private": private,
                    "threat_intelligence": {
                        "engine": ENGINE_NAME,
                        "feed": "VirusKov Community Telemetry",
                        "prevalence_level": insight.prevalence()
                    }
                });

                (
                    StatusCode::OK,
                    [
                        ("Content-Type", "application/json"),
                        ("Access-Control-Allow-Origin", "*"),
                        ("X-RateLimit-Limit", &header.limit.to_string()),
                        ("X-RateLimit-Remaining", &header.remaining.to_string()),
                    ],
                    serde_json::to_string_pretty(&response).unwrap(),
                )
                    .into_response()
            } else {
                let response = serde_json::json!({
                    "status": "not_found",
                    "sha256": sha_clean,
                    "verdict": human_verdict.clone().unwrap_or_else(|| "unknown".into()),
                    "verdict_source": if human_verdict.is_some() { "human" } else { "engine" },
                    "history": crate::verdict_history::public_json(&crate::verdict_history::get(&sha_hist)),
                    "human_analysis": human,
                    "virustotal": vt,
                    "seen_count": 0,
                    "prevalence": "not_seen",
                    "message": "Hash has not been observed in VirusKov telemetry",
                    "threat_intelligence": {
                        "engine": ENGINE_NAME,
                        "feed": "VirusKov Community Telemetry"
                    }
                });

                (
                    StatusCode::NOT_FOUND,
                    [
                        ("Content-Type", "application/json"),
                        ("Access-Control-Allow-Origin", "*"),
                        ("X-RateLimit-Limit", &header.limit.to_string()),
                        ("X-RateLimit-Remaining", &header.remaining.to_string()),
                    ],
                    serde_json::to_string_pretty(&response).unwrap(),
                )
                    .into_response()
            }
        }
        Err(retry_after) => {
            let error_json = serde_json::json!({
                "status": "error",
                "error": "Too Many Requests",
                "message": "VirusKov Threat Insights rate limit exceeded (10 requests/min). Please slow down.",
                "retry_after_seconds": retry_after
            });

            (
                StatusCode::TOO_MANY_REQUESTS,
                [
                    ("Content-Type", "application/json"),
                    ("Access-Control-Allow-Origin", "*"),
                    ("Retry-After", &retry_after.to_string()),
                    ("X-RateLimit-Limit", "10"),
                    ("X-RateLimit-Remaining", "0"),
                ],
                serde_json::to_string(&error_json).unwrap(),
            )
                .into_response()
        }
    }
}

/// `ThreatIntelStore::type_stats` walks every record; the website polls, so cache it.
/// A public statistic that is expensive to compute (a walk over every hash the
/// threat-intel store knows). It used to be recomputed inside the request of the first
/// visitor after it expired, with the cache mutex held: that visitor waited for the
/// whole walk (over 90 s on the live server) and every request behind it queued on the
/// mutex, so the website's statistics page "did not answer".
///
/// Now a request never computes it: it gets the value at once, and when that value is
/// older than `max_age` one background thread recomputes it (stale-while-revalidate).
/// Only the very first call, before any value exists, waits for the computation
/// (`warm_public_stats` makes that happen at startup instead of on a visitor).
struct SwrCache<T> {
    value: StdMutex<Option<(std::time::Instant, T)>>,
    /// Serialises the first computation; later refreshes are guarded by `refreshing`.
    first: StdMutex<()>,
    refreshing: std::sync::atomic::AtomicBool,
}

impl<T: Clone + Send + 'static> SwrCache<T> {
    const fn new() -> Self {
        Self {
            value: StdMutex::new(None),
            first: StdMutex::new(()),
            refreshing: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn clear(&'static self) {
        *self.value.lock().unwrap() = None;
    }

    fn get_or_warm(
        &'static self,
        server: &Arc<ScanServer>,
        max_age: Duration,
        fallback: impl FnOnce() -> T,
        compute: fn(&ScanServer) -> T,
    ) -> T {
        use std::sync::atomic::Ordering;
        if let Some((t, v)) = self.value.lock().unwrap().as_ref() {
            if t.elapsed() >= max_age && !self.refreshing.swap(true, Ordering::AcqRel) {
                let srv = Arc::clone(server);
                let spawned = std::thread::Builder::new()
                    .name("public-stats".into())
                    .spawn(move || {
                        let v = compute(&srv);
                        *self.value.lock().unwrap() = Some((std::time::Instant::now(), v));
                        self.refreshing.store(false, Ordering::Release);
                    });
                if spawned.is_err() {
                    self.refreshing.store(false, Ordering::Release);
                }
            }
            return v.clone();
        }
        if !self.refreshing.swap(true, Ordering::AcqRel) {
            let srv = Arc::clone(server);
            let spawned = std::thread::Builder::new()
                .name("public-stats".into())
                .spawn(move || {
                    let v = compute(&srv);
                    *self.value.lock().unwrap() = Some((std::time::Instant::now(), v));
                    self.refreshing.store(false, Ordering::Release);
                });
            if spawned.is_err() {
                self.refreshing.store(false, Ordering::Release);
            }
        }
        fallback()
    }

    fn get(
        &'static self,
        server: &Arc<ScanServer>,
        max_age: Duration,
        compute: fn(&ScanServer) -> T,
    ) -> T {
        use std::sync::atomic::Ordering;
        if let Some((t, v)) = self.value.lock().unwrap().as_ref() {
            if t.elapsed() >= max_age && !self.refreshing.swap(true, Ordering::AcqRel) {
                let srv = Arc::clone(server);
                let spawned = std::thread::Builder::new()
                    .name("public-stats".into())
                    .spawn(move || {
                        let v = compute(&srv);
                        *self.value.lock().unwrap() = Some((std::time::Instant::now(), v));
                        self.refreshing.store(false, Ordering::Release);
                    });
                if spawned.is_err() {
                    self.refreshing.store(false, Ordering::Release);
                }
            }
            return v.clone();
        }
        // Nothing computed yet: one caller computes, the others wait for it here
        // rather than each walking the store at the same time.
        let _first = self.first.lock().unwrap();
        if let Some((_, v)) = self.value.lock().unwrap().as_ref() {
            return v.clone();
        }
        let v = compute(server);
        *self.value.lock().unwrap() = Some((std::time::Instant::now(), v.clone()));
        v
    }
}

static TYPE_STATS: SwrCache<serde_json::Value> = SwrCache::new();
static ABSENT_UNKNOWN: SwrCache<usize> = SwrCache::new();
static INTEL_STATS: SwrCache<crate::threat_intel::ThreatIntelStats> = SwrCache::new();
static HUMAN_STATS: SwrCache<serde_json::Value> = SwrCache::new();
static DATASET_STATS: SwrCache<serde_json::Value> = SwrCache::new();
const PUBLIC_STATS_MAX_AGE: Duration = Duration::from_secs(60);

/// Drops all cached public statistics so the next warm/request recomputes fresh merged values.
pub fn invalidate_public_stats() {
    INTEL_STATS.clear();
    ABSENT_UNKNOWN.clear();
    TYPE_STATS.clear();
    HUMAN_STATS.clear();
    DATASET_STATS.clear();
}

/// Recomputes `ABSENT_UNKNOWN` immediately after `kept_index` finishes warming.
pub fn refresh_absent_unknown(server: &Arc<ScanServer>) {
    if !server.threat_intel.reviews.is_loaded() || !server.engine.is_kept_index_warm() {
        return;
    }
    ABSENT_UNKNOWN.clear();
    let _ = cached_absent_unknown(server);
}

/// Fills every public-statistics cache on a background thread, so the first website
/// visitor after a start gets numbers at once instead of waiting for the walks.
pub fn warm_public_stats(server: &Arc<ScanServer>) {
    invalidate_public_stats();
    let srv = Arc::clone(server);
    let _ = std::thread::Builder::new()
        .name("public-stats-warm".into())
        .spawn(move || {
            let t = std::time::Instant::now();
            let _ = cached_intel_stats(&srv);
            let _ = cached_absent_unknown(&srv);
            let _ = cached_type_stats(&srv);
            let _ = cached_human_stats(&srv);
            let _ = cached_dataset_stats(&srv);
            eprintln!(
                "[stats] public statistics ready in {} ms",
                t.elapsed().as_millis()
            );
        });
}

/// Human / AI review numbers for the website (`ReviewStore::public_stats` walks
/// every review; it ran on the async runtime on every request).
fn cached_human_stats(server: &Arc<ScanServer>) -> serde_json::Value {
    HUMAN_STATS.get(server, PUBLIC_STATS_MAX_AGE, |s| {
        s.threat_intel.reviews.public_stats()
    })
}

pub fn cached_type_stats(server: &Arc<ScanServer>) -> serde_json::Value {
    TYPE_STATS.get(server, PUBLIC_STATS_MAX_AGE, |s| {
        s.threat_intel.type_stats(7)
    })
}

/// Unknown hashes whose file the server does not have (never uploaded, dropped by the
/// quota, offloaded). They are left out of the public statistics: nothing was analysed.
/// Cached for 60 s like the type statistics.
fn cached_absent_unknown(server: &Arc<ScanServer>) -> usize {
    if !server.engine.is_kept_index_warm() || !server.threat_intel.reviews.is_loaded() {
        return server.threat_intel.last_absent_unknown();
    }
    ABSENT_UNKNOWN.get(server, PUBLIC_STATS_MAX_AGE, |s| {
        let n = s
            .threat_intel
            .unknown_hashes()
            .iter()
            .filter(|h| !s.engine.is_kept_in_index(h))
            .count();
        s.threat_intel.remember_absent_unknown(n);
        n
    })
}

/// The matched signature names are for the dashboard only.
fn public_type_stats(mut v: serde_json::Value) -> serde_json::Value {
    for k in ["all", "recent"] {
        if let Some(o) = v.get_mut(k).and_then(|x| x.as_object_mut()) {
            o.remove("signatures");
        }
    }
    v
}

/// Public telemetry totals for the website statistics page.
fn cached_intel_stats(server: &Arc<ScanServer>) -> crate::threat_intel::ThreatIntelStats {
    INTEL_STATS.get(server, PUBLIC_STATS_MAX_AGE, |s| s.threat_intel.stats())
}

async fn handle_insights_stats(State(server): State<Arc<ScanServer>>) -> Response {
    // Never block HTTP callers on cold startup HDD scans, and never serve/cache raw
    // unmerged engine counts while human reviews are still loading from disk.
    let reviews_ready = server.threat_intel.reviews.is_loaded();
    let (stats, absent, types, human, cache_control) = if !reviews_ready {
        let stats = server
            .threat_intel
            .last_effective_stats()
            .unwrap_or_default();
        let absent = server
            .threat_intel
            .last_absent_unknown()
            .min(stats.unknown_count);
        (
            stats,
            absent,
            serde_json::json!({}),
            serde_json::json!({}),
            "no-store",
        )
    } else {
        let stats = INTEL_STATS.get_or_warm(
            &server,
            PUBLIC_STATS_MAX_AGE,
            || {
                server
                    .threat_intel
                    .last_effective_stats()
                    .unwrap_or_default()
            },
            |s| s.threat_intel.stats(),
        );
        let absent = if server.engine.is_kept_index_warm() {
            ABSENT_UNKNOWN
                .get_or_warm(
                    &server,
                    PUBLIC_STATS_MAX_AGE,
                    || server.threat_intel.last_absent_unknown(),
                    |s| {
                        let n = s
                            .threat_intel
                            .unknown_hashes()
                            .iter()
                            .filter(|h| !s.engine.is_kept_in_index(h))
                            .count();
                        s.threat_intel.remember_absent_unknown(n);
                        n
                    },
                )
                .min(stats.unknown_count)
        } else {
            server
                .threat_intel
                .last_absent_unknown()
                .min(stats.unknown_count)
        };
        let types = TYPE_STATS.get_or_warm(
            &server,
            PUBLIC_STATS_MAX_AGE,
            || serde_json::json!({}),
            |s| s.threat_intel.type_stats(7),
        );
        let human = HUMAN_STATS.get_or_warm(
            &server,
            PUBLIC_STATS_MAX_AGE,
            || serde_json::json!({}),
            |s| s.threat_intel.reviews.public_stats(),
        );
        (stats, absent, types, human, "public, max-age=5")
    };
    let response = serde_json::json!({
        "status": "success",
        "engine": ENGINE_NAME,
        "feed": "VirusKov Community Telemetry",
        // Public numbers only (no analyst names); the dashboard has the full stats.
        "human_analysis": human,
        // Malicious + suspicious files by malware type (all time and last 7 days).
        "types": public_type_stats(types),
        "telemetry": {
            // Unknown hashes without a file on the server are not counted.
            "total_unique_hashes": stats.total_unique_hashes.saturating_sub(absent),
            "total_sightings": stats.total_sightings,
            "verdicts": {
                "malicious": stats.malicious_count,
                "suspicious": stats.suspicious_count,
                "clean": stats.clean_count,
                "possible_clean": stats.possible_clean_count,
                "unknown": stats.unknown_count.saturating_sub(absent),
            }
        }
    });
    (
        StatusCode::OK,
        [
            ("Content-Type", "application/json"),
            ("Access-Control-Allow-Origin", "*"),
            ("Cache-Control", cache_control),
        ],
        serde_json::to_string_pretty(&response).unwrap(),
    )
        .into_response()
}

/// The scan WebSocket used by Multron Win Cleaner and the other clients (hello, check,
/// scan, scan_url; see API.md).
async fn ws_handler(
    ws: WebSocketUpgrade,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(server): State<Arc<ScanServer>>,
) -> Response {
    let client_ip = extract_client_ip(addr, &headers);

    // Banned addresses and connection floods are refused before the upgrade (cheap 429).
    if let Err(msg) = server.limiter.on_connect(&client_ip) {
        return (StatusCode::TOO_MANY_REQUESTS, msg).into_response();
    }

    ws.max_message_size(MAX_WS_MESSAGE)
        .max_frame_size(MAX_WS_MESSAGE)
        .on_upgrade(move |socket| handle_socket(socket, server, client_ip))
}

async fn reject(mut socket: WebSocket, msg: &str) {
    let err = ErrorMessage {
        r#type: "error",
        id: None,
        message: msg,
    };
    let _ = socket
        .send(Message::Text(
            serde_json::to_string(&err).unwrap_or_default(),
        ))
        .await;
    let _ = socket.close().await;
}

async fn handle_socket(socket: WebSocket, server: Arc<ScanServer>, client_ip: String) {
    let current = server.active_connections.fetch_add(1, Ordering::SeqCst);
    if current >= server.limits.max_conns() {
        server.active_connections.fetch_sub(1, Ordering::SeqCst);
        reject(socket, "server busy, try again later").await;
        return;
    }
    if !server.acquire_ip(&client_ip) {
        server.active_connections.fetch_sub(1, Ordering::SeqCst);
        reject(socket, "too many connections from this address").await;
        return;
    }

    let session_id = server.next_session_id.fetch_add(1, Ordering::SeqCst) + 1;
    server.total_connections.fetch_add(1, Ordering::Relaxed);

    let (abort_tx, mut abort_rx) = mpsc::channel(1);
    let session_handle = Arc::new(SessionHandle {
        id: session_id,
        address: client_ip.clone(),
        app: RwLock::new(String::new()),
        connected_at: Utc::now(),
        scanned: AtomicI64::new(0),
        threats: AtomicI64::new(0),
        uploads: AtomicI64::new(0),
        in_flight: AtomicUsize::new(0),
        abort_tx,
        end_status: RwLock::new(None),
    });

    server
        .sessions
        .write()
        .await
        .insert(session_id, Arc::clone(&session_handle));

    server.events.add(simple_event(
        "connect",
        Some(session_id),
        Some(client_ip.clone()),
        None,
    ));

    let run_res = tokio::select! {
        res = run_session(socket, Arc::clone(&server), Arc::clone(&session_handle)) => res,
        _ = abort_rx.recv() => Ok(()),
    };

    server.active_connections.fetch_sub(1, Ordering::SeqCst);
    server.release_ip(&client_ip);
    server.sessions.write().await.remove(&session_id);

    let ending = match session_handle.end_status.read().await.as_deref() {
        Some("completed") => "finished",
        Some("cancelled") => "cancelled by user",
        _ => "connection dropped",
    };
    let mut msg = format!(
        "{}: {} file(s) answered, {} uploaded",
        ending,
        session_handle.scanned.load(Ordering::Relaxed),
        session_handle.uploads.load(Ordering::Relaxed)
    );
    if let Err(e) = run_res {
        msg.push_str(&format!(", {}", e));
    }
    server.events.add(simple_event(
        "disconnect",
        Some(session_id),
        Some(client_ip),
        Some(msg),
    ));
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn run_session(
    socket: WebSocket,
    server: Arc<ScanServer>,
    session: Arc<SessionHandle>,
) -> Result<(), String> {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (out, mut outgoing_rx) = mpsc::unbounded_channel::<Message>();

    let writer_task = tokio::spawn(async move {
        while let Some(msg) = outgoing_rx.recv().await {
            if ws_tx.send(msg).await.is_err() {
                break;
            }
        }
        let _ = ws_tx.close().await;
    });

    // Keeps proxies / the Cloudflare tunnel from closing an idle connection.
    let ping_tx = out.clone();
    let ping_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(20));
        loop {
            interval.tick().await;
            if ping_tx.send(Message::Ping(Vec::new())).is_err() {
                break;
            }
        }
    });

    let result = session_loop(&mut ws_rx, &out, &server, &session).await;

    ping_task.abort();
    drop(out);
    // Scans still in the engine hold their own sender clone; wait for them a while.
    let _ = tokio::time::timeout(Duration::from_secs(600), writer_task).await;
    result
}

async fn session_loop(
    ws_rx: &mut futures_util::stream::SplitStream<WebSocket>,
    out: &Out,
    server: &Arc<ScanServer>,
    session: &Arc<SessionHandle>,
) -> Result<(), String> {
    // 1. Handshake
    let hello = match tokio::time::timeout(Duration::from_secs(10), ws_rx.next()).await {
        Ok(Some(Ok(Message::Text(t)))) => match serde_json::from_str::<ClientMessage>(&t) {
            Ok(m) => m,
            Err(e) => {
                server.limiter.strike(&session.address);
                return Err(format!("invalid hello JSON: {}", e));
            }
        },
        _ => {
            return Err("handshake timeout or connection closed".to_string());
        }
    };

    if hello.r#type != "hello" {
        send_error(out, None, "expected hello");
        return Err(format!("unexpected first message: {}", hello.r#type));
    }
    if hello.version < MIN_PROTOCOL_VERSION || hello.version > PROTOCOL_VERSION {
        let err = format!(
            "unsupported protocol version {} (server speaks {}), please update Multron Win Cleaner",
            hello.version, PROTOCOL_VERSION
        );
        send_error(out, None, &err);
        return Err(err);
    }
    if !server.cfg.token.is_empty()
        && !constant_time_eq(hello.token.as_bytes(), server.cfg.token.as_bytes())
    {
        server.stats.rejected_auth.fetch_add(1, Ordering::Relaxed);
        server.limiter.strike(&session.address);
        send_error(out, None, "invalid token");
        return Err("invalid token".into());
    }
    if !server.engine.ready() {
        send_error(
            out,
            None,
            "the scan engine is still loading, try again in a minute",
        );
        return Err("engine not ready".into());
    }

    *session.app.write().await = hello.client.chars().take(64).collect();
    crate::app_stats::record_ping_bg(hello.client.clone(), format!("ip:{}", session.address));
    let pipeline = server.limits.pipeline().max(1);

    let mut encodings: Vec<&'static str> = Vec::with_capacity(2);
    if server.allow_brotli_upload.load(Ordering::Relaxed) {
        encodings.push("br");
    }
    if server.allow_lzma_upload.load(Ordering::Relaxed) {
        encodings.push("lzma");
    }

    send_json(
        out,
        &serde_json::json!({
            "type": "hello_ok",
            "version": PROTOCOL_VERSION,
            "engine": ENGINE_NAME,
            "pipeline": pipeline,
            "checkBatch": server.limits.max_check_batch(),
            "checksPerSec": server.limits.checks_per_sec(),
            "maxMB": server.limits.max_mb(),
            // Compressed uploads the client may use (it falls back to raw otherwise).
            "encodings": encodings,
            // Seamless update in progress: scans go on; the connection is moved to the
            // new version in a few seconds (reconnect when it closes).
            "updating": server.updating(),
            "features": ["report_fp", "report_fn", "report_url"],
        }),
    );

    // `window`: files one client may have uploading or waiting for a result. It is wider
    // than `scan_slots` so the next uploads stream in while earlier files are being
    // scanned (before, the upload of file N+1 waited for a scan to finish, which made the
    // upload rate look like ~0.3 MB/s). Memory stays bounded by the shared budget.
    let slots = Arc::new(Semaphore::new(pipeline * UPLOAD_WINDOW_FACTOR));
    // `scan_slots`: files one client may have in the engine at the same time.
    let scan_slots = Arc::new(Semaphore::new(pipeline));

    // Per-connection flood limits (one second of burst headroom on top of the rate).
    // Rates are read on every message, so a change in the dashboard applies at once.
    let msg_rate = || server.limits.msgs_per_sec() as f64;
    let check_rate = || server.limits.checks_per_sec() as f64;
    // Scans (file uploads) are more expensive than hash checks: cap them by the same
    // per-connection rate so one client cannot flood the engine with tiny/empty files.
    let scan_rate = || server.limits.checks_per_sec() as f64;
    let mut msg_bucket = Bucket::full(msg_rate() * 2.0);
    let mut check_bucket = Bucket::full(check_rate() * 2.0);
    let mut scan_bucket = Bucket::full(scan_rate() * 2.0);
    let mut report_bucket = Bucket::full(REPORT_BURST);
    let flood = |what: &str| {
        server.limiter.strike(&session.address);
        send_error(out, None, &format!("too many {what}, slow down"));
        Err(format!("flood: too many {what}"))
    };

    // 2. Requests
    loop {
        let msg = match tokio::time::timeout(Duration::from_secs(600), ws_rx.next()).await {
            Ok(Some(Ok(Message::Text(t)))) => {
                if !msg_bucket.take(1.0, msg_rate() * 2.0, msg_rate()) {
                    return flood("messages");
                }
                match serde_json::from_str::<ClientMessage>(&t) {
                    Ok(m) => m,
                    Err(e) => {
                        server.limiter.strike(&session.address);
                        return Err(format!("invalid JSON message: {}", e));
                    }
                }
            }
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) => break,
            Ok(Some(Ok(Message::Ping(_)))) | Ok(Some(Ok(Message::Pong(_)))) => {
                if !msg_bucket.take(1.0, msg_rate() * 2.0, msg_rate()) {
                    return flood("messages");
                }
                continue;
            }
            Ok(Some(Ok(Message::Binary(_)))) => {
                server.limiter.strike(&session.address);
                send_error(out, None, "unexpected binary data");
                return Err("binary data without send_file".into());
            }
            Ok(Some(Err(e))) => return Err(e.to_string()),
            Err(_) => return Err("idle timeout".into()),
        };

        match msg.r#type.as_str() {
            "check" => {
                if !check_bucket.take(
                    msg.items.len().max(1) as f64,
                    check_rate() * 2.0,
                    check_rate(),
                ) {
                    return flood("hash checks");
                }
                let items = msg.items;
                let max_bytes = server.limits.max_bytes();
                if tokio::runtime::Handle::current().runtime_flavor()
                    == tokio::runtime::RuntimeFlavor::MultiThread
                {
                    tokio::task::block_in_place(|| {
                        handle_check(server, session, out, items, max_bytes)
                    })?
                } else {
                    handle_check(server, session, out, items, max_bytes)?
                }
            }
            "scan" => {
                if server.maintenance() {
                    send_error(out, Some(msg.id), server.maintenance_message());
                } else if !scan_bucket.take(1.0, scan_rate() * 2.0, scan_rate()) {
                    return flood("scans");
                } else {
                    handle_scan(
                        ws_rx,
                        out,
                        server,
                        session,
                        &slots,
                        &scan_slots,
                        msg,
                        server.limits.max_bytes(),
                    )
                    .await?;
                }
            }
            "scan_url" => {
                if server.maintenance() {
                    send_error(out, Some(msg.id), server.maintenance_message());
                    continue;
                }
                let target_url = msg.url.unwrap_or(msg.name);
                match execute_url_scan(server, &target_url, None, None).await {
                    Ok(ecs_val) => {
                        let res_msg = serde_json::json!({
                            "type": "url_result",
                            "id": msg.id,
                            "result": ecs_val,
                        });
                        send_json(out, &res_msg);
                    }
                    Err(err) => send_error(out, Some(msg.id), &err),
                }
            }
            "intel" => {
                // Firewall reputation lookup: answered from local data only
                // (SSLBL store / engine rules + CIDR). No DNS, no page fetch —
                // a full `scan_url` takes seconds per target and, since this
                // loop is serial per connection, starved everything queued
                // behind it (file checks timed out client-side).
                let target = msg.url.unwrap_or(msg.name);
                match intel_lookup(server, &target) {
                    Ok(result) => {
                        let res_msg = serde_json::json!({
                            "type": "intel_result",
                            "id": msg.id,
                            "result": result,
                        });
                        send_json(out, &res_msg);
                    }
                    Err(err) => send_error(out, Some(msg.id), &err),
                }
            }
            "get_firewall_monitored_sites" => {
                let mut sites = crate::firewall_rules::monitored_sites();
                for host in crate::url_intel::blacklisted_hosts() {
                    if !sites.iter().any(|s| s.eq_ignore_ascii_case(&host)) {
                        sites.push(host);
                    }
                }
                let res_msg = serde_json::json!({
                    "type": "firewall_monitored_sites_result",
                    "id": msg.id,
                    "sites": sites,
                });
                send_json(out, &res_msg);
            }
            "check_firewall" => {
                let packet_val = msg.packet.unwrap_or(serde_json::Value::Null);
                match serde_json::from_value::<crate::firewall_rules::FirewallCheckRequest>(
                    packet_val,
                ) {
                    Ok(req) => {
                        let result = crate::url_intel::match_firewall_blacklist(&req)
                            .unwrap_or_else(|| crate::firewall_rules::evaluate(&req));
                        let res_msg = serde_json::json!({
                            "type": "firewall_result",
                            "id": msg.id,
                            "result": result,
                        });
                        send_json(out, &res_msg);
                    }
                    Err(err) => send_error(out, Some(msg.id), &format!("check_firewall: {err}")),
                }
            }
            "check_registry" => {
                if server.maintenance() {
                    send_error(out, Some(msg.id), server.maintenance_message());
                    continue;
                }
                let path = if !msg.path.is_empty() {
                    msg.path
                } else if !msg.name.is_empty() {
                    msg.name
                } else if let Some(first) = msg.items.first() {
                    first.path.clone()
                } else {
                    String::new()
                };
                match server.engine.check_registry_with_detail(&path) {
                    Ok((report, detail)) => {
                        let mut res_msg = serde_json::json!({
                            "type": "registry_result",
                            "id": msg.id,
                            "result": report,
                        });
                        // Which registry rule matched, for the client's alert text.
                        // Only present on a match with a titled rule, so older
                        // clients see exactly the message they always did.
                        if let Some((title, description)) = detail {
                            res_msg["rule_title"] = serde_json::Value::String(title);
                            if !description.is_empty() {
                                res_msg["rule_description"] =
                                    serde_json::Value::String(description);
                            }
                        }
                        send_json(out, &res_msg);
                    }
                    Err(err) => send_error(out, Some(msg.id), &err),
                }
            }
            "check_registry_content" => {
                if server.maintenance() {
                    send_error(out, Some(msg.id), server.maintenance_message());
                    continue;
                }
                let path = if !msg.path.is_empty() {
                    msg.path
                } else {
                    msg.name
                };
                match server
                    .engine
                    .check_registry_content(&path, &msg.value_name, &msg.value_data)
                {
                    Ok(report) => {
                        let res_msg = serde_json::json!({
                            "type": "registry_content_result",
                            "id": msg.id,
                            "result": report,
                        });
                        send_json(out, &res_msg);
                    }
                    Err(err) => send_error(out, Some(msg.id), &err),
                }
            }
            "get_registry_targets" => {
                if server.maintenance() {
                    send_error(out, Some(msg.id), server.maintenance_message());
                    continue;
                }
                match server.engine.get_registry_targets() {
                    Ok(targets) => {
                        let res_msg = serde_json::json!({
                            "type": "registry_targets_result",
                            "id": msg.id,
                            "targets": targets,
                        });
                        send_json(out, &res_msg);
                    }
                    Err(err) => send_error(out, Some(msg.id), &err),
                }
            }
            "scan_system_events" => {
                if server.maintenance() {
                    send_error(out, Some(msg.id), server.maintenance_message());
                    continue;
                }
                match server.engine.scan_system_events() {
                    Ok(matches) => {
                        let res_msg = serde_json::json!({
                            "type": "evtx_result",
                            "id": msg.id,
                            "matches": matches,
                        });
                        send_json(out, &res_msg);
                    }
                    Err(err) => send_error(out, Some(msg.id), &err),
                }
            }
            "scan_evtx" => {
                if server.maintenance() {
                    send_error(out, Some(msg.id), server.maintenance_message());
                } else {
                    handle_scan_evtx(
                        ws_rx,
                        out,
                        server,
                        session,
                        &slots,
                        msg,
                        server.limits.max_bytes(),
                    )
                    .await?;
                }
            }
            "report_fp" | "report_fn" | "report_url" => {
                if !report_bucket.take(1.0, REPORT_BURST, REPORTS_PER_SEC) {
                    send_error(
                        out,
                        Some(msg.id),
                        "too many reports, try again in a few minutes",
                    );
                    continue;
                }
                if msg.r#type == "report_url" {
                    handle_url_report(server, session, out, &msg);
                } else {
                    handle_verdict_report(server, session, out, &msg, msg.r#type == "report_fn");
                }
            }
            "session_end" => {
                let status = match msg.status.as_str() {
                    "completed" => "completed",
                    "cancelled" | "canceled" => "cancelled",
                    _ => "completed",
                };
                *session.end_status.write().await = Some(status.to_string());
            }
            other => {
                server.limiter.strike(&session.address);
                send_error(out, None, "unknown message type");
                return Err(format!("unexpected message: {other}"));
            }
        }
    }
    Ok(())
}

/// Answers a batch of hashes: `result` when the verdict is already known, nothing yet
/// when another client is uploading the same file, `need_upload` otherwise.
fn handle_check(
    server: &Arc<ScanServer>,
    session: &Arc<SessionHandle>,
    out: &Out,
    items: Vec<CheckItem>,
    max_bytes: i64,
) -> Result<(), String> {
    if items.len() > server.limits.max_check_batch() {
        send_error(out, None, "check batch too large");
        return Err(format!("check batch of {} items", items.len()));
    }
    for it in items {
        if it.id <= 0 {
            continue;
        }
        server.stats.checked.fetch_add(1, Ordering::Relaxed);
        let sha_hex = it.sha256.trim().to_ascii_uppercase();
        let Some(sha) = parse_sha(&sha_hex) else {
            send_error(out, Some(it.id), "invalid sha256");
            continue;
        };
        let name: String = it.name.chars().take(260).collect();

        if let Some(mut r) = server.known_opts(&sha, &sha_hex, it.rescan) {
            r.id = it.id;
            send_json(out, &r);
            record_result(server, session, &r, &name, it.size);
            server
                .threat_intel
                .add_folder(&sha_hex, &session.address, &it.folder, &it.path);
            continue;
        }

        if it.size < 0 || it.size > max_bytes {
            reject_file(
                server,
                session,
                out,
                it.id,
                &name,
                it.size,
                &sha_hex,
                &format!("file too large (limit {} MB)", server.limits.max_mb()),
            );
            continue;
        }

        {
            let mut g = server.inflight.lock().unwrap();
            if let Some(entry) = g.get_mut(&sha) {
                session.in_flight.fetch_add(1, Ordering::Relaxed);
                entry.waiters.push(Waiter {
                    tx: out.clone(),
                    id: it.id,
                    session: Arc::clone(session),
                    name,
                    size: it.size,
                });
                drop(g);
                server
                    .threat_intel
                    .add_folder(&sha_hex, &session.address, &it.folder, &it.path);
                continue;
            }
        }

        send_json(
            out,
            &serde_json::json!({"type": "need_upload", "id": it.id}),
        );
        server.threat_intel.record_check(
            &sha_hex,
            if name.is_empty() { None } else { Some(&name) },
            if it.size > 0 {
                Some(it.size as u64)
            } else {
                None
            },
        );
        server
            .threat_intel
            .add_folder(&sha_hex, &session.address, &it.folder, &it.path);
    }
    Ok(())
}

async fn handle_scan_evtx(
    ws_rx: &mut futures_util::stream::SplitStream<WebSocket>,
    out: &Out,
    server: &Arc<ScanServer>,
    session: &Arc<SessionHandle>,
    slots: &Arc<Semaphore>,
    msg: ClientMessage,
    max_bytes: i64,
) -> Result<(), String> {
    if msg.id <= 0 {
        send_error(out, None, "scan_evtx request without id");
        return Err("scan_evtx request without id".to_string());
    }
    let id = msg.id;
    let size = msg.size;
    if size < 0 || size > max_bytes {
        send_error(
            out,
            Some(id),
            &format!("evtx too large (limit {} MB)", server.limits.max_mb()),
        );
        return Ok(());
    }

    let _slot = Arc::clone(slots)
        .acquire_owned()
        .await
        .map_err(|e| e.to_string())?;
    send_json(out, &serde_json::json!({"type": "send_file", "id": id}));

    let deadline = tokio::time::Instant::now()
        + Duration::from_secs(60 + (size / MIN_UPLOAD_BYTES_PER_SEC) as u64);
    let mut data: Vec<u8> = Vec::with_capacity(size as usize);
    while (data.len() as i64) < size {
        let wait = deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .min(Duration::from_secs(120));
        if wait.is_zero() {
            server.limiter.strike(&session.address);
            send_error(out, Some(id), "upload too slow");
            return Err("upload too slow".into());
        }
        match tokio::time::timeout(wait, ws_rx.next()).await {
            Ok(Some(Ok(Message::Binary(bin)))) => {
                if data.len() as i64 + bin.len() as i64 > size {
                    server.limiter.strike(&session.address);
                    send_error(out, Some(id), "more bytes than announced");
                    return Err("upload larger than announced size".into());
                }
                data.extend_from_slice(&bin);
            }
            Ok(Some(Ok(Message::Ping(_)))) | Ok(Some(Ok(Message::Pong(_)))) => continue,
            _ => return Err("upload timeout or connection dropped".into()),
        }
    }

    let temp_dir = std::env::temp_dir();
    let temp_path = temp_dir.join(format!(
        "scan_evtx_{}_{}.evtx",
        id,
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    if let Err(e) = std::fs::write(&temp_path, &data) {
        send_error(
            out,
            Some(id),
            &format!("failed writing evtx temp file: {}", e),
        );
        return Ok(());
    }

    let scan_res = server.engine.scan_evtx_file(&temp_path);
    let _ = std::fs::remove_file(&temp_path);

    match scan_res {
        Ok(matches) => {
            let res_msg = serde_json::json!({
                "type": "evtx_result",
                "id": id,
                "matches": matches,
            });
            send_json(out, &res_msg);
        }
        Err(e) => send_error(out, Some(id), &e),
    }

    Ok(())
}

static REPORT_QUEUED_BYTES: AtomicUsize = AtomicUsize::new(0);

struct ReportBytesGuard(usize);

impl Drop for ReportBytesGuard {
    fn drop(&mut self) {
        if self.0 > 0 {
            REPORT_QUEUED_BYTES.fetch_sub(self.0, Ordering::Relaxed);
        }
    }
}

fn try_reserve_report_bytes(len: usize) -> bool {
    let mut cur = REPORT_QUEUED_BYTES.load(Ordering::Relaxed);
    loop {
        let Some(next) = cur.checked_add(len) else {
            return false;
        };
        if next > MAX_REPORT_QUEUE_BYTES {
            return false;
        }
        match REPORT_QUEUED_BYTES.compare_exchange_weak(
            cur,
            next,
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

struct PostScanReportJob {
    ti: Arc<ThreatIntelStore>,
    data: Vec<u8>,
    name: String,
    sha: String,
    report: Option<crate::analyzer::FileReport>,
    /// Final binary verdict of the scan (malicious/clean) observed into the
    /// supervised similarity bucket index (no-op without a model).
    label: Option<(String, Option<String>)>,
    _bytes: ReportBytesGuard,
}

fn enqueue_post_scan_report(
    ti: Arc<ThreatIntelStore>,
    data: Vec<u8>,
    name: String,
    sha: String,
    report: Option<crate::analyzer::FileReport>,
    label: Option<(String, Option<String>)>,
) {
    let len = data.len();
    if len > 0 && !try_reserve_report_bytes(len) {
        return;
    }
    let _bytes = ReportBytesGuard(len);
    static TX: std::sync::OnceLock<std::sync::mpsc::SyncSender<PostScanReportJob>> =
        std::sync::OnceLock::new();
    let tx = TX.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::sync_channel::<PostScanReportJob>(REPORT_QUEUE_CAPACITY);
        let _ = std::thread::Builder::new()
            .name("report-builder".into())
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                crate::scheduler::lower_thread_priority();
                while let Ok(job) = rx.recv() {
                    let PostScanReportJob {
                        ti,
                        data,
                        name,
                        sha,
                        report,
                        label,
                        _bytes,
                    } = job;
                    if let Some((verdict, threat)) = label.as_ref() {
                        if let Err(e) =
                            ti.similarity_hash
                                .record_bytes(&data, &sha, verdict, threat.as_deref())
                        {
                            eprintln!("[similarity] index record failed for {sha}: {e}");
                        }
                    }
                    if crate::reports::exists(&sha) {
                        drop(data);
                        drop(_bytes);
                        continue;
                    }
                    let report = report.or_else(|| {
                        let _slot = hydradragonclamav::cpu_budget::worker();
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            crate::analyzer::analyze(&data, &name)
                        }))
                        .ok()
                    });
                    drop(data);
                    drop(_bytes);
                    if let Some(rep) = report.as_ref() {
                        crate::reports::save(rep);
                        if let Some(t) = rep.hashes.similarity_tlsh() {
                            if let Some(sim) = ti.similarity.try_get() {
                                sim.add(&rep.hashes.sha256, t, rep.size);
                            }
                        }
                    }
                }
            });
        tx
    });
    let _ = tx.try_send(PostScanReportJob {
        ti,
        data,
        name,
        sha,
        report,
        label,
        _bytes,
    });
}

fn decompress_upload(packed: &[u8], size: i64, lzma: bool) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut plain: Vec<u8> = Vec::with_capacity(size as usize);
    let res = if lzma {
        lzma_rust2::LzmaReader::new_mem_limit(packed, LZMA_UPLOAD_MEM_LIMIT_KB, None)
            .and_then(|r| r.take(size as u64 + 1).read_to_end(&mut plain))
    } else {
        brotli_decompressor::Decompressor::new(packed, 64 * 1024)
            .take(size as u64 + 1)
            .read_to_end(&mut plain)
    };
    (res.is_ok() && plain.len() as i64 == size).then_some(plain)
}

async fn handle_scan(
    ws_rx: &mut futures_util::stream::SplitStream<WebSocket>,
    out: &Out,
    server: &Arc<ScanServer>,
    session: &Arc<SessionHandle>,
    slots: &Arc<Semaphore>,
    scan_slots: &Arc<Semaphore>,
    msg: ClientMessage,
    max_bytes: i64,
) -> Result<(), String> {
    if msg.id <= 0 {
        send_error(out, None, "scan request without id");
        return Err("scan request without id".to_string());
    }
    let id = msg.id;
    let name: String = msg.name.chars().take(260).collect();
    // The client's full path, when it sent one: the engine scans the upload under
    // it so hydradragonsig rules scoped with `file_path` (e.g. the hosts-file PUM
    // rule) match. Records and the queue keep the bare name.
    let client_path: Option<String> = Some(msg.path.trim())
        .filter(|p| !p.is_empty())
        .map(|p| p.chars().take(1024).collect());
    let sha_hex = msg.sha256.trim().to_ascii_uppercase();
    let Some(sha) = parse_sha(&sha_hex) else {
        send_error(out, Some(id), "invalid sha256");
        return Ok(());
    };

    if let Some(mut r) = server.known_opts(&sha, &sha_hex, msg.rescan) {
        r.id = id;
        send_json(out, &r);
        record_result(server, session, &r, &name, msg.size);
        return Ok(());
    }

    if msg.size < 0 || msg.size > max_bytes {
        reject_file(
            server,
            session,
            out,
            id,
            &name,
            msg.size,
            &sha_hex,
            &format!("file too large (limit {} MB)", server.limits.max_mb()),
        );
        return Ok(());
    }
    let size = msg.size;
    // Bytes that actually cross the network: the compressed size for Brotli uploads.
    let (brotli, lzma) = match msg.encoding.as_str() {
        "" => (false, false),
        "br" => {
            if !server.allow_brotli_upload.load(Ordering::Relaxed) {
                send_error(out, Some(id), "brotli upload encoding disabled by server");
                return Ok(());
            }
            (true, false)
        }
        "lzma" => {
            if !server.allow_lzma_upload.load(Ordering::Relaxed) {
                send_error(out, Some(id), "lzma upload encoding disabled by server");
                return Ok(());
            }
            (false, true)
        }
        _ => {
            send_error(out, Some(id), "unsupported upload encoding");
            return Ok(());
        }
    };
    let compressed = brotli || lzma;
    let wire = if compressed { msg.csize } else { size };
    if compressed && (wire <= 0 || wire >= size) {
        server.limiter.strike(&session.address);
        send_error(out, Some(id), "invalid compressed size");
        return Err("invalid compressed size".into());
    }

    if !server.limiter.take_upload(&session.address, wire) {
        reject_file(
            server,
            session,
            out,
            id,
            &name,
            size,
            &sha_hex,
            "upload limit for this hour reached, try again later",
        );
        return Ok(());
    }

    let req_started = std::time::Instant::now();
    let t_slot0 = std::time::Instant::now();
    let slot = Arc::clone(slots)
        .acquire_owned()
        .await
        .map_err(|e| e.to_string())?;
    let mut budget = server
        .budget
        .acquire(if compressed { size + wire } else { size })
        .await;
    let guard = InflightGuard::claim(server, sha);
    let slot_wait_ms = t_slot0.elapsed().as_secs_f64() * 1000.0;

    send_json(out, &serde_json::json!({"type": "send_file", "id": id}));

    let t_read0 = std::time::Instant::now();

    let deadline = tokio::time::Instant::now()
        + Duration::from_secs(60 + (wire / MIN_UPLOAD_BYTES_PER_SEC) as u64);
    let mut data: Vec<u8> = Vec::with_capacity(wire as usize);
    while (data.len() as i64) < wire {
        let wait = deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .min(Duration::from_secs(120));
        if wait.is_zero() {
            server.limiter.strike(&session.address);
            send_error(out, Some(id), "upload too slow");
            return Err("upload too slow".into());
        }
        match tokio::time::timeout(wait, ws_rx.next()).await {
            Ok(Some(Ok(Message::Binary(bin)))) => {
                if data.len() as i64 + bin.len() as i64 > wire {
                    server.limiter.strike(&session.address);
                    send_error(out, Some(id), "more bytes than announced");
                    return Err("upload larger than announced size".into());
                }
                data.extend_from_slice(&bin);
            }
            Ok(Some(Ok(Message::Ping(_)))) | Ok(Some(Ok(Message::Pong(_)))) => continue,
            _ => return Err("upload timeout or connection dropped".into()),
        }
    }

    let ws_read_ms = t_read0.elapsed().as_secs_f64() * 1000.0;
    let t_decomp0 = std::time::Instant::now();
    if compressed {
        // Decode with a hard cap: one byte more than announced means a lie or a bomb.
        let decoded = {
            let packed = std::mem::take(&mut data);
            if size <= INLINE_DECOMPRESS_MAX {
                decompress_upload(&packed, size, lzma)
            } else {
                let _decomp_permit = Arc::clone(&server.decomp_slots).acquire_owned().await.ok();
                tokio::task::spawn_blocking(move || decompress_upload(&packed, size, lzma))
                    .await
                    .ok()
                    .flatten()
            }
        };
        let target_kb = ((size.max(0) / 1024) + 1) as usize;
        let held_kb = budget.num_permits();
        if held_kb > target_kb {
            if let Some(extra) = budget.split(held_kb - target_kb) {
                drop(extra);
            }
        }
        let Some(plain) = decoded else {
            server.limiter.strike(&session.address);
            reject_file(
                server,
                session,
                out,
                id,
                &name,
                size,
                &sha_hex,
                "compressed upload could not be decoded to the announced size",
            );
            return Ok(());
        };
        data = plain;
        server
            .stats
            .bytes_saved_compression
            .fetch_add(size - wire, Ordering::Relaxed);
    }

    let decompress_ms = if compressed {
        t_decomp0.elapsed().as_secs_f64() * 1000.0
    } else {
        0.0
    };
    let t_sha0 = std::time::Instant::now();
    let calculated: String = Sha256::digest(&data).encode_hex_upper();
    let sha256_ms = t_sha0.elapsed().as_secs_f64() * 1000.0;
    if calculated != sha_hex {
        server.limiter.strike(&session.address);
        reject_file(
            server,
            session,
            out,
            id,
            &name,
            size,
            &sha_hex,
            "sha256 of the uploaded bytes does not match",
        );
        return Ok(());
    }

    server.stats.uploads.fetch_add(1, Ordering::Relaxed);
    server
        .stats
        .bytes_uploaded
        .fetch_add(size, Ordering::Relaxed);
    session.uploads.fetch_add(1, Ordering::Relaxed);

    // Stage 1 pre-detect: lightweight supervised similarity hashing. A pure malicious
    // or pure clean bucket answers without the engine; mixed/unknown files fall through
    // to the full scan. No-op when no similarity model is installed.
    let t_sim0 = std::time::Instant::now();
    if let Some(hit) = server
        .threat_intel
        .similarity_hash
        .pre_detect(&data, &sha_hex)
    {
        let v = CachedVerdict {
            verdict: hit.verdict.clone(),
            threat: hit.threat_name.clone(),
            detail: Some(hit.detail.clone()),
            score: hit.score,
            at: now_secs(),
        };
        let mut r = verdict_message(&sha_hex, v, "similarity_hash", &hit.source);
        r.scan_ms = t_sim0.elapsed().as_millis() as i64;
        r.id = id;
        send_json(out, &r);
        record_result(server, session, &r, &name, size);
        return Ok(());
    }

    session.in_flight.fetch_add(1, Ordering::Relaxed);

    let (rtx, rrx) = oneshot::channel();
    let engine = Arc::clone(&server.engine);
    let (job_name, job_sha) = (name.clone(), sha_hex.clone());
    let queue_entry = server
        .scan_queue
        .add(&name, size, &sha_hex, &session.address, session.id);
    let (queue_list, queue_id) = (Arc::clone(&server.scan_queue), queue_entry.id);
    let scan_slots = Arc::clone(scan_slots);
    let ti = Arc::clone(&server.threat_intel);

    let srv = Arc::clone(server);
    let sess = Arc::clone(session);
    let out = out.clone();
    tokio::spawn(async move {
        // Wait for a scan slot here, not in the session loop, so the connection keeps
        // accepting uploads while this file waits for the engine.
        let t_scan_slot0 = std::time::Instant::now();
        let scan_slot = scan_slots.acquire_owned().await.ok();
        let scan_slot_ms = t_scan_slot0.elapsed().as_secs_f64() * 1000.0;
        let session_id = sess.id;
        let submitted_at = std::time::Instant::now();
        let (ttx, mut trx) = oneshot::channel::<(f64, f64)>();
        srv.scheduler.submit(
            session_id,
            Box::new(move || {
                let sched_wait_ms = submitted_at.elapsed().as_secs_f64() * 1000.0;
                queue_list.mark_started(queue_id);
                let mut report = None;
                let t_eng0 = std::time::Instant::now();
                let r = engine.scan_blocking_with(
                    &data,
                    &job_name,
                    client_path.as_deref(),
                    &job_sha,
                    |res| {
                        report = apply_threat_intel(&ti, &data, &job_name, res);
                    },
                );
                let engine_ms = t_eng0.elapsed().as_secs_f64() * 1000.0;
                let _ = ttx.send((sched_wait_ms, engine_ms));
                let label = match &r {
                    Ok(res)
                        if crate::supervised_similarity::verdict_label(&res.verdict).is_some() =>
                    {
                        Some((res.verdict.clone(), res.threat.clone()))
                    }
                    _ => None,
                };
                let _ = rtx.send(r);
                // VirusKovAlyzer static report and similarity bucket observation,
                // offloaded off the scan worker so the scheduler thread is immediately
                // free for the next scan (report-builder checks `reports::exists`).
                enqueue_post_scan_report(ti, data, job_name, job_sha, report, label);
            }),
        );
        let outcome = rrx.await;
        drop(queue_entry);
        drop(budget);
        drop(scan_slot);
        drop(slot);
        sess.in_flight.fetch_sub(1, Ordering::Relaxed);

        let res = match outcome {
            Ok(Ok(r)) => {
                srv.stats.engine_scans.fetch_add(1, Ordering::Relaxed);
                Ok(r)
            }
            // The scan thread panicked: remember the file so it is never scanned again.
            Err(_) => {
                srv.stats.engine_crashes.fetch_add(1, Ordering::Relaxed);
                Ok(ResultMessage {
                    r#type: "result".into(),
                    id: 0,
                    timestamp: Some(chrono::Utc::now().to_rfc3339()),
                    ecs: Some(serde_json::json!({ "version": "9.5.4" })),
                    event: Some(
                        serde_json::json!({ "action": "static_analysis", "kind": "event", "category": ["malware", "file"], "outcome": "failure" }),
                    ),
                    file: Some(
                        serde_json::json!({ "name": name, "size": size, "hash": { "sha256": sha_hex } }),
                    ),
                    antivirus: Some(
                        serde_json::json!({ "engine": ENGINE_NAME, "verdict": "error", "detail": "The scan engine crashed on this file" }),
                    ),
                    threat_indicator: None,
                    rule: None,
                    verdict: "error".into(),
                    threat: None,
                    detail: Some("The scan engine crashed on this file".into()),
                    score: 0.0,
                    sha256: sha_hex.clone(),
                    scan_ms: 0,
                    source: "scan".into(),
                    extracted_objects: Vec::new(),
                    signer: None,
                    detections: Vec::new(),
                })
            }
            Ok(Err(e)) => Err(e),
        };

        match res {
            Ok(mut r) => {
                srv.remember(sha, &r);
                r.id = id;
                send_json(&out, &r);
                let total_ms = req_started.elapsed().as_secs_f64() * 1000.0;
                let verdict_str = r.verdict.clone();
                let r_for_rec = r.clone();
                guard.complete(Outcome::Done(r));
                if total_ms >= SLOW_TI.as_secs_f64() * 1000.0 {
                    let (sched_wait_ms, engine_ms) = trx.try_recv().unwrap_or((0.0, 0.0));
                    eprintln!(
                        "[SLOW-REQ] {total_ms:.0}ms {name} ({} KB, sha256 {}) verdict={verdict_str} | slot={slot_wait_ms:.0}ms ws_read={ws_read_ms:.0}ms decomp={decompress_ms:.0}ms sha256={sha256_ms:.0}ms scan_slot={scan_slot_ms:.0}ms sched_wait={sched_wait_ms:.0}ms engine={engine_ms:.0}ms record=async",
                        size / 1024,
                        sha_hex.get(..16).unwrap_or(&sha_hex),
                    );
                }
                let srv_rec = Arc::clone(&srv);
                let sess_rec = Arc::clone(&sess);
                tokio::task::spawn_blocking(move || {
                    record_result(&srv_rec, &sess_rec, &r_for_rec, &name, size);
                });
            }
            Err(e) => {
                sess.scanned.fetch_add(1, Ordering::Relaxed);
                srv.total_scanned.fetch_add(1, Ordering::Relaxed);
                srv.total_errors.fetch_add(1, Ordering::Relaxed);
                let mut ev = simple_event(
                    "error",
                    Some(sess.id),
                    Some(sess.address.clone()),
                    Some(e.clone()),
                );
                ev.file = Some(name);
                ev.size = Some(size);
                ev.sha256 = Some(sha_hex);
                srv.events.add(ev);
                send_error(&out, Some(id), &format!("scan failed: {}", e));
                guard.complete(Outcome::EngineError(e));
            }
        }
    });
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn reject_file(
    server: &ScanServer,
    session: &SessionHandle,
    out: &Out,
    id: i64,
    name: &str,
    size: i64,
    sha_hex: &str,
    reason: &str,
) {
    let mut ev = simple_event(
        "rejected",
        Some(session.id),
        Some(session.address.clone()),
        Some(reason.to_string()),
    );
    ev.file = Some(name.to_string());
    ev.size = Some(size);
    ev.sha256 = Some(sha_hex.to_string());
    server.events.add(ev);
    send_error(out, Some(id), reason);
}

/// Counts every answer. Files answered from their hash are only counted, not written to
/// the live feed (there are far too many), except threats.
fn record_result(
    server: &ScanServer,
    session: &SessionHandle,
    res: &ResultMessage,
    file_name: &str,
    size: i64,
) {
    session.scanned.fetch_add(1, Ordering::Relaxed);
    server.total_scanned.fetch_add(1, Ordering::Relaxed);

    // A human verdict is not an engine verdict: count the sighting only, so removing the
    // review later brings back what the engine really said.
    let engine_verdict = if res.source == "human" {
        "unknown"
    } else {
        res.verdict.as_str()
    };
    server.threat_intel.record(
        &res.sha256,
        engine_verdict,
        res.threat.as_deref(),
        if file_name.is_empty() {
            None
        } else {
            Some(file_name)
        },
        if size > 0 { Some(size as u64) } else { None },
        res.score,
    );
    if let Some(sg) = res.signer.as_ref() {
        server.threat_intel.set_signer(&res.sha256, sg);
    }
    if res.source != "human" {
        server
            .threat_intel
            .set_detections(&res.sha256, &res.verdict, &res.detections, false);
    }
    // Which IP sent it (the check message adds the full path to the same entry).
    server
        .threat_intel
        .add_folder(&res.sha256, &session.address, "", "");

    // Valkyrie-style: files the engine could not settle after a real scan go to the
    // human analysis queue automatically.
    // possible_clean (TLSH smart whitelist) is not verified either, and a malicious
    // engine verdict can be a false positive.
    // Only when the file is kept here (not dropped by the keep quota).
    if res.source == "scan"
        && crate::human_review::AUTO_QUEUE_VERDICTS.contains(&res.verdict.as_str())
        && (!crate::engine_adapter::EngineAdapter::is_memory_dump_artifact(file_name)
            || res.verdict == "malicious"
            || res.verdict == "suspicious")
        && server.engine.is_kept_fast(&res.sha256)
    {
        let _ = server.threat_intel.reviews.enqueue(
            &res.sha256,
            "auto",
            Some(&res.verdict),
            if file_name.is_empty() {
                None
            } else {
                Some(file_name)
            },
        );
    }

    let threat = res.verdict == "malicious" || res.verdict == "suspicious";
    if threat {
        session.threats.fetch_add(1, Ordering::Relaxed);
        server.total_threats.fetch_add(1, Ordering::Relaxed);
    }
    if res.source != "scan" && !threat {
        return;
    }

    server.events.add(Event {
        seq: 0,
        time: Utc::now(),
        kind: "result".to_string(),
        session: Some(session.id),
        client: Some(session.address.clone()),
        verdict: Some(res.verdict.clone()),
        file: Some(file_name.to_string()),
        size: Some(size),
        ms: Some(res.scan_ms),
        // Objects the engine took out of the file and scanned one by one (archive
        // members, unpacked payloads, ...): what a long scan time was spent on. A
        // verdict answered from the cache or a review scanned nothing.
        items: (res.source == "scan").then_some(res.extracted_objects.len() as i64),
        threat: res.threat.clone(),
        detail: res.detail.clone(),
        sha256: Some(res.sha256.clone()),
        message: if res.source == "scan" {
            None
        } else {
            Some(res.source.clone())
        },
        origin_type: None,
    });

    // Record each extracted object as a sub-event in the live feed (skip <= 12 byte noise with no detections)
    for obj in &res.extracted_objects {
        if obj.size <= 12 && obj.detections.is_empty() {
            continue;
        }
        let sub_threat_name = obj.detections.first().map(|d| d.name.clone());
        let sub_detail = if !obj.detections.is_empty() {
            let d_names: Vec<String> = obj
                .detections
                .iter()
                .take(4)
                .map(|d| format!("{} ({})", d.name, d.layer))
                .collect();
            Some(d_names.join(", "))
        } else {
            let kb = (obj.size as f64) / 1024.0;
            if kb < 0.1 {
                Some(format!("Unpacked payload ({} B)", obj.size))
            } else {
                Some(format!("Unpacked payload ({:.1} KB)", kb))
            }
        };

        server.events.add(Event {
            seq: 0,
            time: Utc::now(),
            kind: "extracted".to_string(),
            session: Some(session.id),
            client: Some(session.address.clone()),
            verdict: Some(obj.verdict.to_lowercase()),
            file: Some(format!("↳ {}", obj.name)),
            size: Some(obj.size as i64),
            ms: None,
            items: None,
            threat: sub_threat_name,
            detail: sub_detail,
            sha256: Some(obj.sha256.clone()),
            message: Some(obj.origin_type.clone()),
            origin_type: Some(obj.origin_type.clone()),
        });
    }
}

/// Result message for a verdict known without scanning (verdict cache or human review).
fn verdict_message(sha_hex: &str, v: CachedVerdict, action: &str, source: &str) -> ResultMessage {
    let is_threat = v.verdict == "malicious" || v.verdict == "suspicious";
    let ecs = serde_json::json!({
        "@timestamp": chrono::Utc::now().to_rfc3339(),
        "ecs": { "version": "9.5.4" },
        "event": {
            "kind": if is_threat { "alert" } else { "event" },
            "category": ["malware", "file"],
            "type": if is_threat { vec!["info", "indicator"] } else { vec!["info"] },
            "action": action,
            "outcome": "success",
            "duration": 0,
        },
        "file": {
            "hash": {
                "sha256": sha_hex,
            }
        },
        "antivirus": {
            "engine": ENGINE_NAME,
            "verdict": v.verdict,
            "score": v.score,
            "source": source,
            "detail": v.detail,
        },
        "rule": {
            "name": v.threat.as_deref().unwrap_or(v.detail.as_deref().unwrap_or("")),
            "verdict": v.verdict,
        }
    });
    let threat_indicator = if is_threat {
        Some(serde_json::json!({
            "indicator": {
                "type": "file",
                "name": v.threat.as_deref().unwrap_or(""),
                "confidence": v.score,
                "file": {
                    "hash": {
                        "sha256": sha_hex,
                    }
                }
            }
        }))
    } else {
        None
    };
    ResultMessage {
        r#type: "result".into(),
        id: 0,
        timestamp: ecs
            .get("@timestamp")
            .and_then(|t| t.as_str())
            .map(|s| s.to_string()),
        ecs: Some(serde_json::json!({ "version": "9.5.4" })),
        event: ecs.get("event").cloned(),
        file: ecs.get("file").cloned(),
        antivirus: ecs.get("antivirus").cloned(),
        threat_indicator,
        rule: ecs.get("rule").cloned(),
        verdict: v.verdict,
        threat: v.threat,
        detail: v.detail,
        score: v.score,
        sha256: sha_hex.to_string(),
        scan_ms: 0,
        source: source.into(),
        extracted_objects: Vec::new(),
        signer: None,
        detections: Vec::new(),
    }
}

/// Smart whitelist (TLSH + injection guard; PE, and APK via DEX TLSH + signer) only
/// for files nobody could classify (the APK ML engine included); it never overrides a
/// detection. The result is `possible_clean`, not `clean`. Returns the static report
/// when it had to be built.
/// Analyst TLSH signatures (see `similarity`): a file the engine did not detect is
/// flagged when it is a near-copy of a file an analyst marked malicious, e.g. the same
/// sample with 00 bytes appended. Only raises unknown / possible_clean / suspicious
/// results; never touches an engine-clean file or one an analyst marked clean.
pub fn apply_analyst_tlsh(
    ti: &crate::threat_intel::ThreatIntelStore,
    data: &[u8],
    query: &std::cell::OnceCell<Option<crate::similarity::TlshQuery>>,
    trace: &TiTrace,
    res: &mut ResultMessage,
) {
    let Some(sim) = ti.similarity.try_get() else {
        return;
    };
    if !matches!(
        res.verdict.as_str(),
        "unknown" | "possible_clean" | "suspicious"
    ) || !sim.has_analyst_sigs()
    {
        return;
    }
    if trace.step("server:ti_review_check", |_| {
        ti.reviews.is_completed_clean(&res.sha256)
    }) {
        return;
    }
    let Some(q) = tlsh_query(data, query, trace) else {
        return;
    };
    let hit = trace.step("server:ti_analyst_tlsh", |d| {
        *d = format!("{} signatures", sim.analyst_sig_count());
        sim.analyst_match(q, &res.sha256)
    });
    let Some((sig, d)) = hit else { return };
    crate::engine_adapter::apply_analyst_hit(
        res,
        &crate::analyst_engine::AnalystHit {
            engine: "analyst_tlsh",
            name: sig.threat.clone(),
            verdict: "malicious",
        },
    );
    let detail = format!(
        "Analyst TLSH signature: distance {d} to {} (marked malicious by {})",
        sig.sha256,
        if sig.analyst.is_empty() {
            "an analyst"
        } else {
            sig.analyst.as_str()
        }
    );
    res.detail = Some(detail.clone());
    if let Some(o) = res.antivirus.as_mut().and_then(|a| a.as_object_mut()) {
        o.insert("detail".into(), serde_json::json!(detail));
    }
}

/// TLSH blacklist digests with a virus name (`tlsh_signatures/tlsh_blacklist*.txt`,
/// `T1…:<file name>:<virus name>`, see `similarity`): information only. A match never
/// changes the verdict; it is noted as `tlsh_blacklist_info` in the result for the
/// analyst. TLSH is too coarse to decide on its own: a clean host is a few points
/// from its copy infected by a prepender (Neshta), and the blacklist has no analyst
/// behind each digest. Same files as before get the note: unknown / possible_clean /
/// suspicious results that no analyst marked clean.
pub fn apply_tlsh_blacklist(
    ti: &crate::threat_intel::ThreatIntelStore,
    data: &[u8],
    query: &std::cell::OnceCell<Option<crate::similarity::TlshQuery>>,
    trace: &TiTrace,
    res: &mut ResultMessage,
) {
    let Some(sim) = ti.similarity.try_get() else {
        return;
    };
    if !matches!(
        res.verdict.as_str(),
        "unknown" | "possible_clean" | "suspicious"
    ) || !sim.has_named_malware()
    {
        return;
    }
    if trace.step("server:ti_review_check", |_| {
        ti.reviews.is_completed_clean(&res.sha256)
    }) {
        return;
    }
    let Some(q) = tlsh_query(data, query, trace) else {
        return;
    };
    let hit = trace.step("server:ti_tlsh_blacklist", |d| {
        *d = format!("{} named digests", sim.named_malware_count());
        sim.blacklist_match(q)
    });
    let Some(m) = hit else { return };
    let info = format!(
        "TLSH blacklist (info only): {} — distance {} to {}{}",
        m.threat,
        m.distance,
        m.tlsh,
        if m.file.is_empty() {
            String::new()
        } else {
            format!(" ({})", m.file)
        }
    );
    if let Some(o) = res.antivirus.as_mut().and_then(|a| a.as_object_mut()) {
        o.insert("tlsh_blacklist_info".into(), serde_json::json!(info));
    }
}

/// Analyst imphash signatures (`imphash_sigs`): same limits as the TLSH blacklist —
/// only raises unknown / possible_clean / suspicious results, never a file an analyst
/// marked clean. Costs nothing while there are no imphash signatures.
pub fn apply_imphash_sigs(
    ti: &crate::threat_intel::ThreatIntelStore,
    data: &[u8],
    trace: &TiTrace,
    res: &mut ResultMessage,
) {
    if !crate::imphash_sigs::any() || !data.starts_with(b"MZ") {
        return;
    }
    if !matches!(
        res.verdict.as_str(),
        "unknown" | "possible_clean" | "suspicious"
    ) {
        return;
    }
    if trace.step("server:ti_review_check", |_| {
        ti.reviews.is_completed_clean(&res.sha256)
    }) {
        return;
    }
    let found = trace.step("server:ti_imphash", |d| {
        let (imphash, _, _) = crate::analyzer::pe_imphash(data)?;
        *d = format!("imphash {imphash}");
        crate::imphash_sigs::lookup(&imphash)
    });
    let Some(sig) = found else { return };
    let before = res.verdict.clone();
    crate::engine_adapter::apply_analyst_hit(
        res,
        &crate::analyst_engine::AnalystHit {
            engine: "analyst_imphash",
            name: sig.threat.clone(),
            verdict: "malicious",
        },
    );
    if res.verdict == before {
        return;
    }
    let detail = format!(
        "Analyst imphash signature: {} — imphash {} ({} imports) of {} (made by {})",
        sig.threat,
        sig.imphash,
        sig.imports,
        sig.sha256,
        if sig.analyst.is_empty() {
            "an analyst"
        } else {
            sig.analyst.as_str()
        }
    );
    res.detail = Some(detail.clone());
    if let Some(o) = res.antivirus.as_mut().and_then(|a| a.as_object_mut()) {
        o.insert("detail".into(), serde_json::json!(detail));
    }
}

/// Everything a verdict gets on top of the engine scan, in this order: analyst TLSH
/// signatures, the TLSH blacklist, analyst imphash signatures, the TLSH smart
/// Post-scan threat-intel hooks: analyst TLSH, TLSH blacklist, imphash signatures, and
/// smart whitelist. Every scan path goes through this once.
/// (live scans, rescans, VirusKovAlyzer, disinfection) uses this, so they all
/// give the same verdict. Returns the static report when the smart whitelist had
/// to build it.
///
/// Runs only for the scanned main file: objects the engine extracted from an archive
/// or unpacked payload are reported in `ResultMessage::extracted_objects` and never
/// go through the threat-intel / smart-whitelist pipeline.
pub fn apply_threat_intel(
    ti: &crate::threat_intel::ThreatIntelStore,
    data: &[u8],
    name: &str,
    res: &mut ResultMessage,
) -> Option<crate::analyzer::FileReport> {
    let trace = TiTrace::new();
    let query = std::cell::OnceCell::new();
    apply_analyst_tlsh(ti, data, &query, &trace, res);
    apply_tlsh_blacklist(ti, data, &query, &trace, res);
    apply_imphash_sigs(ti, data, &trace, res);
    let report = apply_smart_whitelist(ti, data, name, &query, &trace, res);
    trace.log_if_slow(name, data.len(), res);
    trace.record(name, data.len(), res);
    report
}

/// The file's TLSH, computed once for every step that needs it.
fn tlsh_query<'q>(
    data: &[u8],
    query: &'q std::cell::OnceCell<Option<crate::similarity::TlshQuery>>,
    trace: &TiTrace,
) -> Option<&'q crate::similarity::TlshQuery> {
    query
        .get_or_init(|| {
            trace.step("server:ti_tlsh_hash", |_| {
                crate::similarity::TlshQuery::of(data)
            })
        })
        .as_ref()
}

/// A threat-intel pass at least this long prints its steps, like the ClamAV
/// engine's `[SLOW-...]` lines.
const SLOW_TI: Duration = Duration::from_millis(500);

/// Per-step times of one `apply_threat_intel` pass. Each step is also a memtrack
/// stage (`server:ti_*`), so the dashboard's engine-time card splits threat intel
/// the same way. A step's time is its own: the TLSH hash computed inside the
/// analyst step is counted under `tlsh_hash`, not twice.
pub struct TiTrace {
    started: std::time::Instant,
    inner: std::cell::Cell<Duration>,
    /// (memtrack stage name, own time, detail)
    steps: std::cell::RefCell<Vec<(&'static str, Duration, String)>>,
}

impl TiTrace {
    fn new() -> Self {
        TiTrace {
            started: std::time::Instant::now(),
            inner: Default::default(),
            steps: Default::default(),
        }
    }

    fn step<T>(&self, name: &'static str, f: impl FnOnce(&mut String) -> T) -> T {
        let _stage = openedr_static::memtrack::stage(name);
        let outer = self.inner.replace(Duration::ZERO);
        let t = std::time::Instant::now();
        let mut detail = String::new();
        let out = f(&mut detail);
        let total = t.elapsed();
        let own = total.saturating_sub(self.inner.get());
        self.inner.set(outer + total);
        self.steps.borrow_mut().push((name, own, detail));
        out
    }

    /// Puts this file among the slowest of each step (dashboard: Engine time, click a
    /// stage): the steps run after the engine scan, outside its per-file timing.
    fn record(&self, name: &str, size: usize, res: &ResultMessage) {
        let mut stages: Vec<openedr_static::memtrack::StageTime> = Vec::new();
        for (step, d, _) in self.steps.borrow().iter() {
            let ns = d.as_nanos() as u64;
            match stages.iter_mut().find(|s| s.name == *step) {
                Some(s) => {
                    s.calls += 1;
                    s.self_ns += ns;
                    s.max_ns = s.max_ns.max(ns);
                }
                None => stages.push(openedr_static::memtrack::StageTime {
                    name: step,
                    calls: 1,
                    self_ns: ns,
                    cpu_ns: 0,
                    max_ns: ns,
                }),
            }
        }
        crate::scan_timing::record_stages(
            name,
            &res.sha256,
            size,
            self.started.elapsed(),
            Some(&res.verdict),
            &stages,
        );
    }

    fn log_if_slow(&self, name: &str, size: usize, res: &ResultMessage) {
        let total = self.started.elapsed();
        if total < SLOW_TI {
            return;
        }
        let mut steps = self.steps.borrow_mut();
        steps.sort_by(|a, b| b.1.cmp(&a.1));
        let ms = |d: Duration| d.as_secs_f64() * 1000.0;
        let counted: Duration = steps.iter().map(|s| s.1).sum();
        let mut out = format!(
            "[SLOW-TI] {:.0}ms {name} ({} KB, sha256 {}) verdict={}",
            ms(total),
            size / 1024,
            res.sha256.get(..16).unwrap_or(&res.sha256),
            res.verdict
        );
        for (step, d, detail) in steps.iter() {
            let step = step.trim_start_matches("server:ti_");
            out.push_str(&format!("\n[SLOW-TI]   {step} {:.0}ms", ms(*d)));
            if !detail.is_empty() {
                out.push_str(&format!(" ({detail})"));
            }
        }
        out.push_str(&format!(
            "\n[SLOW-TI]   outside the steps {:.0}ms (review lookups, waiting for locks)",
            ms(total.saturating_sub(counted))
        ));
        eprintln!("{out}");
    }
}

pub fn apply_smart_whitelist(
    ti: &crate::threat_intel::ThreatIntelStore,
    data: &[u8],
    name: &str,
    query: &std::cell::OnceCell<Option<crate::similarity::TlshQuery>>,
    trace: &TiTrace,
    res: &mut ResultMessage,
) -> Option<crate::analyzer::FileReport> {
    if res.verdict != "unknown" || !(data.starts_with(b"MZ") || data.starts_with(b"PK\x03\x04")) {
        return None;
    }
    let Some(sim) = ti.similarity.try_get() else {
        return None;
    };
    // The exact file is in the verified benign corpus: that is a known file, not a
    // look-alike, so it is clean (possible_clean is for TLSH neighbours only).
    if trace.step("server:ti_benign_corpus", |_| {
        sim.in_benign_corpus(&res.sha256)
    }) {
        crate::engine_adapter::mark_clean(
            res,
            "Known benign: exact SHA-256 match in the verified benign reference corpus".into(),
            "benign_corpus/sha256",
        );
        return None;
    }
    let pre_tlsh = query
        .get()
        .and_then(|o| o.as_ref())
        .and_then(|q| q.full_file_digest());
    let pre_sha256 = (!res.sha256.is_empty()).then_some(res.sha256.as_str());
    let rep = trace.step("server:ti_static_report", |_| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::analyzer::analyze_with_hashes(data, name, pre_sha256, pre_tlsh)
        }))
        .ok()
    })?;
    // No PE/APK structure (e.g. a ZIP archive that is not an APK): the smart whitelist
    // only handles those two kinds, so skip serializing the report and the scans.
    if rep.pe.is_none() && rep.apk.is_none() {
        return Some(rep);
    }
    // Nothing to match against: no verified benign corpus and no analyst-clean file
    // means the smart whitelist cannot accept anything, so skip the whole step (its
    // report serialization and reference scans) and return the report for the caller.
    if sim.corpus_is_empty() && !ti.reviews.has_completed_clean() {
        return Some(rep);
    }
    if let Ok(cand) = trace.step("server:ti_report_json", |_| serde_json::to_value(&rep)) {
        let reviews = &ti.reviews;
        let decision = trace.step("server:ti_smart_whitelist", |d| {
            let mut t = crate::similarity::SmartWlTrace::default();
            let decision = crate::similarity::smart_whitelist(
                sim,
                &cand,
                |sha| reviews.is_completed_clean_raw(sha),
                &mut t,
            );
            let ms = |x: Duration| x.as_secs_f64() * 1000.0;
            *d = format!(
                "{} indexed files compared, analyst-clean neighbours found in {:.0}ms, {} clean reports read in {:.0}ms, {} corpus refs compared in {:.0}ms, {} structures checked",
                t.indexed,
                ms(t.index_scan),
                t.reports_loaded,
                ms(t.report_load),
                t.corpus_compared,
                ms(t.corpus_scan),
                t.refs_tried
            );
            decision
        });
        if let Some((_ref_sha, _d, detail)) = decision {
            crate::engine_adapter::mark_possible_clean(res, detail, "smart_whitelist/tlsh");
        }
    }
    Some(rep)
}

fn simple_event(
    kind: &str,
    session: Option<i64>,
    client: Option<String>,
    message: Option<String>,
) -> Event {
    Event {
        seq: 0,
        time: Utc::now(),
        kind: kind.to_string(),
        session,
        client,
        verdict: None,
        file: None,
        size: None,
        ms: None,
        items: None,
        threat: None,
        detail: None,
        sha256: None,
        message,
        origin_type: None,
    }
}

fn send_json<T: Serialize>(tx: &Out, v: &T) {
    if let Ok(s) = serde_json::to_string(v) {
        let _ = tx.send(Message::Text(s));
    }
}

fn send_error(tx: &Out, id: Option<i64>, msg: &str) {
    send_json(
        tx,
        &ErrorMessage {
            r#type: "error",
            id,
            message: msg,
        },
    );
}

/// Records the download address of a malicious or suspicious file reported by a
/// download manager (`report_url`, Multron Download Manager): the URL goes into
/// the URL intelligence list with the file's SHA-256, name, verdict and source page.
fn handle_url_report(
    server: &Arc<ScanServer>,
    session: &Arc<SessionHandle>,
    out: &Out,
    msg: &ClientMessage,
) {
    crate::app_stats::record_ping_bg(
        "multron-download-manager".into(),
        format!("ip:{}", session.address),
    );
    let id = Some(msg.id);
    let Some(sha) = valid_sha(&msg.sha256) else {
        send_error(out, id, "invalid sha256");
        return;
    };
    let raw_url = msg.url.as_deref().unwrap_or("");
    let Some(sighting) = crate::url_intel::download_report_sighting(
        raw_url,
        msg.page.as_deref(),
        &sha,
        &msg.name,
        &msg.verdict,
    ) else {
        send_error(
            out,
            id,
            "only malicious or suspicious downloads with an external http(s) url can be reported",
        );
        return;
    };
    let url_out = sighting.url.clone();
    let verdict_out = sighting.verdict.clone();
    let threat_out = sighting.threat.clone();
    let host_out = sighting.host.clone();
    crate::url_intel::record_detailed(sighting);
    let reported_name = msg.name.trim();
    let event_file = if reported_name.is_empty() {
        url_out.clone()
    } else {
        reported_name.to_string()
    };
    server.events.add(Event {
        seq: 0,
        time: Utc::now(),
        kind: "url_report".to_string(),
        session: Some(session.id),
        client: Some(session.address.clone()),
        verdict: Some(verdict_out.clone()),
        file: Some(event_file),
        size: None,
        ms: None,
        items: None,
        threat: threat_out.clone(),
        detail: Some(format!(
            "Download Manager reported {verdict_out} download: {} (SHA-256 {}) from {} — {}",
            if reported_name.is_empty() {
                "(unnamed)"
            } else {
                reported_name
            },
            sha,
            host_out,
            url_out
        )),
        sha256: Some(sha.clone()),
        message: Some(format!("Download address of threat: {url_out}")),
        origin_type: Some("URL-Report".to_string()),
    });
    send_json(
        out,
        &serde_json::json!({
            "type": "report_result",
            "id": msg.id,
            "sha256": sha,
            "url": url_out,
            "verdict": verdict_out,
            "threat_name": threat_out,
            "status": "recorded",
        }),
    );
}

fn handle_verdict_report(
    server: &Arc<ScanServer>,
    session: &Arc<SessionHandle>,
    out: &Out,
    msg: &ClientMessage,
    false_negative: bool,
) {
    let (source, label) = if false_negative {
        (crate::human_review::FN_SOURCE, "False-negative report")
    } else {
        (crate::human_review::FP_SOURCE, "False-positive report")
    };
    let id = Some(msg.id);
    let Some(sha) = valid_sha(&msg.sha256) else {
        send_error(out, id, "invalid sha256");
        return;
    };
    let reply = |r: &crate::human_review::HumanReview, on_server: bool| {
        send_json(
            out,
            &serde_json::json!({
                "type": "report_result",
                "id": msg.id,
                "sha256": r.sha256,
                "status": r.stage(),
                "verdict": r.verdict,
                "threat_name": r.threat_name,
                "note": r.note,
                "requested_at": r.requested_at,
                "file_on_server": on_server,
            }),
        );
    };
    let on_server = server.engine.is_kept(&sha);
    if let Some(done) = server.threat_intel.reviews.completed(&sha) {
        reply(&done, on_server);
        return;
    }
    let Some(insight) = server.threat_intel.get(&sha) else {
        send_error(
            out,
            id,
            "scan the file first; only files seen by VirusKov can be reported",
        );
        return;
    };
    let detected = insight.verdict == "malicious" || insight.verdict == "suspicious";
    if false_negative && detected {
        send_error(
            out,
            id,
            "this file is already detected; only files the engine did not detect can be reported as false negatives",
        );
        return;
    }
    if !false_negative && !detected {
        send_error(
            out,
            id,
            "only files detected as malicious or suspicious can be reported as false positives",
        );
        return;
    }
    let name: String = msg.name.trim().chars().take(260).collect();
    let name = if name.is_empty() {
        insight
            .file_names
            .first()
            .map(|n| n.to_string())
            .unwrap_or_default()
    } else {
        name
    };
    match server.threat_intel.reviews.report_user_verdict(
        &sha,
        source,
        label,
        Some(&insight.verdict),
        if name.is_empty() {
            None
        } else {
            Some(name.as_str())
        },
        &msg.note,
    ) {
        Ok((r, _)) => {
            reply(&r, on_server);
            server.events.add(Event {
                seq: 0,
                time: Utc::now(),
                kind: "info".to_string(),
                session: Some(session.id),
                client: Some(session.address.clone()),
                verdict: Some(insight.verdict.to_string()),
                file: if name.is_empty() {
                    None
                } else {
                    Some(name.clone())
                },
                size: None,
                ms: None,
                items: None,
                threat: None,
                detail: None,
                sha256: Some(sha.clone()),
                message: Some(format!(
                    "{}: {}",
                    label.to_lowercase(),
                    if name.is_empty() { &sha } else { &name }
                )),
                origin_type: None,
            });
        }
        Err(e) => send_error(out, id, &e),
    }
}

/// Merge two independent per-source URL reports: the server-fetched copy vs the
/// client-supplied copy. Detections are unioned with their origin noted. When
/// the two sides disagree, YAML rules carrying a `content_difference` condition
/// judge it -- severity, score and whitelist handling come from the rules, this
/// function only records the facts and applies what the rules decided.
/// Difference percentage (0-100) between two page sources via shingle Jaccard:
/// 0 = identical, 100 = nothing in common. Line-based, falling back to 1 KiB
/// chunks for minified single-line bodies. Capped work, approximation only.
fn content_difference_percent(a: &str, b: &str) -> u8 {
    use std::collections::HashSet;

    fn shingles(text: &str) -> HashSet<&str> {
        const CAP: usize = 50_000;
        const CHUNK: usize = 1024;
        let mut set = HashSet::new();
        let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        if lines.len() >= 10 {
            for l in lines {
                if set.len() >= CAP {
                    break;
                }
                set.insert(l.trim());
            }
        } else {
            let bytes = text.as_bytes();
            let mut i = 0;
            while i < bytes.len() && set.len() < CAP {
                let end = (i + CHUNK).min(bytes.len());
                // str slices: step on UTF-8 boundaries only
                let mut e = end;
                while e > i && !text.is_char_boundary(e) {
                    e -= 1;
                }
                if e <= i {
                    break;
                }
                set.insert(&text[i..e]);
                i = end;
            }
        }
        set
    }

    if a == b {
        return 0;
    }
    let sa = shingles(a);
    let sb = shingles(b);
    if sa.is_empty() && sb.is_empty() {
        return 0;
    }
    let inter = sa.intersection(&sb).count();
    let union = sa.union(&sb).count().max(1);
    ((1.0 - inter as f64 / union as f64) * 100.0)
        .round()
        .clamp(0.0, 100.0) as u8
}

fn merge_url_reports(
    engine: &crate::engine_adapter::EngineAdapter,
    url_trimmed: &str,
    difference_percent: u8,
    client_status: Option<u16>,
    server_status: Option<u16>,
    liveness_code: i32,
    mut server: openedr_static::url_rules::UrlThreatReport,
    client: openedr_static::url_rules::UrlThreatReport,
) -> Result<openedr_static::url_rules::UrlThreatReport, String> {
    use std::collections::HashSet;

    fn verdict_rank(v: &str) -> u8 {
        match v {
            "Malicious" => 3,
            "Suspicious" => 2,
            "Unknown" => 1,
            "Clean" => 0,
            _ => 1,
        }
    }

    let server_ids: HashSet<String> = server
        .detections
        .iter()
        .map(|d| d.rule_id.clone())
        .collect();
    let client_ids: HashSet<String> = client
        .detections
        .iter()
        .map(|d| d.rule_id.clone())
        .collect();

    let mut server_only: Vec<String> = Vec::new();
    let mut client_only: Vec<String> = Vec::new();

    for d in server.detections.iter_mut() {
        if !client_ids.contains(d.rule_id.as_str()) {
            server_only.push(d.rule_id.clone());
            d.details.push_str(" [seen in server fetch only]");
        }
    }
    for mut d in client.detections.into_iter() {
        if !server_ids.contains(d.rule_id.as_str()) {
            client_only.push(d.rule_id.clone());
            d.details.push_str(" [seen in client content only]");
            server.detections.push(d);
        }
    }

    let differed =
        server.verdict != client.verdict || !server_only.is_empty() || !client_only.is_empty();

    // Worst verdict across both single-source scans wins.
    let (mut verdict, mut risk_score, mut verdict_reason) =
        if verdict_rank(&client.verdict) >= verdict_rank(&server.verdict) {
            (
                client.verdict.clone(),
                client.risk_score,
                client.verdict_reason.clone(),
            )
        } else {
            (
                server.verdict.clone(),
                server.risk_score,
                server.verdict_reason.clone(),
            )
        };

    // Difference judgment comes from YAML rules, never from hardcoded logic.
    // Each rule declares its own gates (minimum percent, equal status);
    // here the facts are only recorded for the rules to judge.
    if differed {
        let facts = format!(
            "Content difference: {}%. Client status: {} vs server status: {}. Client-supplied content verdict: {} vs server-fetched verdict: {}. Rules seen only in server fetch: [{}]; rules seen only in client content: [{}].",
            difference_percent,
            client_status
                .map(|c| c.to_string())
                .unwrap_or_else(|| "unknown".to_string()),
            server_status
                .map(|s| s.to_string())
                .unwrap_or_else(|| "unknown".to_string()),
            client.verdict,
            server.verdict,
            server_only.join(", "),
            client_only.join(", "),
        );
        for (mut hit, override_wl, skip_wl) in engine.match_difference_rules(
            url_trimmed,
            difference_percent,
            client_status,
            server_status,
            liveness_code,
        )? {
            if skip_wl && server.whitelisted {
                continue;
            }
            if override_wl && server.whitelisted {
                server.whitelisted = false;
                server.whitelist_bypassed = true;
                server.bypass_reason = Some(format!(
                    "Whitelist overridden by threat rule {}",
                    hit.rule_id
                ));
            }
            hit.details.push_str(&format!(" {}", facts));
            // Rule-driven escalation only: Malicious or Suspicious difference-rule
            // hits can raise the verdict; model noise alone never does.
            if (hit.severity == "Malicious" || hit.severity == "Suspicious")
                && verdict_rank(&hit.severity) > verdict_rank(&verdict)
            {
                verdict = hit.severity.clone();
                risk_score = risk_score.max(hit.score);
                verdict_reason = format!("{}: {}", hit.title, hit.details);
            }
            server.detections.push(hit);
        }
    }

    server.whitelisted = server.whitelisted && client.whitelisted;
    server.whitelist_bypassed = server.whitelist_bypassed || client.whitelist_bypassed;
    if server.bypass_reason.is_none() {
        server.bypass_reason = client.bypass_reason.clone();
    }
    server.ml_probability = server.ml_probability.max(client.ml_probability);
    server.fp_mitigated = server.fp_mitigated && client.fp_mitigated;
    server.content_scanned = true;
    server.unwhitelisted_for_ml = server.unwhitelisted_for_ml || client.unwhitelisted_for_ml;
    server.verdict = verdict;
    server.risk_score = risk_score;
    server.verdict_reason = verdict_reason;
    Ok(server)
}

/// Offline reputation of a firewall target: a certificate SHA-1 (Abuse.ch
/// SSLBL) or a bare IP address (engine URL rules + CIDR lists). Never touches
/// the network, so it answers in microseconds.
fn intel_lookup(server: &Arc<ScanServer>, raw: &str) -> Result<serde_json::Value, String> {
    let target = raw.trim();
    if let Some(sha1) = crate::sslbl::as_cert_sha1(target) {
        let hit = crate::sslbl::sslbl_store().lookup(&sha1);
        return Ok(serde_json::json!({
            "target": sha1,
            "kind": "ssl_cert_sha1",
            "malicious": hit.is_some(),
            "reason": hit.map(|e| e.reason),
        }));
    }
    let ip: std::net::IpAddr = target
        .trim_matches(|c| c == '[' || c == ']')
        .parse()
        .map_err(|_| "intel: target must be an IP address or a certificate SHA-1".to_string())?;
    // Loopback / LAN / reserved addresses are never judged.
    if crate::liveness::is_internal_target(target) {
        return Ok(
            serde_json::json!({ "target": ip.to_string(), "kind": "ip", "malicious": false, "reason": null }),
        );
    }
    let report = server
        .engine
        .inspect_url(target, crate::liveness::LIVENESS_UNKNOWN, None)?;
    let malicious = report.verdict == "Malicious";
    Ok(serde_json::json!({
        "target": ip.to_string(),
        "kind": "ip",
        "malicious": malicious,
        "reason": if malicious { Some(report.verdict_reason) } else { None },
    }))
}

pub async fn execute_url_scan(
    server: &Arc<ScanServer>,
    raw_url: &str,
    page_content: Option<&str>,
    content_status: Option<u16>,
) -> Result<serde_json::Value, String> {
    let started = std::time::Instant::now();
    let url_trimmed = raw_url.trim();
    if url_trimmed.is_empty() {
        return Err("URL cannot be empty".to_string());
    }
    // A bare certificate SHA-1 is a firewall SSLBL lookup (Abuse.ch list held
    // by this server), not a web address: answer from the blacklist store and
    // skip DNS / fetch / engine entirely.
    if let Some(sha1) = crate::sslbl::as_cert_sha1(url_trimmed) {
        let hit = crate::sslbl::sslbl_store().lookup(&sha1);
        return Ok(serde_json::json!({
            "@timestamp": Utc::now().to_rfc3339(),
            "ecs": { "version": "8.11.0" },
            "event": {
                "action": "sslbl_lookup",
                "category": ["network", "threat"],
                "kind": "alert",
                "outcome": if hit.is_some() { "failure" } else { "success" },
                "duration": started.elapsed().as_nanos() as i64
            },
            "antivirus": {
                "engine": ENGINE_NAME,
                "verdict": if hit.is_some() { "malicious" } else { "clean" },
                "verdict_source": "sslbl",
                "reason": hit.as_ref().map(|e| e.reason.clone()),
            },
            "threat": {
                "indicator": {
                    "type": "x509-certificate",
                    "x509": { "hash": { "sha1": sha1 } },
                    "whitelisted": false,
                }
            }
        }));
    }

    // Web addresses only: file://, ftp://, ... are not something to scan (a bare
    // `example.com` or `host:8080` has no "://" and is read as https).
    if let Some((scheme, _)) = url_trimmed.split_once("://") {
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return Err(
                "invalid URL: only http:// and https:// addresses can be scanned".to_string(),
            );
        }
    }
    // Loopback, LAN, cloud metadata and other reserved addresses are not judged: a
    // "clean" for 169.254.169.254 was a verdict about nothing anyone can visit.
    if crate::liveness::is_internal_target(url_trimmed) {
        return Err("internal or reserved address: not scanned".to_string());
    }

    // Step 1: PyFunceble-style asynchronous liveness check (DNS / Host resolution)
    let (dns_code, _) = crate::liveness::check_liveness(url_trimmed).await;

    // Step 2: Fetch each content source SEPARATELY for difference scanning.
    // Client-supplied HTML (what the user sees) and the server-fetched copy
    // (what the scanner sees) are never merged: cloaking pages serve benign
    // bytes to scanners and malicious bytes to victims, so any difference
    // between the two is handed to the YAML rules for judgment.
    let fetched_body: Option<(u16, String)>;
    let (server_status, server_content): (Option<u16>, Option<&str>) =
        if dns_code == crate::liveness::LIVENESS_ACTIVE {
            fetched_body = crate::liveness::fetch_page_content_safe(url_trimmed).await;
            match &fetched_body {
                Some((st, body)) => (Some(*st), Some(body.as_str())),
                None => (None, None),
            }
        } else {
            (None, None)
        };

    // Step 1b: refine DNS liveness with the HTTP status, PyFunceble-style.
    // DNS-dead stays dead; DNS-alive is classified ACTIVE / POTENTIALLY_UP /
    // POTENTIALLY_DOWN from the fetched status code.
    let (liveness_code, liveness_str) =
        crate::liveness::classify_with_http(dns_code, server_status);

    // Step 3: OpenEDR Static Engine inspection per source, then merge.
    // (Evaluates Whitelist -> Deterministic Rules -> CIDR -> Liveness Protection -> ML Gating -> HTML / JS YARA)
    // Single source -> single scan, unchanged behaviour. Both sources ->
    // independent scans; when they differ, YAML difference rules judge it.
    let mut difference_percent: Option<u8> = None;
    let mut report = match (page_content, server_content) {
        (Some(client_body), Some(server_body)) => {
            let pct = content_difference_percent(client_body, server_body);
            difference_percent = Some(pct);
            let server_report =
                server
                    .engine
                    .inspect_url(url_trimmed, liveness_code, Some(server_body))?;
            let client_report =
                server
                    .engine
                    .inspect_url(url_trimmed, liveness_code, Some(client_body))?;
            merge_url_reports(
                &server.engine,
                url_trimmed,
                pct,
                content_status,
                server_status,
                liveness_code,
                server_report,
                client_report,
            )?
        }
        (Some(client_body), None) => {
            server
                .engine
                .inspect_url(url_trimmed, liveness_code, Some(client_body))?
        }
        (None, server_body) => {
            server
                .engine
                .inspect_url(url_trimmed, liveness_code, server_body)?
        }
    };
    let scan_ms = started.elapsed().as_millis() as i64;

    // Record event in live event feed
    server.events.add(Event {
        seq: 0,
        time: Utc::now(),
        kind: "url_scan".to_string(),
        session: None,
        client: Some("api".to_string()),
        verdict: Some(report.verdict.to_lowercase()),
        file: Some(report.target_url.clone()),
        size: None,
        ms: Some(scan_ms),
        items: None,
        threat: if report.verdict != "Clean" {
            report.detections.first().map(|d| d.title.clone())
        } else {
            None
        },
        detail: Some(report.verdict_reason.clone()),
        sha256: None,
        message: Some(format!("Liveness: {}", liveness_str)),
        origin_type: Some("url".to_string()),
    });
    let url_detections: Vec<crate::url_intel::UrlDetectionDetail> = report
        .detections
        .iter()
        .map(|d| crate::url_intel::UrlDetectionDetail {
            rule_id: d.rule_id.clone(),
            title: d.title.clone(),
            severity: d.severity.clone(),
            score: d.score,
            details: d.details.clone(),
        })
        .collect();
    let parsed_scan_url = crate::url_intel::parse_url_parts(&report.target_url);
    crate::url_intel::record_detailed(crate::url_intel::UrlSighting {
        url: report.target_url.clone(),
        host: report.host.clone(),
        scheme: report.scheme.clone(),
        port: Some(report.port),
        path: parsed_scan_url.path,
        query: parsed_scan_url.query,
        is_ip: Some(report.is_ip),
        verdict: report.verdict.clone(),
        threat: report
            .detections
            .first()
            .map(|d| d.title.clone())
            .filter(|_| report.verdict != "Clean"),
        reason: report.verdict_reason.clone(),
        score: report.risk_score,
        liveness: liveness_str.clone(),
        source: "url_scan".to_string(),
        http_status: server_status.or(content_status),
        action_taken: Some("scanned".to_string()),
        file_name: parsed_scan_url.file_name,
        file_extension: parsed_scan_url.file_extension,
        ml_probability: Some(report.ml_probability),
        whitelisted: Some(report.whitelisted),
        whitelist_bypassed: Some(report.whitelist_bypassed),
        bypass_reason: report.bypass_reason.clone(),
        fp_mitigated: Some(report.fp_mitigated),
        content_difference_percent: difference_percent,
        detections: url_detections,
        ..Default::default()
    });
    // An analyst verdict answers instead of the engine (recorded above as it was).
    let engine_verdict = report.verdict.to_lowercase();
    let human = crate::url_intel::human_for_url(&report.target_url, &report.host);
    if let Some((v, _, note)) = &human {
        report.verdict = match v.as_str() {
            "malicious" => "Malicious",
            "suspicious" => "Suspicious",
            _ => "Clean",
        }
        .to_string();
        report.risk_score = match v.as_str() {
            "malicious" => 100,
            "suspicious" => 60,
            _ => 0,
        };
        report.verdict_reason = if note.is_empty() {
            "Human analysis".to_string()
        } else {
            format!("Human analysis: {note}")
        };
    }

    let detections_json: Vec<serde_json::Value> = report
        .detections
        .iter()
        .map(|d| {
            serde_json::json!({
                "rule_id": d.rule_id,
                "title": d.title,
                "severity": d.severity,
                "score": d.score,
                "details": d.details,
            })
        })
        .collect();

    let ecs = serde_json::json!({
        "@timestamp": Utc::now().to_rfc3339(),
        "ecs": { "version": "8.11.0" },
        "event": {
            "action": "url_scan",
            "category": ["network", "threat"],
            "kind": "alert",
            "outcome": if report.verdict == "Malicious" { "failure" } else { "success" },
            "duration": scan_ms * 1_000_000
        },
        "url": {
            "original": report.target_url,
            "scheme": report.scheme,
            "domain": report.host,
            "port": report.port,
        },
        "antivirus": {
            "engine": ENGINE_NAME,
            "verdict": report.verdict.to_lowercase(),
            "verdict_source": if human.is_some() { "human" } else { "engine" },
            "engine_verdict": engine_verdict,
            "human_threat": human.as_ref().and_then(|h| h.1.clone()),
            "reason": report.verdict_reason,
            "risk_score": report.risk_score,
            "fp_mitigated": report.fp_mitigated,
        },
        "threat": {
            "indicator": {
                "type": "url",
                "url": { "original": report.target_url },
                "liveness": report.liveness,
                "whitelisted": report.whitelisted,
                "whitelist_bypassed": report.whitelist_bypassed,
                "ml_probability": report.ml_probability,
                "content_difference_percent": difference_percent,
                "content_status_client": content_status,
                "content_status_server": server_status,
                "detections": detections_json,
            }
        }
    });

    Ok(ecs)
}

/// URL scans running at once from the public HTTP API. Each one can wait on DNS, a
/// connect and a fetch (seconds); without a cap a burst of requests tied up the
/// server's workers until it stopped answering.
const MAX_HTTP_URL_SCANS: usize = 8;

/// Admission for a public URL scan: the per-IP REST quota (the other public endpoints
/// had it, the URL scan did not), then a free slot. The permit is held until the scan
/// ends.
fn url_scan_gate(
    server: &ScanServer,
    addr: SocketAddr,
    headers: &HeaderMap,
) -> Result<tokio::sync::SemaphorePermit<'static>, Response> {
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_HTTP_URL_SCANS);
    let ip = extract_client_ip(addr, headers);
    let key = headers.get("x-api-key").and_then(|v| v.to_str().ok());
    if let Err(retry) = server.rest_limiter.check(&ip, key) {
        return Err(json_response(
            StatusCode::TOO_MANY_REQUESTS,
            serde_json::json!({"status": "error", "retry_after_seconds": retry}),
            "no-store",
        ));
    }
    SLOTS.try_acquire().map_err(|_| {
        json_response(StatusCode::SERVICE_UNAVAILABLE, serde_json::json!({"status": "error", "error": "busy: too many URL scans at once, retry in a few seconds"}), "no-store")
    })
}

/// Scans a URL (JSON body, `url`) and returns the ECS result.
async fn handle_scan_url(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(server): State<Arc<ScanServer>>,
    axum::Json(req): axum::Json<UrlScanRequest>,
) -> Response {
    if server.maintenance() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({ "error": server.maintenance_message(), "maintenanceMode": server.maintenance_mode() })),
        )
            .into_response();
    }
    let _permit = match url_scan_gate(&server, addr, &headers) {
        Ok(p) => p,
        Err(r) => return r,
    };
    match execute_url_scan(
        &server,
        &req.url,
        req.content.as_deref(),
        req.content_status,
    )
    .await
    {
        Ok(ecs_val) => (StatusCode::OK, axum::Json(ecs_val)).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({ "error": err })),
        )
            .into_response(),
    }
}

/// Same as POST, with `?url=`.
async fn handle_scan_url_get(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(server): State<Arc<ScanServer>>,
    axum::extract::Query(query): axum::extract::Query<UrlScanQuery>,
) -> Response {
    if server.maintenance() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({ "error": server.maintenance_message(), "maintenanceMode": server.maintenance_mode() })),
        )
            .into_response();
    }
    let _permit = match url_scan_gate(&server, addr, &headers) {
        Ok(p) => p,
        Err(r) => return r,
    };
    match execute_url_scan(&server, &query.url, None, None).await {
        Ok(ecs_val) => (StatusCode::OK, axum::Json(ecs_val)).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({ "error": err })),
        )
            .into_response(),
    }
}

/// Public list of the latest analyst verdicts plus queue statistics (for the website).
async fn handle_public_reviews(
    State(server): State<Arc<ScanServer>>,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(20)
        .clamp(1, 50);
    let reviews = &server.threat_intel.reviews;
    let body = serde_json::json!({
        "status": "success",
        "stats": reviews.stats(),
        "recent": reviews.recent_completed(limit).iter().map(|r| {
            let mut v = r.to_public_json();
            v["classification"] = classification_json(r.verdict.as_deref().unwrap_or(""), r.threat_name.as_deref());
            v
        }).collect::<Vec<_>>(),
    });
    (
        StatusCode::OK,
        [
            ("Content-Type", "application/json"),
            ("Access-Control-Allow-Origin", "*"),
            ("Cache-Control", "public, max-age=15"),
        ],
        serde_json::to_string(&body).unwrap(),
    )
        .into_response()
}

/// A visitor asks for human analysis of a hash. Only hashes already seen in telemetry
/// are accepted (so the queue cannot be filled with random hashes); rate limited per IP.
async fn handle_review_request(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(server): State<Arc<ScanServer>>,
    Path(sha256): Path<String>,
) -> Response {
    let json = |code: StatusCode, v: serde_json::Value| {
        (
            code,
            [
                ("Content-Type", "application/json"),
                ("Access-Control-Allow-Origin", "*"),
            ],
            serde_json::to_string(&v).unwrap(),
        )
            .into_response()
    };
    let client_ip = extract_client_ip(addr, &headers);
    if let Err(retry) = server.rest_limiter.check(&client_ip, None) {
        return json(
            StatusCode::TOO_MANY_REQUESTS,
            serde_json::json!({"status": "error", "retry_after_seconds": retry}),
        );
    }
    let sha = sha256.trim().to_lowercase();
    if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return json(
            StatusCode::BAD_REQUEST,
            serde_json::json!({"status": "error", "error": "invalid sha256"}),
        );
    }
    let Some(insight) = server.threat_intel.get(&sha) else {
        return json(
            StatusCode::NOT_FOUND,
            serde_json::json!({"status": "error", "error": "scan the file first; only files seen by VirusKov can be queued"}),
        );
    };
    if !server.engine.is_kept(&sha) {
        return json(
            StatusCode::NOT_FOUND,
            serde_json::json!({"status": "error", "error": "the file is not on the server; scan it with a VirusKov client so it is uploaded, then ask again"}),
        );
    }
    let name = insight.file_names.first().map(|n| n.as_str());
    match server
        .threat_intel
        .reviews
        .enqueue(&sha, "user", Some(&insight.verdict), name)
    {
        Ok(r) => json(
            StatusCode::OK,
            serde_json::json!({"status": "success", "human_analysis": r.to_public_json()}),
        ),
        Err(e) => json(
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({"status": "error", "error": e}),
        ),
    }
}

/// Malware type of a malicious / suspicious verdict (null otherwise), see `naming::classify`.
pub fn classification_json(verdict: &str, threat: Option<&str>) -> serde_json::Value {
    if verdict != "malicious" && verdict != "suspicious" {
        return serde_json::Value::Null;
    }
    serde_json::to_value(crate::naming::classify(threat.unwrap_or(""))).unwrap_or_default()
}

fn json_response(code: StatusCode, v: serde_json::Value, cache: &'static str) -> Response {
    (
        code,
        [
            ("Content-Type", "application/json"),
            ("Access-Control-Allow-Origin", "*"),
            ("Cache-Control", cache),
        ],
        serde_json::to_string(&v).unwrap_or_default(),
    )
        .into_response()
}

fn valid_sha(s: &str) -> Option<String> {
    let s = s.trim().to_ascii_lowercase();
    (s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())).then_some(s)
}

// ── OpenEDR Feedback & Sample Ingestion ──────────────────────────────────────

#[derive(Debug, Deserialize, Serialize)]
pub struct EdrReportPayload {
    pub sha256: String,
    #[serde(default)]
    pub file_name: String,
    #[serde(default)]
    pub original_path: String,
    #[serde(default)]
    pub detection: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub details: serde_json::Value,
}

#[derive(Debug, Deserialize)]
pub struct EdrUploadQuery {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub detection: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
}

async fn handle_edr_report(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(server): State<Arc<ScanServer>>,
    axum::Json(payload): axum::Json<EdrReportPayload>,
) -> Response {
    let client_ip = extract_client_ip(addr, &headers);
    if let Err(retry) = server.rest_limiter.check(&client_ip, None) {
        return json_response(
            StatusCode::TOO_MANY_REQUESTS,
            serde_json::json!({"status": "error", "retry_after_seconds": retry}),
            "no-store",
        );
    }
    let Some(sha) = valid_sha(&payload.sha256) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            serde_json::json!({"status": "error", "error": "invalid sha256"}),
            "no-store",
        );
    };

    let detection = if payload.detection.trim().is_empty() {
        "Malware.OpenEDR.LocalDetection".to_string()
    } else {
        payload.detection.trim().to_string()
    };
    let file_name = if payload.file_name.trim().is_empty() {
        "sample.bin".to_string()
    } else {
        payload.file_name.trim().to_string()
    };
    let source = if payload.source.trim().is_empty() {
        "openedr_local".to_string()
    } else {
        payload.source.trim().to_string()
    };

    let already_kept = server.engine.is_kept_fast(&sha);
    let edr_telemetry = Arc::clone(&server.edr_telemetry);
    let threat_intel = Arc::clone(&server.threat_intel);
    let events = Arc::clone(&server.events);
    let sha_bg = sha.clone();
    let original_path = payload.original_path;
    let pid = payload.pid;
    let payload_details = payload.details;
    let machine_id = headers
        .get("x-machine-id")
        .or_else(|| headers.get("x-endpoint-id"))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            payload_details
                .get("machine_id")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
        .unwrap_or_else(|| client_ip.clone());
    let edr_version = crate::edr_telemetry::edr_version_from_headers(&headers);
    edr_telemetry.record_machine_presence_versioned(
        &machine_id,
        Some(&client_ip),
        None,
        None,
        edr_version.as_deref(),
    );

    let machine_id_bg = machine_id.clone();
    if let Err(e) = tokio::task::spawn_blocking(move || {
        // Dashboard "EDR Telemetry" tab (threat list and total_threats).
        edr_telemetry.add_threat(&crate::edr_telemetry::ThreatReport {
            sha256: sha_bg.clone(),
            file_name: file_name.clone(),
            original_path: original_path.clone(),
            detection: detection.clone(),
            source: source.clone(),
            pid,
            details: payload_details.clone(),
            machine_id: machine_id_bg.clone(),
        });

        // EDR telemetry is not an engine verdict: it must not create a blacklist or
        // overwrite the engine verdict. The sample still goes to the human queue.

        // Enqueue in human analyst queue
        let _ = threat_intel.reviews.enqueue(
            &sha_bg,
            "openedr_edr",
            Some("malicious"),
            Some(&file_name),
        );

        // Server audit event
        events.add(simple_event(
            "edr_report",
            None,
            Some(client_ip),
            Some(format!(
                "EDR detection: {} [{}] ({}) path={}",
                sha_bg, detection, source, original_path
            )),
        ));
    })
    .await
    {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({"status": "error", "error": e.to_string()}),
            "no-store",
        );
    }

    json_response(
        StatusCode::OK,
        serde_json::json!({
            "status": "ok",
            "sha256": sha,
            "need_sample": !already_kept,
            "message": if already_kept { "Already stored" } else { "Sample requested" }
        }),
        "no-store",
    )
}

/// 429 when `ip` is over its EDR telemetry budget for `route`.
fn edr_telemetry_refused(server: &ScanServer, ip: &str, route: EdrRoute) -> Option<Response> {
    if server.edr_telemetry_allowed(ip, route) {
        return None;
    }
    let retry = (1.0 / route.budget().1).ceil() as u64;
    Some(json_response(
        StatusCode::TOO_MANY_REQUESTS,
        serde_json::json!({
            "ok": false,
            "status": "error",
            "error": "Too many requests, retry shortly",
            "retry_after_seconds": retry
        }),
        "no-store",
    ))
}

/// POST /api/v1/edr/telemetry/behavior (public): one behavior record from an
/// OpenEDR client, stored for the dashboard's EDR Telemetry tab.
async fn handle_public_edr_behavior(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(server): State<Arc<ScanServer>>,
    axum::Json(payload): axum::Json<crate::edr_telemetry::BehaviorTelemetryPayload>,
) -> Response {
    let client_ip = extract_client_ip(addr, &headers);
    if let Some(r) = edr_telemetry_refused(&server, &client_ip, EdrRoute::Behavior) {
        return r;
    }
    let store = Arc::clone(&server.edr_telemetry);
    let events = Arc::clone(&server.events);
    let client_ip_for_store = client_ip.clone();
    let edr_version = crate::edr_telemetry::edr_version_from_headers(&headers);
    match tokio::task::spawn_blocking(move || {
        store.record_machine_presence_versioned(
            &payload.machine_id,
            Some(&client_ip_for_store),
            None,
            None,
            edr_version.as_deref(),
        );
        crate::edr_telemetry::ingest_behavior(&store, &events, payload)
    })
    .await
    {
        Ok(body) => json_response(StatusCode::OK, body, "no-store"),
        Err(e) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({"status": "error", "error": e.to_string()}),
            "no-store",
        ),
    }
}

/// POST /api/v1/edr/telemetry/network-flows (public): a batch of flows.
async fn handle_public_edr_flows(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(server): State<Arc<ScanServer>>,
    axum::Json(batch): axum::Json<crate::edr_telemetry::NetworkFlowBatch>,
) -> Response {
    let client_ip = extract_client_ip(addr, &headers);
    if let Some(r) = edr_telemetry_refused(&server, &client_ip, EdrRoute::Flows) {
        return r;
    }
    let store = Arc::clone(&server.edr_telemetry);
    let events = Arc::clone(&server.events);
    let client_ip_for_store = client_ip.clone();
    let edr_version = crate::edr_telemetry::edr_version_from_headers(&headers);
    match tokio::task::spawn_blocking(move || {
        let local_ip = batch
            .flows
            .iter()
            .find_map(|f| crate::edr_telemetry::clean_local_ip(&f.src_ip));
        store.record_machine_presence_versioned(
            &batch.machine_id,
            Some(&client_ip_for_store),
            local_ip.as_deref(),
            None,
            edr_version.as_deref(),
        );
        crate::edr_telemetry::ingest_flows(&store, &events, &batch)
    })
    .await
    {
        Ok(body) => json_response(StatusCode::OK, body, "no-store"),
        Err(e) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({"status": "error", "error": e.to_string()}),
            "no-store",
        ),
    }
}

/// POST /api/v1/edr/telemetry/killchain (public): a batch of unknown-process kill
/// chain event shapes (brotli JSON, `Content-Encoding: br`), merged into the EDR
/// history for the kill chain trainer.
async fn handle_public_edr_killchain(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(server): State<Arc<ScanServer>>,
    body: axum::body::Bytes,
) -> Response {
    let client_ip = extract_client_ip(addr, &headers);
    if let Some(r) = edr_telemetry_refused(&server, &client_ip, EdrRoute::Killchain) {
        return r;
    }
    let brotli = headers
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("br") || v.eq_ignore_ascii_case("brotli"));
    let error = |status: StatusCode, e: String| {
        json_response(
            status,
            serde_json::json!({"status": "error", "error": e}),
            "no-store",
        )
    };
    let store = Arc::clone(&server.edr_telemetry);
    let client_ip_for_store = client_ip.clone();
    let edr_version = crate::edr_telemetry::edr_version_from_headers(&headers);
    let result = tokio::task::spawn_blocking(move || {
        let json = crate::edr_telemetry::killchain_body(&body, brotli)
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        let batch: crate::edr_telemetry::KillchainBatch = serde_json::from_slice(&json)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("bad JSON: {e}")))?;
        store.record_machine_presence_versioned(
            &batch.machine_id,
            Some(&client_ip_for_store),
            None,
            None,
            edr_version.as_deref(),
        );
        let (new, merged) = store
            .ingest_killchain(&batch)
            .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
        let repeats: u64 = batch.counts.values().sum();
        Ok::<_, (StatusCode, String)>((new, merged, batch.machine_id, batch.records.len(), repeats))
    })
    .await;
    // Every upload shows in the live feed: the kill chain store has no list of its own,
    // so this is where a client's uploads (or why they were refused) can be seen.
    match result {
        Ok(Ok((new, merged, machine, records, repeats))) => {
            server.events.add(simple_event(
                "edr_killchain",
                None,
                Some(client_ip),
                Some(format!(
                    "Kill chain upload from {machine}: {records} event shapes ({new} new, {merged} merged), {repeats} repeats counted"
                )),
            ));
            json_response(
                StatusCode::OK,
                serde_json::json!({"status": "ok", "new": new, "merged": merged}),
                "no-store",
            )
        }
        Ok(Err((status, e))) => {
            server.events.add(simple_event(
                "edr_killchain",
                None,
                Some(client_ip),
                Some(format!(
                    "Kill chain upload refused (HTTP {}): {e}",
                    status.as_u16()
                )),
            ));
            error(status, e)
        }
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// POST /api/v1/edr/telemetry/events (public): lossless batch of raw EDR & SysOps events.
async fn handle_public_edr_events(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(server): State<Arc<ScanServer>>,
    body: axum::body::Bytes,
) -> Response {
    let client_ip = extract_client_ip(addr, &headers);
    if let Some(r) = edr_telemetry_refused(&server, &client_ip, EdrRoute::Events) {
        return r;
    }
    let brotli = headers
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("br") || v.eq_ignore_ascii_case("brotli"));
    let store = Arc::clone(&server.edr_telemetry);
    let events = Arc::clone(&server.events);
    let client_ip_for_store = client_ip.clone();
    let edr_version = crate::edr_telemetry::edr_version_from_headers(&headers);
    let result = tokio::task::spawn_blocking(move || {
        let json = crate::edr_telemetry::decode_events_body(&body, brotli)
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        let batch: crate::edr_telemetry::EdrEventBatch = serde_json::from_slice(&json)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("bad JSON: {e}")))?;
        store.record_machine_presence_versioned(
            &batch.machine_id,
            Some(&client_ip_for_store),
            None,
            None,
            edr_version.as_deref(),
        );
        let resp = crate::edr_telemetry::ingest_edr_events(&store, &events, &batch);
        Ok::<_, (StatusCode, String)>(resp)
    })
    .await;
    match result {
        Ok(Ok(resp)) => json_response(StatusCode::OK, resp, "no-store"),
        Ok(Err((status, e))) => json_response(
            status,
            serde_json::json!({"status": "error", "error": e}),
            "no-store",
        ),
        Err(e) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({"status": "error", "error": e.to_string()}),
            "no-store",
        ),
    }
}

/// POST /api/v1/edr/telemetry/system (public): a system diagnostic report.
async fn handle_public_edr_system(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(server): State<Arc<ScanServer>>,
    axum::Json(payload): axum::Json<serde_json::Value>,
) -> Response {
    let client_ip = extract_client_ip(addr, &headers);
    if let Some(r) = edr_telemetry_refused(&server, &client_ip, EdrRoute::System) {
        return r;
    }
    let store = Arc::clone(&server.edr_telemetry);
    let events = Arc::clone(&server.events);
    let client_ip_for_store = client_ip.clone();
    let header_version = crate::edr_telemetry::edr_version_from_headers(&headers);
    match tokio::task::spawn_blocking(move || {
        let machine_id = payload
            .get("machine_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let local_ip = crate::edr_telemetry::report_local_ip(&payload);
        let hostname = payload
            .get("hostname")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let edr_version = header_version.or_else(|| {
            payload
                .get("edr_version")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });
        store.record_machine_presence_versioned(
            &machine_id,
            Some(&client_ip_for_store),
            local_ip.as_deref(),
            hostname.as_deref(),
            edr_version.as_deref(),
        );
        crate::edr_telemetry::ingest_system_report(&store, &events, &payload)
    })
    .await
    {
        Ok(body) => json_response(StatusCode::OK, body, "no-store"),
        Err(e) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({"status": "error", "error": e.to_string()}),
            "no-store",
        ),
    }
}

fn console_auth_headers(headers: &HeaderMap) -> Result<(&str, i64, &str, &str), Response> {
    let hdr = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let Some(pub_key) = hdr("x-console-pub") else {
        return Err(json_response(
            StatusCode::UNAUTHORIZED,
            serde_json::json!({"ok": false, "error": "missing X-Console-Pub"}),
            "no-store",
        ));
    };
    let Some(ts_str) = hdr("x-console-ts") else {
        return Err(json_response(
            StatusCode::UNAUTHORIZED,
            serde_json::json!({"ok": false, "error": "missing X-Console-Ts"}),
            "no-store",
        ));
    };
    let Ok(ts) = ts_str.parse::<i64>() else {
        return Err(json_response(
            StatusCode::UNAUTHORIZED,
            serde_json::json!({"ok": false, "error": "invalid X-Console-Ts"}),
            "no-store",
        ));
    };
    let Some(nonce) = hdr("x-console-nonce") else {
        return Err(json_response(
            StatusCode::UNAUTHORIZED,
            serde_json::json!({"ok": false, "error": "missing X-Console-Nonce"}),
            "no-store",
        ));
    };
    let Some(sig) = hdr("x-console-sig") else {
        return Err(json_response(
            StatusCode::UNAUTHORIZED,
            serde_json::json!({"ok": false, "error": "missing X-Console-Sig"}),
            "no-store",
        ));
    };
    Ok((pub_key, ts, nonce, sig))
}

async fn handle_console_register_workspace(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(server): State<Arc<ScanServer>>,
) -> Response {
    let client_ip = extract_client_ip(addr, &headers);
    if let Some(r) = edr_telemetry_refused(&server, &client_ip, EdrRoute::ConsoleUi) {
        return r;
    }
    let (pub_key, ts, nonce, sig) = match console_auth_headers(&headers) {
        Ok(v) => v,
        Err(r) => return r,
    };
    match crate::remote_console::register_workspace(pub_key, ts, nonce, sig) {
        Ok(v) => json_response(StatusCode::OK, v, "no-store"),
        Err(e) => json_response(
            StatusCode::UNAUTHORIZED,
            serde_json::json!({"ok": false, "error": e}),
            "no-store",
        ),
    }
}

async fn handle_console_get_workspace(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    State(server): State<Arc<ScanServer>>,
) -> Response {
    let client_ip = extract_client_ip(addr, &headers);
    if let Some(r) = edr_telemetry_refused(&server, &client_ip, EdrRoute::ConsoleUi) {
        return r;
    }
    let (pub_key, ts, nonce, sig) = match console_auth_headers(&headers) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let ws_id = match crate::remote_console::verify_request_auth(
        "GET",
        uri.path(),
        pub_key,
        ts,
        nonce,
        sig,
    ) {
        Ok(id) => id,
        Err(e) => {
            return json_response(
                StatusCode::UNAUTHORIZED,
                serde_json::json!({"ok": false, "error": e}),
                "no-store",
            );
        }
    };
    match crate::remote_console::get_workspace(&ws_id) {
        Some(v) => json_response(StatusCode::OK, v, "no-store"),
        None => json_response(
            StatusCode::NOT_FOUND,
            serde_json::json!({"ok": false, "error": "workspace not found"}),
            "no-store",
        ),
    }
}

async fn handle_console_device_telemetry(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    State(server): State<Arc<ScanServer>>,
    Path(machine_id): Path<String>,
) -> Response {
    let client_ip = extract_client_ip(addr, &headers);
    if let Some(r) = edr_telemetry_refused(&server, &client_ip, EdrRoute::ConsoleUi) {
        return r;
    }
    let (pub_key, ts, nonce, sig) = match console_auth_headers(&headers) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let ws_id = match crate::remote_console::verify_request_auth(
        "GET",
        uri.path(),
        pub_key,
        ts,
        nonce,
        sig,
    ) {
        Ok(id) => id,
        Err(e) => {
            return json_response(
                StatusCode::UNAUTHORIZED,
                serde_json::json!({"ok": false, "error": e}),
                "no-store",
            );
        }
    };
    if !crate::remote_console::device_belongs_to_workspace(&ws_id, &machine_id) {
        return json_response(
            StatusCode::NOT_FOUND,
            serde_json::json!({"ok": false, "error": "device not paired to this workspace"}),
            "no-store",
        );
    }
    let store = Arc::clone(&server.edr_telemetry);
    let mid = machine_id.clone();
    match tokio::task::spawn_blocking(move || {
        let behaviors = store.get_behaviors_for_machine(&mid, 100);
        let threats = store.get_threats_for_machine(&mid, 100);
        let flows = store.get_flows_for_machine(&mid, 150);
        let events = store.get_edr_events(120, None, Some(&mid), false, None);
        let system_report = store
            .get_system_reports_for_machine(&mid, 1)
            .into_iter()
            .next();
        serde_json::json!({
            "ok": true,
            "machine_id": mid,
            "behaviors": behaviors,
            "threats": threats,
            "flows": flows,
            "events": events,
            "system_report": system_report,
        })
    })
    .await
    {
        Ok(v) => json_response(StatusCode::OK, v, "no-store"),
        Err(e) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({"ok": false, "error": e.to_string()}),
            "no-store",
        ),
    }
}

async fn handle_console_device_command(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    State(server): State<Arc<ScanServer>>,
    Path(machine_id): Path<String>,
    axum::Json(req): axum::Json<crate::remote_console::EnqueueCommandReq>,
) -> Response {
    let client_ip = extract_client_ip(addr, &headers);
    if let Some(r) = edr_telemetry_refused(&server, &client_ip, EdrRoute::ConsoleUi) {
        return r;
    }
    let (pub_key, ts, nonce, sig) = match console_auth_headers(&headers) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let ws_id = match crate::remote_console::verify_request_auth(
        "POST",
        uri.path(),
        pub_key,
        ts,
        nonce,
        sig,
    ) {
        Ok(id) => id,
        Err(e) => {
            return json_response(
                StatusCode::UNAUTHORIZED,
                serde_json::json!({"ok": false, "error": e}),
                "no-store",
            );
        }
    };
    match crate::remote_console::enqueue_signed_command(&ws_id, &machine_id, req) {
        Ok(cmd) => json_response(
            StatusCode::OK,
            serde_json::json!({"ok": true, "command": cmd}),
            "no-store",
        ),
        Err(e) => json_response(
            StatusCode::BAD_REQUEST,
            serde_json::json!({"ok": false, "error": e}),
            "no-store",
        ),
    }
}

async fn handle_console_remove_device(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    State(server): State<Arc<ScanServer>>,
    Path(machine_id): Path<String>,
) -> Response {
    let client_ip = extract_client_ip(addr, &headers);
    if let Some(r) = edr_telemetry_refused(&server, &client_ip, EdrRoute::ConsoleUi) {
        return r;
    }
    let (pub_key, ts, nonce, sig) = match console_auth_headers(&headers) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let ws_id = match crate::remote_console::verify_request_auth(
        "DELETE",
        uri.path(),
        pub_key,
        ts,
        nonce,
        sig,
    ) {
        Ok(id) => id,
        Err(e) => {
            return json_response(
                StatusCode::UNAUTHORIZED,
                serde_json::json!({"ok": false, "error": e}),
                "no-store",
            );
        }
    };
    match crate::remote_console::remove_device(&ws_id, &machine_id) {
        Ok(()) => json_response(StatusCode::OK, serde_json::json!({"ok": true}), "no-store"),
        Err(e) => json_response(
            StatusCode::NOT_FOUND,
            serde_json::json!({"ok": false, "error": e}),
            "no-store",
        ),
    }
}

async fn handle_console_agent_heartbeat(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(server): State<Arc<ScanServer>>,
    axum::Json(req): axum::Json<crate::remote_console::AgentHeartbeatReq>,
) -> Response {
    let client_ip = extract_client_ip(addr, &headers);
    if let Some(r) = edr_telemetry_refused(&server, &client_ip, EdrRoute::ConsoleAgent) {
        return r;
    }
    match crate::remote_console::agent_heartbeat(req) {
        Ok((workspace_id, pending_commands)) => json_response(
            StatusCode::OK,
            serde_json::json!({
                "ok": true,
                "workspace_id": workspace_id,
                "pending_commands": pending_commands,
            }),
            "no-store",
        ),
        Err(e) => json_response(
            StatusCode::UNAUTHORIZED,
            serde_json::json!({"ok": false, "error": e}),
            "no-store",
        ),
    }
}

async fn handle_console_agent_result(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(server): State<Arc<ScanServer>>,
    axum::Json(req): axum::Json<crate::remote_console::AgentCommandResultReq>,
) -> Response {
    let client_ip = extract_client_ip(addr, &headers);
    if let Some(r) = edr_telemetry_refused(&server, &client_ip, EdrRoute::ConsoleAgent) {
        return r;
    }
    match crate::remote_console::agent_command_result(req) {
        Ok(()) => json_response(StatusCode::OK, serde_json::json!({"ok": true}), "no-store"),
        Err(e) => json_response(
            StatusCode::BAD_REQUEST,
            serde_json::json!({"ok": false, "error": e}),
            "no-store",
        ),
    }
}

async fn handle_edr_upload(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(server): State<Arc<ScanServer>>,
    Path(sha256): Path<String>,
    Query(q): Query<EdrUploadQuery>,
    body: axum::body::Bytes,
) -> Response {
    let client_ip = extract_client_ip(addr, &headers);
    if let Err(retry) = server.rest_limiter.check(&client_ip, None) {
        return json_response(
            StatusCode::TOO_MANY_REQUESTS,
            serde_json::json!({"status": "error", "retry_after_seconds": retry}),
            "no-store",
        );
    }
    let Some(sha) = valid_sha(&sha256) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            serde_json::json!({"status": "error", "error": "invalid sha256"}),
            "no-store",
        );
    };

    if body.is_empty() {
        return json_response(
            StatusCode::BAD_REQUEST,
            serde_json::json!({"status": "error", "error": "empty body"}),
            "no-store",
        );
    }

    // 1. Brotli decompression if compressed
    let is_brotli = headers
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("br") || v.eq_ignore_ascii_case("brotli"))
        .unwrap_or(false)
        || headers
            .get("x-compression")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.eq_ignore_ascii_case("br") || v.eq_ignore_ascii_case("brotli"))
            .unwrap_or(false);

    let raw_bytes = if is_brotli {
        let mut decompressed = Vec::new();
        let mut decompressor = brotli_decompressor::Decompressor::new(&body[..], 4096);
        if let Err(e) = std::io::copy(&mut decompressor, &mut decompressed) {
            return json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({"status": "error", "error": format!("brotli decompression failed: {e}")}),
                "no-store",
            );
        }
        decompressed
    } else {
        body.to_vec()
    };

    if raw_bytes.len() > EDR_MAX_SAMPLE_BYTES {
        return json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            serde_json::json!({"status": "error", "error": "sample exceeds 100 MB limit"}),
            "no-store",
        );
    }

    // 2. Verify SHA-256 integrity
    let mut hasher = sha2::Sha256::new();
    hasher.update(&raw_bytes);
    let computed_sha = hex::encode(hasher.finalize());
    if computed_sha != sha {
        return json_response(
            StatusCode::BAD_REQUEST,
            serde_json::json!({
                "status": "error",
                "error": format!("hash mismatch: expected {}, got {}", sha, computed_sha)
            }),
            "no-store",
        );
    }

    // 3. Save into multron_incoming/malicious/
    let file_name = q.name.as_deref().unwrap_or("sample.bin");
    let safe_name: String = file_name
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '.' || *c == '_' || *c == '-')
        .take(64)
        .collect();
    let safe_name = if safe_name.is_empty() {
        "sample.bin"
    } else {
        &safe_name
    };

    let work_dir = server
        .engine
        .work_dir()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| crate::config::app_dir().join("multron_incoming"));
    let mal_dir = work_dir.join("malicious");
    let _ = std::fs::create_dir_all(&mal_dir);
    let sha_upper = sha.to_ascii_uppercase();
    let dest_path = mal_dir.join(format!("{}_{}", sha_upper, safe_name));

    if !server.engine.is_kept_fast(&sha_upper) {
        if let Err(e) = std::fs::write(&dest_path, &raw_bytes) {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({"status": "error", "error": format!("failed to save sample: {e}")}),
                "no-store",
            );
        }
    }

    // EDR upload is a sample submission, not an engine verdict: no blacklist entry.
    let source = q.source.as_deref().unwrap_or("openedr_upload");
    let _ = server
        .threat_intel
        .reviews
        .enqueue(&sha, source, Some("malicious"), Some(safe_name));

    server.events.add(simple_event(
        "edr_upload",
        None,
        Some(client_ip),
        Some(format!(
            "EDR sample saved: {} ({} bytes, br={})",
            sha,
            raw_bytes.len(),
            is_brotli
        )),
    ));

    json_response(
        StatusCode::OK,
        serde_json::json!({
            "status": "ok",
            "sha256": sha,
            "saved": true,
            "bytes": raw_bytes.len()
        }),
        "no-store",
    )
}

/// Full file page data: VirusKovAlyzer static report + telemetry + human analysis.
async fn handle_file_report(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(server): State<Arc<ScanServer>>,
    Path(sha256): Path<String>,
) -> Response {
    let ip = extract_client_ip(addr, &headers);
    let key = headers.get("x-api-key").and_then(|v| v.to_str().ok());
    if let Err(retry) = server.rest_limiter.check(&ip, key) {
        return json_response(
            StatusCode::TOO_MANY_REQUESTS,
            serde_json::json!({"status": "error", "retry_after_seconds": retry}),
            "no-store",
        );
    }
    let Some(sha) = valid_sha(&sha256) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            serde_json::json!({"status": "error", "error": "invalid sha256"}),
            "no-store",
        );
    };
    let insight = server.threat_intel.get(&sha);
    let review = server.threat_intel.reviews.get(&sha);
    let mut report = crate::reports::load(&sha);
    // Researcher API key holders (`sample_api_keys.txt`).
    let has_key = key.is_some_and(|k| {
        sample_keys().is_some_and(|keys| {
            keys.iter()
                .any(|x| constant_time_eq(x.as_bytes(), k.as_bytes()))
        })
    });
    // Strings are hidden for every sample (text and binary alike): they may hold
    // personal or sensitive data (passwords, tokens, e-mail addresses, paths).
    // A private sample (dashboard): verdict only, for everyone, keys included.
    let private = crate::private_samples::is_private(&sha);
    let strings_hidden = if private {
        if let Some(r) = report.as_mut() {
            crate::private_samples::redact_report(r);
        }
        true
    } else {
        hide_strings(report.as_mut());
        true
    };
    if insight.is_none() && review.is_none() && report.is_none() {
        return json_response(
            StatusCode::NOT_FOUND,
            serde_json::json!({"status": "not_found", "sha256": sha, "virustotal": crate::human_review::virustotal_url(&sha)}),
            "no-store",
        );
    }
    let human_verdict = review
        .as_ref()
        .filter(|r| r.is_completed())
        .and_then(|r| r.verdict.clone());
    let sha_hist = sha.to_ascii_lowercase();
    // Not scanned: the stored last verdict/threat name is stale, show unknown.
    let not_scanned = human_verdict.is_none()
        && insight
            .as_ref()
            .is_some_and(|i| i.not_scanned_since.is_some());
    let engine_verdict = if not_scanned {
        "unknown".to_string()
    } else {
        insight
            .as_ref()
            .map(|i| i.verdict.clone())
            .unwrap_or_else(|| "unknown".into())
            .to_string()
    };
    let verdict = human_verdict
        .clone()
        .unwrap_or_else(|| engine_verdict.clone());
    // A human verdict replaces the engine name too (clean review -> no threat name).
    let threat_name = if not_scanned {
        None
    } else {
        match review.as_ref().filter(|r| r.is_completed()) {
            Some(r) => r.threat_name.clone(),
            None => insight
                .as_ref()
                .and_then(|i| i.threat_name.as_ref().map(|t| t.to_string())),
        }
    };
    let mut resp = json_response(
        StatusCode::OK,
        serde_json::json!({
            "status": "success",
            "sha256": sha,
            "verdict": verdict,
            "verdict_source": if human_verdict.is_some() { "human" } else { "engine" },
                    "history": crate::verdict_history::public_json(&crate::verdict_history::get(&sha_hist)),
            "engine_verdict": engine_verdict,
            // "not_scanned": the file waits for a new scan; the verdict reads unknown.
            "scan_status": if not_scanned { "not_scanned" } else { "scanned" },
            "not_scanned_since": insight.as_ref().and_then(|i| i.not_scanned_since.clone()),
            "classification": classification_json(&verdict, threat_name.as_deref()),
            "threat_name": threat_name,
            "telemetry": insight.as_ref().map(|i| serde_json::json!({
                "first_seen": i.first_seen,
                "last_seen": i.last_seen,
                "seen_count": i.seen_count,
                "prevalence": i.prevalence(),
                "file_names": if private { Vec::new() } else { i.file_names.clone() },
                "file_size": i.file_size,
                "score": if not_scanned { 0.0 } else { i.score },
            })),
            "human_analysis": review.as_ref().map(|r| r.to_public_json()),
            "report": report,
            "virustotal": crate::human_review::virustotal_url(&sha),
            "similar": if private { Vec::new() } else { similar_files(&server.threat_intel, &sha, 10) },
            "sample_sharing": !private && sample_keys().is_some() && matches!(verdict.as_str(), "malicious" | "suspicious"),
            "strings_hidden": strings_hidden,
            "private": private,
            // Deleted on request: when, not why (the reason may name the owner).
            "sample_deleted_at": crate::sample_deletions::get(&sha).map(|d| d.deleted_at),
        }),
        if has_key {
            "private, no-store"
        } else {
            "public, max-age=30"
        },
    );
    // The answer depends on the key: never let a cache hand one to the other.
    resp.headers_mut().insert(
        axum::http::header::VARY,
        axum::http::HeaderValue::from_static("X-API-Key"),
    );
    resp
}

/// Removes the extracted strings from a public report (all samples, all types).
fn hide_strings(report: Option<&mut serde_json::Value>) {
    let Some(r) = report else { return };
    if let Some(o) = r.as_object_mut() {
        o.remove("strings");
    }
}

/// MalwareBazaar-style daily list: hashes first seen on a UTC day with a malicious or
/// suspicious verdict. `?date=YYYY-MM-DD` (default today), `&format=json|csv|txt`,
/// `&all=1` to include clean and unknown files too.
async fn handle_daily_feed(
    State(server): State<Arc<ScanServer>>,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    let date = q
        .get("date")
        .cloned()
        .unwrap_or_else(|| chrono::Utc::now().format("%Y-%m-%d").to_string());
    if chrono::NaiveDate::parse_from_str(&date, "%Y-%m-%d").is_err() {
        return json_response(
            StatusCode::BAD_REQUEST,
            serde_json::json!({"status": "error", "error": "date must be YYYY-MM-DD"}),
            "no-store",
        );
    }
    let all = q.get("all").is_some_and(|v| v == "1" || v == "true");
    let rows: Vec<_> = server
        .threat_intel
        .first_seen_on(&date, 20_000)
        .into_iter()
        .filter(|(_, v, _)| all || v == "malicious" || v == "suspicious")
        .collect();
    let keys = sample_keys().is_some();
    match q.get("format").map(String::as_str) {
        Some("txt") => (
            StatusCode::OK,
            [
                ("Content-Type", "text/plain; charset=utf-8"),
                ("Access-Control-Allow-Origin", "*"),
                ("Cache-Control", "public, max-age=300"),
            ],
            rows.iter()
                .map(|(i, _, _)| i.sha256.to_lowercase())
                .collect::<Vec<_>>()
                .join("\n"),
        )
            .into_response(),
        Some("csv") => {
            let mut csv = String::from(
                "first_seen,sha256,verdict,verdict_source,threat_name,file_name,file_size,seen_count,category,platform,family\n",
            );
            for (i, v, human) in &rows {
                let esc = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
                let threat = match server.threat_intel.reviews.completed(&i.sha256.text()) {
                    Some(r) => r.threat_name,
                    None => i.threat_name.as_ref().map(|t| t.to_string()),
                };
                let c = crate::naming::classify(threat.as_deref().unwrap_or(""));
                let malicious = v == "malicious" || v == "suspicious";
                csv.push_str(&format!(
                    "{},{},{},{},{},{},{},{},{},{},{}\n",
                    i.first_seen,
                    i.sha256.to_lowercase(),
                    v,
                    if *human { "human" } else { "engine" },
                    esc(threat.as_deref().unwrap_or("")),
                    esc(if crate::private_samples::is_private(&i.sha256.text()) {
                        ""
                    } else {
                        i.file_names.first().map(|n| n.as_str()).unwrap_or("")
                    }),
                    i.file_size.unwrap_or(0),
                    i.seen_count,
                    if malicious { c.category } else { "" },
                    if malicious { c.platform } else { "" },
                    esc(if malicious { &c.family } else { "" }),
                ));
            }
            (
                StatusCode::OK,
                [
                    ("Content-Type", "text/csv; charset=utf-8"),
                    ("Access-Control-Allow-Origin", "*"),
                    ("Cache-Control", "public, max-age=300"),
                ],
                csv,
            )
                .into_response()
        }
        _ => json_response(
            StatusCode::OK,
            serde_json::json!({
                "status": "success",
                "date": date,
                "count": rows.len(),
                "items": rows.iter().map(|(i, v, human)| {
                    let threat = match server.threat_intel.reviews.completed(&i.sha256.text()) { Some(r) => r.threat_name, None => i.threat_name.as_ref().map(|t| t.to_string()) };
                    serde_json::json!({
                    "sha256": i.sha256.to_lowercase(),
                    "first_seen": i.first_seen,
                    "verdict": v,
                    "verdict_source": if *human { "human" } else { "engine" },
                    "classification": classification_json(v, threat.as_deref()),
                    "threat_name": threat,
                    "file_name": if crate::private_samples::is_private(&i.sha256.text()) { None } else { i.file_names.first() },
                    "file_size": i.file_size,
                    "seen_count": i.seen_count,
                    "has_report": crate::reports::exists(&i.sha256.text()),
                    "sample_sharing": keys,
                })}).collect::<Vec<_>>(),
            }),
            "public, max-age=300",
        ),
    }
}

/// Researcher API keys, one per line in `sample_api_keys.txt` next to the executable.
/// No file (or no keys) means sample downloads are off.
fn sample_keys() -> Option<Vec<String>> {
    let text =
        std::fs::read_to_string(crate::config::app_dir().join("sample_api_keys.txt")).ok()?;
    let keys: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|l| l.len() >= 16 && !l.starts_with('#'))
        .map(str::to_string)
        .collect();
    (!keys.is_empty()).then_some(keys)
}

/// Sample download for researchers: only malicious/suspicious files, only with a valid
/// `X-API-Key`, delivered as a ZIP encrypted with the password `infected`.
async fn handle_sample_download(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(server): State<Arc<ScanServer>>,
    Path(sha256): Path<String>,
) -> Response {
    let err = |code: StatusCode, msg: &str| {
        json_response(
            code,
            serde_json::json!({"status": "error", "error": msg}),
            "no-store",
        )
    };
    let Some(keys) = sample_keys() else {
        return err(
            StatusCode::FORBIDDEN,
            "sample sharing is disabled on this server",
        );
    };
    let provided = headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !keys
        .iter()
        .any(|k| constant_time_eq(k.as_bytes(), provided.as_bytes()))
    {
        server.limiter.strike(&extract_client_ip(addr, &headers));
        return err(
            StatusCode::UNAUTHORIZED,
            "a valid X-API-Key header is required",
        );
    }
    let Some(sha) = valid_sha(&sha256) else {
        return err(StatusCode::BAD_REQUEST, "invalid sha256");
    };
    let verdict = server
        .threat_intel
        .reviews
        .completed(&sha)
        .and_then(|r| r.verdict)
        .or_else(|| server.threat_intel.get(&sha).map(|i| i.verdict.to_string()))
        .unwrap_or_else(|| "unknown".into());
    if verdict != "malicious" && verdict != "suspicious" {
        return err(
            StatusCode::FORBIDDEN,
            "only malicious or suspicious samples are shared",
        );
    }
    if crate::private_samples::is_private(&sha) {
        return err(StatusCode::FORBIDDEN, "this sample is private");
    }
    let engine = Arc::clone(&server.engine);
    let sha_upper = sha.to_ascii_uppercase();
    let data = tokio::task::spawn_blocking(move || engine.read_kept_sample(&sha_upper))
        .await
        .ok()
        .flatten();
    let Some(data) = data else {
        return err(
            StatusCode::NOT_FOUND,
            "the sample is not stored on this server",
        );
    };
    use sha2::Digest;
    let actual: String = sha2::Sha256::digest(&data).encode_hex::<String>();
    if actual != sha {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "stored sample does not match its hash",
        );
    }
    let zip = crate::sample_zip::build(
        &format!("{sha}.bin"),
        &data,
        crate::sample_zip::SAMPLE_PASSWORD,
    );
    (
        StatusCode::OK,
        [
            ("Content-Type", "application/zip".to_string()),
            (
                "Content-Disposition",
                format!("attachment; filename=\"{sha}.zip\""),
            ),
            ("Access-Control-Allow-Origin", "*".to_string()),
            ("Cache-Control", "no-store".to_string()),
        ],
        zip,
    )
        .into_response()
}

/// Largest file `/api/v1/disinfect` accepts.
const DISINFECT_MAX_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Default, Deserialize)]
struct DisinfectQuery {
    /// `repaired`: answer with the repaired file instead of the JSON report;
    /// `generic`: the generic repair (never recommended).
    download: Option<String>,
    /// Client path of the file (same as the `X-File-Path` header).
    path: Option<String>,
}

/// The researcher API key check shared by the sample, disinfect and restore endpoints.
fn require_sample_key(
    server: &ScanServer,
    addr: SocketAddr,
    headers: &HeaderMap,
) -> Result<(), Response> {
    let err = |code: StatusCode, msg: &str| {
        json_response(
            code,
            serde_json::json!({"status": "error", "error": msg}),
            "no-store",
        )
    };
    let Some(keys) = sample_keys() else {
        return Err(err(
            StatusCode::FORBIDDEN,
            "this endpoint is disabled on this server (no sample_api_keys.txt)",
        ));
    };
    let provided = headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !keys
        .iter()
        .any(|k| constant_time_eq(k.as_bytes(), provided.as_bytes()))
    {
        server.limiter.strike(&extract_client_ip(addr, headers));
        return Err(err(
            StatusCode::UNAUTHORIZED,
            "a valid X-API-Key header is required",
        ));
    }
    Ok(())
}

/// Signature-based disinfection + cloud restoration (see `disinfect.rs`).
/// Body: the infected file. `X-File-Path` (or `?path=`): where it is on the client,
/// used to tell Windows system files apart. Disinfection is only the recommended
/// action for system files; the repaired bytes are returned with `?download=repaired`.
async fn handle_disinfect(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(server): State<Arc<ScanServer>>,
    Query(q): Query<DisinfectQuery>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(resp) = require_sample_key(&server, addr, &headers) {
        return resp;
    }
    let path = disinfect_path(&headers, &q);
    disinfect_response(Arc::clone(&server), q.download, path, body).await
}

async fn handle_client_disinfect(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(server): State<Arc<ScanServer>>,
    Query(q): Query<DisinfectQuery>,
    body: axum::body::Bytes,
) -> Response {
    let ip = extract_client_ip(addr, &headers);
    if let Err(retry) = server.rest_limiter.check(&ip, None) {
        return json_response(
            StatusCode::TOO_MANY_REQUESTS,
            serde_json::json!({"status": "error", "retry_after_seconds": retry}),
            "no-store",
        );
    }
    let path = disinfect_path(&headers, &q);
    disinfect_response(Arc::clone(&server), q.download, path, body).await
}

fn disinfect_path(headers: &HeaderMap, q: &DisinfectQuery) -> String {
    headers
        .get("x-file-path")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or(q.path.clone())
        .unwrap_or_default()
}

async fn disinfect_response(
    server: Arc<ScanServer>,
    download: Option<String>,
    path: String,
    body: axum::body::Bytes,
) -> Response {
    if body.is_empty() {
        return json_response(
            StatusCode::BAD_REQUEST,
            serde_json::json!({"status": "error", "error": "empty body: send the file"}),
            "no-store",
        );
    }
    let ti = Arc::clone(&server.threat_intel);
    let engine = Arc::clone(&server.engine);
    let res =
        tokio::task::spawn_blocking(move || crate::disinfect::run(&ti, &engine, &body, &path))
            .await;
    let Ok((report, repaired, generic)) = res else {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({"status": "error", "error": "disinfection failed"}),
            "no-store",
        );
    };
    if download.as_deref() == Some("repaired") {
        let Some(bytes) = repaired else {
            return json_response(
                StatusCode::NOT_FOUND,
                serde_json::json!({"status": "error", "error": "nothing was repaired", "report": report}),
                "no-store",
            );
        };
        return (
            StatusCode::OK,
            [
                ("Content-Type", "application/octet-stream".to_string()),
                (
                    "Content-Disposition",
                    format!("attachment; filename=\"{}.repaired.bin\"", report.sha256),
                ),
                (
                    "X-Malware-Name",
                    report.malware_name.clone().unwrap_or_default(),
                ),
                (
                    "X-Recommended-Action",
                    serde_json::to_value(report.recommended_action)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_string))
                        .unwrap_or_default(),
                ),
                ("Cache-Control", "no-store".to_string()),
            ],
            bytes,
        )
            .into_response();
    }
    if download.as_deref() == Some("generic") {
        // Generic repair (signature ranges / clean-relative diff): never recommended,
        // the header says so too.
        let Some(bytes) = generic else {
            return json_response(
                StatusCode::NOT_FOUND,
                serde_json::json!({"status": "error", "error": "no generic repair for this file", "report": report}),
                "no-store",
            );
        };
        let method = report
            .generic_repair
            .as_ref()
            .map(|g| g.method)
            .unwrap_or_default();
        return (
            StatusCode::OK,
            [
                ("Content-Type", "application/octet-stream".to_string()),
                (
                    "Content-Disposition",
                    format!("attachment; filename=\"{}.generic.bin\"", report.sha256),
                ),
                ("X-Generic-Method", method.to_string()),
                ("X-Recommended", "false".to_string()),
                (
                    "X-Recommended-Action",
                    serde_json::to_value(report.recommended_action)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_string))
                        .unwrap_or_default(),
                ),
                ("Cache-Control", "no-store".to_string()),
            ],
            bytes,
        )
            .into_response();
    }
    json_response(
        StatusCode::OK,
        serde_json::json!({"status": "success", "result": report}),
        "no-store",
    )
}

/// Clean copy for cloud restoration: only files known clean (analyst-verified clean
/// or in the verified benign corpus) and kept on this server, raw bytes.
async fn handle_restore_download(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(server): State<Arc<ScanServer>>,
    Path(sha256): Path<String>,
) -> Response {
    let err = |code: StatusCode, msg: &str| {
        json_response(
            code,
            serde_json::json!({"status": "error", "error": msg}),
            "no-store",
        )
    };
    if let Err(resp) = require_sample_key(&server, addr, &headers) {
        return resp;
    }
    let Some(sha) = valid_sha(&sha256) else {
        return err(StatusCode::BAD_REQUEST, "invalid sha256");
    };
    if crate::disinfect::known_clean_source(&server.threat_intel, &sha).is_none() {
        return err(
            StatusCode::FORBIDDEN,
            "only known-clean files are served for restoration",
        );
    }
    let engine = Arc::clone(&server.engine);
    let sha_upper = sha.to_ascii_uppercase();
    let data = tokio::task::spawn_blocking(move || engine.read_kept_sample(&sha_upper))
        .await
        .ok()
        .flatten();
    let Some(data) = data else {
        return err(
            StatusCode::NOT_FOUND,
            "the file is not stored on this server",
        );
    };
    let actual: String = Sha256::digest(&data).encode_hex::<String>();
    if actual != sha {
        return err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "stored file does not match its hash",
        );
    }
    (
        StatusCode::OK,
        [
            ("Content-Type", "application/octet-stream".to_string()),
            (
                "Content-Disposition",
                format!("attachment; filename=\"{sha}.bin\""),
            ),
            ("Cache-Control", "no-store".to_string()),
        ],
        data,
    )
        .into_response()
}

/// Closest files by TLSH (from the static report, or the index), with verdicts.
pub fn similar_files(
    ti: &crate::threat_intel::ThreatIntelStore,
    sha: &str,
    limit: usize,
) -> Vec<crate::similarity::SimilarFile> {
    let Some(sim) = ti.similarity.try_get() else {
        return Vec::new();
    };
    let tlsh = crate::reports::load(sha)
        .and_then(|r| {
            r["hashes"]["dex_tlsh"]
                .as_str()
                .or(r["hashes"]["tlsh"].as_str())
                .map(str::to_string)
        })
        .or_else(|| sim.tlsh_of(sha));
    let Some(tlsh) = tlsh else { return Vec::new() };
    let mut list = sim.nearest(&tlsh, crate::similarity::SIMILAR_MAX_DIST, limit, sha);
    crate::similarity::fill_verdicts(&mut list, &|h: &str| ti.effective(h));
    list
}

/// Public list of files similar to this SHA-256 (TLSH) with their verdicts.
async fn handle_similar(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(server): State<Arc<ScanServer>>,
    Path(sha256): Path<String>,
) -> Response {
    let ip = extract_client_ip(addr, &headers);
    let key = headers.get("x-api-key").and_then(|v| v.to_str().ok());
    if let Err(retry) = server.rest_limiter.check(&ip, key) {
        return json_response(
            StatusCode::TOO_MANY_REQUESTS,
            serde_json::json!({"status": "error", "retry_after_seconds": retry}),
            "no-store",
        );
    }
    let Some(sha) = valid_sha(&sha256) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            serde_json::json!({"status": "error", "error": "invalid sha256"}),
            "no-store",
        );
    };
    let ti = Arc::clone(&server.threat_intel);
    let s2 = sha.clone();
    let list = if crate::private_samples::is_private(&sha) {
        Vec::new()
    } else {
        tokio::task::spawn_blocking(move || similar_files(&ti, &s2, 25))
            .await
            .unwrap_or_default()
    };
    json_response(
        StatusCode::OK,
        serde_json::json!({ "status": "success", "sha256": sha, "max_distance": crate::similarity::SIMILAR_MAX_DIST, "similar": list }),
        "public, max-age=60",
    )
}

/// Public ML dataset numbers, rebuilt at most once a minute (one pass over the index).
/// Counts only: no folder, file name or hash ever leaves the server.
fn cached_dataset_stats(server: &Arc<ScanServer>) -> serde_json::Value {
    DATASET_STATS.get(server, PUBLIC_STATS_MAX_AGE, compute_dataset_stats)
}

fn compute_dataset_stats(server: &ScanServer) -> serde_json::Value {
    compute_dataset_stats_from(&server.engine, &server.threat_intel)
}

fn compute_dataset_stats_from(
    engine: &crate::engine_adapter::EngineAdapter,
    threat_intel: &crate::threat_intel::ThreatIntelStore,
) -> serde_json::Value {
    match engine.dataset.get() {
        None => serde_json::json!({ "status": "success", "enabled": false, "ready": false }),
        Some(ds) => match ds.public_stats_with(
            &threat_intel.user_files(),
            &crate::archived::dataset_samples(),
        ) {
            None => serde_json::json!({ "status": "success", "enabled": true, "ready": false }),
            Some(st) => serde_json::json!({
                "status": "success",
                "enabled": true,
                "ready": true,
                "generated_at": chrono::Utc::now().to_rfc3339(),
                "days": st.days,
                "stats": st.cells,
                // Named folders (`name` in dataset_paths.json) and "@users" (files users
                // sent): groups[name][platform][label].
                "groups": st.groups,
            }),
        },
    }
}

/// Public ML dataset totals (own / public / user-submitted) for the statistics page.
async fn handle_dataset_stats(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(server): State<Arc<ScanServer>>,
) -> Response {
    let ip = extract_client_ip(addr, &headers);
    let key = headers.get("x-api-key").and_then(|v| v.to_str().ok());
    if let Err(retry) = server.rest_limiter.check(&ip, key) {
        return json_response(
            StatusCode::TOO_MANY_REQUESTS,
            serde_json::json!({"status": "error", "retry_after_seconds": retry}),
            "no-store",
        );
    }
    let s2 = Arc::clone(&server);
    match tokio::task::spawn_blocking(move || cached_dataset_stats(&s2)).await {
        Ok(v) => json_response(StatusCode::OK, v, "public, max-age=60"),
        Err(_) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({"status": "error"}),
            "no-store",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn report_url_message_parses_download_manager_fields() {
        let msg: ClientMessage = serde_json::from_str(
            r#"{"type":"report_url","id":7,"sha256":"aa","name":"payload.exe","verdict":"malicious","url":"https://cdn.example/payload.exe","page":"https://files.example/"}"#,
        )
        .unwrap();
        assert_eq!(msg.r#type, "report_url");
        assert_eq!(msg.id, 7);
        assert_eq!(msg.sha256, "aa");
        assert_eq!(msg.name, "payload.exe");
        assert_eq!(msg.verdict, "malicious");
        assert_eq!(msg.url.as_deref(), Some("https://cdn.example/payload.exe"));
        assert_eq!(msg.page.as_deref(), Some("https://files.example/"));

        // A null page from the client must parse as None.
        let no_page: ClientMessage = serde_json::from_str(
            r#"{"type":"report_url","id":8,"sha256":"bb","name":"x.exe","verdict":"suspicious","url":"https://x.example/x.exe","page":null}"#,
        )
        .unwrap();
        assert_eq!(no_page.page, None);
        assert_eq!(no_page.verdict, "suspicious");
    }
}
