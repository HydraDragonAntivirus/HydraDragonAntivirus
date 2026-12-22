//! Anonymous per-product active-user counters (`app_usage.db`).
//!
//! Privacy design:
//! - Never stores raw IP addresses, hostnames, usernames, or paths.
//! - Every client identifier (optional `client_id`, `machine_id`, or caller IP from
//!   proxy headers) is immediately hashed with a local persisted random salt via
//!   SHA-256 into a truncated 128-bit `anon_id`.
//! - Public `GET /api/v1/stats/apps` returns ONLY aggregate numeric counts per product.

use axum::Json;
use axum::extract::Request;
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DAY_SECS: i64 = 86_400;
const WRITE_THROTTLE_SECS: i64 = 600;
const MAX_THROTTLE_ENTRIES: usize = 100_000;

const KNOWN_APPS: &[(&str, &str)] = &[
    ("multron-wincleaner", "Multron WinCleaner"),
    ("multron-download-manager", "Multron Download Manager"),
    ("openedr-cloud", "OpenEDR Cloud"),
    ("viruskov-web", "VirusKov Web"),
    ("hydradragon-antivirus", "HydraDragon Antivirus"),
    ("other", "Other"),
];

#[derive(Debug, Clone, Serialize)]
pub struct AppStatRow {
    pub id: String,
    pub name: String,
    pub active24h: u64,
    pub active7d: u64,
    pub active30d: u64,
    pub total: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppStatsSnapshot {
    pub apps: Vec<AppStatRow>,
    pub total_unique_24h: u64,
    pub total_unique_7d: u64,
    pub total_unique_30d: u64,
    pub total_unique_all: u64,
    pub updated_at: i64,
}

#[derive(Debug, Default, Deserialize)]
pub struct PingBody {
    #[serde(default)]
    pub app: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
}

struct AppStatsStore {
    conn: Mutex<Option<Connection>>,
    salt: String,
    cache: Mutex<Option<(Instant, AppStatsSnapshot)>>,
    recent_writes: Mutex<HashMap<(String, String), i64>>,
}

fn app_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn db_path() -> PathBuf {
    app_dir().join("app_usage.db")
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn gen_salt() -> String {
    let mut buf = [0u8; 32];
    #[cfg(windows)]
    {
        unsafe extern "system" {
            fn BCryptGenRandom(
                h_algorithm: *mut std::ffi::c_void,
                pb_buffer: *mut u8,
                cb_buffer: u32,
                dw_flags: u32,
            ) -> i32;
        }
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        unsafe {
            let _ = BCryptGenRandom(
                std::ptr::null_mut(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            );
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            use std::io::Read;
            let _ = f.read_exact(&mut buf);
        }
    }
    let mut h = Sha256::new();
    h.update(buf);
    h.update(now_secs().to_le_bytes());
    let d = h.finalize();
    hex_lower(&d[..16])
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn open_store() -> AppStatsStore {
    let p = db_path();
    let conn = Connection::open(&p).ok().and_then(|c| {
        let _ = c.busy_timeout(Duration::from_millis(2000));
        c.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             CREATE TABLE IF NOT EXISTS meta (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             ) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS pings (
                 product TEXT NOT NULL,
                 anon_id TEXT NOT NULL,
                 last_seen INTEGER NOT NULL,
                 PRIMARY KEY (product, anon_id)
             ) WITHOUT ROWID;
             CREATE INDEX IF NOT EXISTS pings_last_seen ON pings(last_seen);",
        )
        .ok()?;
        Some(c)
    });

    let salt = conn
        .as_ref()
        .and_then(|c| {
            c.query_row("SELECT value FROM meta WHERE key = 'salt'", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()
            .ok()
            .flatten()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let s = gen_salt();
            if let Some(c) = conn.as_ref() {
                let _ = c.execute(
                    "INSERT INTO meta (key, value) VALUES ('salt', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![s],
                );
            }
            s
        });

    let already_backfilled = conn
        .as_ref()
        .and_then(|c| {
            c.query_row(
                "SELECT value FROM meta WHERE key = 'backfilled_existing_v1'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .ok()
            .flatten()
        })
        .as_deref()
        == Some("1");

    if !already_backfilled && conn.is_some() {
        spawn_backfill_once();
    }

    AppStatsStore {
        conn: Mutex::new(conn),
        salt,
        cache: Mutex::new(None),
        recent_writes: Mutex::new(HashMap::new()),
    }
}

fn store() -> &'static AppStatsStore {
    static STORE: OnceLock<AppStatsStore> = OnceLock::new();
    STORE.get_or_init(open_store)
}

fn table_exists(conn: &Connection, name: &str) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1 LIMIT 1",
        params![name],
        |_| Ok(()),
    )
    .optional()
    .ok()
    .flatten()
    .is_some()
}

fn spawn_backfill_once() {
    let _ = std::thread::Builder::new()
        .name("app-stats-backfill".into())
        .spawn(|| {
            let edr_path = app_dir().join("edr_telemetry.db");
            let mut entries: Vec<(String, i64)> = Vec::new();
            let now = now_secs();

            if edr_path.is_file() {
                if let Ok(edr_conn) =
                    Connection::open_with_flags(&edr_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
                {
                    let _ = edr_conn.busy_timeout(Duration::from_millis(2000));
                    if table_exists(&edr_conn, "edr_events") {
                        if let Ok(mut stmt) = edr_conn.prepare(
                            "SELECT machine_id, MAX(timestamp) FROM edr_events
                             WHERE machine_id != '' GROUP BY machine_id",
                        ) {
                            if let Ok(rows) = stmt.query_map([], |r| {
                                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1).unwrap_or(now)))
                            }) {
                                for (mid, raw_ts) in rows.flatten() {
                                    let ts = if raw_ts > 10_000_000_000 {
                                        raw_ts / 1000
                                    } else if raw_ts > 0 {
                                        raw_ts
                                    } else {
                                        now
                                    };
                                    entries.push((mid, ts));
                                }
                            }
                        }
                    }
                    if table_exists(&edr_conn, "system_reports") {
                        if let Ok(mut stmt) = edr_conn.prepare(
                            "SELECT DISTINCT machine_id FROM system_reports WHERE machine_id != ''",
                        ) {
                            if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                                for mid in rows.flatten() {
                                    entries.push((mid, now));
                                }
                            }
                        }
                    }
                    if table_exists(&edr_conn, "killchain_machines") {
                        if let Ok(mut stmt) = edr_conn.prepare(
                            "SELECT DISTINCT machine FROM killchain_machines WHERE machine != ''",
                        ) {
                            if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
                                for mid in rows.flatten() {
                                    entries.push((mid, now));
                                }
                            }
                        }
                    }
                }
            }

            let st = store();
            let count = entries.len();
            if let Ok(guard) = st.conn.lock() {
                if let Some(conn) = guard.as_ref() {
                    if let Ok(tx) = conn.unchecked_transaction() {
                        if let Ok(mut up) = tx.prepare_cached(
                            "INSERT INTO pings (product, anon_id, last_seen) VALUES (?1, ?2, ?3)
                             ON CONFLICT(product, anon_id) DO UPDATE SET last_seen = MAX(pings.last_seen, excluded.last_seen)",
                        ) {
                            for (mid, ts) in entries {
                                let aid = anon_hash(&st.salt, &format!("mid:{mid}"));
                                let _ = up.execute(params!["openedr-cloud", aid, ts]);
                            }
                        }
                        let _ = tx.execute(
                            "INSERT INTO meta (key, value) VALUES ('backfilled_existing_v1', '1')
                             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                            [],
                        );
                        let _ = tx.commit();
                    }
                }
            }
            if let Ok(mut c) = st.cache.lock() {
                *c = None;
            }
            if count > 0 {
                eprintln!("[app_stats] backfilled {count} anonymous openedr-cloud record(s) from edr_telemetry.db");
            }
        });
}

pub fn normalize_product(raw: &str) -> &'static str {
    let s = raw.trim().to_ascii_lowercase();
    if s.contains("wincleaner")
        || s.contains("win-cleaner")
        || s.contains("win_cleaner")
        || s.contains("win cleaner")
        || s.contains("cleaner")
    {
        "multron-wincleaner"
    } else if s.contains("download-manager")
        || s.contains("download_manager")
        || s.contains("downloadmanager")
        || s.contains("download manager")
        || s == "mdm"
    {
        "multron-download-manager"
    } else if s.contains("openedr")
        || s.contains("edrsvc")
        || s.contains("edrgui")
        || s.contains("owlyshield")
    {
        "openedr-cloud"
    } else if s.contains("viruskov-web")
        || s.contains("viruskov_web")
        || s.contains("viruskov.com")
        || s == "web"
        || s.contains("mozilla/")
    {
        "viruskov-web"
    } else if s.contains("hydradragon")
        || s.contains("antivirus")
        || s.contains("openmalwarescanner")
    {
        "hydradragon-antivirus"
    } else {
        "other"
    }
}

fn anon_hash(salt: &str, raw_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(salt.as_bytes());
    h.update(b":");
    h.update(raw_id.trim().as_bytes());
    let d = h.finalize();
    hex_lower(&d[..16])
}

fn caller_fallback_id(headers: &HeaderMap) -> String {
    if let Some(ip) = headers
        .get("cf-connecting-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return format!("ip:{ip}");
    }
    if let Some(xff) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return format!("ip:{xff}");
    }
    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown");
    format!("ua:{ua}")
}

fn should_write(st: &AppStatsStore, product: &'static str, aid: &str, ts: i64) -> bool {
    let Ok(mut map) = st.recent_writes.lock() else {
        return true;
    };
    let key = (product.to_string(), aid.to_string());
    if let Some(&prev) = map.get(&key) {
        if ts >= prev && ts <= prev + WRITE_THROTTLE_SECS {
            return false;
        }
    }
    if map.len() >= MAX_THROTTLE_ENTRIES {
        map.clear();
    }
    map.insert(key, ts);
    true
}

/// Record an anonymous heartbeat with an explicit unix timestamp (throttled in-memory).
pub fn record_ping_with_ts(product_hint: &str, raw_client_id: &str, ts: i64) {
    if raw_client_id.trim().is_empty() {
        return;
    }
    let product = normalize_product(product_hint);
    let st = store();
    let aid = anon_hash(&st.salt, raw_client_id);
    if !should_write(st, product, &aid, ts) {
        return;
    }
    if let Ok(guard) = st.conn.lock() {
        if let Some(conn) = guard.as_ref() {
            let _ = conn.execute(
                "INSERT INTO pings (product, anon_id, last_seen) VALUES (?1, ?2, ?3)
                 ON CONFLICT(product, anon_id) DO UPDATE SET last_seen = MAX(pings.last_seen, excluded.last_seen)",
                params![product, aid, ts],
            );
        }
    }
}

/// Record an anonymous heartbeat for `product`. Safe to call from any blocking handler.
pub fn record_ping(product_hint: &str, raw_client_id: &str) {
    record_ping_with_ts(product_hint, raw_client_id, now_secs());
}

/// Non-blocking heartbeat for async handlers/middleware: checks the in-memory throttle
/// first and only spawns a blocking write when SQLite actually needs updating.
pub fn record_ping_bg(product_hint: String, raw_client_id: String) {
    if raw_client_id.trim().is_empty() {
        return;
    }
    let product = normalize_product(&product_hint);
    let st = store();
    let aid = anon_hash(&st.salt, &raw_client_id);
    let ts = now_secs();
    if !should_write(st, product, &aid, ts) {
        return;
    }
    let _ = tokio::task::spawn_blocking(move || {
        if let Ok(guard) = st.conn.lock() {
            if let Some(conn) = guard.as_ref() {
                let _ = conn.execute(
                    "INSERT INTO pings (product, anon_id, last_seen) VALUES (?1, ?2, ?3)
                     ON CONFLICT(product, anon_id) DO UPDATE SET last_seen = MAX(pings.last_seen, excluded.last_seen)",
                    params![product, aid, ts],
                );
            }
        }
    });
}

/// Lightweight public HTTP middleware that counts anonymous callers automatically
/// from existing API/web traffic without storing any personal identifiers.
pub async fn track_public_http(req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let skip = path.starts_with("/health")
        || path.starts_with("/api/v1/stats/")
        || path.starts_with("/ws");
    if !skip {
        let headers = req.headers();
        let x_app = headers
            .get("x-app-name")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let origin_ref_web = headers
            .get("origin")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.to_ascii_lowercase().contains("viruskov.com"))
            || headers
                .get("referer")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|s| s.to_ascii_lowercase().contains("viruskov.com"));
        let ua = headers
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("");
        let ua_l = ua.to_ascii_lowercase();
        let product_hint = if let Some(app) = x_app {
            Some(app.to_string())
        } else if origin_ref_web {
            Some("viruskov-web".to_string())
        } else if !ua.is_empty() && !ua_l.contains("cloudflared") {
            Some(ua.to_string())
        } else {
            None
        };
        if let Some(hint) = product_hint {
            let raw_id = caller_fallback_id(headers);
            record_ping_bg(hint, raw_id);
        }
    }
    next.run(req).await
}

pub fn get_snapshot() -> AppStatsSnapshot {
    let st = store();
    if let Ok(g) = st.cache.lock() {
        if let Some((at, snap)) = g.as_ref() {
            if at.elapsed() < Duration::from_secs(30) {
                return snap.clone();
            }
        }
    }

    let ts = now_secs();
    let c24 = ts - DAY_SECS;
    let c7 = ts - 7 * DAY_SECS;
    let c30 = ts - 30 * DAY_SECS;

    let mut per_app: BTreeMap<String, (u64, u64, u64, u64)> = BTreeMap::new();
    for (id, _) in KNOWN_APPS {
        per_app.insert((*id).to_string(), (0, 0, 0, 0));
    }

    let mut uniq24 = 0u64;
    let mut uniq7 = 0u64;
    let mut uniq30 = 0u64;
    let mut uniq_all = 0u64;

    if let Ok(guard) = st.conn.lock() {
        if let Some(conn) = guard.as_ref() {
            if let Ok(mut q) = conn.prepare(
                "SELECT product,
                        SUM(CASE WHEN last_seen >= ?1 THEN 1 ELSE 0 END),
                        SUM(CASE WHEN last_seen >= ?2 THEN 1 ELSE 0 END),
                        SUM(CASE WHEN last_seen >= ?3 THEN 1 ELSE 0 END),
                        COUNT(*)
                 FROM pings GROUP BY product",
            ) {
                if let Ok(rows) = q.query_map(params![c24, c7, c30], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?.max(0) as u64,
                        r.get::<_, i64>(2)?.max(0) as u64,
                        r.get::<_, i64>(3)?.max(0) as u64,
                        r.get::<_, i64>(4)?.max(0) as u64,
                    ))
                }) {
                    for row in rows.flatten() {
                        per_app.insert(row.0, (row.1, row.2, row.3, row.4));
                    }
                }
            }
            if let Ok(row) = conn.query_row(
                "SELECT COUNT(DISTINCT CASE WHEN last_seen >= ?1 THEN anon_id END),
                        COUNT(DISTINCT CASE WHEN last_seen >= ?2 THEN anon_id END),
                        COUNT(DISTINCT CASE WHEN last_seen >= ?3 THEN anon_id END),
                        COUNT(DISTINCT anon_id)
                 FROM pings",
                params![c24, c7, c30],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?.max(0) as u64,
                        r.get::<_, i64>(1)?.max(0) as u64,
                        r.get::<_, i64>(2)?.max(0) as u64,
                        r.get::<_, i64>(3)?.max(0) as u64,
                    ))
                },
            ) {
                uniq24 = row.0;
                uniq7 = row.1;
                uniq30 = row.2;
                uniq_all = row.3;
            }
        }
    }

    let mut apps = Vec::with_capacity(KNOWN_APPS.len());
    for (id, label) in KNOWN_APPS {
        let (a24, a7, a30, tot) = per_app.remove(*id).unwrap_or((0, 0, 0, 0));
        apps.push(AppStatRow {
            id: (*id).to_string(),
            name: (*label).to_string(),
            active24h: a24,
            active7d: a7,
            active30d: a30,
            total: tot,
        });
    }

    let snap = AppStatsSnapshot {
        apps,
        total_unique_24h: uniq24,
        total_unique_7d: uniq7,
        total_unique_30d: uniq30,
        total_unique_all: uniq_all,
        updated_at: ts,
    };

    if let Ok(mut g) = st.cache.lock() {
        *g = Some((Instant::now(), snap.clone()));
    }
    snap
}

/// `POST /api/v1/stats/ping` — records an anonymous active-user ping.
pub async fn handle_app_stats_ping(
    headers: HeaderMap,
    body: Option<Json<PingBody>>,
) -> Response {
    let (app_opt, cid_opt) = match body {
        Some(Json(b)) => (b.app, b.client_id),
        None => (None, None),
    };
    let product_hint = app_opt
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            headers
                .get("x-app-name")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        })
        .or_else(|| {
            headers
                .get("user-agent")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "other".into());

    let raw_id = cid_opt
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| caller_fallback_id(&headers));

    record_ping_bg(product_hint, raw_id);

    (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response()
}

/// `GET /api/v1/stats/apps` — public aggregate anonymous counts per product.
pub async fn handle_app_stats_get() -> Response {
    let res = tokio::task::spawn_blocking(get_snapshot).await;
    match res {
        Ok(snap) => Json(serde_json::json!({
            "ok": true,
            "apps": snap.apps,
            "totals": {
                "active24h": snap.total_unique_24h,
                "active7d": snap.total_unique_7d,
                "active30d": snap.total_unique_30d,
                "total": snap.total_unique_all,
            },
            "updatedAt": snap.updated_at,
        }))
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}
