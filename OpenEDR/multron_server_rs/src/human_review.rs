//! Human analysis queue (Valkyrie-style).
//!
//! Every file the engine cannot settle (`unknown` / `suspicious` after a real scan) and
//! every hash a user asks about on the website goes into a queue. An analyst answers it
//! from the dashboard with a verdict, a public note and an optional internal note. A completed review overrides the
//! engine verdict everywhere (WebSocket clients, insights API, statistics) and its
//! response time (request -> verdict) is published.
//!
//! Stored apart from the engine rule folders, in `analyst_signatures/human_verdicts.jsonl`
//! next to the executable (see `analyst_dir`): the last line for a hash wins, a line with
//! `"deleted": true` removes it. Malicious verdicts must carry a threat name in the
//! VirusKov naming convention (see `naming.rs`), so they work as hash signatures.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::cache::{Sha, parse_sha};

pub const VERDICTS: [&str; 3] = ["malicious", "suspicious", "clean"];

/// Engine verdicts that put a file in the human analysis queue until an analyst
/// decides. Malicious is included so engine false positives get a human look too.
pub const AUTO_QUEUE_VERDICTS: [&str; 4] = ["malicious", "suspicious", "unknown", "possible_clean"];

pub const FP_SOURCE: &str = "false_positive";
pub const FN_SOURCE: &str = "false_negative";
pub const TP_SOURCE: &str = "true_positive";
pub const TN_SOURCE: &str = "true_negative";
pub const UNKNOWN_SOURCE: &str = "unknown";
pub const REPORT_COMMENT_MAX: usize = 500;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReviewStatus {
    Pending,
    Completed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HumanReview {
    pub sha256: String,
    pub status: ReviewStatus,
    /// "auto" (engine could not decide), "user" (asked on the website), "false_positive" /
    /// "false_negative" (reported from a client) or "analyst".
    #[serde(default)]
    pub source: String,
    pub requested_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_verdict: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threat_name: Option<String>,
    /// Public note shown on the website.
    #[serde(default)]
    pub note: String,
    /// Internal note for analysts only: never in public JSON, client results or the website.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub internal_note: String,
    #[serde(default)]
    pub analyst: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewed_at: Option<String>,
    /// Seconds from request to verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_secs: Option<i64>,
    /// When an analyst pressed "Start analysis" (Valkyrie-style start date) and who.
    /// A verdict saved without it gets start = end and `timed` stays false, so quick
    /// and bulk verdicts do not drag the analysis-time statistics to zero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub started_by: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub timed: bool,
    /// Seconds waiting in the queue (request -> start) and analysing (start -> verdict).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_secs: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analysis_secs: Option<i64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deleted: bool,
}

impl HumanReview {
    pub fn is_completed(&self) -> bool {
        self.status == ReviewStatus::Completed && self.verdict.is_some()
    }

    /// "pending", "in_progress" (an analyst started it) or "completed".
    pub fn stage(&self) -> &'static str {
        if self.is_completed() {
            "completed"
        } else if self.started_at.is_some() {
            "in_progress"
        } else {
            "pending"
        }
    }

    /// Dashboard JSON: the public fields plus the internal note.
    pub fn to_dashboard_json(&self) -> serde_json::Value {
        let mut v = self.to_public_json();
        v["internal_note"] = serde_json::json!(self.internal_note);
        v
    }

    /// Public JSON (website, client results). Never contains the internal note.
    pub fn to_public_json(&self) -> serde_json::Value {
        serde_json::json!({
            "sha256": self.sha256,
            "status": self.status,
            "source": self.source,
            "requested_at": self.requested_at,
            "engine_verdict": self.engine_verdict,
            "verdict": self.verdict,
            "threat_name": self.threat_name,
            // A private sample's note may describe its content.
            "note": if crate::private_samples::is_private(&self.sha256) { "" } else { self.note.as_str() },
            "analyst": self.analyst,
            "reviewed_at": self.reviewed_at,
            "response_secs": self.response_secs,
            "stage": self.stage(),
            "started_at": self.started_at,
            "started_by": self.started_by,
            "wait_secs": self.wait_secs,
            "analysis_secs": self.analysis_secs,
            "timed": self.timed,
            "virustotal": virustotal_url(&self.sha256),
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ReviewStats {
    pub pending: usize,
    /// Pending hashes an analyst has started.
    pub in_progress: usize,
    pub completed: usize,
    pub completed_24h: usize,
    /// Request -> verdict, every completed review.
    pub avg_response_secs: Option<i64>,
    pub median_response_secs: Option<i64>,
    pub oldest_pending_secs: Option<i64>,
    /// Request -> start and start -> verdict, reviews started with "Start analysis".
    pub avg_wait_secs: Option<i64>,
    pub median_wait_secs: Option<i64>,
    pub avg_analysis_secs: Option<i64>,
    pub median_analysis_secs: Option<i64>,
    /// Sum of analysis times (timed reviews).
    pub total_analysis_secs: i64,
    pub analysts: Vec<AnalystStats>,
    /// Last 14 days (UTC), oldest first.
    pub daily: Vec<DailyStats>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnalystStats {
    pub analyst: String,
    pub completed: usize,
    pub completed_7d: usize,
    pub in_progress: usize,
    pub total_analysis_secs: i64,
    pub avg_analysis_secs: Option<i64>,
    pub avg_response_secs: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DailyStats {
    pub date: String,
    pub completed: usize,
    pub avg_response_secs: Option<i64>,
    pub avg_analysis_secs: Option<i64>,
}

fn avg(v: &[i64]) -> Option<i64> {
    if v.is_empty() {
        None
    } else {
        Some(v.iter().sum::<i64>() / v.len() as i64)
    }
}

fn median(v: &mut [i64]) -> Option<i64> {
    if v.is_empty() {
        return None;
    }
    v.sort_unstable();
    Some(v[v.len() / 2])
}

/// Folder for everything analysts write by hand (human verdicts, YARA rules). Kept
/// separate from the shipped rule folders so updates never overwrite analyst work.
pub fn analyst_dir() -> std::path::PathBuf {
    let dir = crate::config::app_dir().join("analyst_signatures");
    let _ = std::fs::create_dir_all(dir.join("yara"));
    dir
}

/// Analyst keys: `analyst_keys.txt` next to the executable, one `<key> <analyst name>`
/// per line (`#` comments; keys of at least 16 characters). When the file has keys,
/// every dashboard call that writes a human verdict or changes what decides a verdict
/// needs `X-Multron-Analyst-Key`, and the analyst name stored with it is the key's
/// owner, whatever the request says. No file (or no keys): open, as before.
/// A name ending in `[ai]` (`<key> Claude [ai]`) marks an AI analyst: its verdicts are
/// counted apart in the public statistics (`public_stats` → `ai_assisted`).
/// Returns `(key, name without the tag, ai)`.
pub fn analyst_keys() -> Vec<(String, String, bool)> {
    match std::fs::read_to_string(crate::config::app_dir().join("analyst_keys.txt")) {
        Ok(text) => parse_analyst_keys(&text),
        Err(_) => Vec::new(),
    }
}

fn parse_analyst_keys(text: &str) -> Vec<(String, String, bool)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let (key, name) = l.split_once(char::is_whitespace)?;
            let name = name.trim();
            let (name, ai) = match name
                .strip_suffix("[ai]")
                .or_else(|| name.strip_suffix("[AI]"))
            {
                Some(n) => (n.trim(), true),
                None => (name, false),
            };
            (key.len() >= 16 && !name.is_empty())
                .then(|| (key.to_string(), name.chars().take(64).collect(), ai))
        })
        .collect()
}

/// Names of the AI analysts (`[ai]` keys), compared case-insensitively.
pub fn ai_analyst_names() -> HashSet<String> {
    analyst_keys()
        .into_iter()
        .filter(|k| k.2)
        .map(|k| k.1.to_lowercase())
        .collect()
}

/// Analyst name of `key` (constant-time compare against every key).
pub fn analyst_for_key(keys: &[(String, String, bool)], key: &str) -> Option<String> {
    let mut found = None;
    for (k, name, _) in keys {
        if crate::scan_server::constant_time_eq(k.as_bytes(), key.as_bytes()) {
            found = Some(name.clone());
        }
    }
    found
}

pub fn virustotal_url(sha256: &str) -> String {
    format!(
        "https://www.virustotal.com/gui/file/{}",
        sha256.to_lowercase()
    )
}

/// The file's report page on viruskov.com (`viruskov/file/index.html`).
pub fn viruskov_url(sha256: &str) -> String {
    format!(
        "https://viruskov.com/file/index.html?sha256={}",
        sha256.to_lowercase()
    )
}

fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|d| d.with_timezone(&Utc))
}

/// Canonical lock order (must be obeyed everywhere to prevent AB-BA deadlocks):
/// `dirty -> map -> completed_clean -> completed_shas -> in_progress_shas -> removed`.
pub struct HumanReviewStore {
    map: RwLock<HashMap<Sha, HumanReview>>,
    /// Completed "clean" verdicts only, kept apart from `map` so scan-path
    /// `is_completed_clean` checks never contend with `enqueue` / `stats`.
    completed_clean: RwLock<std::collections::HashSet<Sha>>,
    /// All completed review hashes so `completed_verdicts()`, `completed_overrides()`,
    /// `recent_completed()`, and `public_stats_with()` iterate O(completed) instead of
    /// scanning all 1.28M rows.
    completed_shas: RwLock<std::collections::HashSet<Sha>>,
    /// Pending hashes with `started_at.is_some()` (in progress).
    in_progress_shas: RwLock<std::collections::HashSet<Sha>>,
    /// Exact count of `ReviewStatus::Pending` rows currently in `map` (O(1) `pending_count`).
    pending_total: AtomicUsize,
    /// Hashes an analyst removed from the queue (or whose review was deleted): the
    /// queue sync does not bring them back. A new real scan can still queue them.
    removed: RwLock<std::collections::HashSet<Sha>>,
    db: Mutex<Option<Connection>>,
    read_db: Mutex<Option<Connection>>,
    db_path: PathBuf,
    legacy_path: PathBuf,
    snap_path: PathBuf,
    loaded: AtomicBool,
    /// Hashes mutated live while `load_all_from_db` is still streaming rows.
    dirty: Mutex<HashSet<Sha>>,
    version: AtomicU64,
    stats_cache: Mutex<Option<(u64, ReviewStats)>>,
    public_stats_cache: Mutex<Option<(u64, String, serde_json::Value)>>,
}

const SNAP_MAGIC: &[u8; 8] = b"HVSN\x01\0\0\0";
const DELTA_COMPACT_THRESHOLD: usize = 50_000;

fn snap_path_for(db_path: &Path) -> PathBuf {
    db_path.with_extension("snap")
}

#[inline]
fn wr_u8(w: &mut impl Write, v: u8) -> std::io::Result<()> {
    w.write_all(&[v])
}
#[inline]
fn wr_u64(w: &mut impl Write, v: u64) -> std::io::Result<()> {
    w.write_all(&v.to_le_bytes())
}
#[inline]
fn wr_str(w: &mut impl Write, s: &str) -> std::io::Result<()> {
    let b = s.as_bytes();
    w.write_all(&(b.len() as u32).to_le_bytes())?;
    w.write_all(b)
}
#[inline]
fn wr_opt_str(w: &mut impl Write, s: &Option<String>) -> std::io::Result<()> {
    match s {
        None => wr_u8(w, 0),
        Some(v) => {
            wr_u8(w, 1)?;
            wr_str(w, v)
        }
    }
}
#[inline]
fn wr_opt_i64(w: &mut impl Write, v: Option<i64>) -> std::io::Result<()> {
    match v {
        None => wr_u8(w, 0),
        Some(x) => {
            wr_u8(w, 1)?;
            w.write_all(&x.to_le_bytes())
        }
    }
}

#[inline]
fn rd_u8(r: &mut impl Read) -> std::io::Result<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    Ok(b[0])
}
#[inline]
fn rd_u64(r: &mut impl Read) -> std::io::Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}
#[inline]
fn rd_str(r: &mut impl Read) -> std::io::Result<String> {
    let mut lb = [0u8; 4];
    r.read_exact(&mut lb)?;
    let len = u32::from_le_bytes(lb) as usize;
    if len > 16 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "string too long in snapshot",
        ));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    String::from_utf8(buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}
#[inline]
fn rd_opt_str(r: &mut impl Read) -> std::io::Result<Option<String>> {
    match rd_u8(r)? {
        0 => Ok(None),
        1 => Ok(Some(rd_str(r)?)),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid opt str tag",
        )),
    }
}
#[inline]
fn rd_opt_i64(r: &mut impl Read) -> std::io::Result<Option<i64>> {
    match rd_u8(r)? {
        0 => Ok(None),
        1 => {
            let mut b = [0u8; 8];
            r.read_exact(&mut b)?;
            Ok(Some(i64::from_le_bytes(b)))
        }
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid opt i64 tag",
        )),
    }
}

fn write_review_record(w: &mut impl Write, sha: &Sha, r: &HumanReview) -> std::io::Result<()> {
    w.write_all(sha)?;
    let flags = if r.status == ReviewStatus::Completed {
        1u8
    } else {
        0u8
    } | if r.timed { 2u8 } else { 0u8 }
        | if r.deleted { 4u8 } else { 0u8 };
    wr_u8(w, flags)?;
    wr_str(w, &r.source)?;
    wr_str(w, &r.requested_at)?;
    wr_opt_str(w, &r.engine_verdict)?;
    wr_opt_str(w, &r.file_name)?;
    wr_opt_str(w, &r.verdict)?;
    wr_opt_str(w, &r.threat_name)?;
    wr_str(w, &r.note)?;
    wr_str(w, &r.internal_note)?;
    wr_str(w, &r.analyst)?;
    wr_opt_str(w, &r.reviewed_at)?;
    wr_opt_i64(w, r.response_secs)?;
    wr_opt_str(w, &r.started_at)?;
    wr_str(w, &r.started_by)?;
    wr_opt_i64(w, r.wait_secs)?;
    wr_opt_i64(w, r.analysis_secs)?;
    Ok(())
}

fn read_review_record(r: &mut impl Read) -> std::io::Result<(Sha, HumanReview)> {
    let mut sha = [0u8; 32];
    r.read_exact(&mut sha)?;
    let flags = rd_u8(r)?;
    let status = if (flags & 1) != 0 {
        ReviewStatus::Completed
    } else {
        ReviewStatus::Pending
    };
    let timed = (flags & 2) != 0;
    let deleted = (flags & 4) != 0;
    let source = rd_str(r)?;
    let requested_at = rd_str(r)?;
    let engine_verdict = rd_opt_str(r)?;
    let file_name = rd_opt_str(r)?;
    let verdict = rd_opt_str(r)?;
    let threat_name = rd_opt_str(r)?;
    let note = rd_str(r)?;
    let internal_note = rd_str(r)?;
    let analyst = rd_str(r)?;
    let reviewed_at = rd_opt_str(r)?;
    let response_secs = rd_opt_i64(r)?;
    let started_at = rd_opt_str(r)?;
    let started_by = rd_str(r)?;
    let wait_secs = rd_opt_i64(r)?;
    let analysis_secs = rd_opt_i64(r)?;
    Ok((
        sha,
        HumanReview {
            sha256: hex::encode(sha),
            status,
            source,
            requested_at,
            engine_verdict,
            file_name,
            verdict,
            threat_name,
            note,
            internal_note,
            analyst,
            reviewed_at,
            response_secs,
            started_at,
            started_by,
            timed,
            wait_secs,
            analysis_secs,
            deleted,
        },
    ))
}

fn atomic_replace(tmp: &Path, dst: &Path) -> std::io::Result<()> {
    if std::fs::rename(tmp, dst).is_ok() {
        return Ok(());
    }
    let _ = std::fs::remove_file(dst);
    std::fs::rename(tmp, dst)
}

fn parse_review_batch_parallel(
    raw: Vec<(Sha, i64, String)>,
) -> (Vec<(Sha, HumanReview)>, Vec<Sha>) {
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 8);
    if raw.len() < 2_000 || workers == 1 {
        let mut active = Vec::with_capacity(raw.len());
        let mut rem = Vec::new();
        for (sha, del, data) in raw {
            if del != 0 {
                rem.push(sha);
            } else if let Ok(hr) = serde_json::from_str::<HumanReview>(&data) {
                active.push((sha, hr));
            }
        }
        return (active, rem);
    }
    let chunk_len = raw.len().div_ceil(workers);
    let mut parts: Vec<(Vec<(Sha, HumanReview)>, Vec<Sha>)> = Vec::with_capacity(workers);
    std::thread::scope(|s| {
        let handles: Vec<_> = raw
            .chunks(chunk_len)
            .map(|slice| {
                s.spawn(move || {
                    let mut active = Vec::with_capacity(slice.len());
                    let mut rem = Vec::new();
                    for (sha, del, data) in slice {
                        if *del != 0 {
                            rem.push(*sha);
                        } else if let Ok(hr) = serde_json::from_str::<HumanReview>(data) {
                            active.push((*sha, hr));
                        }
                    }
                    (active, rem)
                })
            })
            .collect();
        for h in handles {
            if let Ok(p) = h.join() {
                parts.push(p);
            }
        }
    });
    let mut active = Vec::with_capacity(raw.len());
    let mut rem = Vec::new();
    for (a, r) in parts {
        active.extend(a);
        rem.extend(r);
    }
    (active, rem)
}

fn open_review_db_readonly(path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_secs(30))?;
    let _ = conn.pragma_update(None, "cache_size", -16384i64);
    let _ = conn.pragma_update(None, "temp_store", "MEMORY");
    Ok(conn)
}

fn open_review_db(path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_secs(30))?;
    conn.pragma_update(None, "cache_size", -32768i64)?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    let _ = conn.pragma_update(None, "mmap_size", 128i64 * 1024 * 1024);
    let mode: String = conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap_or_default();
    if !mode.eq_ignore_ascii_case("wal") {
        conn.pragma_update(None, "journal_mode", "WAL")?;
    }
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(
        None,
        "journal_size_limit",
        crate::insight_db::WAL_SIZE_LIMIT,
    )?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS reviews (
             sha     BLOB PRIMARY KEY,
             deleted INTEGER NOT NULL,
             data    TEXT NOT NULL
         ) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS review_delta (
             seq     INTEGER PRIMARY KEY AUTOINCREMENT,
             sha     BLOB NOT NULL,
             deleted INTEGER NOT NULL,
             data    TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
    )?;
    Ok(conn)
}

fn migrate_reviews_jsonl(conn: &Connection, jsonl_path: &Path) {
    let already: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'migrated_jsonl'",
            [],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();
    if already.as_deref() == Some("1") || !jsonl_path.is_file() {
        return;
    }
    let Ok(f) = File::open(jsonl_path) else {
        return;
    };
    let started = std::time::Instant::now();
    eprintln!(
        "[review] migrating {} into SQLite (once)...",
        jsonl_path.display()
    );
    let mut batch: Vec<(Sha, i64, String)> = Vec::with_capacity(5000);
    let mut total = 0usize;
    let flush = |batch: &mut Vec<(Sha, i64, String)>| -> rusqlite::Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let tx = conn.unchecked_transaction()?;
        {
            let mut st = tx.prepare_cached(
                "INSERT INTO reviews (sha, deleted, data) VALUES (?1, ?2, ?3)
                 ON CONFLICT(sha) DO UPDATE SET
                     deleted = excluded.deleted,
                     data = excluded.data",
            )?;
            for (sha, del, data) in batch.drain(..) {
                st.execute(params![&sha[..], del, data])?;
            }
        }
        tx.commit()
    };
    for line in BufReader::with_capacity(1 << 20, f)
        .lines()
        .map_while(Result::ok)
    {
        if let Ok(r) = serde_json::from_str::<HumanReview>(&line) {
            if let Some(sha) = parse_sha(&r.sha256) {
                batch.push((sha, r.deleted as i64, line));
                total += 1;
                if total % 100_000 == 0 {
                    eprintln!(
                        "[review] migrating... {total} lines ({:.1}s)",
                        started.elapsed().as_secs_f64()
                    );
                }
                if batch.len() >= 5000 {
                    let _ = flush(&mut batch);
                }
            }
        }
    }
    let _ = flush(&mut batch);
    let _ = conn.execute(
        "INSERT INTO meta (key, value) VALUES ('migrated_jsonl', '1')
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [],
    );
    eprintln!(
        "[review] migrated {total} line(s) from {} into SQLite in {:.1} s",
        jsonl_path.display(),
        started.elapsed().as_secs_f64()
    );
}

impl HumanReviewStore {
    /// Non-blocking startup constructor: opens the SQLite handle immediately and serves
    /// exact `< 0.5 ms` primary-key lookups until [`load_all_from_db`] finishes in the
    /// background.
    pub fn new_deferred(path: &Path) -> Self {
        let db_path = path.with_extension("db");
        let db = if crate::config::is_archive() || crate::config::is_standby() {
            None
        } else {
            match open_review_db(&db_path) {
                Ok(conn) => {
                    migrate_reviews_jsonl(&conn, path);
                    Some(conn)
                }
                Err(e) => {
                    eprintln!(
                        "[review] cannot open {} for writing ({e}); reviews will not persist",
                        db_path.display()
                    );
                    None
                }
            }
        };
        let read_db = open_review_db_readonly(&db_path).ok();
        let snap_path = snap_path_for(&db_path);
        Self {
            map: RwLock::new(HashMap::new()),
            completed_clean: RwLock::new(HashSet::new()),
            completed_shas: RwLock::new(HashSet::new()),
            in_progress_shas: RwLock::new(HashSet::new()),
            pending_total: AtomicUsize::new(0),
            removed: RwLock::new(HashSet::new()),
            db: Mutex::new(db),
            read_db: Mutex::new(read_db),
            db_path,
            legacy_path: path.to_path_buf(),
            snap_path,
            loaded: AtomicBool::new(false),
            dirty: Mutex::new(HashSet::new()),
            version: AtomicU64::new(0),
            stats_cache: Mutex::new(None),
            public_stats_cache: Mutex::new(None),
        }
    }

    pub fn new(path: &Path) -> Self {
        let s = Self::new_deferred(path);
        s.load_all_from_db();
        s
    }

    fn apply_indexed_insert(
        map: &mut HashMap<Sha, HumanReview>,
        cc: &mut HashSet<Sha>,
        comp: &mut HashSet<Sha>,
        inprog: &mut HashSet<Sha>,
        pending_delta: &mut isize,
        sha: Sha,
        hr: HumanReview,
    ) {
        if let Some(prev) = map.get(&sha) {
            if prev.status == ReviewStatus::Pending {
                *pending_delta -= 1;
            }
        }
        if hr.is_completed() {
            comp.insert(sha);
            inprog.remove(&sha);
            if hr.verdict.as_deref() == Some("clean") {
                cc.insert(sha);
            } else {
                cc.remove(&sha);
            }
        } else {
            comp.remove(&sha);
            cc.remove(&sha);
            if hr.status == ReviewStatus::Pending {
                *pending_delta += 1;
                if hr.started_at.is_some() {
                    inprog.insert(sha);
                } else {
                    inprog.remove(&sha);
                }
            } else {
                inprog.remove(&sha);
            }
        }
        map.insert(sha, hr);
    }

    fn apply_indexed_remove(
        map: &mut HashMap<Sha, HumanReview>,
        cc: &mut HashSet<Sha>,
        comp: &mut HashSet<Sha>,
        inprog: &mut HashSet<Sha>,
        removed: &mut HashSet<Sha>,
        pending_delta: &mut isize,
        sha: Sha,
    ) {
        if let Some(prev) = map.remove(&sha) {
            if prev.status == ReviewStatus::Pending {
                *pending_delta -= 1;
            }
        }
        cc.remove(&sha);
        comp.remove(&sha);
        inprog.remove(&sha);
        removed.insert(sha);
    }

    fn adjust_pending_total(&self, delta: isize) {
        if delta > 0 {
            self.pending_total
                .fetch_add(delta as usize, Ordering::Relaxed);
        } else if delta < 0 {
            let sub = (-delta) as usize;
            let _ = self
                .pending_total
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                    Some(v.saturating_sub(sub))
                });
        }
    }

    /// Writes a contiguous binary snapshot of the current in-memory reviews + removed set
    /// without holding `self.map.read()` across disk I/O (copies keys once, serializes in
    /// short 4,096-row bursts, writes lock-free, then patches `active_count` at byte 24).
    pub fn write_snapshot(&self, snap_seq: u64) -> std::io::Result<()> {
        let tmp = self.snap_path.with_extension("snap.tmp");
        let file = File::create(&tmp)?;
        let mut w = BufWriter::with_capacity(4 * 1024 * 1024, file);
        let removed_copy: Vec<Sha> = self.removed.read().unwrap().iter().copied().collect();
        let keys: Vec<Sha> = self.map.read().unwrap().keys().copied().collect();
        w.write_all(SNAP_MAGIC)?;
        wr_u64(&mut w, snap_seq)?;
        wr_u64(&mut w, removed_copy.len() as u64)?;
        wr_u64(&mut w, 0u64)?; // patched with actual_written after chunked pass
        for sha in &removed_copy {
            w.write_all(sha)?;
        }
        let mut chunk_buf: Vec<u8> = Vec::with_capacity(2 * 1024 * 1024);
        let mut actual_written = 0u64;
        for chunk in keys.chunks(4096) {
            chunk_buf.clear();
            {
                let map = self.map.read().unwrap();
                for sha in chunk {
                    if let Some(r) = map.get(sha) {
                        write_review_record(&mut chunk_buf, sha, r)?;
                        actual_written += 1;
                    }
                }
            }
            if !chunk_buf.is_empty() {
                w.write_all(&chunk_buf)?;
            }
        }
        w.flush()?;
        let mut file = w.into_inner().map_err(|e| e.into_error())?;
        file.seek(std::io::SeekFrom::Start(24))?;
        file.write_all(&actual_written.to_le_bytes())?;
        file.flush()?;
        drop(file);
        atomic_replace(&tmp, &self.snap_path)
    }

    /// Attempts to load `human_verdicts.snap` sequentially and returns `Some(snap_seq)`.
    fn try_load_snapshot(&self) -> Option<(u64, usize, usize)> {
        let file = File::open(&self.snap_path).ok()?;
        let mut r = BufReader::with_capacity(4 * 1024 * 1024, file);
        let mut magic = [0u8; 8];
        r.read_exact(&mut magic).ok()?;
        if &magic != SNAP_MAGIC {
            return None;
        }
        let snap_seq = rd_u64(&mut r).ok()?;
        let removed_count = rd_u64(&mut r).ok()? as usize;
        let active_count = rd_u64(&mut r).ok()? as usize;

        let mut removed_vec = Vec::with_capacity(removed_count);
        for _ in 0..removed_count {
            let mut sha = [0u8; 32];
            r.read_exact(&mut sha).ok()?;
            removed_vec.push(sha);
        }

        const BATCH: usize = 4_000;
        let mut batch = Vec::with_capacity(BATCH.min(active_count));
        {
            self.map.write().unwrap().reserve(active_count);
            self.removed.write().unwrap().reserve(removed_count);
            let dirty = self.dirty.lock().unwrap();
            let mut map = self.map.write().unwrap();
            let mut cc = self.completed_clean.write().unwrap();
            let mut comp = self.completed_shas.write().unwrap();
            let mut inprog = self.in_progress_shas.write().unwrap();
            let mut rem = self.removed.write().unwrap();
            let mut pd = 0isize;
            for sha in removed_vec {
                if !dirty.contains(&sha) {
                    Self::apply_indexed_remove(
                        &mut map,
                        &mut cc,
                        &mut comp,
                        &mut inprog,
                        &mut rem,
                        &mut pd,
                        sha,
                    );
                }
            }
            self.adjust_pending_total(pd);
        }

        let mut loaded_active = 0usize;
        for _ in 0..active_count {
            let (sha, hr) = read_review_record(&mut r).ok()?;
            batch.push((sha, hr));
            loaded_active += 1;
            if batch.len() >= BATCH {
                let dirty = self.dirty.lock().unwrap();
                let mut map = self.map.write().unwrap();
                let mut cc = self.completed_clean.write().unwrap();
                let mut comp = self.completed_shas.write().unwrap();
                let mut inprog = self.in_progress_shas.write().unwrap();
                let mut rem = self.removed.write().unwrap();
                let mut pd = 0isize;
                for (s, h) in batch.drain(..) {
                    if dirty.contains(&s) {
                        continue;
                    }
                    rem.remove(&s);
                    Self::apply_indexed_insert(
                        &mut map,
                        &mut cc,
                        &mut comp,
                        &mut inprog,
                        &mut pd,
                        s,
                        h,
                    );
                }
                self.adjust_pending_total(pd);
            }
        }
        if !batch.is_empty() {
            let dirty = self.dirty.lock().unwrap();
            let mut map = self.map.write().unwrap();
            let mut cc = self.completed_clean.write().unwrap();
            let mut comp = self.completed_shas.write().unwrap();
            let mut inprog = self.in_progress_shas.write().unwrap();
            let mut rem = self.removed.write().unwrap();
            let mut pd = 0isize;
            for (s, h) in batch.drain(..) {
                if dirty.contains(&s) {
                    continue;
                }
                rem.remove(&s);
                Self::apply_indexed_insert(
                    &mut map,
                    &mut cc,
                    &mut comp,
                    &mut inprog,
                    &mut pd,
                    s,
                    h,
                );
            }
            self.adjust_pending_total(pd);
        }
        Some((snap_seq, loaded_active, removed_count))
    }

    fn replay_delta_since(&self, snap_seq: u64) -> (u64, usize) {
        let mut max_seq = snap_seq;
        let mut applied = 0usize;
        let Ok(conn) = open_review_db_readonly(&self.db_path) else {
            return (max_seq, applied);
        };
        let mut raw_rows: Vec<(u64, Sha, i64, String)> = Vec::new();
        if let Ok(mut st) = conn
            .prepare("SELECT seq, sha, deleted, data FROM review_delta WHERE seq > ?1 ORDER BY seq")
        {
            if let Ok(mut rows) = st.query(params![snap_seq as i64]) {
                while let Ok(Some(r)) = rows.next() {
                    let seq = r.get::<_, i64>(0).unwrap_or(0).max(0) as u64;
                    let Ok(sha_blob) = r.get::<_, Vec<u8>>(1) else {
                        continue;
                    };
                    let Ok(sha) = Sha::try_from(sha_blob.as_slice()) else {
                        continue;
                    };
                    let deleted = r.get::<_, i64>(2).unwrap_or(0);
                    let data = r.get::<_, String>(3).unwrap_or_default();
                    raw_rows.push((seq, sha, deleted, data));
                }
            }
        }
        if raw_rows.is_empty() {
            return (max_seq, applied);
        }
        let dirty = self.dirty.lock().unwrap();
        let mut map = self.map.write().unwrap();
        let mut cc = self.completed_clean.write().unwrap();
        let mut comp = self.completed_shas.write().unwrap();
        let mut inprog = self.in_progress_shas.write().unwrap();
        let mut rem = self.removed.write().unwrap();
        let mut pd = 0isize;
        for (seq, sha, del, data) in raw_rows {
            if seq > max_seq {
                max_seq = seq;
            }
            if dirty.contains(&sha) {
                continue;
            }
            applied += 1;
            if del != 0 {
                Self::apply_indexed_remove(
                    &mut map,
                    &mut cc,
                    &mut comp,
                    &mut inprog,
                    &mut rem,
                    &mut pd,
                    sha,
                );
            } else if let Ok(hr) = serde_json::from_str::<HumanReview>(&data) {
                rem.remove(&sha);
                Self::apply_indexed_insert(
                    &mut map,
                    &mut cc,
                    &mut comp,
                    &mut inprog,
                    &mut pd,
                    sha,
                    hr,
                );
            }
        }
        self.adjust_pending_total(pd);
        (max_seq, applied)
    }

    fn current_delta_seq(&self) -> u64 {
        let Ok(conn) = open_review_db_readonly(&self.db_path) else {
            return 0;
        };
        conn.query_row("SELECT COALESCE(MAX(seq), 0) FROM review_delta", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap_or(0)
        .max(0) as u64
    }

    pub fn is_loaded(&self) -> bool {
        self.loaded.load(Ordering::Acquire)
    }

    /// Streams every row of `human_verdicts.db` into memory:
    /// - Fast path: sequential binary `human_verdicts.snap` + `review_delta` replay.
    /// - First-run path: parallel JSON parse across CPU cores + write `human_verdicts.snap`.
    /// Safe to run on a background thread while live scans and analyst mutations proceed.
    pub fn load_all_from_db(&self) {
        if self.loaded.load(Ordering::Acquire) {
            return;
        }
        let t_load = std::time::Instant::now();
        let can_write_snap = !crate::config::is_archive() && !crate::config::is_standby();

        // Fast path: sequential binary snapshot + delta log replay.
        if let Some((snap_seq, loaded_active, loaded_removed)) = self.try_load_snapshot() {
            let (max_seq, delta_applied) = self.replay_delta_since(snap_seq);
            self.dirty.lock().unwrap().clear();
            self.loaded.store(true, Ordering::Release);
            self.version.fetch_add(1, Ordering::Relaxed);
            eprintln!(
                "[review] loaded {loaded_active} reviews ({loaded_removed} removed, {delta_applied} delta) from snapshot {} in {:.2}s",
                self.snap_path.display(),
                t_load.elapsed().as_secs_f64()
            );
            if can_write_snap && delta_applied >= DELTA_COMPACT_THRESHOLD {
                if self.write_snapshot(max_seq).is_ok() {
                    if let Some(conn) = self.db.lock().unwrap().as_ref() {
                        let _ = conn.execute(
                            "DELETE FROM review_delta WHERE seq <= ?1",
                            params![max_seq as i64],
                        );
                    }
                }
            }
            return;
        }

        const BATCH_SIZE: usize = 4_000;
        let est = std::fs::metadata(&self.db_path)
            .map(|m| (m.len() / 450) as usize)
            .unwrap_or(0)
            .min(3_000_000);
        if est > 0 {
            self.map.write().unwrap().reserve(est);
        }

        let mut loaded_rows = 0usize;
        let mut loaded_removed = 0usize;
        let mut used_sqlite = false;
        let snap_seq_at_start = if self.db_path.is_file() {
            self.current_delta_seq()
        } else {
            0
        };

        if self.db_path.is_file() {
            crate::kv_db::prewarm_sqlite_file(&self.db_path);
            match open_review_db_readonly(&self.db_path) {
                Ok(conn) => {
                    used_sqlite = true;
                    let mut raw_batch: Vec<(Sha, i64, String)> = Vec::with_capacity(BATCH_SIZE);

                    let flush =
                        |raw: &mut Vec<(Sha, i64, String)>, lr: &mut usize, lrem: &mut usize| {
                            if raw.is_empty() {
                                return;
                            }
                            let owned = std::mem::take(raw);
                            let (active, rem) = parse_review_batch_parallel(owned);
                            *lr += active.len();
                            *lrem += rem.len();
                            let dirty = self.dirty.lock().unwrap();
                            let mut map = self.map.write().unwrap();
                            let mut cc = self.completed_clean.write().unwrap();
                            let mut comp = self.completed_shas.write().unwrap();
                            let mut inprog = self.in_progress_shas.write().unwrap();
                            let mut removed = self.removed.write().unwrap();
                            let mut pd = 0isize;
                            for sha in rem {
                                if dirty.contains(&sha) {
                                    continue;
                                }
                                Self::apply_indexed_remove(
                                    &mut map,
                                    &mut cc,
                                    &mut comp,
                                    &mut inprog,
                                    &mut removed,
                                    &mut pd,
                                    sha,
                                );
                            }
                            for (sha, hr) in active {
                                if dirty.contains(&sha) {
                                    continue;
                                }
                                removed.remove(&sha);
                                Self::apply_indexed_insert(
                                    &mut map,
                                    &mut cc,
                                    &mut comp,
                                    &mut inprog,
                                    &mut pd,
                                    sha,
                                    hr,
                                );
                            }
                            self.adjust_pending_total(pd);
                        };

                    if let Ok(mut st) = conn.prepare("SELECT sha, deleted, data FROM reviews") {
                        if let Ok(mut rows) = st.query([]) {
                            while let Ok(Some(r)) = rows.next() {
                                let Ok(sha_blob) = r.get::<_, Vec<u8>>(0) else {
                                    continue;
                                };
                                let Ok(sha) = Sha::try_from(sha_blob.as_slice()) else {
                                    continue;
                                };
                                let deleted = r.get::<_, i64>(1).unwrap_or(0);
                                let data = if deleted != 0 {
                                    String::new()
                                } else {
                                    r.get::<_, String>(2).unwrap_or_default()
                                };
                                raw_batch.push((sha, deleted, data));
                                if raw_batch.len() >= BATCH_SIZE {
                                    flush(&mut raw_batch, &mut loaded_rows, &mut loaded_removed);
                                }
                            }
                        }
                    }
                    flush(&mut raw_batch, &mut loaded_rows, &mut loaded_removed);
                }
                Err(e) => {
                    eprintln!(
                        "[review] cannot open SQLite {} ({e}); falling back to legacy JSONL read",
                        self.db_path.display()
                    );
                }
            }
        }

        if !used_sqlite && self.legacy_path.is_file() {
            if let Ok(f) = File::open(&self.legacy_path) {
                let mut parsed: Vec<(Sha, Option<HumanReview>)> = Vec::new();
                for line in BufReader::with_capacity(1 << 20, f)
                    .lines()
                    .map_while(Result::ok)
                {
                    if let Ok(r) = serde_json::from_str::<HumanReview>(&line) {
                        if let Some(sha) = parse_sha(&r.sha256) {
                            if r.deleted {
                                parsed.push((sha, None));
                                loaded_removed += 1;
                            } else {
                                parsed.push((sha, Some(r)));
                                loaded_rows += 1;
                            }
                        }
                    }
                }
                let dirty = self.dirty.lock().unwrap();
                let mut map = self.map.write().unwrap();
                let mut cc = self.completed_clean.write().unwrap();
                let mut comp = self.completed_shas.write().unwrap();
                let mut inprog = self.in_progress_shas.write().unwrap();
                let mut removed = self.removed.write().unwrap();
                let mut pd = 0isize;
                for (sha, item) in parsed {
                    if dirty.contains(&sha) {
                        continue;
                    }
                    match item {
                        None => Self::apply_indexed_remove(
                            &mut map,
                            &mut cc,
                            &mut comp,
                            &mut inprog,
                            &mut removed,
                            &mut pd,
                            sha,
                        ),
                        Some(r) => {
                            removed.remove(&sha);
                            Self::apply_indexed_insert(
                                &mut map,
                                &mut cc,
                                &mut comp,
                                &mut inprog,
                                &mut pd,
                                sha,
                                r,
                            );
                        }
                    }
                }
                self.adjust_pending_total(pd);
            }
        }

        self.dirty.lock().unwrap().clear();
        self.loaded.store(true, Ordering::Release);
        self.version.fetch_add(1, Ordering::Relaxed);
        eprintln!(
            "[review] loaded {loaded_rows} reviews ({loaded_removed} removed) from {} in {:.2}s",
            self.db_path.display(),
            t_load.elapsed().as_secs_f64()
        );
        if used_sqlite && can_write_snap && (loaded_rows > 0 || loaded_removed > 0) {
            let t_snap = std::time::Instant::now();
            if let Ok(()) = self.write_snapshot(snap_seq_at_start) {
                eprintln!(
                    "[review] wrote binary snapshot {} in {:.2}s",
                    self.snap_path.display(),
                    t_snap.elapsed().as_secs_f64()
                );
            }
        }
    }

    /// Direct SQLite primary-key lookup used transparently while `loaded == false`.
    /// Returns `Some(None)` if deleted, `Some(Some(review))` if active, `None` if absent.
    fn lookup_sqlite_raw(&self, sha: &Sha) -> Option<Option<HumanReview>> {
        if self.loaded.load(Ordering::Acquire) {
            return None;
        }
        let mut guard = self.read_db.lock().unwrap();
        if guard.is_none() && self.db_path.is_file() {
            *guard = open_review_db_readonly(&self.db_path).ok();
        }
        let conn = guard.as_ref()?;
        let mut st = conn
            .prepare_cached("SELECT deleted, data FROM reviews WHERE sha = ?1")
            .ok()?;
        let row: Option<(i64, String)> = st
            .query_row(params![&sha[..]], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .ok()
            .flatten();
        match row {
            None => None,
            Some((deleted, _)) if deleted != 0 => Some(None),
            Some((_, data)) => serde_json::from_str::<HumanReview>(&data).ok().map(Some),
        }
    }

    fn get_raw(&self, sha: &Sha) -> Option<HumanReview> {
        if let Some(r) = self.map.read().unwrap().get(sha).cloned() {
            return Some(r);
        }
        if self.loaded.load(Ordering::Acquire) || self.removed.read().unwrap().contains(sha) {
            return None;
        }
        self.lookup_sqlite_raw(sha).flatten()
    }

    fn ensure_seeded_before_mutate(&self, sha: Sha) {
        if self.loaded.load(Ordering::Acquire) {
            return;
        }
        let already = self.map.read().unwrap().contains_key(&sha)
            || self.removed.read().unwrap().contains(&sha);
        if !already {
            if let Some(found) = self.lookup_sqlite_raw(&sha) {
                match found {
                    None => {
                        self.removed.write().unwrap().insert(sha);
                    }
                    Some(hr) => {
                        let mut map = self.map.write().unwrap();
                        let mut cc = self.completed_clean.write().unwrap();
                        let mut comp = self.completed_shas.write().unwrap();
                        let mut inprog = self.in_progress_shas.write().unwrap();
                        let mut pd = 0isize;
                        Self::apply_indexed_insert(
                            &mut map,
                            &mut cc,
                            &mut comp,
                            &mut inprog,
                            &mut pd,
                            sha,
                            hr,
                        );
                        self.adjust_pending_total(pd);
                    }
                }
            }
        }
        self.dirty.lock().unwrap().insert(sha);
    }

    fn bump_version(&self) {
        self.version.fetch_add(1, Ordering::Relaxed);
    }

    /// Archive mode: lines the main server added to `human_verdicts.jsonl`;
    /// `reset` = the file was rewritten.
    pub fn archive_ingest(&self, lines: &[String], reset: bool) {
        let mut map = self.map.write().unwrap();
        let mut completed_clean = self.completed_clean.write().unwrap();
        let mut comp = self.completed_shas.write().unwrap();
        let mut inprog = self.in_progress_shas.write().unwrap();
        let mut removed = self.removed.write().unwrap();
        let mut pd = 0isize;
        if reset {
            map.clear();
            completed_clean.clear();
            comp.clear();
            inprog.clear();
            removed.clear();
            self.pending_total.store(0, Ordering::Relaxed);
        }
        for line in lines {
            if let Ok(r) = serde_json::from_str::<HumanReview>(line) {
                if let Some(sha) = parse_sha(&r.sha256) {
                    if r.deleted {
                        Self::apply_indexed_remove(
                            &mut map,
                            &mut completed_clean,
                            &mut comp,
                            &mut inprog,
                            &mut removed,
                            &mut pd,
                            sha,
                        );
                    } else {
                        removed.remove(&sha);
                        Self::apply_indexed_insert(
                            &mut map,
                            &mut completed_clean,
                            &mut comp,
                            &mut inprog,
                            &mut pd,
                            sha,
                            r,
                        );
                    }
                }
            }
        }
        self.adjust_pending_total(pd);
        self.bump_version();
    }

    fn persist(&self, r: &HumanReview) {
        let Some(sha) = parse_sha(&r.sha256) else {
            return;
        };
        let Ok(line) = serde_json::to_string(r) else {
            return;
        };
        let mut db_guard = self.db.lock().unwrap();
        if db_guard.is_none() && !crate::config::is_archive() && !crate::config::is_standby() {
            *db_guard = open_review_db(&self.db_path).ok();
        }
        if let Some(conn) = db_guard.as_ref() {
            let del = r.deleted as i64;
            if let Ok(tx) = conn.unchecked_transaction() {
                if let Ok(mut st) = tx.prepare_cached(
                    "INSERT INTO reviews (sha, deleted, data) VALUES (?1, ?2, ?3)
                     ON CONFLICT(sha) DO UPDATE SET
                         deleted = excluded.deleted,
                         data = excluded.data",
                ) {
                    let _ = st.execute(params![&sha[..], del, &line]);
                }
                if let Ok(mut ds) = tx.prepare_cached(
                    "INSERT INTO review_delta (sha, deleted, data) VALUES (?1, ?2, ?3)",
                ) {
                    let _ = ds.execute(params![&sha[..], del, &line]);
                }
                let _ = tx.commit();
            }
        }
    }

    /// True when an analyst removed this hash from the queue / deleted its review.
    pub fn was_removed(&self, sha_hex: &str) -> bool {
        let Some(sha) = parse_sha(sha_hex) else {
            return false;
        };
        if self.removed.read().unwrap().contains(&sha) {
            return true;
        }
        if self.loaded.load(Ordering::Acquire) || self.map.read().unwrap().contains_key(&sha) {
            return false;
        }
        matches!(self.lookup_sqlite_raw(&sha), Some(None))
    }

    pub fn get(&self, sha_hex: &str) -> Option<HumanReview> {
        let sha = parse_sha(sha_hex)?;
        self.get_raw(&sha)
    }

    /// Completed review for this hash, if any (overrides the engine).
    pub fn completed(&self, sha_hex: &str) -> Option<HumanReview> {
        self.get(sha_hex).filter(|r| r.is_completed())
    }

    /// Fast scan-path check: true only when an analyst completed a "clean" review.
    pub fn is_completed_clean(&self, sha_hex: &str) -> bool {
        let Some(sha) = parse_sha(sha_hex) else {
            return false;
        };
        self.is_completed_clean_raw(&sha)
    }

    /// Allocation-free variant of [`is_completed_clean`] for hot loops (`smart_whitelist`).
    /// Never locks `self.map` or clones `HumanReview`.
    pub fn is_completed_clean_raw(&self, sha: &Sha) -> bool {
        if self.completed_clean.read().unwrap().contains(sha) {
            return true;
        }
        if self.loaded.load(Ordering::Acquire) {
            return false;
        }
        self.get_raw(sha)
            .is_some_and(|r| r.is_completed() && r.verdict.as_deref() == Some("clean"))
    }

    /// True when at least one analyst completed a "clean" review (a possible
    /// smart-whitelist reference); lets the scan path skip the reference index scan
    /// when there is nothing to match against.
    pub fn has_completed_clean(&self) -> bool {
        if !self.loaded.load(Ordering::Acquire) {
            return true;
        }
        !self.completed_clean.read().unwrap().is_empty()
    }

    /// Completed (verdict, threat name) by raw hash (statistics by malware type).
    pub fn completed_raw(&self, sha: &Sha) -> Option<(Option<String>, Option<String>)> {
        self.get_raw(sha)
            .filter(|r| r.is_completed())
            .map(|r| (r.verdict, r.threat_name))
    }

    /// Completed verdict by raw hash (used while counting statistics).
    pub fn completed_verdict_raw(&self, sha: &Sha) -> Option<String> {
        self.get_raw(sha)
            .filter(|r| r.is_completed())
            .and_then(|r| r.verdict)
    }

    /// Puts a hash in the queue. Existing entries (pending or completed) are returned as is.
    pub fn enqueue(
        &self,
        sha_hex: &str,
        source: &str,
        engine_verdict: Option<&str>,
        file_name: Option<&str>,
    ) -> Result<HumanReview, String> {
        let sha = parse_sha(sha_hex).ok_or("invalid sha256")?;
        self.ensure_seeded_before_mutate(sha);
        let review = {
            let mut g = self.map.write().unwrap();
            if let Some(existing) = g.get(&sha) {
                return Ok(existing.clone());
            }
            let r = HumanReview {
                sha256: sha_hex.to_lowercase(),
                status: ReviewStatus::Pending,
                source: source.to_string(),
                requested_at: Utc::now().to_rfc3339(),
                engine_verdict: engine_verdict.map(str::to_string),
                file_name: file_name.map(|n| n.chars().take(260).collect()),
                verdict: None,
                threat_name: None,
                note: String::new(),
                internal_note: String::new(),
                analyst: String::new(),
                reviewed_at: None,
                response_secs: None,
                started_at: None,
                started_by: String::new(),
                timed: false,
                wait_secs: None,
                analysis_secs: None,
                deleted: false,
            };
            g.insert(sha, r.clone());
            self.removed.write().unwrap().remove(&sha);
            self.pending_total.fetch_add(1, Ordering::Relaxed);
            r
        };
        self.bump_version();
        self.persist(&review);
        Ok(review)
    }

    pub fn report_user_verdict(
        &self,
        sha_hex: &str,
        source: &str,
        label: &str,
        engine_verdict: Option<&str>,
        file_name: Option<&str>,
        comment: &str,
    ) -> Result<(HumanReview, bool), String> {
        let sha = parse_sha(sha_hex).ok_or("invalid sha256")?;
        self.ensure_seeded_before_mutate(sha);
        let comment: String = comment
            .trim()
            .chars()
            .filter(|c| !c.is_control() || *c == '\n')
            .take(REPORT_COMMENT_MAX)
            .collect();
        let line = if comment.is_empty() {
            String::new()
        } else {
            format!("{label}: {comment}")
        };
        let review = {
            let mut g = self.map.write().unwrap();
            if let Some(existing) = g.get_mut(&sha) {
                if existing.is_completed() {
                    return Ok((existing.clone(), false));
                }
                existing.source = source.to_string();
                if !line.is_empty() && !existing.internal_note.contains(&line) {
                    if !existing.internal_note.is_empty() {
                        existing.internal_note.push('\n');
                    }
                    existing.internal_note.push_str(&line);
                }
                existing.clone()
            } else {
                let r = HumanReview {
                    sha256: sha_hex.to_lowercase(),
                    status: ReviewStatus::Pending,
                    source: source.to_string(),
                    requested_at: Utc::now().to_rfc3339(),
                    engine_verdict: engine_verdict.map(str::to_string),
                    file_name: file_name.map(|n| n.chars().take(260).collect()),
                    verdict: None,
                    threat_name: None,
                    note: String::new(),
                    internal_note: line,
                    analyst: String::new(),
                    reviewed_at: None,
                    response_secs: None,
                    started_at: None,
                    started_by: String::new(),
                    timed: false,
                    wait_secs: None,
                    analysis_secs: None,
                    deleted: false,
                };
                g.insert(sha, r.clone());
                self.removed.write().unwrap().remove(&sha);
                r
            }
        };
        self.bump_version();
        self.persist(&review);
        Ok((review, true))
    }

    /// Analyst verdict. Works for queued hashes and for hashes reviewed directly.
    pub fn complete(
        &self,
        sha_hex: &str,
        verdict: &str,
        threat_name: Option<&str>,
        note: &str,
        internal_note: &str,
        analyst: &str,
    ) -> Result<HumanReview, String> {
        let sha = parse_sha(sha_hex).ok_or("invalid sha256")?;
        self.ensure_seeded_before_mutate(sha);
        let mut verdict = verdict.trim().to_ascii_lowercase();
        if !VERDICTS.contains(&verdict.as_str()) {
            return Err("verdict must be malicious, suspicious or clean".into());
        }
        // Threat names follow Category.Platform.Family[.Variant]; required for malicious.
        let threat_name = match threat_name.map(str::trim).filter(|t| !t.is_empty()) {
            _ if verdict == "clean" => None,
            Some(t) => Some(crate::naming::normalize_threat_name(t)?),
            None if verdict == "malicious" => {
                return Err(
                    "a malicious verdict needs a threat name, e.g. Trojan.Win32.Remcos.A".into(),
                );
            }
            None => None,
        };
        // Adware / PUA / HackTool / Riskware are greyware: always the suspicious verdict
        // (and folder), never malicious.
        if verdict == "malicious" {
            let cat = threat_name
                .as_deref()
                .and_then(|t| t.split('.').next())
                .unwrap_or("");
            if ["Adware", "PUA", "HackTool", "Riskware"]
                .iter()
                .any(|g| g.eq_ignore_ascii_case(cat))
            {
                verdict = "suspicious".into();
            }
        }
        let now = Utc::now();
        let review = {
            let mut g = self.map.write().unwrap();
            let is_new = !g.contains_key(&sha);
            let r = g.entry(sha).or_insert_with(|| HumanReview {
                sha256: sha_hex.to_lowercase(),
                status: ReviewStatus::Pending,
                source: "analyst".into(),
                requested_at: now.to_rfc3339(),
                engine_verdict: None,
                file_name: None,
                verdict: None,
                threat_name: None,
                note: String::new(),
                internal_note: String::new(),
                analyst: String::new(),
                reviewed_at: None,
                response_secs: None,
                started_at: None,
                started_by: String::new(),
                timed: false,
                wait_secs: None,
                analysis_secs: None,
                deleted: false,
            });
            if is_new {
                self.pending_total.fetch_add(1, Ordering::Relaxed);
            }
            let requested = parse_time(&r.requested_at).unwrap_or(now);
            let previous = r.is_completed().then(|| r.verdict.clone()).flatten();
            crate::verdict_history::record(
                &r.sha256,
                "human",
                previous.as_deref(),
                &verdict,
                threat_name.as_deref(),
                "analyst",
                analyst.trim(),
            );
            let was_pending = r.status == ReviewStatus::Pending;
            r.status = ReviewStatus::Completed;
            {
                // Canonical lock order: map (held) -> completed_clean -> completed_shas -> in_progress_shas
                let mut cc = self.completed_clean.write().unwrap();
                if verdict == "clean" {
                    cc.insert(sha);
                } else {
                    cc.remove(&sha);
                }
                drop(cc);
                self.completed_shas.write().unwrap().insert(sha);
                if was_pending {
                    self.adjust_pending_total(-1);
                    self.in_progress_shas.write().unwrap().remove(&sha);
                }
            }
            r.verdict = Some(verdict);
            r.threat_name = threat_name;
            r.note = note.trim().chars().take(4000).collect();
            r.internal_note = internal_note.trim().chars().take(8000).collect();
            r.analyst = analyst.trim().chars().take(64).collect();
            r.reviewed_at = Some(now.to_rfc3339());
            // A re-review keeps the first response, wait and analysis times.
            if r.response_secs.is_none() {
                r.response_secs = Some((now - requested).num_seconds().max(0));
                let started = r
                    .started_at
                    .as_deref()
                    .and_then(parse_time)
                    .filter(|_| r.timed)
                    .unwrap_or(now);
                if !r.timed {
                    r.started_at = Some(now.to_rfc3339());
                    r.started_by = r.analyst.clone();
                }
                r.wait_secs = Some((started - requested).num_seconds().max(0));
                r.analysis_secs = Some((now - started).num_seconds().max(0));
            }
            r.clone()
        };
        self.bump_version();
        self.persist(&review);
        Ok(review)
    }

    /// "Start analysis": marks a queued (or new) hash as being analysed by `analyst`.
    /// A hash someone else already started is returned unchanged (`Err` with who),
    /// unless `take_over`.
    pub fn start(
        &self,
        sha_hex: &str,
        analyst: &str,
        take_over: bool,
    ) -> Result<HumanReview, String> {
        let sha = parse_sha(sha_hex).ok_or("invalid sha256")?;
        self.ensure_seeded_before_mutate(sha);
        let analyst: String = analyst.trim().chars().take(64).collect();
        let now = Utc::now();
        let review = {
            let mut g = self.map.write().unwrap();
            let is_new = !g.contains_key(&sha);
            let r = g.entry(sha).or_insert_with(|| HumanReview {
                sha256: sha_hex.to_lowercase(),
                status: ReviewStatus::Pending,
                source: "analyst".into(),
                requested_at: now.to_rfc3339(),
                engine_verdict: None,
                file_name: None,
                verdict: None,
                threat_name: None,
                note: String::new(),
                internal_note: String::new(),
                analyst: String::new(),
                reviewed_at: None,
                response_secs: None,
                started_at: None,
                started_by: String::new(),
                timed: false,
                wait_secs: None,
                analysis_secs: None,
                deleted: false,
            });
            if is_new {
                self.pending_total.fetch_add(1, Ordering::Relaxed);
            }
            if r.is_completed() {
                return Err("this hash already has a verdict; edit it instead".into());
            }
            if r.started_at.is_some() && !take_over && !r.started_by.eq_ignore_ascii_case(&analyst)
            {
                return Err(format!(
                    "already in analysis by {}",
                    if r.started_by.is_empty() {
                        "another analyst"
                    } else {
                        r.started_by.as_str()
                    }
                ));
            }
            if r.started_at.is_none() || take_over {
                r.started_at = Some(now.to_rfc3339());
            }
            r.started_by = analyst;
            r.timed = true;
            self.in_progress_shas.write().unwrap().insert(sha);
            r.clone()
        };
        self.bump_version();
        self.persist(&review);
        Ok(review)
    }

    /// Puts a started hash back in the queue (the analyst stops working on it).
    pub fn release(&self, sha_hex: &str) -> Result<HumanReview, String> {
        let sha = parse_sha(sha_hex).ok_or("invalid sha256")?;
        self.ensure_seeded_before_mutate(sha);
        let review = {
            let mut g = self.map.write().unwrap();
            let r = g.get_mut(&sha).ok_or("no review for this hash")?;
            if r.is_completed() {
                return Err("this hash already has a verdict".into());
            }
            r.started_at = None;
            r.started_by.clear();
            r.timed = false;
            self.in_progress_shas.write().unwrap().remove(&sha);
            r.clone()
        };
        self.bump_version();
        self.persist(&review);
        Ok(review)
    }

    pub fn remove(&self, sha_hex: &str) -> bool {
        let Some(sha) = parse_sha(sha_hex) else {
            return false;
        };
        self.ensure_seeded_before_mutate(sha);
        let removed = self.map.write().unwrap().remove(&sha);
        self.completed_clean.write().unwrap().remove(&sha);
        self.completed_shas.write().unwrap().remove(&sha);
        self.in_progress_shas.write().unwrap().remove(&sha);
        self.removed.write().unwrap().insert(sha);
        if removed
            .as_ref()
            .is_some_and(|r| r.status == ReviewStatus::Pending)
        {
            self.adjust_pending_total(-1);
        }
        self.bump_version();
        if let Some(mut r) = removed {
            if let Some(v) = r.verdict.as_deref().filter(|_| r.is_completed()) {
                crate::verdict_history::record(
                    &r.sha256,
                    "human",
                    Some(v),
                    "removed",
                    None,
                    "analyst",
                    &r.analyst,
                );
            }
            r.deleted = true;
            self.persist(&r);
            true
        } else {
            false
        }
    }

    pub fn pending_count(&self) -> usize {
        self.pending_total.load(Ordering::Relaxed)
    }

    /// Oldest first. Uses O(N) partial selection when `limit < v.len()`.
    pub fn pending(&self, limit: usize) -> Vec<HumanReview> {
        if limit == 0 {
            return Vec::new();
        }
        let g = self.map.read().unwrap();
        let mut v: Vec<&HumanReview> = g
            .values()
            .filter(|r| r.status == ReviewStatus::Pending)
            .collect();
        if limit < v.len() {
            v.select_nth_unstable_by(limit, |a, b| a.requested_at.cmp(&b.requested_at));
            v.truncate(limit);
        }
        v.sort_unstable_by(|a, b| a.requested_at.cmp(&b.requested_at));
        v.into_iter().cloned().collect()
    }

    /// Pending reviews filtered in-place under a read lock (avoids cloning/sorting
    /// hundreds of thousands of non-matching rows in the dashboard filtered queue).
    pub fn pending_filtered(&self, mut keep: impl FnMut(&HumanReview) -> bool) -> Vec<HumanReview> {
        let g = self.map.read().unwrap();
        let mut v: Vec<&HumanReview> = g
            .values()
            .filter(|r| r.status == ReviewStatus::Pending && keep(r))
            .collect();
        v.sort_unstable_by(|a, b| a.requested_at.cmp(&b.requested_at));
        v.into_iter().cloned().collect()
    }

    /// (SHA-256, verdict) of every completed review — O(completed) via `completed_shas`.
    pub fn completed_verdicts(&self) -> Vec<(String, String)> {
        let g = self.map.read().unwrap();
        let comp = self.completed_shas.read().unwrap();
        comp.iter()
            .filter_map(|sha| {
                let r = g.get(sha)?;
                if r.is_completed() {
                    Some((r.sha256.clone(), r.verdict.clone()?))
                } else {
                    None
                }
            })
            .collect()
    }

    /// (hash, verdict, threat name) of every completed review — O(completed) via `completed_shas`.
    pub fn completed_overrides(&self) -> Vec<(Sha, Option<String>, Option<String>)> {
        let g = self.map.read().unwrap();
        let comp = self.completed_shas.read().unwrap();
        comp.iter()
            .filter_map(|sha| {
                let r = g.get(sha)?;
                r.is_completed()
                    .then(|| (*sha, r.verdict.clone(), r.threat_name.clone()))
            })
            .collect()
    }

    /// Newest first — O(completed) + O(N) partial selection.
    pub fn recent_completed(&self, limit: usize) -> Vec<HumanReview> {
        if limit == 0 {
            return Vec::new();
        }
        let g = self.map.read().unwrap();
        let comp = self.completed_shas.read().unwrap();
        let mut v: Vec<&HumanReview> = comp
            .iter()
            .filter_map(|sha| g.get(sha).filter(|r| r.is_completed()))
            .collect();
        if limit < v.len() {
            v.select_nth_unstable_by(limit, |a, b| b.reviewed_at.cmp(&a.reviewed_at));
            v.truncate(limit);
        }
        v.sort_unstable_by(|a, b| b.reviewed_at.cmp(&a.reviewed_at));
        v.into_iter().cloned().collect()
    }

    /// Filtered newest-first completed reviews — O(completed) + O(N) partial selection.
    pub fn recent_completed_filtered(
        &self,
        verdict: Option<&str>,
        source: Option<&str>,
        limit: usize,
    ) -> Vec<HumanReview> {
        if limit == 0 {
            return Vec::new();
        }
        let g = self.map.read().unwrap();
        let comp = self.completed_shas.read().unwrap();
        let mut v: Vec<&HumanReview> = comp
            .iter()
            .filter_map(|sha| g.get(sha))
            .filter(|r| {
                if !r.is_completed() {
                    return false;
                }
                if let Some(vv) = verdict {
                    if r.verdict.as_deref().map(|s| s.eq_ignore_ascii_case(vv)) != Some(true) {
                        return false;
                    }
                }
                if let Some(ss) = source {
                    if !r.source.eq_ignore_ascii_case(ss) {
                        return false;
                    }
                }
                true
            })
            .collect();
        if limit < v.len() {
            v.select_nth_unstable_by(limit, |a, b| b.reviewed_at.cmp(&a.reviewed_at));
            v.truncate(limit);
        }
        v.sort_unstable_by(|a, b| b.reviewed_at.cmp(&a.reviewed_at));
        v.into_iter().cloned().collect()
    }

    /// Numbers for the public website (`/api/v1/insights/stats`). No analyst names,
    /// notes, hashes or folder paths. Bulk verdicts (folder whitelists, multi-select)
    /// are counted apart: more than `BULK_PER_SECOND` verdicts saved in the same second
    /// cannot be one person looking at files, so "reviewed" only counts the rest.
    pub fn public_stats(&self) -> serde_json::Value {
        self.public_stats_with(&ai_analyst_names())
    }

    /// `public_stats` with the AI analyst names given (lower case). Verdicts by an AI
    /// analyst are left out of every human number and counted in `ai_assisted`.
    fn public_stats_with(&self, ai_names: &HashSet<String>) -> serde_json::Value {
        let ver = self.version.load(Ordering::Acquire);
        let mut key_parts: Vec<&str> = ai_names.iter().map(String::as_str).collect();
        key_parts.sort_unstable();
        let ai_key = key_parts.join("\0");
        if let Some((cv, ref ck, ref val)) = *self.public_stats_cache.lock().unwrap() {
            if cv == ver && ck == &ai_key {
                return val.clone();
            }
        }
        const BULK_PER_SECOND: usize = 20;
        let g = self.map.read().unwrap();
        let comp = self.completed_shas.read().unwrap();
        let now = Utc::now();
        let today = now.date_naive();
        let (
            mut ai_clean,
            mut ai_suspicious,
            mut ai_malicious,
            mut ai_7d,
            mut ai_fp,
            mut ai_missed,
        ) = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
        let mut ai_daily: HashMap<chrono::NaiveDate, usize> = HashMap::new();
        let mut done: Vec<(&HumanReview, Option<DateTime<Utc>>)> = Vec::with_capacity(comp.len());
        for r in comp
            .iter()
            .filter_map(|sha| g.get(sha).filter(|r| r.is_completed()))
        {
            let t = r.reviewed_at.as_deref().and_then(parse_time);
            if !ai_names.is_empty() && ai_names.contains(&r.analyst.trim().to_lowercase()) {
                let v = r.verdict.as_deref().unwrap_or("");
                let engine = r.engine_verdict.as_deref().unwrap_or("");
                match v {
                    "clean" => ai_clean += 1,
                    "suspicious" => ai_suspicious += 1,
                    "malicious" => ai_malicious += 1,
                    _ => {}
                }
                if v == "clean" && matches!(engine, "malicious" | "suspicious") {
                    ai_fp += 1;
                }
                if v == "malicious" && matches!(engine, "clean" | "possible_clean" | "unknown") {
                    ai_missed += 1;
                }
                if let Some(t) = t {
                    if now - t < chrono::Duration::days(7) {
                        ai_7d += 1;
                    }
                    *ai_daily.entry(t.date_naive()).or_default() += 1;
                }
                continue;
            }
            done.push((r, t));
        }
        let mut per_second: HashMap<i64, usize> = HashMap::new();
        for (_, t) in &done {
            if let Some(t) = t {
                *per_second.entry(t.timestamp()).or_default() += 1;
            }
        }
        let is_bulk = |t: &Option<DateTime<Utc>>| {
            t.is_some_and(|t| {
                per_second.get(&t.timestamp()).copied().unwrap_or(0) > BULK_PER_SECOND
            })
        };

        let (mut clean, mut suspicious, mut malicious, mut bulk) = (0usize, 0usize, 0usize, 0usize);
        let (mut last_24h, mut last_7d, mut fp_fixed, mut missed_found) =
            (0usize, 0usize, 0usize, 0usize);
        let mut resp: Vec<i64> = Vec::new();
        // date, clean, suspicious, malicious, bulk
        let mut days: Vec<(chrono::NaiveDate, usize, usize, usize, usize)> = (0..14)
            .rev()
            .map(|i| (today - chrono::Duration::days(i), 0, 0, 0, 0))
            .collect();
        for (r, t) in &done {
            let day = t.and_then(|t| days.iter_mut().find(|d| d.0 == t.date_naive()));
            if is_bulk(t) {
                bulk += 1;
                if let Some(d) = day {
                    d.4 += 1;
                }
                continue;
            }
            let v = r.verdict.as_deref().unwrap_or("");
            match v {
                "clean" => clean += 1,
                "suspicious" => suspicious += 1,
                "malicious" => malicious += 1,
                _ => {}
            }
            if let Some(d) = day {
                match v {
                    "clean" => d.1 += 1,
                    "suspicious" => d.2 += 1,
                    "malicious" => d.3 += 1,
                    _ => {}
                }
            }
            if let Some(t) = t {
                if now - *t < chrono::Duration::hours(24) {
                    last_24h += 1;
                }
                if now - *t < chrono::Duration::days(7) {
                    last_7d += 1;
                }
            }
            resp.extend(r.response_secs);
            let engine = r.engine_verdict.as_deref().unwrap_or("");
            if v == "clean" && matches!(engine, "malicious" | "suspicious") {
                fp_fixed += 1;
            }
            if v == "malicious" && matches!(engine, "clean" | "possible_clean" | "unknown") {
                missed_found += 1;
            }
        }
        drop(done);
        drop(comp);
        drop(g);
        let pending = self.pending_total.load(Ordering::Relaxed);
        let in_progress = self.in_progress_shas.read().unwrap().len();
        let out = serde_json::json!({
            "reviewed": clean + suspicious + malicious,
            "reviewed_24h": last_24h,
            "reviewed_7d": last_7d,
            "verdicts": { "clean": clean, "suspicious": suspicious, "malicious": malicious },
            "false_positives_corrected": fp_fixed,
            "missed_threats_found": missed_found,
            "bulk_verdicts": bulk,
            "queue": { "pending": pending, "in_progress": in_progress },
            "avg_response_secs": avg(&resp),
            "median_response_secs": median(&mut resp),
            "daily": days.iter().map(|d| serde_json::json!({
                "date": d.0.to_string(), "clean": d.1, "suspicious": d.2, "malicious": d.3, "bulk": d.4,
                "ai": ai_daily.get(&d.0).copied().unwrap_or(0),
            })).collect::<Vec<_>>(),
            // Verdicts by AI analysts (`[ai]` keys): not in any number above.
            "ai_assisted": {
                "reviewed": ai_clean + ai_suspicious + ai_malicious,
                "reviewed_7d": ai_7d,
                "verdicts": { "clean": ai_clean, "suspicious": ai_suspicious, "malicious": ai_malicious },
                "false_positives_corrected": ai_fp,
                "missed_threats_found": ai_missed,
            },
        });
        *self.public_stats_cache.lock().unwrap() = Some((ver, ai_key, out.clone()));
        out
    }

    pub fn stats(&self) -> ReviewStats {
        let ver = self.version.load(Ordering::Acquire);
        if let Some((cv, ref cached)) = *self.stats_cache.lock().unwrap() {
            if cv == ver {
                return cached.clone();
            }
        }
        let g = self.map.read().unwrap();
        let now = Utc::now();
        let (mut pending, mut in_progress, mut completed, mut completed_24h) =
            (0usize, 0usize, 0usize, 0usize);
        let mut oldest_pending: Option<DateTime<Utc>> = None;
        let (mut resp, mut wait, mut analysis) = (Vec::new(), Vec::new(), Vec::new());
        #[derive(Default)]
        struct Acc {
            completed: usize,
            completed_7d: usize,
            in_progress: usize,
            analysis: Vec<i64>,
            response: Vec<i64>,
        }
        let mut per: HashMap<String, (String, Acc)> = HashMap::new();
        let today = now.date_naive();
        let mut days: Vec<(chrono::NaiveDate, usize, Vec<i64>, Vec<i64>)> = (0..14)
            .rev()
            .map(|i| (today - chrono::Duration::days(i), 0, Vec::new(), Vec::new()))
            .collect();
        for r in g.values() {
            match r.status {
                ReviewStatus::Pending => {
                    pending += 1;
                    if let Some(t) = parse_time(&r.requested_at) {
                        oldest_pending = Some(oldest_pending.map_or(t, |o| o.min(t)));
                    }
                    if r.started_at.is_some() {
                        in_progress += 1;
                        if !r.started_by.is_empty() {
                            per.entry(r.started_by.to_lowercase())
                                .or_insert_with(|| (r.started_by.clone(), Acc::default()))
                                .1
                                .in_progress += 1;
                        }
                    }
                }
                ReviewStatus::Completed => {
                    completed += 1;
                    let reviewed = r.reviewed_at.as_deref().and_then(parse_time);
                    if reviewed.is_some_and(|t| now - t < chrono::Duration::hours(24)) {
                        completed_24h += 1;
                    }
                    if let Some(s) = r.response_secs {
                        resp.push(s);
                    }
                    let timed_analysis = if r.timed { r.analysis_secs } else { None };
                    if r.timed {
                        wait.extend(r.wait_secs);
                        analysis.extend(r.analysis_secs);
                    }
                    let name = if r.analyst.is_empty() {
                        "analyst".to_string()
                    } else {
                        r.analyst.clone()
                    };
                    let acc = &mut per
                        .entry(name.to_lowercase())
                        .or_insert_with(|| (name, Acc::default()))
                        .1;
                    acc.completed += 1;
                    if reviewed.is_some_and(|t| now - t < chrono::Duration::days(7)) {
                        acc.completed_7d += 1;
                    }
                    acc.analysis.extend(timed_analysis);
                    acc.response.extend(r.response_secs);
                    if let Some(t) = reviewed {
                        if let Some(d) = days.iter_mut().find(|d| d.0 == t.date_naive()) {
                            d.1 += 1;
                            d.2.extend(r.response_secs);
                            d.3.extend(timed_analysis);
                        }
                    }
                }
            }
        }
        let mut analysts: Vec<AnalystStats> = per
            .into_values()
            .map(|(name, a)| AnalystStats {
                analyst: name,
                completed: a.completed,
                completed_7d: a.completed_7d,
                in_progress: a.in_progress,
                total_analysis_secs: a.analysis.iter().sum(),
                avg_analysis_secs: avg(&a.analysis),
                avg_response_secs: avg(&a.response),
            })
            .collect();
        analysts.sort_by(|a, b| {
            b.completed
                .cmp(&a.completed)
                .then(a.analyst.cmp(&b.analyst))
        });
        let out = ReviewStats {
            pending,
            in_progress,
            completed,
            completed_24h,
            avg_response_secs: avg(&resp),
            median_response_secs: median(&mut resp),
            oldest_pending_secs: oldest_pending.map(|t| (now - t).num_seconds().max(0)),
            avg_wait_secs: avg(&wait),
            median_wait_secs: median(&mut wait),
            avg_analysis_secs: avg(&analysis),
            median_analysis_secs: median(&mut analysis),
            total_analysis_secs: analysis.iter().sum(),
            analysts,
            daily: days
                .into_iter()
                .map(|(d, n, r, a)| DailyStats {
                    date: d.to_string(),
                    completed: n,
                    avg_response_secs: avg(&r),
                    avg_analysis_secs: avg(&a),
                })
                .collect(),
        };
        *self.stats_cache.lock().unwrap() = Some((ver, out.clone()));
        out
    }
}

#[cfg(test)]
mod timing_tests {
    use super::*;

    #[test]
    fn analyst_keys_parsed_and_matched() {
        let keys = parse_analyst_keys(
            "# analysts\nk3y-0123456789abcdef  Emirhan Uçan\nshort bob\n\nanother-key-0123456789 alice\nnoname-0123456789abcdef\nai-key-0123456789abcdef Claude [ai]\n",
        );
        assert_eq!(
            keys.len(),
            3,
            "short keys and keys without a name are ignored"
        );
        assert_eq!(
            keys[2],
            (
                "ai-key-0123456789abcdef".to_string(),
                "Claude".to_string(),
                true
            )
        );
        assert!(!keys[0].2);
        assert_eq!(
            analyst_for_key(&keys, "ai-key-0123456789abcdef").as_deref(),
            Some("Claude"),
            "the tag is not part of the name"
        );
        assert_eq!(
            analyst_for_key(&keys, "k3y-0123456789abcdef").as_deref(),
            Some("Emirhan Uçan")
        );
        assert_eq!(
            analyst_for_key(&keys, "another-key-0123456789").as_deref(),
            Some("alice")
        );
        assert_eq!(analyst_for_key(&keys, "k3y-0123456789abcdeX"), None);
        assert_eq!(analyst_for_key(&keys, ""), None);
    }

    #[test]
    fn start_wait_analysis() {
        let path = std::env::temp_dir().join(format!("hr_test_{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let st = HumanReviewStore::new(&path);
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        st.enqueue(&a, "auto", Some("unknown"), Some("x.exe"))
            .unwrap();
        st.enqueue(&b, "auto", Some("unknown"), Some("y.exe"))
            .unwrap();
        let r = st.start(&a, "emir", false).unwrap();
        assert_eq!(r.stage(), "in_progress");
        assert!(st.start(&a, "other", false).is_err());
        assert_eq!(st.stats().in_progress, 1);
        let done = st.complete(&a, "clean", None, "", "", "emir").unwrap();
        assert!(done.timed && done.analysis_secs.is_some() && done.wait_secs.is_some());
        // Quick verdict without start: start = end, not timed.
        let q = st.complete(&b, "clean", None, "", "", "emir").unwrap();
        assert!(!q.timed && q.analysis_secs == Some(0) && q.started_at == q.reviewed_at);
        let s = st.stats();
        assert_eq!(s.completed, 2);
        assert_eq!(s.analysts.len(), 1);
        assert_eq!(s.analysts[0].completed, 2);
        assert_eq!(s.daily.len(), 14);
        assert_eq!(s.daily[13].completed, 2);
        // A removed hash is remembered (the queue sync does not bring it back).
        assert!(st.remove(&b) && st.was_removed(&b));
        // Reload keeps the fields.
        drop(st);
        let st2 = HumanReviewStore::new(&path);
        assert!(st2.get(&a).unwrap().timed);
        assert!(st2.was_removed(&b) && !st2.was_removed(&a));
        let _ = std::fs::remove_file(&path);
    }
}

#[cfg(test)]
mod public_probe {
    use super::*;
    #[test]
    fn bulk_is_separate() {
        let path = std::env::temp_dir().join(format!("hr_pub_{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let st = HumanReviewStore::new(&path);
        let h = |i: u32| format!("{:064x}", i);
        st.enqueue(&h(1), "auto", Some("malicious"), Some("a.exe"))
            .unwrap();
        st.complete(&h(1), "clean", None, "", "", "x").unwrap();
        st.complete(&h(2), "malicious", Some("Trojan.Win32.Agent"), "", "", "x")
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        for i in 100..140 {
            st.complete(&h(i), "clean", None, "", "", "x").unwrap();
        }
        st.enqueue(&h(999), "auto", Some("unknown"), None).unwrap();
        let v = st.public_stats();
        eprintln!("{}", serde_json::to_string(&v).unwrap());
        assert_eq!(v["reviewed"], 2);
        assert_eq!(v["bulk_verdicts"], 40);
        assert_eq!(v["false_positives_corrected"], 1);
        assert_eq!(v["queue"]["pending"], 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn ai_verdicts_counted_apart() {
        let path = std::env::temp_dir().join(format!("hr_ai_{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let st = HumanReviewStore::new(&path);
        let h = |i: u32| format!("{:064x}", i);
        st.enqueue(&h(1), "auto", Some("malicious"), Some("a.exe"))
            .unwrap();
        st.complete(&h(1), "clean", None, "", "", "Claude").unwrap();
        st.complete(
            &h(2),
            "malicious",
            Some("Trojan.Win32.Agent"),
            "",
            "",
            "Emirhan",
        )
        .unwrap();
        st.complete(&h(3), "clean", None, "", "", "claude").unwrap();
        let ai: HashSet<String> = ["claude".to_string()].into();
        let v = st.public_stats_with(&ai);
        assert_eq!(v["reviewed"], 1, "only the human verdict");
        assert_eq!(v["verdicts"]["clean"], 0);
        assert_eq!(v["false_positives_corrected"], 0);
        assert_eq!(v["ai_assisted"]["reviewed"], 2);
        assert_eq!(v["ai_assisted"]["verdicts"]["clean"], 2);
        assert_eq!(v["ai_assisted"]["false_positives_corrected"], 1);
        // no AI keys: everything is human, as before
        assert_eq!(st.public_stats_with(&HashSet::new())["reviewed"], 3);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn no_deadlock_complete_vs_completed_readers() {
        let path = std::env::temp_dir().join(format!("hr_dl_{}.jsonl", std::process::id()));
        let db_path = path.with_extension("db");
        for p in [
            path.clone(),
            db_path.clone(),
            db_path.with_extension("db-wal"),
            db_path.with_extension("db-shm"),
        ] {
            let _ = std::fs::remove_file(&p);
        }
        let st = std::sync::Arc::new(HumanReviewStore::new(&path));
        std::thread::scope(|s| {
            let sw = std::sync::Arc::clone(&st);
            s.spawn(move || {
                for i in 0u32..500 {
                    let h = format!("{:064x}", i);
                    let _ = sw.complete(&h, "clean", None, "", "", "tester");
                }
            });
            let sw2 = std::sync::Arc::clone(&st);
            s.spawn(move || {
                for i in 250u32..750 {
                    let h = format!("{:064x}", i);
                    let _ = sw2.complete(&h, "suspicious", None, "", "", "tester");
                }
            });
            for _ in 0..2 {
                let sr = std::sync::Arc::clone(&st);
                s.spawn(move || {
                    for _ in 0..500 {
                        let _ = sr.completed_overrides();
                        let _ = sr.completed_verdicts();
                        let _ = sr.recent_completed(50);
                        let _ = sr.public_stats();
                    }
                });
            }
        });
        for p in [
            path,
            db_path.clone(),
            db_path.with_extension("db-wal"),
            db_path.with_extension("db-shm"),
        ] {
            let _ = std::fs::remove_file(&p);
        }
    }
}
