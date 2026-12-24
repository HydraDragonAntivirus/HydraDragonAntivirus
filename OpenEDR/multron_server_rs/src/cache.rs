use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

pub type Sha = [u8; 32];

pub fn parse_sha(hex_str: &str) -> Option<Sha> {
    let s = hex_str.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedVerdict {
    #[serde(rename = "v")]
    pub verdict: String,
    #[serde(rename = "t", default, skip_serializing_if = "Option::is_none")]
    pub threat: Option<String>,
    #[serde(rename = "d", default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(rename = "sc", default)]
    pub score: f64,
    /// Unix seconds when the engine produced this verdict.
    #[serde(rename = "ts")]
    pub at: i64,
}

#[derive(Serialize, Deserialize)]
struct Line {
    s: String,
    #[serde(flatten)]
    v: CachedVerdict,
}

/// SHA-256 -> verdict of every file the engine has scanned. Shared by all clients, so a
/// file one client uploaded is answered for everybody else from its hash alone.
/// Bounded (oldest dropped first) and appended to a JSON-lines file so it survives restarts.
pub struct VerdictCache {
    inner: Mutex<Inner>,
    max: usize,
    ttl_secs: i64,
    unknown_ttl_secs: i64,
    writer: Option<mpsc::Sender<CacheMsg>>,
    db_path: Option<PathBuf>,
    legacy_path: Option<PathBuf>,
    /// Verdicts produced before this Unix second are ignored (set after a rule reload).
    invalidated_before: AtomicI64,
}

struct Inner {
    map: HashMap<Sha, CachedVerdict>,
    order: VecDeque<Sha>,
}

impl VerdictCache {
    /// Non-blocking startup constructor: initializes writer handle immediately and lets
    /// [`load_from_disk_now`] stream the existing cache on the background I/O thread.
    pub fn new_deferred(
        max: usize,
        ttl_days: i64,
        unknown_ttl_hours: i64,
        file: Option<PathBuf>,
    ) -> Self {
        let (db_path, legacy_path, writer) = match file {
            Some(path) => {
                let db_path = path.with_extension("db");
                let writer = if crate::config::is_archive() {
                    None
                } else {
                    start_writer(db_path.clone())
                };
                (Some(db_path), Some(path), writer)
            }
            None => (None, None, None),
        };
        Self {
            inner: Mutex::new(Inner {
                map: HashMap::new(),
                order: VecDeque::new(),
            }),
            max: max.max(1000),
            ttl_secs: ttl_days.max(0) * 86400,
            unknown_ttl_secs: unknown_ttl_hours.max(0) * 3600,
            writer,
            db_path,
            legacy_path,
            invalidated_before: AtomicI64::new(0),
        }
    }

    pub fn new(max: usize, ttl_days: i64, unknown_ttl_hours: i64, file: Option<PathBuf>) -> Self {
        let c = Self::new_deferred(max, ttl_days, unknown_ttl_hours, file);
        c.load_from_disk_now();
        c
    }

    /// Streams cached verdicts from binary snapshot `multron_cache.snap` when up to date,
    /// otherwise from SQLite (without slow unindexed SQL `ORDER BY at`) and writes the snapshot.
    pub fn load_from_disk_now(&self) {
        let (Some(db_path), Some(path)) = (self.db_path.as_ref(), self.legacy_path.as_ref()) else {
            return;
        };
        let t = std::time::Instant::now();
        let snap_path = db_path.with_extension("snap");
        let mut used_snap = false;
        let can_write_snap = !crate::config::is_archive() && !crate::config::is_standby();
        if let Ok(conn) = open_cache_db(db_path) {
            if can_write_snap {
                migrate_cache_jsonl(&conn, path);
            }
            if let Some((snap_seq, mut items)) =
                read_cache_snap(&snap_path, self.ttl_secs, self.unknown_ttl_secs)
            {
                used_snap = true;
                let (max_seq, delta_count, delta_rows) = read_cache_delta_since(&conn, snap_seq);
                if delta_count > 0 {
                    let now = now_secs();
                    let mut map: HashMap<Sha, CachedVerdict> = items.drain(..).collect();
                    for (sha, deleted, v_opt) in delta_rows {
                        if deleted {
                            map.remove(&sha);
                        } else if let Some(v) = v_opt {
                            if now - v.at <= self.ttl_for(&v.verdict) {
                                map.insert(sha, v);
                            } else {
                                map.remove(&sha);
                            }
                        }
                    }
                    items = map.into_iter().collect();
                    items.sort_unstable_by(|a, b| a.1.at.cmp(&b.1.at));
                }
                if can_write_snap && delta_count >= CACHE_DELTA_COMPACT_THRESHOLD {
                    if write_cache_snap(&snap_path, max_seq, &items).is_ok() {
                        let _ = conn.execute(
                            "DELETE FROM cache_delta WHERE seq <= ?1",
                            params![max_seq as i64],
                        );
                    }
                }
                let mut g = self.inner.lock().unwrap();
                for (sha, v) in items {
                    if !g.map.contains_key(&sha) {
                        g.map.insert(sha, v);
                        g.order.push_back(sha);
                    }
                    while g.order.len() > self.max {
                        if let Some(old) = g.order.pop_front() {
                            g.map.remove(&old);
                        }
                    }
                }
            } else {
                crate::kv_db::prewarm_sqlite_file(db_path);
                let max_seq = read_cache_delta_max_seq(&conn);
                let items = self.load_db_collect(&conn, db_path);
                if can_write_snap && !items.is_empty() {
                    if write_cache_snap(&snap_path, max_seq, &items).is_ok() && max_seq > 0 {
                        let _ = conn.execute(
                            "DELETE FROM cache_delta WHERE seq <= ?1",
                            params![max_seq as i64],
                        );
                    }
                }
                let mut g = self.inner.lock().unwrap();
                for (sha, v) in items {
                    if !g.map.contains_key(&sha) {
                        g.map.insert(sha, v);
                        g.order.push_back(sha);
                    }
                    while g.order.len() > self.max {
                        if let Some(old) = g.order.pop_front() {
                            g.map.remove(&old);
                        }
                    }
                }
            }
            drop(conn);
        } else {
            // Fallback to legacy JSONL if SQLite cannot be opened.
            self.load(path);
        }
        eprintln!(
            "[cache] {} verdicts loaded{} in {:.2}s",
            self.len(),
            if used_snap { " (snapshot)" } else { "" },
            t.elapsed().as_secs_f64()
        );
    }

    fn ttl_for(&self, verdict: &str) -> i64 {
        if verdict == "unknown" {
            self.unknown_ttl_secs
        } else {
            self.ttl_secs
        }
    }

    fn load_db_collect(&self, conn: &Connection, db_path: &Path) -> Vec<(Sha, CachedVerdict)> {
        let now = now_secs();
        let est = std::fs::metadata(db_path)
            .map(|m| (m.len() / 160) as usize)
            .unwrap_or(0)
            .min(2_000_000);
        let Ok(mut st) = conn.prepare("SELECT sha, verdict, threat, detail, score, at FROM cache")
        else {
            return Vec::new();
        };
        let Ok(mut rows) = st.query([]) else {
            return Vec::new();
        };
        let mut items: Vec<(Sha, CachedVerdict)> = Vec::with_capacity(est);
        while let Ok(Some(r)) = rows.next() {
            let Ok(sha_blob) = r.get::<_, Vec<u8>>(0) else {
                continue;
            };
            let Ok(sha) = Sha::try_from(sha_blob.as_slice()) else {
                continue;
            };
            let Ok(verdict) = r.get::<_, String>(1) else {
                continue;
            };
            let threat: Option<String> = r.get(2).ok().flatten();
            let detail: Option<String> = r.get(3).ok().flatten();
            let score: f64 = r.get(4).unwrap_or(0.0);
            let at: i64 = r.get(5).unwrap_or(0);
            if now - at > self.ttl_for(&verdict) {
                continue;
            }
            items.push((
                sha,
                CachedVerdict {
                    verdict,
                    threat,
                    detail,
                    score,
                    at,
                },
            ));
        }
        items.sort_unstable_by(|a, b| a.1.at.cmp(&b.1.at));
        items
    }

    fn load(&self, path: &Path) -> usize {
        let Ok(f) = File::open(path) else { return 0 };
        let now = now_secs();
        let mut lines = 0;
        let mut g = self.inner.lock().unwrap();
        for line in BufReader::new(f).lines().map_while(Result::ok) {
            lines += 1;
            let Ok(l) = serde_json::from_str::<Line>(&line) else {
                continue;
            };
            let Some(sha) = parse_sha(&l.s) else { continue };
            if now - l.v.at > self.ttl_for(&l.v.verdict) {
                // The last line of a hash wins: an expired one drops an older live one
                // too (a newer unknown verdict, or a `forget`), instead of reviving it.
                g.map.remove(&sha);
                continue;
            }
            if g.map.insert(sha, l.v).is_none() {
                g.order.push_back(sha);
            }
            while g.order.len() > self.max {
                if let Some(old) = g.order.pop_front() {
                    g.map.remove(&old);
                }
            }
        }
        lines
    }

    /// Archive mode: lines the main server added to `multron_cache.jsonl`;
    /// `reset` = the file was rewritten (compacted).
    pub fn archive_ingest(&self, lines: &[String], reset: bool) {
        let now = now_secs();
        let mut g = self.inner.lock().unwrap();
        if reset {
            g.map.clear();
            g.order.clear();
        }
        for line in lines {
            let Ok(l) = serde_json::from_str::<Line>(line) else {
                continue;
            };
            let Some(sha) = parse_sha(&l.s) else { continue };
            if now - l.v.at > self.ttl_for(&l.v.verdict) {
                // The last line of a hash wins: an expired one drops an older live one
                // too (a newer unknown verdict, or a `forget`), instead of reviving it.
                g.map.remove(&sha);
                continue;
            }
            if g.map.insert(sha, l.v).is_none() {
                g.order.push_back(sha);
            }
            while g.order.len() > self.max {
                if let Some(old) = g.order.pop_front() {
                    g.map.remove(&old);
                }
            }
        }
    }

    pub fn get(&self, sha: &Sha) -> Option<CachedVerdict> {
        let mut g = self.inner.lock().unwrap();
        let v = g.map.get(sha)?.clone();
        if v.at < self.invalidated_before.load(Ordering::Relaxed)
            || now_secs() - v.at > self.ttl_for(&v.verdict)
        {
            g.map.remove(sha);
            return None;
        }
        Some(v)
    }

    /// Writes the buffered lines to disk now (seamless update: before the hand-over).
    pub fn flush(&self, timeout: Duration) -> bool {
        let Some(w) = &self.writer else { return true };
        let (tx, rx) = mpsc::sync_channel(1);
        w.send(CacheMsg::Flush(tx)).is_ok() && rx.recv_timeout(timeout).is_ok()
    }

    pub fn put(&self, sha: Sha, v: CachedVerdict) {
        if let Some(w) = &self.writer {
            let _ = w.send(CacheMsg::Put(sha, v.clone()));
        }
        let mut g = self.inner.lock().unwrap();
        if g.map.insert(sha, v).is_none() {
            g.order.push_back(sha);
        }
        while g.order.len() > self.max {
            if let Some(old) = g.order.pop_front() {
                g.map.remove(&old);
            }
        }
    }

    /// Drops the verdicts of `shas`, so the next query of each scans the file again
    /// instead of answering from the cache.
    /// Returns how many were cached.
    pub fn forget(&self, shas: &std::collections::HashSet<Sha>) -> usize {
        let n = {
            let mut g = self.inner.lock().unwrap();
            let before = g.map.len();
            g.map.retain(|s, _| !shas.contains(s));
            g.order.retain(|s| !shas.contains(s));
            before - g.map.len()
        };
        if let Some(w) = &self.writer {
            for sha in shas {
                let _ = w.send(CacheMsg::Delete(*sha));
            }
        }
        n
    }

    /// Makes every verdict cached so far a miss (files get rescanned with the new rules).
    /// In memory only: entries already on disk come back after a process restart, the
    /// same as before this feature existed.
    pub fn invalidate_all(&self) {
        self.invalidated_before
            .store(now_secs() + 1, Ordering::Relaxed);
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().map.len()
    }

    /// Live cached `(SHA-256 upper-case hex, verdict)` entries with one of `verdicts`.
    pub fn verdict_hashes(&self, verdicts: &[&str]) -> Vec<(String, String)> {
        let now = now_secs();
        let inv = self.invalidated_before.load(Ordering::Relaxed);
        let g = self.inner.lock().unwrap();
        g.map
            .iter()
            .filter(|(_, v)| v.at >= inv && now - v.at <= self.ttl_for(&v.verdict))
            .filter(|(_, v)| verdicts.contains(&v.verdict.as_str()))
            .map(|(sha, v)| (hex::encode_upper(sha), v.verdict.clone()))
            .collect()
    }
}

fn read_cache_write_seq(conn: &Connection) -> u64 {
    conn.query_row("SELECT value FROM meta WHERE key = 'write_seq'", [], |r| {
        r.get::<_, String>(0)
    })
    .optional()
    .ok()
    .flatten()
    .and_then(|s| s.parse::<u64>().ok())
    .unwrap_or(0)
}

fn bump_cache_write_seq(conn: &Connection) {
    let next = read_cache_write_seq(conn).saturating_add(1);
    let _ = conn.execute(
        "INSERT INTO meta (key, value) VALUES ('write_seq', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![next.to_string()],
    );
}

fn read_cache_delta_max_seq(conn: &Connection) -> u64 {
    conn.query_row("SELECT COALESCE(MAX(seq), 0) FROM cache_delta", [], |r| {
        r.get::<_, i64>(0)
    })
    .unwrap_or(0)
    .max(0) as u64
}

type CacheDeltaRow = (Sha, bool, Option<CachedVerdict>);

fn read_cache_delta_since(conn: &Connection, snap_seq: u64) -> (u64, usize, Vec<CacheDeltaRow>) {
    let mut max_seq = snap_seq;
    let mut out = Vec::new();
    let Ok(mut st) = conn.prepare(
        "SELECT seq, sha, deleted, verdict, threat, detail, score, at
         FROM cache_delta WHERE seq > ?1 ORDER BY seq",
    ) else {
        return (max_seq, 0, out);
    };
    let Ok(mut rows) = st.query(params![snap_seq as i64]) else {
        return (max_seq, 0, out);
    };
    while let Ok(Some(r)) = rows.next() {
        let seq = r.get::<_, i64>(0).unwrap_or(0).max(0) as u64;
        if seq > max_seq {
            max_seq = seq;
        }
        let Ok(sha_blob) = r.get::<_, Vec<u8>>(1) else {
            continue;
        };
        let Ok(sha) = Sha::try_from(sha_blob.as_slice()) else {
            continue;
        };
        let deleted = r.get::<_, i64>(2).unwrap_or(0) != 0;
        if deleted {
            out.push((sha, true, None));
        } else {
            let Ok(verdict) = r.get::<_, String>(3) else {
                continue;
            };
            let threat: Option<String> = r.get(4).ok().flatten();
            let detail: Option<String> = r.get(5).ok().flatten();
            let score: f64 = r.get(6).unwrap_or(0.0);
            let at: i64 = r.get(7).unwrap_or(0);
            out.push((
                sha,
                false,
                Some(CachedVerdict {
                    verdict,
                    threat,
                    detail,
                    score,
                    at,
                }),
            ));
        }
    }
    let count = out.len();
    (max_seq, count, out)
}

const CACHE_SNAP_MAGIC: &[u8; 8] = b"VCSN\x02\0\0\0";
const CACHE_DELTA_COMPACT_THRESHOLD: usize = 25_000;

fn write_cache_snap(path: &Path, seq: u64, items: &[(Sha, CachedVerdict)]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("snap.tmp");
    let f = File::create(&tmp)?;
    let mut w = std::io::BufWriter::with_capacity(4 * 1024 * 1024, f);
    w.write_all(CACHE_SNAP_MAGIC)?;
    w.write_all(&seq.to_le_bytes())?;
    w.write_all(&(items.len() as u64).to_le_bytes())?;
    for (sha, v) in items {
        w.write_all(sha)?;
        w.write_all(&v.at.to_le_bytes())?;
        w.write_all(&v.score.to_le_bytes())?;
        let vb = v.verdict.as_bytes();
        w.write_all(&(vb.len() as u16).to_le_bytes())?;
        w.write_all(vb)?;
        match &v.threat {
            None => w.write_all(&[0u8])?,
            Some(s) => {
                let b = s.as_bytes();
                w.write_all(&[1u8])?;
                w.write_all(&(b.len() as u16).to_le_bytes())?;
                w.write_all(b)?;
            }
        }
        match &v.detail {
            None => w.write_all(&[0u8])?,
            Some(s) => {
                let b = s.as_bytes();
                w.write_all(&[1u8])?;
                w.write_all(&(b.len() as u32).to_le_bytes())?;
                w.write_all(b)?;
            }
        }
    }
    w.flush()?;
    drop(w);
    if std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(path);
        std::fs::rename(&tmp, path)?;
    }
    Ok(())
}

fn read_cache_snap(
    path: &Path,
    ttl_secs: i64,
    unknown_ttl_secs: i64,
) -> Option<(u64, Vec<(Sha, CachedVerdict)>)> {
    use std::io::Read;
    let f = File::open(path).ok()?;
    let mut r = BufReader::with_capacity(4 * 1024 * 1024, f);
    let mut magic = [0u8; 8];
    r.read_exact(&mut magic).ok()?;
    if &magic != CACHE_SNAP_MAGIC {
        return None;
    }
    let mut b8 = [0u8; 8];
    r.read_exact(&mut b8).ok()?;
    let snap_seq = u64::from_le_bytes(b8);
    r.read_exact(&mut b8).ok()?;
    let count = u64::from_le_bytes(b8) as usize;
    let now = now_secs();
    let mut items = Vec::with_capacity(count);
    let mut b2 = [0u8; 2];
    let mut b4 = [0u8; 4];
    let mut b1 = [0u8; 1];
    let mut buf = Vec::with_capacity(256);
    for _ in 0..count {
        let mut sha = [0u8; 32];
        r.read_exact(&mut sha).ok()?;
        r.read_exact(&mut b8).ok()?;
        let at = i64::from_le_bytes(b8);
        r.read_exact(&mut b8).ok()?;
        let score = f64::from_le_bytes(b8);
        r.read_exact(&mut b2).ok()?;
        let vlen = u16::from_le_bytes(b2) as usize;
        buf.resize(vlen, 0);
        r.read_exact(&mut buf).ok()?;
        let verdict = String::from_utf8(buf.clone()).ok()?;
        r.read_exact(&mut b1).ok()?;
        let threat = match b1[0] {
            0 => None,
            1 => {
                r.read_exact(&mut b2).ok()?;
                let len = u16::from_le_bytes(b2) as usize;
                buf.resize(len, 0);
                r.read_exact(&mut buf).ok()?;
                Some(String::from_utf8(buf.clone()).ok()?)
            }
            _ => return None,
        };
        r.read_exact(&mut b1).ok()?;
        let detail = match b1[0] {
            0 => None,
            1 => {
                r.read_exact(&mut b4).ok()?;
                let len = u32::from_le_bytes(b4) as usize;
                if len > 1024 * 1024 {
                    return None;
                }
                buf.resize(len, 0);
                r.read_exact(&mut buf).ok()?;
                Some(String::from_utf8(buf.clone()).ok()?)
            }
            _ => return None,
        };
        let ttl = if verdict == "unknown" {
            unknown_ttl_secs
        } else {
            ttl_secs
        };
        if now - at <= ttl {
            items.push((
                sha,
                CachedVerdict {
                    verdict,
                    threat,
                    detail,
                    score,
                    at,
                },
            ));
        }
    }
    Some((snap_seq, items))
}

fn open_cache_db(path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_secs(30))?;
    conn.pragma_update(None, "cache_size", -16384i64)?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    let _ = conn.pragma_update(None, "mmap_size", 64i64 * 1024 * 1024);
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
        "CREATE TABLE IF NOT EXISTS cache (
             sha     BLOB PRIMARY KEY,
             verdict TEXT NOT NULL,
             threat  TEXT,
             detail  TEXT,
             score   REAL NOT NULL,
             at      INTEGER NOT NULL
         ) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS cache_delta (
             seq     INTEGER PRIMARY KEY AUTOINCREMENT,
             sha     BLOB NOT NULL,
             deleted INTEGER NOT NULL,
             verdict TEXT,
             threat  TEXT,
             detail  TEXT,
             score   REAL NOT NULL DEFAULT 0.0,
             at      INTEGER NOT NULL DEFAULT 0
         );
         CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
    )?;
    Ok(conn)
}

fn migrate_cache_jsonl(conn: &Connection, jsonl_path: &Path) {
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
    let reader = BufReader::with_capacity(1 << 20, f);
    let mut batch: Vec<(Sha, CachedVerdict)> = Vec::with_capacity(5000);
    let mut total = 0usize;
    let flush = |batch: &mut Vec<(Sha, CachedVerdict)>| -> rusqlite::Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let tx = conn.unchecked_transaction()?;
        {
            let mut up = tx.prepare_cached(
                "INSERT INTO cache (sha, verdict, threat, detail, score, at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(sha) DO UPDATE SET
                     verdict = excluded.verdict,
                     threat = excluded.threat,
                     detail = excluded.detail,
                     score = excluded.score,
                     at = excluded.at",
            )?;
            let mut del = tx.prepare_cached("DELETE FROM cache WHERE sha = ?1")?;
            for (sha, v) in batch.drain(..) {
                if v.at <= 0 {
                    del.execute([&sha[..]])?;
                } else {
                    up.execute(params![
                        &sha[..],
                        v.verdict,
                        v.threat,
                        v.detail,
                        v.score,
                        v.at
                    ])?;
                }
            }
        }
        tx.commit()
    };
    for line in reader.lines().map_while(Result::ok) {
        let Ok(l) = serde_json::from_str::<Line>(&line) else {
            continue;
        };
        let Some(sha) = parse_sha(&l.s) else { continue };
        batch.push((sha, l.v));
        total += 1;
        if batch.len() >= 5000 {
            let _ = flush(&mut batch);
        }
    }
    let _ = flush(&mut batch);
    let _ = conn.execute(
        "INSERT INTO meta (key, value) VALUES ('migrated_jsonl', '1')
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [],
    );
    eprintln!(
        "[cache] migrated {total} line(s) from {} into SQLite",
        jsonl_path.display()
    );
}

/// Message to the cache writer: upsert, delete, or "flush now and tell me".
enum CacheMsg {
    Put(Sha, CachedVerdict),
    Delete(Sha),
    Flush(mpsc::SyncSender<()>),
}

fn flush_cache_batch(conn: &Connection, batch: &mut Vec<CacheMsg>) {
    if batch.is_empty() {
        return;
    }
    let Ok(tx) = conn.unchecked_transaction() else {
        batch.clear();
        return;
    };
    let up = tx.prepare_cached(
        "INSERT INTO cache (sha, verdict, threat, detail, score, at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(sha) DO UPDATE SET
             verdict = excluded.verdict,
             threat = excluded.threat,
             detail = excluded.detail,
             score = excluded.score,
             at = excluded.at",
    );
    let del = tx.prepare_cached("DELETE FROM cache WHERE sha = ?1");
    let d_ins = tx.prepare_cached(
        "INSERT INTO cache_delta (sha, deleted, verdict, threat, detail, score, at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    );
    let mut mutated = false;
    if let (Ok(mut up), Ok(mut del), Ok(mut d_ins)) = (up, del, d_ins) {
        for msg in batch.drain(..) {
            match msg {
                CacheMsg::Put(sha, v) => {
                    mutated = true;
                    let _ = up.execute(params![
                        &sha[..],
                        v.verdict,
                        v.threat,
                        v.detail,
                        v.score,
                        v.at
                    ]);
                    let _ = d_ins.execute(params![
                        &sha[..],
                        0i64,
                        v.verdict,
                        v.threat,
                        v.detail,
                        v.score,
                        v.at
                    ]);
                }
                CacheMsg::Delete(sha) => {
                    mutated = true;
                    let _ = del.execute([&sha[..]]);
                    let _ = d_ins.execute(params![
                        &sha[..],
                        1i64,
                        None::<String>,
                        None::<String>,
                        None::<String>,
                        0.0f64,
                        0i64
                    ]);
                }
                CacheMsg::Flush(_) => {}
            }
        }
    } else {
        batch.clear();
    }
    if mutated {
        bump_cache_write_seq(&tx);
    }
    let _ = tx.commit();
}

fn start_writer(db_path: PathBuf) -> Option<mpsc::Sender<CacheMsg>> {
    let conn = open_cache_db(&db_path).ok()?;
    let (tx, rx) = mpsc::channel::<CacheMsg>();
    std::thread::Builder::new()
        .name("cache-writer".into())
        .spawn(move || {
            let mut batch: Vec<CacheMsg> = Vec::with_capacity(256);
            loop {
                match rx.recv_timeout(Duration::from_secs(2)) {
                    Ok(CacheMsg::Flush(done)) => {
                        flush_cache_batch(&conn, &mut batch);
                        let _ = done.send(());
                    }
                    Ok(msg) => {
                        batch.push(msg);
                        if batch.len() >= 256 {
                            flush_cache_batch(&conn, &mut batch);
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        flush_cache_batch(&conn, &mut batch);
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        flush_cache_batch(&conn, &mut batch);
                        break;
                    }
                }
            }
        })
        .ok()?;
    Some(tx)
}

pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verdict(v: &str, at: i64) -> CachedVerdict {
        CachedVerdict {
            verdict: v.into(),
            threat: None,
            detail: None,
            score: 0.0,
            at,
        }
    }

    /// A forgotten verdict stays gone after a restart, and an expired last line does not
    /// bring back an older live one.
    #[test]
    fn forget_survives_restart() {
        let path =
            std::env::temp_dir().join(format!("multron_cache_forget_{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let (a, b) = ([1u8; 32], [2u8; 32]);
        {
            let c = VerdictCache::new(1000, 30, 24, Some(path.clone()));
            c.put(a, verdict("malicious", now_secs()));
            c.put(b, verdict("malicious", now_secs()));
            assert_eq!(c.forget(&[a].into_iter().collect()), 1);
            assert!(c.get(&a).is_none());
            assert!(c.flush(Duration::from_secs(5)));
        }
        let c = VerdictCache::new(1000, 30, 24, Some(path.clone()));
        assert!(
            c.get(&a).is_none(),
            "forgotten verdict came back after a restart"
        );
        assert_eq!(c.get(&b).unwrap().verdict, "malicious");
        drop(c);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db"));
        let _ = std::fs::remove_file(format!("{}-wal", path.with_extension("db").display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.with_extension("db").display()));
    }
}
