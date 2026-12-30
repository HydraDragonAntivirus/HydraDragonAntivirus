//! Verdict history: every change of a file's engine verdict or human verdict.
//!
//! Stored in SQLite, one row per change (`verdict_history.db`; `verdict_history_archive.db`
//! on the archive server): `record` writes a new engine verdict from a scan or a rescan,
//! an analyst verdict and a removed analyst verdict as it happens. A change stays in
//! memory until a background thread commits it (every couple of seconds), so a scan
//! never waits for SQLite.
//!
//! The history the older append-only logs already hold (`threat_insights.jsonl` and
//! `human_verdicts.jsonl` still have every past verdict) is added straight into the same
//! table, once, in the background. The `verdict_changes.jsonl` and
//! `verdict_changes_backfill.jsonl` files of older versions are imported once and are no
//! longer written.
//!
//! The archive mirror exports the rows past the position it keeps for each target into
//! the archive's `verdict_changes.jsonl` (`export_to`), and the archive server indexes
//! that file into its own database.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

/// Files of older versions (imported once into the database) and the archive's copy of
/// the changes the mirror exports.
const LIVE: &str = "verdict_changes.jsonl";
const BACKFILL: &str = "verdict_changes_backfill.jsonl";
/// `meta` key set once the past history has been added to the database.
const BACKFILL_DONE: &str = "history_backfill_done";
/// Changes returned per file (the newest ones).
const MAX_PER_FILE: usize = 64;
/// How often the changes kept in memory are committed.
const IMPORT_EVERY: Duration = Duration::from_secs(2);
/// Lines per transaction while adding.
const IMPORT_BATCH: usize = 20_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Change {
    pub sha256: String,
    /// RFC 3339 time of the change.
    pub at: String,
    /// "engine" or "human".
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// The new verdict; "removed" when an analyst verdict was deleted.
    pub to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threat: Option<String>,
    /// scan, rescan, analyst, backfill
    pub source: String,
    /// Analyst name for human changes (never in the public API), empty otherwise.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub by: String,
}

impl Change {
    /// Same change (the index key).
    fn same(&self, o: &Change) -> bool {
        (&self.sha256, &self.at, &self.kind, &self.to, &self.source)
            == (&o.sha256, &o.at, &o.kind, &o.to, &o.source)
    }
}

fn path(name: &str) -> PathBuf {
    crate::config::app_dir().join(name)
}

fn db_path() -> PathBuf {
    path(if crate::config::is_archive() {
        "verdict_history_archive.db"
    } else {
        "verdict_history.db"
    })
}

struct Store {
    /// Reads of one file's history; None when the index could not be opened.
    read: Mutex<Option<Connection>>,
    /// Recorded here but maybe not in the index yet.
    pending: Mutex<Vec<Change>>,
}

fn store() -> &'static Store {
    static STORE: OnceLock<Store> = OnceLock::new();
    STORE.get_or_init(|| Store {
        read: Mutex::new(None),
        pending: Mutex::new(Vec::new()),
    })
}

/// The table layout: `id` orders the rows for the archive export, the unique key
/// ignores a change that is already there.
const CHANGES_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS changes (
         id     INTEGER PRIMARY KEY AUTOINCREMENT,
         sha    TEXT NOT NULL,
         at     TEXT NOT NULL,
         kind   TEXT NOT NULL,
         to_v   TEXT NOT NULL,
         source TEXT NOT NULL,
         line   TEXT NOT NULL,
         UNIQUE (sha, at, kind, to_v, source)
     );
     CREATE TABLE IF NOT EXISTS positions (file TEXT PRIMARY KEY, offset INTEGER NOT NULL);
     CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);";

fn open(p: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(p)?;
    conn.busy_timeout(Duration::from_secs(30))?;
    conn.pragma_update(None, "cache_size", -16384)?;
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
    conn.execute_batch(CHANGES_SCHEMA)?;
    if !has_column(&conn, "changes", "id")? {
        // Older layout: the table was only an index of the jsonl lines and had no order.
        // The database is the store now, so the rows get an `id` to export them by.
        conn.execute_batch(&format!(
            "BEGIN IMMEDIATE;
             ALTER TABLE changes RENAME TO changes_old;
             {CHANGES_SCHEMA}
             INSERT OR IGNORE INTO changes (sha, at, kind, to_v, source, line)
                 SELECT sha, at, kind, to_v, source, line FROM changes_old ORDER BY at;
             DROP TABLE changes_old;
             COMMIT;"
        ))?;
    }
    Ok(conn)
}

fn has_column(conn: &Connection, table: &str, column: &str) -> rusqlite::Result<bool> {
    let mut st = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let names = st.query_map([], |r| r.get::<_, String>(1))?;
    for n in names {
        if n? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

fn meta(conn: &Connection, key: &str) -> Option<String> {
    conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
        .optional()
        .ok()
        .flatten()
}

fn set_meta(conn: &Connection, key: &str, value: &str) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
        params![key, value],
    )?;
    Ok(())
}

/// Opens the database, adds the past history the older logs hold, then commits the
/// changes recorded from then on. Called once at start (the archive server too: the
/// mirror exports into its `verdict_changes.jsonl`).
pub fn start() {
    // Open both SQLite connections inside the background thread: opening them on
    // the main thread delayed server startup (pragmas + schema checks + WAL).
    let _ = std::thread::Builder::new()
        .name("verdict_history".into())
        .spawn(move || {
            let p = db_path();
            let conn = match open(&p) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!(
                        "[history] opening SQLite {} failed: {e}; verdict history shows only this run's changes",
                        p.display()
                    );
                    return;
                }
            };
            match open(&p) {
                Ok(r) => *store().read.lock().unwrap() = Some(r),
                Err(e) => eprintln!(
                    "[history] opening SQLite {} for reading failed: {e}",
                    p.display()
                ),
            }
            let t = std::time::Instant::now();
            let n = import_legacy(&conn);
            if n > 0 {
                eprintln!(
                    "[history] {n} verdict changes moved from the old jsonl files into {} in {} s",
                    p.display(),
                    t.elapsed().as_secs()
                );
            }
            if !crate::config::is_archive() {
                let t = std::time::Instant::now();
                let n = backfill_once(&conn);
                if n > 0 {
                    eprintln!(
                        "[history] {n} verdict changes backfilled from the older logs in {} s",
                        t.elapsed().as_secs()
                    );
                }
            }
            let _ = crate::insight_db::truncate_wal(&conn, Duration::from_secs(5));
            let mut last_truncate = std::time::Instant::now();
            loop {
                std::thread::sleep(IMPORT_EVERY);
                drain_pending(&conn);
                // The reader would otherwise keep the WAL from ever being rewound.
                if last_truncate.elapsed() >= Duration::from_secs(60)
                    && crate::insight_db::truncate_wal(&conn, Duration::from_millis(500))
                        .unwrap_or(false)
                {
                    last_truncate = std::time::Instant::now();
                }
            }
        });
}

/// Writes the changes of the old jsonl files into the database, once: they are read to
/// their end and the position kept for each file stops them from being read again.
fn import_legacy(conn: &Connection) -> usize {
    let mut n = 0;
    for name in [BACKFILL, LIVE] {
        match import_file(conn, &path(name), name) {
            Ok(k) => n += k,
            Err(e) => eprintln!("[history] reading {name} failed: {e}"),
        }
    }
    n
}

/// Adds the full lines of `file` past the position kept under `key`. A file shorter
/// than that position was replaced and is read again from the start.
fn import_file(conn: &Connection, file: &Path, key: &str) -> rusqlite::Result<usize> {
    let Ok(f) = std::fs::File::open(file) else {
        return Ok(0);
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let mut pos: u64 = conn
        .query_row("SELECT offset FROM positions WHERE file = ?1", [key], |r| {
            r.get::<_, i64>(0)
        })
        .optional()?
        .map_or(0, |v| v as u64);
    if pos > len {
        pos = 0;
    }
    if pos == len {
        return Ok(0);
    }
    let mut r = BufReader::with_capacity(1 << 20, f);
    if r.seek(SeekFrom::Start(pos)).is_err() {
        return Ok(0);
    }
    let mut total = 0;
    let mut line = Vec::new();
    let mut changes = Vec::new();
    loop {
        let mut lines = 0;
        while lines < IMPORT_BATCH {
            line.clear();
            match r.read_until(b'\n', &mut line) {
                Ok(k) if k > 0 && line.ends_with(b"\n") => {}
                _ => break, // the end, or a line still being written
            }
            pos += line.len() as u64;
            lines += 1;
            let Ok(mut c) = serde_json::from_slice::<Change>(&line) else {
                continue;
            };
            c.sha256.make_ascii_lowercase();
            changes.push(c);
        }
        let mut k = 0;
        let r = insert_changes(conn, &changes, &mut k);
        changes.clear();
        r?;
        total += k;
        conn.execute(
            "INSERT OR REPLACE INTO positions (file, offset) VALUES (?1, ?2)",
            params![key, pos as i64],
        )?;
        if lines < IMPORT_BATCH {
            return Ok(total);
        }
    }
}

/// Commits the changes kept in memory. They stay there when the write fails, so nothing
/// is lost and the next pass tries again.
fn drain_pending(conn: &Connection) -> usize {
    let batch: Vec<Change> = {
        let mut p = store().pending.lock().unwrap();
        std::mem::take(&mut *p)
    };
    if batch.is_empty() {
        return 0;
    }
    let mut inserted = 0;
    match insert_changes(conn, &batch, &mut inserted) {
        Ok(()) => inserted,
        Err(e) => {
            // Oldest first: what failed goes in front of what arrived since.
            let mut p = store().pending.lock().unwrap();
            let mut back = batch;
            back.append(&mut p);
            *p = back;
            eprintln!("[history] saving {} verdict changes failed: {e}", p.len());
            0
        }
    }
}

/// Inserts the changes in one transaction; a change already there is ignored.
fn insert_changes(
    conn: &Connection,
    changes: &[Change],
    inserted: &mut usize,
) -> rusqlite::Result<()> {
    if changes.is_empty() {
        return Ok(());
    }
    let tx = conn.unchecked_transaction()?;
    {
        let mut ins = tx.prepare_cached(
            "INSERT OR IGNORE INTO changes (sha, at, kind, to_v, source, line) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        for c in changes {
            if let Ok(json) = serde_json::to_string(c) {
                *inserted +=
                    ins.execute(params![&c.sha256, &c.at, &c.kind, &c.to, &c.source, &json])?;
            }
        }
    }
    tx.commit()
}

/// Mirror: appends the changes not yet written to `target/verdict_changes.jsonl`, one
/// JSON line each (the archive server indexes that file into its own database). How far
/// it got is kept per target in the `meta` table. Returns the bytes written.
pub fn export_to(target: &Path) -> std::io::Result<u64> {
    if crate::config::is_archive() {
        return Ok(0);
    }
    let p = db_path();
    if !p.exists() {
        return Ok(0);
    }
    let conn = Connection::open(&p).map_err(std::io::Error::other)?;
    let _ = conn.busy_timeout(Duration::from_secs(30));
    export(&conn, target)
}

/// See `export_to`.
fn export(conn: &Connection, target: &Path) -> std::io::Result<u64> {
    let key = format!("mirror_seq:{}", target.display());
    let mut seq: i64 = meta(conn, &key).and_then(|v| v.parse().ok()).unwrap_or(0);
    let dst = target.join(LIVE);
    let mut bytes = 0u64;
    loop {
        let rows = rows_since(conn, seq, 10_000).map_err(std::io::Error::other)?;
        let Some(&(last, _)) = rows.last() else { break };
        // A file cut short by a crash may not end with a line break.
        let len = std::fs::metadata(&dst).map(|m| m.len()).unwrap_or(0);
        let mut out = Vec::new();
        if len > 0 && !ends_with_newline(&dst, len)? {
            out.push(b'\n');
        }
        for (_, line) in &rows {
            out.extend_from_slice(line.as_bytes());
            out.push(b'\n');
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&dst)?;
        f.write_all(&out)?;
        f.sync_data()?;
        bytes += out.len() as u64;
        seq = last;
        set_meta(conn, &key, &seq.to_string()).map_err(std::io::Error::other)?;
    }
    Ok(bytes)
}

/// Rows after `seq` in write order: `(id, json)`.
fn rows_since(conn: &Connection, seq: i64, limit: usize) -> rusqlite::Result<Vec<(i64, String)>> {
    let mut st =
        conn.prepare_cached("SELECT id, line FROM changes WHERE id > ?1 ORDER BY id LIMIT ?2")?;
    let rows = st.query_map(params![seq, limit as i64], |r| Ok((r.get(0)?, r.get(1)?)))?;
    rows.collect()
}

fn ends_with_newline(p: &Path, len: u64) -> std::io::Result<bool> {
    let mut f = std::fs::File::open(p)?;
    f.seek(SeekFrom::Start(len - 1))?;
    let mut b = [0u8; 1];
    std::io::Read::read_exact(&mut f, &mut b)?;
    Ok(b[0] == b'\n')
}

/// The newest `MAX_PER_FILE` changes of one file in the index, oldest first.
fn query(conn: &Connection, sha: &str) -> rusqlite::Result<Vec<Change>> {
    let mut st =
        conn.prepare_cached("SELECT line FROM changes WHERE sha = ?1 ORDER BY at DESC LIMIT ?2")?;
    let rows = st.query_map(params![sha, MAX_PER_FILE as i64], |r| r.get::<_, String>(0))?;
    let mut v: Vec<Change> = rows
        .filter_map(|l| l.ok().and_then(|l| serde_json::from_str(&l).ok()))
        .collect();
    v.reverse();
    Ok(v)
}

/// Records one change. Not on the archive server (it only mirrors) and not in tests.
pub fn record(
    sha: &str,
    kind: &str,
    from: Option<&str>,
    to: &str,
    threat: Option<&str>,
    source: &str,
    by: &str,
) {
    if from == Some(to) || cfg!(test) || crate::config::is_archive() {
        return;
    }
    let c = Change {
        sha256: sha.to_ascii_lowercase(),
        at: chrono::Utc::now().to_rfc3339(),
        kind: kind.into(),
        from: from.map(str::to_string),
        to: to.into(),
        threat: threat.map(str::to_string),
        source: source.into(),
        by: by.into(),
    };
    // Kept in memory; the background thread commits it to SQLite a moment later.
    store().pending.lock().unwrap().push(c);
}

/// History of one file, oldest first.
pub fn get(sha: &str) -> Vec<Change> {
    let sha = sha.to_ascii_lowercase();
    let mut v = match store().read.lock().unwrap().as_ref() {
        Some(conn) => query(conn, &sha).unwrap_or_else(|e| {
            eprintln!("[history] reading {sha} failed: {e}");
            Vec::new()
        }),
        None => Vec::new(),
    };
    for c in store()
        .pending
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.sha256 == sha)
    {
        if !v.iter().any(|o| o.same(c)) {
            v.push(c.clone());
        }
    }
    v.sort_by(|a, b| a.at.cmp(&b.at));
    let extra = v.len().saturating_sub(MAX_PER_FILE);
    v.drain(..extra);
    v
}

/// Public form: analyst names become "human" / "ai".
pub fn public_json(changes: &[Change]) -> Vec<serde_json::Value> {
    let ai = crate::human_review::ai_analyst_names();
    changes
        .iter()
        .map(|c| {
            let by = match c.kind.as_str() {
                "human" if ai.contains(&c.by.to_lowercase()) => "ai",
                "human" => "human",
                _ => "engine",
            };
            serde_json::json!({ "at": c.at, "kind": c.kind, "from": c.from, "to": c.to, "threat": c.threat, "source": c.source, "by": by })
        })
        .collect()
}

#[derive(Deserialize)]
struct InsightLine {
    sha256: String,
    #[serde(default)]
    verdict: String,
    #[serde(default)]
    threat_name: Option<String>,
    #[serde(default)]
    last_seen: String,
}

#[derive(Deserialize)]
struct ReviewLine {
    sha256: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    verdict: Option<String>,
    #[serde(default)]
    threat_name: Option<String>,
    #[serde(default)]
    analyst: String,
    #[serde(default)]
    reviewed_at: Option<String>,
    #[serde(default)]
    requested_at: String,
    #[serde(default)]
    deleted: bool,
}

/// Adds the past history the append-only insight and review logs still hold to the
/// database, once (a marker in `meta` remembers it). An older version wrote the same
/// history to `verdict_changes_backfill.jsonl`, which `import_legacy` moves in instead.
fn backfill_once(conn: &Connection) -> usize {
    if meta(conn, BACKFILL_DONE).is_some() {
        return 0;
    }
    let mut n = 0;
    if path(BACKFILL).exists() {
        // Nothing to rebuild: that file was imported with the other legacy file.
    } else {
        let t = std::time::Instant::now();
        n = backfill(conn);
        if n > 0 {
            eprintln!(
                "[history] backfill read the older logs in {} s",
                t.elapsed().as_secs()
            );
        }
    }
    let _ = set_meta(conn, BACKFILL_DONE, "1");
    n
}

/// Adds the changes of `threat_insights.jsonl` (engine verdicts) and of the analyst
/// `human_verdicts.jsonl` straight into the database.
fn backfill(conn: &Connection) -> usize {
    let mut n = 0usize;
    let mut batch: Vec<Change> = Vec::new();
    let mut flush = |batch: &mut Vec<Change>, n: &mut usize| {
        if batch.is_empty() {
            return;
        }
        let mut k = 0;
        match insert_changes(conn, batch, &mut k) {
            Ok(()) => *n += k,
            Err(e) => eprintln!("[history] backfill insert failed: {e}"),
        }
        batch.clear();
    };
    // Engine: every change of the verdict between consecutive insight lines.
    let mut last: HashMap<String, String> = HashMap::new();
    if let Ok(f) = std::fs::File::open(path("threat_insights.jsonl")) {
        for line in BufReader::new(f).lines().map_while(Result::ok) {
            let Ok(i) = serde_json::from_str::<InsightLine>(&line) else {
                continue;
            };
            let sha = i.sha256.to_ascii_lowercase();
            let prev = last.get(&sha).cloned();
            if prev.as_deref() != Some(i.verdict.as_str())
                && !(prev.is_none() && i.verdict == "unknown")
            {
                batch.push(Change {
                    sha256: sha.clone(),
                    at: i.last_seen,
                    kind: "engine".into(),
                    from: prev,
                    to: i.verdict.clone(),
                    threat: i.threat_name,
                    source: "backfill".into(),
                    by: String::new(),
                });
                if batch.len() >= IMPORT_BATCH {
                    flush(&mut batch, &mut n);
                }
            }
            last.insert(sha, i.verdict);
        }
    }
    drop(last);
    // Human: completed verdicts that differ from the previous one, and deletions.
    let mut last: HashMap<String, String> = HashMap::new();
    if let Ok(f) =
        std::fs::File::open(crate::human_review::analyst_dir().join("human_verdicts.jsonl"))
    {
        for line in BufReader::new(f).lines().map_while(Result::ok) {
            let Ok(r) = serde_json::from_str::<ReviewLine>(&line) else {
                continue;
            };
            let sha = r.sha256.to_ascii_lowercase();
            let prev = last.get(&sha).cloned();
            if r.deleted {
                if let Some(p) = prev {
                    batch.push(Change {
                        sha256: sha.clone(),
                        at: r.reviewed_at.unwrap_or(r.requested_at),
                        kind: "human".into(),
                        from: Some(p),
                        to: "removed".into(),
                        threat: None,
                        source: "backfill".into(),
                        by: r.analyst,
                    });
                    if batch.len() >= IMPORT_BATCH {
                        flush(&mut batch, &mut n);
                    }
                    last.remove(&sha);
                }
                continue;
            }
            let (true, Some(v)) = (r.status == "completed", r.verdict) else {
                continue;
            };
            if prev.as_deref() != Some(v.as_str()) {
                batch.push(Change {
                    sha256: sha.clone(),
                    at: r.reviewed_at.unwrap_or(r.requested_at),
                    kind: "human".into(),
                    from: prev,
                    to: v.clone(),
                    threat: r.threat_name,
                    source: "backfill".into(),
                    by: r.analyst,
                });
                if batch.len() >= IMPORT_BATCH {
                    flush(&mut batch, &mut n);
                }
            }
            last.insert(sha, v);
        }
    }
    flush(&mut batch, &mut n);
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(sha: &str, i: usize) -> String {
        let c = Change {
            sha256: sha.into(),
            at: format!("2026-01-01T00:00:{:02}.{:06}Z", i / 1000 % 60, i),
            kind: "engine".into(),
            from: None,
            to: format!("v{i}"),
            threat: None,
            source: "scan".into(),
            by: String::new(),
        };
        serde_json::to_string(&c).unwrap() + "\n"
    }

    #[test]
    fn index_follows_the_file() {
        let dir = std::env::temp_dir().join(format!("vh_index_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(LIVE);
        let conn = open(&dir.join("verdict_history.db")).unwrap();
        let append = |s: &str| {
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&file)
                .unwrap();
            f.write_all(s.as_bytes()).unwrap();
        };

        // Upper-case hashes are stored lower-case; a half-written line waits.
        append(&(line("AA", 1) + &line("bb", 2)));
        let half = line("aa", 3);
        append(&half[..10]);
        assert_eq!(import_file(&conn, &file, LIVE).unwrap(), 2);
        assert_eq!(query(&conn, "aa").unwrap().len(), 1);
        append(&half[10..]);
        assert_eq!(import_file(&conn, &file, LIVE).unwrap(), 1);
        assert_eq!(
            query(&conn, "aa")
                .unwrap()
                .iter()
                .map(|c| c.to.as_str())
                .collect::<Vec<_>>(),
            ["v1", "v3"]
        );
        assert_eq!(import_file(&conn, &file, LIVE).unwrap(), 0);

        // A replaced (shorter) file is read again; what is indexed already is ignored.
        std::fs::write(&file, line("aa", 1)).unwrap();
        assert_eq!(import_file(&conn, &file, LIVE).unwrap(), 0);

        // Only the newest changes of a file, oldest first.
        let many: String = (10..10 + MAX_PER_FILE + 20)
            .map(|i| line("cc", i))
            .collect();
        append(&many);
        assert_eq!(import_file(&conn, &file, LIVE).unwrap(), MAX_PER_FILE + 20);
        let h = query(&conn, "cc").unwrap();
        assert_eq!(h.len(), MAX_PER_FILE);
        assert_eq!(h[0].to, "v30");
        assert_eq!(h.last().unwrap().to, format!("v{}", 10 + MAX_PER_FILE + 19));

        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn change(sha: &str, to: &str) -> Change {
        Change {
            sha256: sha.into(),
            at: "2026-01-01T00:00:00.000000Z".into(),
            kind: "engine".into(),
            from: None,
            to: to.into(),
            threat: None,
            source: "scan".into(),
            by: String::new(),
        }
    }

    #[test]
    fn recorded_changes_are_committed_and_exported() {
        let dir = std::env::temp_dir().join(format!("vh_store_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let conn = open(&dir.join("verdict_history.db")).unwrap();

        // What record() keeps in memory goes into the table.
        *store().pending.lock().unwrap() = vec![change("aa", "v1"), change("aa", "v2")];
        assert_eq!(drain_pending(&conn), 2);
        assert!(store().pending.lock().unwrap().is_empty());
        assert_eq!(drain_pending(&conn), 0);
        assert_eq!(
            query(&conn, "aa")
                .unwrap()
                .iter()
                .map(|c| c.to.as_str())
                .collect::<Vec<_>>(),
            ["v1", "v2"]
        );
        // The same change again (e.g. read from an old file) is ignored.
        let mut n = 0;
        insert_changes(&conn, &[change("aa", "v2")], &mut n).unwrap();
        assert_eq!(n, 0);

        // The mirror export writes each change once, and continues where it was.
        let arch = dir.join("archive");
        std::fs::create_dir_all(&arch).unwrap();
        assert!(export(&conn, &arch).unwrap() > 0);
        assert_eq!(export(&conn, &arch).unwrap(), 0, "nothing new");
        *store().pending.lock().unwrap() = vec![change("bb", "v3")];
        drain_pending(&conn);
        assert!(export(&conn, &arch).unwrap() > 0);
        let out = std::fs::read_to_string(arch.join(LIVE)).unwrap();
        let lines: Vec<Change> = out
            .lines()
            .map(|l| serde_json::from_str::<Change>(l).unwrap())
            .collect();
        assert_eq!(
            lines
                .iter()
                .map(|c| (c.sha256.as_str(), c.to.as_str()))
                .collect::<Vec<_>>(),
            [("aa", "v1"), ("aa", "v2"), ("bb", "v3")]
        );

        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn old_layout_is_moved_with_its_rows() {
        let dir = std::env::temp_dir().join(format!("vh_old_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("verdict_history.db");
        {
            let c = Connection::open(&p).unwrap();
            c.execute_batch(
                "CREATE TABLE changes (
                     sha TEXT NOT NULL, at TEXT NOT NULL, kind TEXT NOT NULL,
                     to_v TEXT NOT NULL, source TEXT NOT NULL, line TEXT NOT NULL,
                     PRIMARY KEY (sha, at, kind, to_v, source)) WITHOUT ROWID;",
            )
            .unwrap();
            for (i, to) in [(1, "v1"), (2, "v2")] {
                let c1 = change("aa", to);
                c.execute(
                    "INSERT INTO changes VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        &c1.sha256,
                        format!("2026-01-01T00:00:0{i}.000000Z"),
                        &c1.kind,
                        &c1.to,
                        &c1.source,
                        serde_json::to_string(&c1).unwrap()
                    ],
                )
                .unwrap();
            }
        }
        let conn = open(&p).unwrap();
        assert_eq!(query(&conn, "aa").unwrap().len(), 2, "rows kept");
        let ids: i64 = conn
            .query_row("SELECT COUNT(*) FROM changes WHERE id > 0", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(ids, 2);
        // Writing again after the move works (the table has its own order now).
        let mut n = 0;
        insert_changes(&conn, &[change("bb", "v3")], &mut n).unwrap();
        assert_eq!(n, 1);

        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
