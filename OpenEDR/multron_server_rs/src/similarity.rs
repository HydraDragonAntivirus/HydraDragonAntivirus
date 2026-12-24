//! TLSH similarity (fast-tlsh): smart whitelisting with injection guards, and
//! "similar files" for analysts and the website.
//!
//! * Every analysed file's TLSH goes into `tlsh_index.jsonl` (sha256, tlsh, size) and an
//!   in-memory list; a linear scan of a million digests takes a few milliseconds.
//! * Known-malware digests without a hash of their own go into
//!   `tlsh_signatures/tlsh_blacklist*.jsonl` (or `.txt`), one JSON object per line:
//!   `{"tlsh":"T1…","file_name":"…","virus":"Category.Platform.Family","sha256":"…","size":N}`
//!   (`tlsh_builder blacklist` writes this). A file the engine did not detect that is
//!   within `blacklist_max_dist()` (dashboard setting, default 10) of a digest (and, when `size` is known, within
//!   `ANALYST_TLSH_SIZE_FACTOR` of its size) gets that virus name as information only
//!   (`tlsh_blacklist_info` in the result, `scan_server::apply_tlsh_blacklist`); the
//!   verdict is not changed (a clean host is a few points from its prepender-infected
//!   copy, e.g. Neshta).
//!   Plain lines are read too: `T1…:<file name>:<virus name>`, abuse.ch tlsh_db
//!   `T1…:<virus name>`; a digest without a virus name (or `n/a`) only shows up in
//!   "similar files".
//!
//! Smart whitelist: an `unknown` PE becomes `clean` only when it is very close
//! (TLSH distance <= `SMART_WL_MAX_DIST`) to a file an ANALYST marked clean, and
//! `injection_guard` finds no sign that something was added to the clean file:
//! same machine / subsystem / DLL-ness / .NET-ness, same sections with the same
//! permissions, entry point in the same section, no newly packed section, no new
//! dangerous imports, no grown or newly encrypted overlay, same signature presence,
//! similar size, and no new medium/high static indicator. Engine-clean files are
//! never used as references, and the whitelist never overrides a detection.
//!
//! Malware similarity is shown to people only; it never sets a verdict, with one
//! exception: analyst TLSH signatures. A human "malicious" verdict stores the file's
//! TLSH (`tlsh_signatures/analyst_tlsh.jsonl`), and a file the engine does not detect
//! that is within `ANALYST_TLSH_MAX_DIST` of one gets the analyst's threat name. The
//! TLSH is taken with trailing zero bytes stripped, so appending 00 padding to a sample
//! does not hide it.

use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::hash::{Hash, Hasher};
use std::io::{BufRead, BufReader, Write};
use std::sync::{Mutex, RwLock};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tlsh::{FuzzyHashType, Tlsh};

use crate::cache::{Sha, parse_sha};
pub use crate::fingerprint::SMART_WL_MAX_DIST;
use crate::fingerprint::{RefLine, Structure, accept};
/// "Similar files" shown to people.
pub const SIMILAR_MAX_DIST: u32 = 80;
/// Analyst TLSH signatures: a file this close to an analyst-confirmed malicious file
/// is flagged. Low enough for near-copies (padding, a changed string or resource).
pub const ANALYST_TLSH_MAX_DIST: u32 = 30;
/// ...and its size (padding stripped) must be within this factor of the sample's.
const ANALYST_TLSH_SIZE_FACTOR: f64 = 1.5;
/// TLSH blacklist: how close a file must be to a blacklist digest to be flagged,
/// chosen in the dashboard (lower = fewer false positives). 20 already flagged clean
/// signed drivers, so the default is 10.
pub const TLSH_BLACKLIST_DISTANCES: [u32; 5] = [5, 10, 15, 20, 30];
pub const TLSH_BLACKLIST_DEFAULT_DIST: u32 = 10;
static TLSH_BLACKLIST_MAX_DIST: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(TLSH_BLACKLIST_DEFAULT_DIST);

/// Sets the TLSH blacklist distance; a value not in `TLSH_BLACKLIST_DISTANCES` takes
/// the default. Returns the value used.
pub fn set_blacklist_max_dist(d: u32) -> u32 {
    let d = if TLSH_BLACKLIST_DISTANCES.contains(&d) {
        d
    } else {
        TLSH_BLACKLIST_DEFAULT_DIST
    };
    TLSH_BLACKLIST_MAX_DIST.store(d, std::sync::atomic::Ordering::Relaxed);
    d
}

pub fn blacklist_max_dist() -> u32 {
    TLSH_BLACKLIST_MAX_DIST.load(std::sync::atomic::Ordering::Relaxed)
}

/// One analyst TLSH signature (a line of `analyst_tlsh.jsonl`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalystTlsh {
    pub sha256: String,
    pub tlsh: String,
    pub threat: String,
    #[serde(default)]
    pub analyst: String,
    /// Size with trailing zero padding stripped; 0 = unknown (no size check).
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub added: String,
}

struct AnalystSig {
    meta: AnalystTlsh,
    tlsh: Tlsh,
}

/// The file without trailing 0x00 padding.
pub fn trim_trailing_padding(data: &[u8]) -> &[u8] {
    let end = data.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    &data[..end]
}

fn analyst_tlsh_path() -> std::path::PathBuf {
    tlsh_dir().join("analyst_tlsh.jsonl")
}

struct Entry {
    sha256: Sha,
    tlsh: Tlsh,
    size: u64,
}

/// One verified-benign reference. The structure is behind an `Arc` so the TLSH scan
/// does not clone a `Fingerprint` (sections, sets) for every one of the 205k refs:
/// it is only inspected after the distance check.
struct CorpusRef {
    sha256: Sha,
    tlsh: Tlsh,
    st: std::sync::Arc<Structure>,
}

/// Length-bucketed view of the corpus (like `FileIndex.by_length`): `near()` only
/// compares refs whose TLSH length is within `(max_dist / 12).max(1)` of the query's,
/// instead of all 205k references on every unknown PE.
#[derive(Default)]
struct CorpusIndex {
    all: Vec<CorpusRef>,
    by_length: Vec<Vec<u32>>,
}

impl CorpusIndex {
    fn push(&mut self, r: CorpusRef) {
        if self.by_length.is_empty() {
            self.by_length = vec![Vec::new(); 256];
        }
        self.by_length[r.tlsh.length().value() as usize].push(self.all.len() as u32);
        self.all.push(r);
    }

    fn is_empty(&self) -> bool {
        self.all.is_empty()
    }

    /// Corpus references within `max_dist` of `q`. Returns how many references were
    /// actually compared (for the trace log).
    ///
    /// TLSH `compare` is CPU-bound and independent per reference: on the 1.7M-entry
    /// whitelist index a single-threaded scan took ~15–21 s per candidate. Chunk the
    /// candidate list across up to 4 threads when it is large.
    fn near<'a>(&'a self, q: &Tlsh, max_dist: u32, out: &mut Vec<(u32, &'a CorpusRef)>) -> usize {
        let reach = (max_dist / 12).max(1) as i32;
        let mut cand: Vec<u32> = Vec::new();
        if self.by_length.is_empty() || reach >= 64 {
            cand.extend(0..self.all.len() as u32);
        } else {
            let l = q.length().value();
            for k in -reach..=reach {
                cand.extend_from_slice(&self.by_length[l.wrapping_add(k as u8) as usize]);
            }
        }
        let compared = cand.len();
        let mut hits: Vec<(u32, u32)> = Vec::new(); // (distance, index)
        let threads = if compared >= 4096 {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .clamp(1, 4)
        } else {
            1
        };
        if threads <= 1 {
            for &i in &cand {
                let d = q.compare(&self.all[i as usize].tlsh);
                if d <= max_dist {
                    hits.push((d, i));
                }
            }
        } else {
            let chunk = compared.div_ceil(threads);
            let collected = std::sync::Mutex::new(Vec::new());
            std::thread::scope(|s| {
                for part in cand.chunks(chunk) {
                    let collected = &collected;
                    s.spawn(move || {
                        let mut local: Vec<(u32, u32)> = Vec::new();
                        for &i in part {
                            let d = q.compare(&self.all[i as usize].tlsh);
                            if d <= max_dist {
                                local.push((d, i));
                            }
                        }
                        if let Ok(mut g) = collected.lock() {
                            g.extend(local);
                        }
                    });
                }
            });
            hits = collected.into_inner().unwrap_or_default();
        }
        for (d, i) in hits {
            out.push((d, &self.all[i as usize]));
        }
        compared
    }
}

/// One blacklist digest: the sample's file name and the threat name (None = no virus
/// name: shown only).
struct KnownTlsh {
    tlsh: Tlsh,
    file: Option<Box<str>>,
    threat: Option<std::sync::Arc<str>>,
    /// Sample size in bytes; 0 = unknown (no size check).
    size: u64,
}

#[derive(Default)]
struct KnownList {
    all: Vec<KnownTlsh>,
    named_sized: Vec<usize>,
    named_unsized: Vec<usize>,
}

impl KnownList {
    fn new(all: Vec<KnownTlsh>) -> Self {
        let mut named_sized: Vec<usize> = (0..all.len())
            .filter(|&i| all[i].threat.is_some() && all[i].size > 0)
            .collect();
        named_sized.sort_by_key(|&i| all[i].size);
        let named_unsized = (0..all.len())
            .filter(|&i| all[i].threat.is_some() && all[i].size == 0)
            .collect();
        KnownList {
            all,
            named_sized,
            named_unsized,
        }
    }

    fn has_named(&self) -> bool {
        !self.named_sized.is_empty() || !self.named_unsized.is_empty()
    }

    fn named_candidates(&self, len: f64) -> impl Iterator<Item = (usize, &KnownTlsh)> {
        let size = |i: &usize| self.all[*i].size as f64;
        let lo = self
            .named_sized
            .partition_point(|i| size(i) * ANALYST_TLSH_SIZE_FACTOR < len);
        let hi = self
            .named_sized
            .partition_point(|i| size(i) <= len * ANALYST_TLSH_SIZE_FACTOR);
        self.named_sized[lo..hi.max(lo)]
            .iter()
            .chain(self.named_unsized.iter())
            .map(|&i| (i, &self.all[i]))
    }
}

pub struct TlshQuery {
    tlsh: Tlsh,
    digest: String,
    len: f64,
    trimmed: bool,
}

impl TlshQuery {
    pub fn of(data: &[u8]) -> Option<Self> {
        let body = trim_trailing_padding(data);
        let digest = crate::analyzer::tlsh_digest(body)?;
        let tlsh = digest.parse::<Tlsh>().ok()?;
        Some(TlshQuery {
            tlsh,
            digest,
            len: body.len() as f64,
            trimmed: body.len() != data.len(),
        })
    }

    pub fn full_file_digest(&self) -> Option<&str> {
        (!self.trimmed).then_some(self.digest.as_str())
    }
}

/// A match against a TLSH blacklist digest with a virus name.
#[derive(Debug, Clone)]
pub struct BlacklistMatch {
    pub threat: String,
    pub distance: u32,
    pub tlsh: String,
    /// The sample's file name stored with the digest (empty when the list has none).
    pub file: String,
}

/// One parsed blacklist line.
struct BlacklistLine {
    tlsh: Tlsh,
    file: Option<String>,
    virus: Option<String>,
    size: u64,
}

/// One blacklist line: a JSON object (`tlsh`, `file_name`, `virus`, `size`), or plain
/// `T1…:<file name>:<virus name>` / `T1…:<virus name>` / a bare digest. `n/a` or
/// empty = none.
fn parse_blacklist_line(l: &str) -> Option<BlacklistLine> {
    let l = l.trim();
    if l.is_empty() || l.starts_with('#') {
        return None;
    }
    let field = |x: &str| {
        let n: String = x
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(260)
            .collect();
        (!n.is_empty() && !n.eq_ignore_ascii_case("n/a")).then_some(n)
    };
    let digest = |head: &str| {
        let head = head.trim();
        let t = if head.len() == 70 {
            format!("T1{head}")
        } else {
            head.to_string()
        };
        t.to_ascii_uppercase().parse::<Tlsh>().ok()
    };
    if l.starts_with('{') {
        let v: Value = serde_json::from_str(l).ok()?;
        let s = |k: &str| v.get(k).and_then(|x| x.as_str()).and_then(field);
        return Some(BlacklistLine {
            tlsh: digest(v.get("tlsh")?.as_str()?)?,
            file: s("file_name"),
            virus: s("virus"),
            size: v.get("size").and_then(|x| x.as_u64()).unwrap_or(0),
        });
    }
    let cut = l.find([':', '\t', ',', ' ']).unwrap_or(l.len());
    let (head, rest) = l.split_at(cut);
    let tlsh = digest(head)?;
    // Only ':' (or TAB) separates fields; old lists with other comma columns have none.
    let sep = match rest.chars().next() {
        Some(c @ (':' | '\t')) => c,
        _ => {
            return Some(BlacklistLine {
                tlsh,
                file: None,
                virus: None,
                size: 0,
            });
        }
    };
    let rest = &rest[1..];
    let (file, virus) = match rest.split_once(sep) {
        // file name : virus name (a file name has no ':'; the virus name may)
        Some((file, virus)) => (field(file), field(virus)),
        // abuse.ch tlsh_db: the one name is the family
        None => (None, field(rest)),
    };
    Some(BlacklistLine {
        tlsh,
        file,
        virus,
        size: 0,
    })
}

#[derive(Default)]
struct FileIndex {
    all: Vec<Entry>,
    by_length: Vec<Vec<u32>>,
}

impl FileIndex {
    fn push(&mut self, e: Entry) {
        if self.by_length.is_empty() {
            self.by_length = vec![Vec::new(); 256];
        }
        self.by_length[e.tlsh.length().value() as usize].push(self.all.len() as u32);
        self.all.push(e);
    }

    fn clear(&mut self) {
        self.all.clear();
        self.by_length.clear();
    }

    fn near(&self, q: &Tlsh, max_dist: u32) -> Vec<(u32, &Entry, u32)> {
        if self.by_length.is_empty() {
            return Vec::new();
        }
        let reach = (max_dist / 12).max(1) as i32;
        let mut cand: Vec<u32> = Vec::new();
        if reach >= 64 {
            cand.extend(0..self.all.len() as u32);
        } else {
            let l = q.length().value();
            for k in -reach..=reach {
                cand.extend_from_slice(&self.by_length[l.wrapping_add(k as u8) as usize]);
            }
        }
        // Same CPU-bound TLSH compare as CorpusIndex::near: parallelise when the
        // candidate set is large (the 1.7M-file whitelist scan dominated scans).
        let threads = if cand.len() >= 4096 {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .clamp(1, 4)
        } else {
            1
        };
        let mut hits: Vec<(u32, u32)> = Vec::new(); // (index, distance)
        if threads <= 1 {
            for &i in &cand {
                let d = q.compare(&self.all[i as usize].tlsh);
                if d <= max_dist {
                    hits.push((i, d));
                }
            }
        } else {
            let chunk = cand.len().div_ceil(threads);
            let collected = std::sync::Mutex::new(Vec::new());
            std::thread::scope(|s| {
                for part in cand.chunks(chunk) {
                    let collected = &collected;
                    s.spawn(move || {
                        let mut local: Vec<(u32, u32)> = Vec::new();
                        for &i in part {
                            let d = q.compare(&self.all[i as usize].tlsh);
                            if d <= max_dist {
                                local.push((i, d));
                            }
                        }
                        if let Ok(mut g) = collected.lock() {
                            g.extend(local);
                        }
                    });
                }
            });
            hits = collected.into_inner().unwrap_or_default();
        }
        hits.sort_unstable_by_key(|x| x.0);
        hits.into_iter()
            .map(|(i, d)| (i, &self.all[i as usize], d))
            .collect()
    }
}

#[derive(Default)]
pub struct SimilarityIndex {
    /// Verified benign corpus (`tlsh_signatures/tlsh_whitelist_refs.jsonl`).
    corpus_refs: RwLock<CorpusIndex>,
    /// SHA-256 (raw 32-byte digest) of every corpus reference: exact copies are simply clean.
    corpus_shas: RwLock<HashSet<Sha>>,
    /// `smart_whitelist` results by candidate SHA-256 (only the tri-state decision and
    /// reference details are cached, not the full report): rescans of the same file
    /// skip the TLSH scan and structure guard entirely.
    smart_wl_cache: RwLock<HashMap<Sha, Option<(Sha, u32, String)>>>,
    /// Parsed `Structure` cache for analyst-clean reference reports so repeated scans
    /// never re-read and re-parse the same JSON report from disk.
    clean_struct_cache: RwLock<HashMap<Sha, Option<std::sync::Arc<Structure>>>>,
    /// Fingerprint of the last loaded corpus file so an engine reload with an unchanged
    /// corpus keeps the cached smart-whitelist decisions.
    corpus_fp: Mutex<Option<u64>>,
    files: RwLock<FileIndex>,
    /// Dedup set used only when no SQLite writer is active (archive/test mode).
    /// Live mode relies on `tlsh_index`'s SQLite PRIMARY KEY so 1.7M+ hashes are not duplicated in RAM.
    seen: RwLock<HashSet<Sha>>,
    known_malware: RwLock<KnownList>,
    analyst_sigs: RwLock<Vec<AnalystSig>>,
    writer: Mutex<Option<rusqlite::Connection>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SimilarFile {
    /// Empty for entries from the known-malware TLSH list.
    pub sha256: String,
    pub distance: u32,
    pub tlsh: String,
    pub size: u64,
    /// Filled by the caller from telemetry / human review.
    pub verdict: String,
    pub verdict_source: String,
    pub threat_name: Option<String>,
    /// TLSH blacklist entries: the sample's file name stored with the digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
}

/// Generated TLSH data (`tlsh_builder` output), next to the other rule folders and
/// apart from the hand-written analyst signatures.
pub fn tlsh_dir() -> std::path::PathBuf {
    let dir = crate::config::app_dir().join("tlsh_signatures");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// `tlsh_signatures/<name>`; falls back to the old `analyst_signatures/<name>` while
/// only that one exists.
fn tlsh_file(name: &str) -> std::path::PathBuf {
    let new = tlsh_dir().join(name);
    if !new.exists() {
        let old = crate::human_review::analyst_dir().join(name);
        if old.exists() {
            eprintln!(
                "[similarity] using {} (move it to {})",
                old.display(),
                new.display()
            );
            return old;
        }
    }
    new
}

fn index_path() -> std::path::PathBuf {
    crate::config::app_dir().join("tlsh_index.jsonl")
}

fn index_db_path() -> std::path::PathBuf {
    crate::config::app_dir().join("tlsh_index.db")
}

fn open_tlsh_db(path: &std::path::Path) -> rusqlite::Result<rusqlite::Connection> {
    let conn = rusqlite::Connection::open(path)?;
    conn.busy_timeout(std::time::Duration::from_secs(30))?;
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
        "CREATE TABLE IF NOT EXISTS tlsh_index (
             sha256 TEXT PRIMARY KEY,
             tlsh   TEXT NOT NULL,
             size   INTEGER NOT NULL
         ) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
    )?;
    Ok(conn)
}

fn migrate_tlsh_jsonl(conn: &rusqlite::Connection, jsonl_path: &std::path::Path) {
    use rusqlite::OptionalExtension;
    if !jsonl_path.is_file() {
        return;
    }
    let existing_rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM tlsh_index", [], |r| r.get(0))
        .unwrap_or(0);
    let already: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'migrated_jsonl'",
            [],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();
    if already.as_deref() == Some("1") && existing_rows > 0 {
        return;
    }
    let Ok(f) = std::fs::File::open(jsonl_path) else {
        return;
    };
    let mut batch: Vec<(String, String, i64)> = Vec::with_capacity(5000);
    let mut total = 0usize;
    let flush = |batch: &mut Vec<(String, String, i64)>| -> rusqlite::Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let tx = conn.unchecked_transaction()?;
        {
            let mut st = tx.prepare_cached(
                "INSERT OR IGNORE INTO tlsh_index (sha256, tlsh, size) VALUES (?1, ?2, ?3)",
            )?;
            for (sha, t, sz) in batch.drain(..) {
                st.execute(rusqlite::params![sha, t, sz])?;
            }
        }
        tx.commit()
    };
    for line in BufReader::with_capacity(1 << 20, f)
        .lines()
        .map_while(Result::ok)
    {
        let Ok(v) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let (Some(sha), Some(t)) = (v["sha256"].as_str(), v["tlsh"].as_str()) else {
            continue;
        };
        batch.push((
            sha.to_ascii_lowercase(),
            t.to_string(),
            v["size"].as_u64().unwrap_or(0) as i64,
        ));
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
        "[similarity] migrated {total} TLSH entry(s) from {} into SQLite",
        jsonl_path.display()
    );
}

impl SimilarityIndex {
    pub fn load() -> Self {
        let idx = SimilarityIndex::default();
        let db_path = index_db_path();
        match open_tlsh_db(&db_path) {
            Ok(conn) => {
                if !crate::config::is_archive() {
                    migrate_tlsh_jsonl(&conn, &index_path());
                }
                crate::kv_db::prewarm_sqlite_file(&db_path);
                {
                    let is_archive = crate::config::is_archive();
                    let mut files = idx.files.write().unwrap();
                    let mut seen = idx.seen.write().unwrap();
                    if let Ok(mut st) = conn.prepare("SELECT sha256, tlsh, size FROM tlsh_index") {
                        if let Ok(mut rows) = st.query([]) {
                            while let Ok(Some(r)) = rows.next() {
                                let Ok(sha_str) = r.get::<_, String>(0) else {
                                    continue;
                                };
                                let Some(sha) = parse_sha(&sha_str) else {
                                    continue;
                                };
                                let Ok(t) = r.get::<_, String>(1) else {
                                    continue;
                                };
                                let size = r.get::<_, i64>(2).unwrap_or(0).max(0) as u64;
                                let Ok(tlsh) = t.parse::<Tlsh>() else {
                                    continue;
                                };
                                // SQLite PRIMARY KEY guarantees uniqueness; keep `seen` only in archive mode.
                                if !is_archive || seen.insert(sha) {
                                    files.push(Entry {
                                        sha256: sha,
                                        tlsh,
                                        size,
                                    });
                                }
                            }
                        }
                    }
                    files.all.shrink_to_fit();
                }
                if !crate::config::is_archive() {
                    *idx.writer.lock().unwrap() = Some(conn);
                }
            }
            Err(e) => {
                eprintln!("[similarity] SQLite {} failed: {e}", db_path.display());
            }
        }
        idx.reload_known_malware();
        idx.reload_corpus_refs();
        idx.reload_analyst_sigs();
        idx
    }

    /// Archive mode: lines the main server added to `tlsh_index.jsonl`;
    /// `reset` = the file was rewritten.
    pub fn archive_ingest_index(&self, lines: &[String], reset: bool) {
        let mut files = self.files.write().unwrap();
        let mut seen = self.seen.write().unwrap();
        if reset {
            files.clear();
            seen.clear();
        }
        for line in lines {
            let Ok(v) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let (Some(sha_str), Some(t)) = (v["sha256"].as_str(), v["tlsh"].as_str()) else {
                continue;
            };
            let Some(sha) = parse_sha(sha_str) else {
                continue;
            };
            let Ok(tlsh) = t.parse::<Tlsh>() else {
                continue;
            };
            if seen.insert(sha) {
                files.push(Entry {
                    sha256: sha,
                    tlsh,
                    size: v["size"].as_u64().unwrap_or(0),
                });
            }
        }
    }

    /// (Re)reads `analyst_tlsh.jsonl`. It is append-only: a later line for the same
    /// SHA-256 replaces the earlier one, `"removed": true` deletes it.
    pub fn reload_analyst_sigs(&self) -> usize {
        let mut by_sha: HashMap<String, AnalystSig> = HashMap::new();
        if let Ok(f) = std::fs::File::open(analyst_tlsh_path()) {
            for line in BufReader::new(f).lines().map_while(Result::ok) {
                let Ok(v) = serde_json::from_str::<Value>(&line) else {
                    continue;
                };
                let Some(sha) = v["sha256"].as_str().map(str::to_ascii_lowercase) else {
                    continue;
                };
                if v["removed"].as_bool() == Some(true) {
                    by_sha.remove(&sha);
                    continue;
                }
                let Ok(meta) = serde_json::from_value::<AnalystTlsh>(v) else {
                    continue;
                };
                let Ok(tlsh) = meta.tlsh.parse::<Tlsh>() else {
                    continue;
                };
                by_sha.insert(sha, AnalystSig { meta, tlsh });
            }
        }
        let n = by_sha.len();
        *self.analyst_sigs.write().unwrap() = by_sha.into_values().collect();
        if n > 0 {
            eprintln!("[similarity] {n} analyst TLSH signatures loaded");
        }
        n
    }

    fn append_analyst_line(v: &Value) {
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(analyst_tlsh_path())
        {
            let _ = writeln!(f, "{v}");
        }
    }

    /// Adds (or replaces) the signature of one analyst-confirmed malicious file.
    pub fn add_analyst_sig(&self, mut meta: AnalystTlsh) -> bool {
        meta.sha256 = meta.sha256.to_ascii_lowercase();
        let Ok(tlsh) = meta.tlsh.parse::<Tlsh>() else {
            return false;
        };
        let mut sigs = self.analyst_sigs.write().unwrap();
        sigs.retain(|s| s.meta.sha256 != meta.sha256);
        Self::append_analyst_line(&serde_json::to_value(&meta).unwrap_or_default());
        sigs.push(AnalystSig { meta, tlsh });
        self.clear_smart_wl_cache();
        true
    }

    /// Drops the signature of `sha256` (its human verdict is no longer malicious).
    pub fn remove_analyst_sig(&self, sha256: &str) -> bool {
        let sha = sha256.to_ascii_lowercase();
        let mut sigs = self.analyst_sigs.write().unwrap();
        let before = sigs.len();
        sigs.retain(|s| s.meta.sha256 != sha);
        let removed = sigs.len() != before;
        if removed {
            Self::append_analyst_line(&serde_json::json!({ "sha256": sha, "removed": true }));
            self.clear_smart_wl_cache();
        }
        removed
    }

    pub fn has_analyst_sigs(&self) -> bool {
        !self.analyst_sigs.read().unwrap().is_empty()
    }

    /// Analyst TLSH signatures loaded (for the slow threat-intel log).
    pub fn analyst_sig_count(&self) -> usize {
        self.analyst_sigs.read().unwrap().len()
    }

    /// Blacklist digests with a virus name (for the slow threat-intel log).
    pub fn named_malware_count(&self) -> usize {
        let l = self.known_malware.read().unwrap();
        l.named_sized.len() + l.named_unsized.len()
    }

    /// Closest analyst signature within `ANALYST_TLSH_MAX_DIST` of `data` (padding
    /// stripped), ignoring the file's own signature.
    pub fn analyst_match(&self, query: &TlshQuery, sha256: &str) -> Option<(AnalystTlsh, u32)> {
        let sigs = self.analyst_sigs.read().unwrap();
        if sigs.is_empty() {
            return None;
        }
        let q = &query.tlsh;
        let own = sha256.to_ascii_lowercase();
        let len = query.len;
        sigs.iter()
            .filter(|s| s.meta.sha256 != own)
            .filter(|s| {
                s.meta.size == 0 || {
                    let sz = s.meta.size as f64;
                    len.max(sz) <= len.min(sz) * ANALYST_TLSH_SIZE_FACTOR
                }
            })
            .map(|s| (s, q.compare(&s.tlsh)))
            .filter(|(_, d)| *d <= ANALYST_TLSH_MAX_DIST)
            .min_by_key(|(_, d)| *d)
            .map(|(s, d)| (s.meta.clone(), d))
    }

    /// SHA-256 of verified benign corpus PEs with this imphash (at most `limit`).
    pub fn corpus_imphash_matches(&self, imphash: &str, limit: usize) -> Vec<String> {
        self.corpus_refs
            .read()
            .unwrap()
            .all
            .iter()
            .filter(|r| matches!(r.st.as_ref(), Structure::Pe(fp) if fp.imphash.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(imphash))))
            .take(limit)
            .map(|r| hex::encode(r.sha256))
            .collect()
    }

    /// (Re)reads `tlsh_signatures/tlsh_whitelist_refs.jsonl` written by
    /// `tlsh_builder refs` from a verified benign corpus.
    pub fn reload_corpus_refs(&self) -> usize {
        let path = tlsh_file("tlsh_whitelist_refs.jsonl");
        let mut v = CorpusIndex::default();
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        if let Ok(f) = std::fs::File::open(path) {
            for line in BufReader::new(f).lines().map_while(Result::ok) {
                line.hash(&mut hasher);
                let Ok(r) = serde_json::from_str::<RefLine>(&line) else {
                    continue;
                };
                let Some(sha) = parse_sha(&r.sha256) else {
                    continue;
                };
                let Ok(t) = r.tlsh.parse::<Tlsh>() else {
                    continue;
                };
                let Some(st) = r.structure() else { continue };
                v.push(CorpusRef {
                    sha256: sha,
                    tlsh: t,
                    st: std::sync::Arc::new(st),
                });
            }
        }
        let n = v.all.len();
        v.all.shrink_to_fit();
        *self.corpus_shas.write().unwrap() = v.all.iter().map(|r| r.sha256).collect();
        *self.corpus_refs.write().unwrap() = v;
        // Only references that actually changed invalidate the decisions; an engine
        // reload without a new corpus file keeps the cache (rescans stay cheap).
        let fp = hasher.finish();
        let changed = *self.corpus_fp.lock().unwrap() != Some(fp);
        *self.corpus_fp.lock().unwrap() = Some(fp);
        if changed {
            self.smart_wl_cache.write().unwrap().clear();
        }
        eprintln!("[similarity] {n} benign corpus references loaded");
        n
    }

    /// (Re)reads every `tlsh_signatures/tlsh_blacklist*.txt` (see the module docs).
    pub fn reload_known_malware(&self) -> usize {
        let mut files: Vec<std::path::PathBuf> = Vec::new();
        for name in ["tlsh_blacklist.jsonl", "tlsh_blacklist.txt"] {
            let p = tlsh_file(name);
            if p.exists() {
                files.push(p);
            }
        }
        if let Ok(rd) = std::fs::read_dir(tlsh_dir()) {
            let mut more: Vec<_> = rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    let n = p
                        .file_name()
                        .map(|n| n.to_string_lossy().to_ascii_lowercase())
                        .unwrap_or_default();
                    n.starts_with("tlsh_blacklist")
                        && (n.ends_with(".txt") || n.ends_with(".jsonl"))
                        && n != "tlsh_blacklist.txt"
                        && n != "tlsh_blacklist.jsonl"
                })
                .collect();
            more.sort();
            files.extend(more);
        }
        let mut threats: HashMap<String, std::sync::Arc<str>> = HashMap::new(); // virus name -> interned threat
        let mut list: Vec<KnownTlsh> = Vec::new();
        for path in files {
            let before = list.len();
            if let Ok(f) = std::fs::File::open(&path) {
                for line in BufReader::with_capacity(1 << 20, f)
                    .lines()
                    .map_while(Result::ok)
                {
                    let Some(b) = parse_blacklist_line(&line) else {
                        continue;
                    };
                    let threat = b.virus.as_ref().map(|v| {
                        threats
                            .entry(v.clone())
                            .or_insert_with(|| {
                                std::sync::Arc::from(crate::naming::threat_from_name(v))
                            })
                            .clone()
                    });
                    list.push(KnownTlsh {
                        tlsh: b.tlsh,
                        file: b.file.map(String::into_boxed_str),
                        threat,
                        size: b.size,
                    });
                }
            }
            let named = list[before..].iter().filter(|k| k.threat.is_some()).count();
            eprintln!(
                "[similarity] {}: {} digests, {named} with a virus name (flag matches)",
                path.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                list.len() - before
            );
        }
        list.shrink_to_fit();
        let n = list.len();
        *self.known_malware.write().unwrap() = KnownList::new(list);
        n
    }

    pub fn has_named_malware(&self) -> bool {
        self.known_malware.read().unwrap().has_named()
    }

    /// Closest blacklist digest with a virus name within `blacklist_max_dist()` and,
    /// when its size is known, `ANALYST_TLSH_SIZE_FACTOR` (trailing 00 padding
    /// stripped, as for analyst TLSH signatures).
    pub fn blacklist_match(&self, query: &TlshQuery) -> Option<BlacklistMatch> {
        let list = self.known_malware.read().unwrap();
        if !list.has_named() {
            return None;
        }
        let q = &query.tlsh;
        let max = blacklist_max_dist();
        list.named_candidates(query.len)
            .map(|(i, k)| (i, k, q.compare(&k.tlsh)))
            .filter(|(_, _, d)| *d <= max)
            .min_by_key(|(i, _, d)| (*d, *i))
            .map(|(_, k, d)| BlacklistMatch {
                threat: k.threat.as_deref().unwrap_or_default().to_string(),
                distance: d,
                tlsh: k.tlsh.to_string(),
                file: k.file.as_deref().unwrap_or_default().to_string(),
            })
    }

    /// Forgets every cached `smart_whitelist` decision: a human review changed which
    /// files count as analyst-clean references.
    pub fn clear_smart_wl_cache(&self) {
        self.smart_wl_cache.write().unwrap().clear();
        self.clean_struct_cache.write().unwrap().clear();
    }

    fn cached_clean_structure(
        &self,
        sha: &Sha,
        loaded: &mut usize,
    ) -> Option<std::sync::Arc<Structure>> {
        if let Some(hit) = self.clean_struct_cache.read().unwrap().get(sha) {
            return hit.clone();
        }
        *loaded += 1;
        let hex = hex::encode(sha);
        let parsed = crate::reports::load(&hex)
            .as_ref()
            .and_then(Structure::from_report)
            .map(std::sync::Arc::new);
        const MAX_CLEAN_STRUCTS: usize = 4_000;
        let mut c = self.clean_struct_cache.write().unwrap();
        if c.len() >= MAX_CLEAN_STRUCTS {
            c.clear();
        }
        c.insert(*sha, parsed.clone());
        parsed
    }

    fn remember_smart_wl(&self, sha: Sha, decision: Option<(Sha, u32, String)>) {
        const MAX_ENTRIES: usize = 50_000;
        let mut c = self.smart_wl_cache.write().unwrap();
        if c.len() >= MAX_ENTRIES {
            c.clear();
        }
        c.insert(sha, decision);
    }

    /// True when no verified benign reference corpus is loaded (`tlsh_whitelist_refs.jsonl`
    /// missing or empty).
    pub fn corpus_is_empty(&self) -> bool {
        self.corpus_refs.read().unwrap().is_empty()
    }

    /// The file itself (same SHA-256) is in the verified benign corpus.
    pub fn in_benign_corpus(&self, sha256: &str) -> bool {
        let Some(sha) = parse_sha(sha256) else {
            return false;
        };
        self.corpus_shas.read().unwrap().contains(&sha)
    }

    pub fn tlsh_of(&self, sha256: &str) -> Option<String> {
        let sha = parse_sha(sha256)?;
        self.files
            .read()
            .unwrap()
            .all
            .iter()
            .find(|e| e.sha256 == sha)
            .map(|e| e.tlsh.to_string())
    }

    /// Adds a file once (called after its static report is built).
    pub fn add(&self, sha256: &str, tlsh: &str, size: u64) {
        let Some(sha) = parse_sha(sha256) else { return };
        let Ok(t) = tlsh.parse::<Tlsh>() else { return };
        let sha_hex = hex::encode(sha);
        let inserted = {
            let mut w = self.writer.lock().unwrap();
            if let Some(conn) = w.as_mut() {
                conn.prepare_cached(
                    "INSERT OR IGNORE INTO tlsh_index (sha256, tlsh, size) VALUES (?1, ?2, ?3)",
                )
                .and_then(|mut st| st.execute(rusqlite::params![sha_hex, tlsh, size as i64]))
                .map(|n| n > 0)
                .unwrap_or(false)
            } else {
                self.seen.write().unwrap().insert(sha)
            }
        };
        if !inserted {
            return;
        }
        self.files.write().unwrap().push(Entry {
            sha256: sha,
            tlsh: t,
            size,
        });
    }

    /// Nearest files (not `exclude_sha`), closest first, at most `limit`.
    pub fn nearest(
        &self,
        tlsh: &str,
        max_dist: u32,
        limit: usize,
        exclude_sha: &str,
    ) -> Vec<SimilarFile> {
        let Ok(q) = tlsh.parse::<Tlsh>() else {
            return Vec::new();
        };
        let ex = parse_sha(exclude_sha);
        let mut out: Vec<SimilarFile> = self
            .files
            .read()
            .unwrap()
            .near(&q, max_dist)
            .into_iter()
            .filter(|(_, e, _)| ex != Some(e.sha256))
            .map(|(_, e, d)| SimilarFile {
                sha256: hex::encode(e.sha256),
                distance: d,
                tlsh: e.tlsh.to_string(),
                size: e.size,
                verdict: String::new(),
                verdict_source: String::new(),
                threat_name: None,
                file_name: None,
            })
            .collect();
        for k in self.known_malware.read().unwrap().all.iter() {
            let d = q.compare(&k.tlsh);
            if d <= max_dist {
                out.push(SimilarFile {
                    sha256: String::new(),
                    distance: d,
                    tlsh: k.tlsh.to_string(),
                    size: 0,
                    verdict: "malicious".into(),
                    verdict_source: "tlsh_blacklist".into(),
                    threat_name: k.threat.as_deref().map(str::to_string),
                    file_name: k.file.as_deref().map(str::to_string),
                });
            }
        }
        out.sort_by_key(|s| s.distance);
        out.truncate(limit);
        out
    }

    /// Analyst-clean files within the smart-whitelist distance, closest first.
    /// Distance first: a TLSH compare is a few table lookups, while `is_clean` looks
    /// up a human review, which on every one of hundreds of thousands of indexed files
    /// made this the slowest part of a scan.
    pub fn clean_references(&self, tlsh: &str, is_clean: impl Fn(&Sha) -> bool) -> Vec<(Sha, u32)> {
        let Ok(q) = tlsh.parse::<Tlsh>() else {
            return Vec::new();
        };
        let mut v: Vec<(Sha, u32)> = self
            .files
            .read()
            .unwrap()
            .near(&q, SMART_WL_MAX_DIST)
            .into_iter()
            .filter(|(_, e, _)| is_clean(&e.sha256))
            .map(|(_, e, d)| (e.sha256, d))
            .collect();
        v.sort_by_key(|x| x.1);
        v.truncate(8);
        v
    }
}

// ------------------------------------------------------------------ smart whitelist

/// Where `smart_whitelist` spent its time, for the slow threat-intel log.
#[derive(Default)]
pub struct SmartWlTrace {
    /// Files in the similarity index compared by TLSH distance.
    pub indexed: usize,
    pub index_scan: std::time::Duration,
    /// Analyst-clean neighbours whose stored static report was read from disk.
    pub reports_loaded: usize,
    pub report_load: std::time::Duration,
    pub corpus_compared: usize,
    pub corpus_scan: std::time::Duration,
    /// References whose structure was checked (`accept`), closest first.
    pub refs_tried: usize,
}

/// Decision for one file: Some((reference sha256, distance, description)) when the
/// smart whitelist applies. References are analyst-clean files (their stored static
/// report) and the verified benign corpus (`tlsh_whitelist_refs.jsonl`). PE files use
/// the file TLSH, APKs the DEX TLSH; the guard depends on the kind (`fingerprint::accept`).
pub fn smart_whitelist(
    index: &SimilarityIndex,
    candidate: &Value,
    is_analyst_clean: impl Fn(&Sha) -> bool,
    trace: &mut SmartWlTrace,
) -> Option<(String, u32, String)> {
    let hashes = &candidate["hashes"];
    let tlsh = hashes["dex_tlsh"].as_str().or(hashes["tlsh"].as_str())?;
    let cand = Structure::from_report(candidate)?; // PE or APK only
    let q = tlsh.parse::<Tlsh>().ok()?;

    // Same candidate bytes -> same report -> same answer: a rescan of a file already
    // decided needs neither the index scan nor the corpus scan.
    let cand_sha = hashes["sha256"].as_str().and_then(parse_sha);
    if let Some(sha) = cand_sha {
        if let Some(hit) = index.smart_wl_cache.read().unwrap().get(&sha) {
            return hit
                .as_ref()
                .map(|(ref_sha, d, msg)| (hex::encode(ref_sha), *d, msg.clone()));
        }
    }

    // (distance, sha, structure, origin)
    let mut refs: Vec<(u32, Sha, std::sync::Arc<Structure>, &'static str)> = Vec::new();
    let t = std::time::Instant::now();
    trace.indexed = index.files.read().unwrap().all.len();
    let mut clean = index.clean_references(tlsh, is_analyst_clean);
    clean.sort_by_key(|r| r.1);
    clean.truncate(16);
    trace.index_scan = t.elapsed();
    let t = std::time::Instant::now();
    for (sha, d) in clean {
        if let Some(st) = index.cached_clean_structure(&sha, &mut trace.reports_loaded) {
            refs.push((d, sha, st, "analyst-verified clean"));
        }
    }
    trace.report_load = t.elapsed();
    let t = std::time::Instant::now();
    if index.corpus_refs.read().unwrap().is_empty() {
        // No verified corpus: skip the whole corpus stage, including its lock.
        trace.corpus_scan = t.elapsed();
    } else {
        let corpus = index.corpus_refs.read().unwrap();
        let mut corpus_hits: Vec<(u32, &CorpusRef)> = Vec::new();
        trace.corpus_compared = corpus.near(&q, SMART_WL_MAX_DIST, &mut corpus_hits);
        for (d, r) in corpus_hits {
            refs.push((
                d,
                r.sha256,
                std::sync::Arc::clone(&r.st),
                "benign reference corpus",
            ));
        }
        trace.corpus_scan = t.elapsed();
    }
    refs.sort_by_key(|r| r.0);
    refs.truncate(16);

    let mut last_reason = String::new();
    for (d, sha, st, origin) in refs {
        trace.refs_tried += 1;
        match accept(d, &cand, &st) {
            Ok(()) => {
                let what = if matches!(st.as_ref(), Structure::Apk(_)) {
                    "DEX TLSH"
                } else {
                    "TLSH"
                };
                let sha_hex = hex::encode(sha);
                let msg = format!(
                    "Smart whitelist: {what} distance {d} to {origin} {sha_hex}; structure unchanged"
                );
                if let Some(cs) = cand_sha {
                    index.remember_smart_wl(cs, Some((sha, d, msg.clone())));
                }
                return Some((sha_hex, d, msg));
            }
            Err(r) => last_reason = r,
        }
    }
    if !last_reason.is_empty() {
        eprintln!("[similarity] smart whitelist refused: {last_reason}");
    }
    if let Some(cs) = cand_sha {
        index.remember_smart_wl(cs, None);
    }
    None
}

/// Lookup helper for callers that need the verdict map of many hashes at once.
pub type VerdictLookup<'a> = &'a dyn Fn(&str) -> (String, String, Option<String>);

pub fn fill_verdicts(list: &mut [SimilarFile], lookup: VerdictLookup<'_>) {
    let mut cache: HashMap<String, (String, String, Option<String>)> = HashMap::new();
    for s in list.iter_mut().filter(|s| !s.sha256.is_empty()) {
        let v = cache
            .entry(s.sha256.clone())
            .or_insert_with(|| lookup(&s.sha256))
            .clone();
        s.verdict = v.0;
        s.verdict_source = v.1;
        s.threat_name = v.2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_references_checks_reviews_only_for_near_files() {
        // Pseudo-random digests around one query; every 1000th file is analyst-clean.
        let query = "T1AAB36A0A33D420FDD0575274CDB69A15D3B2BC2A4274934F27A47B6A1F733926D2E722";
        let mut x: u64 = 0x9e3779b97f4a7c15;
        let mut files = Vec::new();
        for i in 0..300_000u32 {
            let mut t = query.as_bytes().to_vec();
            for _ in 0..(i % 24) {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let pos = 8 + (x as usize % (t.len() - 8));
                t[pos] = b"0123456789ABCDEF"[(x >> 40) as usize % 16];
            }
            let Ok(tlsh) = std::str::from_utf8(&t).unwrap().parse::<Tlsh>() else {
                continue;
            };
            files.push(Entry {
                sha256: parse_sha(&format!("{i:064x}")).unwrap(),
                tlsh,
                size: 0,
            });
        }
        let index = SimilarityIndex::default();
        {
            let mut g = index.files.write().unwrap();
            for e in files {
                g.push(e);
            }
        }
        let clean = |sha: &Sha| (sha[31] as u64 + ((sha[30] as u64) << 8)) % 1000 == 0;
        let lookups = std::cell::Cell::new(0usize);
        let t = std::time::Instant::now();
        let got = index.clean_references(query, |sha| {
            lookups.set(lookups.get() + 1);
            clean(sha)
        });
        let took = t.elapsed();

        // Same answer as checking every file's review first.
        let q = query.parse::<Tlsh>().unwrap();
        let mut want: Vec<(Sha, u32)> = index
            .files
            .read()
            .unwrap()
            .all
            .iter()
            .filter(|e| clean(&e.sha256))
            .filter_map(|e| {
                let d = q.compare(&e.tlsh);
                (d <= SMART_WL_MAX_DIST).then_some((e.sha256, d))
            })
            .collect();
        want.sort_by_key(|x| x.1);
        want.truncate(8);
        assert_eq!(got, want);
        assert!(!got.is_empty());
        assert!(
            lookups.get() < index.files.read().unwrap().all.len() / 2,
            "{} review lookups",
            lookups.get()
        );
        eprintln!(
            "clean_references over 300k files: {took:?}, {} review lookups",
            lookups.get()
        );
    }

    #[test]
    fn near_matches_a_full_scan() {
        let query = "T1AAB36A0A33D420FDD0575274CDB69A15D3B2BC2A4274934F27A47B6A1F733926D2E722";
        let hex = b"0123456789ABCDEF";
        let mut x: u64 = 0x2545f4914f6cdd1d;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut index = FileIndex::default();
        for i in 0..300_000u32 {
            let mut t = query.as_bytes().to_vec();
            t[4] = hex[(next() % 16) as usize];
            t[5] = hex[(next() % 16) as usize];
            for _ in 0..(i % 12) {
                let r = next();
                let pos = 8 + (r as usize % (t.len() - 8));
                t[pos] = hex[(r >> 40) as usize % 16];
            }
            let Ok(tlsh) = std::str::from_utf8(&t).unwrap().parse::<Tlsh>() else {
                continue;
            };
            index.push(Entry {
                sha256: parse_sha(&format!("{i:064x}")).unwrap(),
                tlsh,
                size: 0,
            });
        }
        let q = query.parse::<Tlsh>().unwrap();
        for max in [SMART_WL_MAX_DIST, SIMILAR_MAX_DIST, 300, 800] {
            let t = std::time::Instant::now();
            let got: Vec<(u32, u32)> = index
                .near(&q, max)
                .into_iter()
                .map(|(i, _, d)| (i, d))
                .collect();
            let took = t.elapsed();
            let t = std::time::Instant::now();
            let want: Vec<(u32, u32)> = index
                .all
                .iter()
                .enumerate()
                .filter_map(|(i, e)| {
                    let d = q.compare(&e.tlsh);
                    (d <= max).then_some((i as u32, d))
                })
                .collect();
            let full = t.elapsed();
            assert_eq!(got, want, "max distance {max}");
            eprintln!(
                "max {max}: {} near of {}, buckets {took:?}, full scan {full:?}",
                got.len(),
                index.all.len()
            );
        }
    }

    #[test]
    fn blacklist_lines() {
        let t = "T1AAB36A0A33D420FDD0575274CDB69A15D3B2BC2A4274934F27A47B6A1F733926D2E722";
        assert_eq!(t.len(), 72);
        let b = parse_blacklist_line(&format!("{{\"tlsh\":\"{t}\",\"file_name\":\"fatura: ocak.exe\",\"virus\":\"Spyware.Win32.AgentTesla\",\"size\":1234}}")).unwrap();
        assert_eq!(
            (b.file.as_deref(), b.virus.as_deref(), b.size),
            (
                Some("fatura: ocak.exe"),
                Some("Spyware.Win32.AgentTesla"),
                1234
            )
        );
        let b = parse_blacklist_line(&format!("{t}:fatura ocak.exe:Spyware.Win32.AgentTesla\r"))
            .unwrap();
        assert_eq!(
            (b.file.as_deref(), b.virus.as_deref()),
            (Some("fatura ocak.exe"), Some("Spyware.Win32.AgentTesla"))
        );
        let b = parse_blacklist_line(&format!("{t}:AgentTesla")).unwrap();
        assert_eq!((b.file, b.virus.as_deref()), (None, Some("AgentTesla")));
        assert_eq!(
            parse_blacklist_line(&format!("{t}:n/a")).unwrap().virus,
            None
        );
        assert_eq!(parse_blacklist_line(t).unwrap().virus, None);
        assert!(parse_blacklist_line(&format!("# {t}")).is_none());
        assert!(parse_blacklist_line("not a digest:x.exe:Trojan.Win32.X").is_none());
        assert!(parse_blacklist_line("{\"tlsh\":\"bad\",\"virus\":\"X\"}").is_none());
    }
}
