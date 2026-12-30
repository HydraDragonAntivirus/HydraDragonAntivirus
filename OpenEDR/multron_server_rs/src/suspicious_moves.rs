//! Suspicious-pool moves: the clean-dataset triage that took suspicious PE candidates
//! out of the benign set and into the archive's suspicious pool.
//!
//! The list lives in SQLite (`suspicious_moves.db` next to the executable): one row per
//! moved hash with its provenance (kind, size, name, the path it came from, the path it
//! went to and the FLS / Emsisoft detections that put it on the list). The analyst panel
//! downloads it as a CSV file and applies a new manifest, so the job is done here
//! instead of a one-off script next to the data.
//!
//! Applying a manifest writes every hash into the server's own stores through the same
//! calls the analyst panel makes: the human verdict (`human_verdicts.db`, `suspicious`),
//! the verdict history (`verdict_history.db`), the verdict cache (`multron_cache.db`) and
//! the dataset folders and index (`dataset_moves.jsonl`). Nothing is deleted or relabelled
//! otherwise; a hash whose file is already gone is still recorded here with its
//! provenance.

use std::path::PathBuf;
use std::time::Duration;

use rusqlite::{Connection, params};
use serde::Serialize;

/// Moved hashes, with where each file went.
const DB: &str = "suspicious_moves.db";
/// Verdict given to a moved candidate: suspicious, never malicious (triage, not proof).
const VERDICT: &str = "suspicious";
/// Default analyst for a manifest that does not name one.
const DEFAULT_ANALYST: &str = "triage";

#[derive(Debug, Clone, Serialize)]
pub struct Move {
    /// SHA-256, lower case.
    pub sha256: String,
    /// pe32 / pe64 (empty when the manifest does not say).
    pub kind: String,
    pub size: i64,
    pub name: String,
    /// Where the file was (clean dataset folder).
    pub from: String,
    /// Where it went (the archive's suspicious pool).
    pub to: String,
    /// FLS verdict on the file (`malicious`, `absent`, ...).
    pub fls: String,
    /// Emsisoft detection name, empty when there was none.
    pub eek: String,
    pub reason: String,
    /// RFC 3339 time the move was recorded here.
    pub at: String,
}

fn db_path() -> PathBuf {
    crate::config::app_dir().join(DB)
}

fn open() -> rusqlite::Result<Connection> {
    let p = db_path();
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let conn = Connection::open(&p)?;
    conn.busy_timeout(Duration::from_secs(30))?;
    conn.pragma_update(None, "cache_size", -8192)?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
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
        "CREATE TABLE IF NOT EXISTS moves (
             sha       TEXT PRIMARY KEY,
             kind      TEXT NOT NULL,
             size      INTEGER NOT NULL,
             name      TEXT NOT NULL,
             from_path TEXT NOT NULL,
             to_path   TEXT NOT NULL,
             fls       TEXT NOT NULL,
             eek       TEXT NOT NULL,
             reason    TEXT NOT NULL,
             at        TEXT NOT NULL
         ) WITHOUT ROWID;",
    )?;
    Ok(conn)
}

/// Records one move; false when the hash was already known (it is left as it was).
fn record(conn: &Connection, m: &Move) -> rusqlite::Result<bool> {
    let n = conn.execute(
        "INSERT OR IGNORE INTO moves (sha, kind, size, name, from_path, to_path, fls, eek, reason, at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            m.sha256,
            m.kind,
            m.size,
            m.name,
            m.from,
            m.to,
            m.fls,
            m.eek,
            m.reason,
            m.at
        ],
    )?;
    Ok(n > 0)
}

/// Every recorded move, in hash order.
pub fn all() -> Vec<Move> {
    let Ok(conn) = open() else {
        return Vec::new();
    };
    let Ok(mut st) = conn.prepare(
        "SELECT sha, kind, size, name, from_path, to_path, fls, eek, reason, at FROM moves ORDER BY sha",
    ) else {
        return Vec::new();
    };
    let rows = st.query_map([], |r| {
        Ok(Move {
            sha256: r.get(0)?,
            kind: r.get(1)?,
            size: r.get(2)?,
            name: r.get(3)?,
            from: r.get(4)?,
            to: r.get(5)?,
            fls: r.get(6)?,
            eek: r.get(7)?,
            reason: r.get(8)?,
            at: r.get(9)?,
        })
    });
    match rows {
        Ok(rows) => rows.filter_map(Result::ok).collect(),
        Err(_) => Vec::new(),
    }
}

/// The recorded moves as a CSV file (header first), ready to download.
pub fn csv() -> String {
    let mut out = String::from("sha256,kind,size,name,from,to,fls,eek,reason,at\n");
    for m in all() {
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{}\n",
            m.sha256,
            field(&m.kind),
            m.size,
            field(&m.name),
            field(&m.from),
            field(&m.to),
            field(&m.fls),
            field(&m.eek),
            field(&m.reason),
            m.at
        ));
    }
    out
}

/// CSV field: quoted when it holds a comma, a quote or a line break.
fn field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// Splits one CSV line, honouring double quotes.
fn split_csv_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    out.push(cur);
    out.into_iter().map(|f| f.trim().to_string()).collect()
}

/// Columns of the triage manifest (`data2_suspicious_moved.csv`), used when the file
/// has no header row of its own.
const TRIAGE_HEADER: [&str; 12] = [
    "sha256",
    "sha1",
    "md5",
    "size",
    "kind",
    "in_fls_malicious",
    "in_eek",
    "fls_verdict",
    "eek_detection",
    "file_name",
    "original_path",
    "archive_path",
];

fn is_sha(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Reads a moved-hash manifest: a CSV with a header (the triage columns, or at least a
/// `sha256` column and any of kind, size, name, from, to, fls, eek, reason), the triage
/// layout without a header, or plain hashes one per line. Rows without a SHA-256 and
/// comment lines are skipped.
pub fn parse_manifest(text: &str) -> Vec<Move> {
    let mut out: Vec<Move> = Vec::new();
    let mut header: Option<Vec<String>> = None;
    let now = chrono::Utc::now().to_rfc3339();
    for raw in text.lines() {
        let line = raw.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols = split_csv_line(line);
        // A header row: the sha column says so instead of holding a hash.
        if header.is_none() && cols.iter().any(|c| c.eq_ignore_ascii_case("sha256")) {
            header = Some(cols.iter().map(|c| c.to_ascii_lowercase()).collect());
            continue;
        }
        // A plain list of hashes, one per line.
        if header.is_none() && cols.len() == 1 {
            let sha = cols[0].trim();
            if is_sha(sha)
                && !out
                    .iter()
                    .any(|m: &Move| m.sha256 == sha.to_ascii_lowercase())
            {
                out.push(Move {
                    sha256: sha.to_ascii_lowercase(),
                    kind: String::new(),
                    size: 0,
                    name: String::new(),
                    from: String::new(),
                    to: String::new(),
                    fls: String::new(),
                    eek: String::new(),
                    reason: "clean-dataset triage: moved out of the benign set".into(),
                    at: now.clone(),
                });
            }
            continue;
        }
        let get = |names: &[&str]| -> Option<String> {
            let idx = match &header {
                Some(h) => names.iter().find_map(|n| h.iter().position(|c| c == n))?,
                None => {
                    // No header: the triage layout, or a plain list of hashes.
                    if cols.len() <= 1 {
                        return None;
                    }
                    TRIAGE_HEADER.iter().position(|h| names.contains(h))?
                }
            };
            cols.get(idx).cloned()
        };
        let sha = match get(&["sha256", "sha", "hash"]).filter(|s| is_sha(s)) {
            Some(s) => s.to_ascii_lowercase(),
            None => continue,
        };
        if out.iter().any(|m: &Move| m.sha256 == sha) {
            continue;
        }
        let size: i64 = get(&["size"]).and_then(|s| s.parse().ok()).unwrap_or(0);
        let fls = get(&["fls_verdict", "fls"]).unwrap_or_default();
        let eek = get(&["eek_detection", "eek"]).unwrap_or_default();
        let reason = get(&["reason"])
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                "clean-dataset triage: FLS/Emsisoft detection moved out of the benign set"
                    .to_string()
            });
        out.push(Move {
            sha256: sha,
            kind: get(&["kind", "file_kind", "type"]).unwrap_or_default(),
            size,
            name: get(&["file_name", "name", "file"]).unwrap_or_default(),
            from: get(&["original_path", "from", "from_path"]).unwrap_or_default(),
            to: get(&["archive_path", "to", "to_path"]).unwrap_or_default(),
            fls,
            eek,
            reason,
            at: now.clone(),
        });
    }
    out
}

#[derive(Debug, Default, Serialize)]
pub struct Report {
    /// Hashes in the manifest.
    pub total: usize,
    /// Not seen before (new rows in `suspicious_moves.db`).
    pub new: usize,
    /// Already recorded (skipped, nothing overwritten).
    pub known: usize,
    /// Human verdicts written (`human_verdicts.db`, verdict history included).
    pub verdicts: usize,
    /// Verdict cache entries written (`multron_cache.db`).
    pub cached: usize,
    /// Dataset files moved by the verdict (the file is usually already in the archive).
    pub dataset_files: usize,
    pub errors: Vec<String>,
}

/// The analyst note kept with each verdict.
fn note_of(m: &Move) -> String {
    let mut parts = vec!["Clean-dataset triage".to_string()];
    if !m.eek.is_empty() {
        parts.push(format!("Emsisoft: {}", m.eek));
    }
    if !m.fls.is_empty() {
        parts.push(format!("FLS: {}", m.fls));
    }
    parts.join("; ")
}

/// Applies a manifest: records every hash here and writes the `suspicious` verdict into
/// the server's stores. A hash already completed by an analyst is not overwritten with a
/// weaker verdict — its own verdict stays; the move itself is still recorded.
pub fn apply(
    server: &crate::scan_server::ScanServer,
    text: &str,
    analyst: &str,
) -> Result<Report, String> {
    if crate::config::is_archive() {
        return Err(
            "the archive server is read-only: apply the manifest on the main server".into(),
        );
    }
    let moves = parse_manifest(text);
    if moves.is_empty() {
        return Err("no SHA-256 found in the manifest".into());
    }
    let conn = open().map_err(|e| format!("opening {}: {e}", db_path().display()))?;
    let analyst = if analyst.trim().is_empty() {
        DEFAULT_ANALYST
    } else {
        analyst.trim()
    };
    let mut rep = Report {
        total: moves.len(),
        ..Default::default()
    };
    for m in &moves {
        match record(&conn, m) {
            Ok(true) => rep.new += 1,
            Ok(false) => rep.known += 1,
            Err(e) => rep.errors.push(format!("{}: {e}", m.sha256)),
        }
        // A different, already completed verdict (e.g. clean from an analyst) is kept.
        if let Some(existing) = server.threat_intel.reviews.completed(&m.sha256) {
            if let Some(v) = existing.verdict.as_deref() {
                if v != VERDICT {
                    rep.errors.push(format!(
                        "{}: already completed as {v}; left as it is",
                        m.sha256
                    ));
                    continue;
                }
            }
        }
        let note = note_of(m);
        match server
            .threat_intel
            .reviews
            .complete(&m.sha256, VERDICT, None, &note, &m.reason, analyst)
        {
            Ok(_) => rep.verdicts += 1,
            Err(e) => rep.errors.push(format!("{}: {e}", m.sha256)),
        }
        if let Some(sha) = crate::cache::parse_sha(&m.sha256) {
            let threat = m
                .eek
                .split(" (")
                .next()
                .filter(|t| !t.is_empty())
                .map(str::to_string);
            server.cache.put(
                sha,
                crate::cache::CachedVerdict {
                    verdict: VERDICT.into(),
                    threat,
                    detail: Some(note),
                    score: 60.0,
                    at: crate::cache::now_secs(),
                },
            );
            rep.cached += 1;
        }
        if let Some(ds) = server.engine.dataset.get() {
            if let Some(label) = crate::dataset::human_label(VERDICT) {
                rep.dataset_files += ds.apply_human_verdict(&m.sha256, label);
            }
        }
    }
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_with_header_is_read() {
        let csv = "sha256,kind,size,name,from,to,fls,eek,reason\n\
                   AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA,pe32,10,x.exe,C:\\in,C:\\out,malicious,,triage\n\
                   not-a-hash,pe64,3,y.exe,,,,,\n\
                   aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,pe32,10,x.exe,C:\\in,C:\\out,malicious,,dup\n\
                   \"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\",pe64,20,\"n,ame.exe\",C:\\in,C:\\out,absent,Gen:Variant.X (B),\n";
        let m = parse_manifest(csv);
        assert_eq!(m.len(), 2, "{m:?}");
        assert_eq!(m[0].sha256, "a".repeat(64), "lower case, kept once");
        assert_eq!((m[0].kind.as_str(), m[0].size), ("pe32", 10));
        assert_eq!(m[1].name, "n,ame.exe", "quoted comma kept");
        assert_eq!(m[1].eek, "Gen:Variant.X (B)");
        assert!(!m[1].reason.is_empty(), "a default reason is filled in");
    }

    #[test]
    fn triage_layout_without_header_and_plain_list() {
        let row = format!(
            "{},d972b98743eea2d9eaf294ab7c24c4598ea1e243,b15a820f84c15abaa6bcfb0c50ffc5db,268800,pe64,False,True,absent,Gen:Variant.Application.Lazy.5087 (B),chromev8 (2).exe,C:\\data2\\chromev8 (2).exe,C:\\archive\\chromev8 (2).exe\n",
            "c".repeat(64)
        );
        let m = parse_manifest(&row);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].kind, "pe64");
        assert_eq!(m[0].size, 268_800);
        assert_eq!(m[0].name, "chromev8 (2).exe");
        assert_eq!(m[0].fls, "absent");
        assert_eq!(m[0].eek, "Gen:Variant.Application.Lazy.5087 (B)");
        assert_eq!(m[0].from, "C:\\data2\\chromev8 (2).exe");
        assert_eq!(m[0].to, "C:\\archive\\chromev8 (2).exe");

        let plain = format!("{}\n\n# comment\n{}\n", "d".repeat(64), "not a hash");
        let m = parse_manifest(&plain);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].sha256, "d".repeat(64));
    }

    /// The real triage manifest of the clean dataset, when this checkout has it.
    #[test]
    fn real_triage_manifest_is_read() {
        let p = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../out/data2_suspicious_moved.csv"
        );
        let Ok(text) = std::fs::read_to_string(p) else {
            return; // not every checkout has the triage output
        };
        let m = parse_manifest(&text);
        assert!(m.len() >= 241, "{} rows", m.len());
        for x in &m {
            assert!(is_sha(&x.sha256) && x.sha256 == x.sha256.to_ascii_lowercase());
            assert!(x.kind == "pe32" || x.kind == "pe64", "{}", x.kind);
            assert!(x.size > 0);
            assert!(!x.name.is_empty() && !x.from.is_empty() && !x.to.is_empty());
            assert!(x.to.contains("suspicious"));
            assert_eq!(x.sha256, x.sha256.to_lowercase());
        }
        // The CSV the panel downloads reads back as the same list.
        let mut rows = vec![String::from(
            "sha256,kind,size,name,from,to,fls,eek,reason,at\n",
        )];
        for x in &m {
            rows.push(format!(
                "{},{},{},{},{},{},{},{},{},{}\n",
                x.sha256,
                field(&x.kind),
                x.size,
                field(&x.name),
                field(&x.from),
                field(&x.to),
                field(&x.fls),
                field(&x.eek),
                field(&x.reason),
                x.at
            ));
        }
        assert_eq!(parse_manifest(&rows.concat()).len(), m.len());
    }

    #[test]
    fn csv_escapes_fields() {
        assert_eq!(field("plain"), "plain");
        assert_eq!(field("a,b"), "\"a,b\"");
        assert_eq!(field("a\"b"), "\"a\"\"b\"");
    }
}
