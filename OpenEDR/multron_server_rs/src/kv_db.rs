//! Tiny shared SQLite key-value store helper for small analyst/server tables.
//! Uses `WITHOUT ROWID`, WAL mode, and one-time import from a legacy `.jsonl` file
//! when the DB table is empty (never renames or deletes the legacy file).

use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, params};

fn open_kv_conn(db_path: &Path) -> rusqlite::Result<Connection> {
    if let Some(parent) = db_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let conn = Connection::open(db_path)?;
    let _ = conn.busy_timeout(Duration::from_secs(15));
    let _ = conn.pragma_update(None, "temp_store", "MEMORY");
    let _ = conn.pragma_update(None, "cache_size", -4096i64);
    let mode: String = conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap_or_default();
    if !mode.eq_ignore_ascii_case("wal") {
        let _ = conn.pragma_update(None, "journal_mode", "WAL");
    }
    let _ = conn.pragma_update(None, "synchronous", "NORMAL");
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS kv (
             k TEXT PRIMARY KEY,
             v TEXT NOT NULL
         ) WITHOUT ROWID;",
    )?;
    Ok(conn)
}

/// Reads a SQLite database file (and its `-wal` sibling) once sequentially into the
/// OS page cache so subsequent full-table scans over `WITHOUT ROWID` random-key
/// B-trees avoid thousands of random HDD seeks.
pub fn prewarm_sqlite_file(db_path: &Path) {
    const MIN_PREWARM_BYTES: u64 = 64 * 1024;
    // Cap OS page-cache prewarming at 256 MB so large multi-GB SQLite files do not
    // pin gigabytes of RAM and starve other tools on the host.
    const MAX_PREWARM_BYTES: u64 = 256 * 1024 * 1024;
    const CHUNK_BYTES: usize = 4 * 1024 * 1024;

    fn warm_one(path: &Path, buf: &mut [u8]) {
        use std::io::Read;
        let Ok(meta) = std::fs::metadata(path) else {
            return;
        };
        let len = meta.len();
        if !(MIN_PREWARM_BYTES..=MAX_PREWARM_BYTES).contains(&len) {
            return;
        }
        // Use standard cached read (not FILE_FLAG_SEQUENTIAL_SCAN) so Windows
        // keeps the pages resident in the OS cache for the following SQLite scan.
        let Ok(mut f) = std::fs::File::open(path) else {
            return;
        };
        loop {
            match f.read(buf) {
                Ok(0) => break,
                Ok(n) => {
                    std::hint::black_box(buf[0]);
                    if n > 1 {
                        std::hint::black_box(buf[n - 1]);
                    }
                }
                Err(_) => break,
            }
        }
    }

    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_path = std::path::PathBuf::from(wal_os);

    let needs_db = std::fs::metadata(db_path)
        .map(|m| (MIN_PREWARM_BYTES..=MAX_PREWARM_BYTES).contains(&m.len()))
        .unwrap_or(false);
    let needs_wal = std::fs::metadata(&wal_path)
        .map(|m| (MIN_PREWARM_BYTES..=MAX_PREWARM_BYTES).contains(&m.len()))
        .unwrap_or(false);
    if !needs_db && !needs_wal {
        return;
    }

    let mut buf = vec![0u8; CHUNK_BYTES];
    if needs_db {
        warm_one(db_path, &mut buf);
    }
    if needs_wal {
        warm_one(&wal_path, &mut buf);
    }
}

pub fn load_all(db_path: &Path) -> Vec<(String, String)> {
    prewarm_sqlite_file(db_path);
    let Ok(conn) = open_kv_conn(db_path) else {
        return Vec::new();
    };
    let Ok(mut st) = conn.prepare("SELECT k, v FROM kv") else {
        return Vec::new();
    };
    let Ok(rows) = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
    else {
        return Vec::new();
    };
    rows.filter_map(Result::ok).collect()
}

pub fn is_empty(db_path: &Path) -> bool {
    let Ok(conn) = open_kv_conn(db_path) else {
        return true;
    };
    let n: i64 = conn
        .query_row("SELECT COUNT(*) FROM kv", [], |r| r.get(0))
        .unwrap_or(0);
    n == 0
}

pub fn put(db_path: &Path, key: &str, value_json: &str) -> std::io::Result<()> {
    let conn =
        open_kv_conn(db_path).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    conn.execute(
        "INSERT OR REPLACE INTO kv (k, v) VALUES (?1, ?2)",
        params![key, value_json],
    )
    .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    Ok(())
}

pub fn put_batch(db_path: &Path, items: &[(String, String)]) -> std::io::Result<()> {
    if items.is_empty() {
        return Ok(());
    }
    let conn =
        open_kv_conn(db_path).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    let tx = conn
        .unchecked_transaction()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    {
        let mut st = tx
            .prepare_cached("INSERT OR REPLACE INTO kv (k, v) VALUES (?1, ?2)")
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        for (k, v) in items {
            st.execute(params![k, v])
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        }
    }
    tx.commit()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    Ok(())
}

pub fn delete(db_path: &Path, key: &str) -> std::io::Result<()> {
    let conn =
        open_kv_conn(db_path).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    conn.execute("DELETE FROM kv WHERE k = ?1", params![key])
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    Ok(())
}
