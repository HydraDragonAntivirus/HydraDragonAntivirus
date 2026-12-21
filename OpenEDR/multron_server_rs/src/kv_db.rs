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

pub fn load_all(db_path: &Path) -> Vec<(String, String)> {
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
    let conn = open_kv_conn(db_path).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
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
    let conn = open_kv_conn(db_path).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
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
    let conn = open_kv_conn(db_path).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    conn.execute("DELETE FROM kv WHERE k = ?1", params![key])
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    Ok(())
}
