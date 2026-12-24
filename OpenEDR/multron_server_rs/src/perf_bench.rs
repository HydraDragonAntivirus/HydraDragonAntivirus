//! Release-mode performance benchmarks comparing OLD vs NEW startup and query paths.
//! Run with:
//! `cargo test --release --bin multron_server perf_bench -- --ignored --nocapture`

use std::time::Instant;

use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};

fn make_temp_dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("multron_perf_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn sha_bytes(i: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(i.to_le_bytes());
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

#[test]
#[ignore]
fn bench_human_verdicts_load_and_queries() {
    const N: u64 = 200_000;
    let dir = make_temp_dir("hv");
    let jsonl = dir.join("human_verdicts.jsonl");
    let db_path = dir.join("human_verdicts.db");

    // Seed a realistic WITHOUT ROWID + random-SHA SQLite DB (90% pending, 10% completed).
    let t_seed = Instant::now();
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = OFF;
             CREATE TABLE reviews (sha BLOB PRIMARY KEY, deleted INTEGER NOT NULL, data TEXT NOT NULL) WITHOUT ROWID;
             CREATE TABLE review_delta (seq INTEGER PRIMARY KEY AUTOINCREMENT, sha BLOB NOT NULL, deleted INTEGER NOT NULL, data TEXT NOT NULL);
             CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
        )
        .unwrap();
        let tx = conn.unchecked_transaction().unwrap();
        let mut st = tx
            .prepare_cached("INSERT INTO reviews (sha, deleted, data) VALUES (?1, ?2, ?3)")
            .unwrap();
        for i in 0..N {
            let sha = sha_bytes(i);
            let sha_hex = hex::encode(sha);
            let completed = i % 10 == 0;
            let data = if completed {
                format!(
                    r#"{{"sha256":"{sha_hex}","status":"completed","source":"auto","requested_at":"2026-12-01T10:00:{:02}Z","engine_verdict":"unknown","file_name":"sample_{i}.exe","verdict":"{}","threat_name":{},"note":"ok","analyst":"tester","reviewed_at":"2026-12-02T12:{:02}:{:02}Z","response_secs":120}}"#,
                    i % 60,
                    if i % 20 == 0 { "clean" } else { "malicious" },
                    if i % 20 == 0 {
                        "null"
                    } else {
                        "\"Trojan.Win32.Test.A\""
                    },
                    (i / 60) % 60,
                    i % 60,
                )
            } else {
                format!(
                    r#"{{"sha256":"{sha_hex}","status":"pending","source":"auto","requested_at":"2026-12-{:02}T{:02}:{:02}:{:02}Z","engine_verdict":"unknown","file_name":"item_{i}.dll","note":"","analyst":""}}"#,
                    1 + (i % 20),
                    i % 24,
                    (i / 24) % 60,
                    i % 60,
                )
            };
            st.execute(params![&sha[..], 0i64, data]).unwrap();
        }
        drop(st);
        tx.commit().unwrap();
    }
    println!(
        "[bench] seeded {N} human_verdicts rows in {:.2}s ({:.1} MB db)",
        t_seed.elapsed().as_secs_f64(),
        std::fs::metadata(&db_path).unwrap().len() as f64 / (1024.0 * 1024.0)
    );

    // OLD baseline: single-threaded SQLite full scan + JSON parse.
    let t_old = Instant::now();
    {
        let conn = Connection::open(&db_path).unwrap();
        let mut st = conn
            .prepare("SELECT sha, deleted, data FROM reviews")
            .unwrap();
        let mut rows = st.query([]).unwrap();
        let mut m = std::collections::HashMap::with_capacity(N as usize);
        while let Some(r) = rows.next().unwrap() {
            let b: Vec<u8> = r.get(0).unwrap();
            let sha: [u8; 32] = b.try_into().unwrap();
            let d: String = r.get(2).unwrap();
            let hr: crate::human_review::HumanReview = serde_json::from_str(&d).unwrap();
            m.insert(sha, hr);
        }
        assert_eq!(m.len(), N as usize);
    }
    let old_ms = t_old.elapsed().as_secs_f64() * 1000.0;
    println!("[bench] human_verdicts OLD single-thread SQLite+JSON load: {old_ms:.1} ms");

    // NEW first-run: parallel JSON parse + write binary snapshot.
    let t_par = Instant::now();
    let store1 = crate::human_review::HumanReviewStore::new(&jsonl);
    let par_ms = t_par.elapsed().as_secs_f64() * 1000.0;
    let snap_bytes = std::fs::metadata(dir.join("human_verdicts.snap"))
        .unwrap()
        .len();
    println!(
        "[bench] human_verdicts NEW parallel SQLite+JSON + snap write: {par_ms:.1} ms (snap={:.1} MB)",
        snap_bytes as f64 / (1024.0 * 1024.0)
    );
    drop(store1);

    // NEW steady-state: sequential binary snapshot load + delta replay.
    let t_snap = Instant::now();
    let store2 = crate::human_review::HumanReviewStore::new(&jsonl);
    let snap_ms = t_snap.elapsed().as_secs_f64() * 1000.0;
    println!(
        "[bench] human_verdicts NEW binary snapshot load: {snap_ms:.1} ms ({:.1}x faster than OLD)",
        old_ms / snap_ms.max(0.001)
    );

    // Query benchmarks on 200K rows.
    let t_p = Instant::now();
    let p_cnt = store2.pending_count();
    let p_cnt_us = t_p.elapsed().as_secs_f64() * 1_000_000.0;
    assert_eq!(p_cnt, (N - N / 10) as usize);

    let t_top = Instant::now();
    let top50 = store2.pending(50);
    let top50_ms = t_top.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(top50.len(), 50);

    let t_cv = Instant::now();
    let cv = store2.completed_verdicts();
    let cv_ms = t_cv.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(cv.len(), (N / 10) as usize);

    let t_rc = Instant::now();
    let rc = store2.recent_completed(50);
    let rc_ms = t_rc.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(rc.len(), 50);

    let t_ps = Instant::now();
    let _ = store2.public_stats();
    let ps_ms = t_ps.elapsed().as_secs_f64() * 1000.0;

    let t_ps2 = Instant::now();
    let _ = store2.public_stats();
    let ps2_us = t_ps2.elapsed().as_secs_f64() * 1_000_000.0;

    println!(
        "[bench] queries: pending_count={p_cnt_us:.1} us | pending(50)={top50_ms:.2} ms | completed_verdicts={cv_ms:.2} ms | recent_completed(50)={rc_ms:.2} ms | public_stats cold={ps_ms:.2} ms cached={ps2_us:.1} us"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore]
fn bench_verdict_cache_load() {
    const N: u64 = 150_000;
    let dir = make_temp_dir("vc");
    let jsonl = dir.join("multron_cache.jsonl");
    let db_path = dir.join("multron_cache.db");
    let now = crate::cache::now_secs();
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = OFF;
             CREATE TABLE cache (sha BLOB PRIMARY KEY, verdict TEXT NOT NULL, threat TEXT, detail TEXT, score REAL NOT NULL, at INTEGER NOT NULL) WITHOUT ROWID;
             CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
        )
        .unwrap();
        let tx = conn.unchecked_transaction().unwrap();
        let mut st = tx
            .prepare_cached("INSERT INTO cache (sha, verdict, threat, detail, score, at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)")
            .unwrap();
        for i in 0..N {
            let sha = sha_bytes(i);
            st.execute(params![
                &sha[..],
                if i % 4 == 0 { "malicious" } else { "clean" },
                if i % 4 == 0 {
                    Some("Trojan.Win32.Gen")
                } else {
                    None
                },
                Some("static"),
                if i % 4 == 0 { 0.95f64 } else { 0.01f64 },
                now - (i % 86400) as i64,
            ])
            .unwrap();
        }
        drop(st);
        tx.commit().unwrap();
    }

    // OLD baseline: SQLite `ORDER BY at`.
    let t_old = Instant::now();
    {
        let conn = Connection::open(&db_path).unwrap();
        let mut st = conn
            .prepare("SELECT sha, verdict, threat, detail, score, at FROM cache ORDER BY at")
            .unwrap();
        let mut rows = st.query([]).unwrap();
        let mut count = 0usize;
        while let Some(r) = rows.next().unwrap() {
            let _: Vec<u8> = r.get(0).unwrap();
            let _: String = r.get(1).unwrap();
            count += 1;
        }
        assert_eq!(count, N as usize);
    }
    let old_ms = t_old.elapsed().as_secs_f64() * 1000.0;

    // NEW 1st-run: unsorted SQLite + RAM sort + write snapshot.
    let t_new1 = Instant::now();
    let c1 = crate::cache::VerdictCache::new(N as usize + 1000, 30, 24, Some(jsonl.clone()));
    let new1_ms = t_new1.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(c1.len(), N as usize);
    drop(c1);

    // NEW steady-state: binary snapshot load.
    let t_snap = Instant::now();
    let c2 = crate::cache::VerdictCache::new(N as usize + 1000, 30, 24, Some(jsonl));
    let snap_ms = t_snap.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(c2.len(), N as usize);

    println!(
        "[bench] verdict_cache ({N} rows): OLD ORDER BY={old_ms:.1} ms | NEW unsorted+snap write={new1_ms:.1} ms | NEW snap load={snap_ms:.1} ms ({:.1}x faster)",
        old_ms / snap_ms.max(0.001)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore]
fn bench_kept_files_walk() {
    const N: usize = 5_000;
    let dir = make_temp_dir("kept");
    let sub = dir.join("unknown").join("pe32");
    std::fs::create_dir_all(&sub).unwrap();
    for i in 0..N {
        let sha_hex = hex::encode_upper(sha_bytes(i as u64));
        std::fs::write(sub.join(format!("{sha_hex}_f{i}.exe")), b"MZtest").unwrap();
    }
    let eng = crate::engine_adapter::EngineAdapter::new(
        Some(dir.clone()),
        false,
        true,
        10,
        true,
        false,
        10,
        false,
        10,
    );
    let t_old = Instant::now();
    eng.run_kept_scan(false);
    eng.ensure_kept_index();
    let _ = eng.list_kept();
    let old_ms = t_old.elapsed().as_secs_f64() * 1000.0;

    // Cold 1-pass (delete snap first so it actually walks).
    let _ = std::fs::remove_file(dir.join("kept_index.snap"));
    let eng2 = crate::engine_adapter::EngineAdapter::new(
        Some(dir.clone()),
        false,
        true,
        10,
        true,
        false,
        10,
        false,
        10,
    );
    let t_new = Instant::now();
    let files = eng2.scan_and_build_kept_index(false);
    let new_ms = t_new.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(files.len(), N);

    // Warm snapshot load.
    let t_snap = Instant::now();
    let eng3 = crate::engine_adapter::EngineAdapter::new(
        Some(dir.clone()),
        false,
        true,
        10,
        true,
        false,
        10,
        false,
        10,
    );
    let snap_ms = t_snap.elapsed().as_secs_f64() * 1000.0;
    let total_files: u64 = eng3.kept_counts().iter().map(|c| c.1).sum();
    assert_eq!(total_files, N as u64);

    // O(1) kept_counts() vs old list_kept().
    let t_cnt_old = Instant::now();
    let _ = eng3.list_kept();
    let cnt_old_ms = t_cnt_old.elapsed().as_secs_f64() * 1000.0;
    let t_cnt_new = Instant::now();
    for _ in 0..1000 {
        let _ = std::hint::black_box(eng3.kept_counts());
    }
    let cnt_new_us = t_cnt_new.elapsed().as_secs_f64() * 1_000.0; // us per call (1000 calls)

    // O(1) find_kept() miss.
    let missing_sha = "F".repeat(64);
    let t_miss = Instant::now();
    for _ in 0..1000 {
        assert!(eng3.find_kept(&missing_sha).is_none());
    }
    let miss_us = t_miss.elapsed().as_secs_f64() * 1_000.0;

    println!(
        "[bench] kept_files ({N} files): OLD 3-pass={old_ms:.1} ms | NEW 1-pass={new_ms:.1} ms ({:.1}x) | NEW snap load={snap_ms:.1} ms ({:.1}x)",
        old_ms / new_ms.max(0.001),
        old_ms / snap_ms.max(0.001)
    );
    println!(
        "[bench] kept_counts ({N} files): OLD walk={cnt_old_ms:.1} ms | NEW O(1)={cnt_new_us:.2} us/call | find_kept miss={miss_us:.2} us/call"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore]
fn bench_keep_file_hot_path() {
    const TOTAL: usize = 5_000;
    const UNIQUE: usize = 500;
    let dir = make_temp_dir("keep_hot");
    let eng = crate::engine_adapter::EngineAdapter::new(
        Some(dir.clone()),
        false,
        true,
        10,
        true,
        true,
        10,
        false,
        10,
    );
    let shas: Vec<String> = (0..UNIQUE)
        .map(|i| hex::encode_upper(sha_bytes(i as u64 + 1000)))
        .collect();
    let payload = b"MZ\x90\x00test_pe_payload_bytes_for_keep_hot_path_benchmark";
    let t0 = Instant::now();
    for i in 0..TOTAL {
        let sha = &shas[i % UNIQUE];
        let res = crate::engine_adapter::ResultMessage {
            r#type: "result".into(),
            id: 0,
            timestamp: None,
            ecs: None,
            event: None,
            file: None,
            antivirus: None,
            threat_indicator: None,
            rule: None,
            verdict: "unknown".into(),
            threat: None,
            detail: None,
            score: 0.0,
            sha256: sha.clone(),
            scan_ms: 0,
            source: "scan".into(),
            extracted_objects: Vec::new(),
            signer: None,
            detections: Vec::new(),
        };
        eng.enqueue_keep_or_remove_for_bench(payload, &res, sha, &format!("sample_{i}.exe"));
    }
    let enqueue_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // Wait briefly for keep-writer to drain.
    let deadline = Instant::now() + std::time::Duration::from_secs(30);
    while eng.kept_files.load(std::sync::atomic::Ordering::Relaxed) < UNIQUE as i64
        && Instant::now() < deadline
    {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    // Give keep-writer a moment to finish any trailing duplicate jobs (there must be none).
    std::thread::sleep(std::time::Duration::from_millis(100));
    let on_disk = eng.list_kept();
    let mut seen = std::collections::HashSet::new();
    let mut dups = 0usize;
    for k in &on_disk {
        if !seen.insert(k.sha256.clone()) {
            dups += 1;
        }
    }
    assert_eq!(dups, 0, "duplicate files written for the same SHA-256!");
    assert_eq!(on_disk.len(), UNIQUE);
    println!(
        "[bench] keep_file_hot_path ({TOTAL} calls, {UNIQUE} unique): enqueue={enqueue_ms:.2} ms ({:.2} us/call), on_disk={}, dups={dups}",
        enqueue_ms * 1000.0 / TOTAL as f64,
        on_disk.len()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore]
fn bench_dataset_index_load() {
    const N: u64 = 200_000;
    let dir = make_temp_dir("ds");
    let db_path = dir.join("dataset_index.db");
    let snap_path = dir.join("dataset_index.snap");
    let mut lines = Vec::with_capacity(N as usize);
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = OFF;
             CREATE TABLE files (p TEXT PRIMARY KEY, s INTEGER NOT NULL, m INTEGER NOT NULL, h TEXT NOT NULL) WITHOUT ROWID;
             CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
        )
        .unwrap();
        let tx = conn.unchecked_transaction().unwrap();
        let mut st = tx
            .prepare_cached("INSERT INTO files (p, s, m, h) VALUES (?1, ?2, ?3, ?4)")
            .unwrap();
        for i in 0..N {
            let h = hex::encode_upper(sha_bytes(i));
            let p = format!(r"C:\dataset\malware\sub_{}\sample_{i}.exe", i % 64);
            st.execute(params![&p, 4096i64 + (i % 10000) as i64, 1730000000i64, &h])
                .unwrap();
            lines.push(crate::dataset::CacheLine {
                p,
                s: 4096 + (i % 10000),
                m: 1730000000,
                h,
            });
        }
        drop(st);
        tx.commit().unwrap();
    }

    let t_old = Instant::now();
    {
        let conn = Connection::open(&db_path).unwrap();
        let mut st = conn.prepare("SELECT p, s, m, h FROM files").unwrap();
        let mut rows = st.query([]).unwrap();
        let mut map = std::collections::HashMap::with_capacity(N as usize);
        while let Some(r) = rows.next().unwrap() {
            let p: String = r.get(0).unwrap();
            let s = r.get::<_, i64>(1).unwrap() as u64;
            let m = r.get::<_, i64>(2).unwrap() as u64;
            let h: String = r.get(3).unwrap();
            map.insert(p, (s, m, h));
        }
        assert_eq!(map.len(), N as usize);
    }
    let old_ms = t_old.elapsed().as_secs_f64() * 1000.0;

    let t_wr = Instant::now();
    crate::dataset::Dataset::write_cache_snap(&snap_path, 0, &lines).unwrap();
    let wr_ms = t_wr.elapsed().as_secs_f64() * 1000.0;

    let t_snap = Instant::now();
    let map = crate::dataset::Dataset::read_cache_snap(&snap_path, 0).unwrap();
    let snap_ms = t_snap.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(map.len(), N as usize);
    println!(
        "[bench] dataset_index ({N} rows): OLD SQLite={old_ms:.1} ms | snap write={wr_ms:.1} ms | NEW snap load={snap_ms:.1} ms ({:.1}x faster)",
        old_ms / snap_ms.max(0.001)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore]
fn bench_edr_db_warmup() {
    let dir = make_temp_dir("edr");
    let db_path = dir.join("edr_telemetry.db");
    let db = crate::edr_db::EdrDb::open(&db_path).unwrap();
    let mut events = Vec::with_capacity(1000);
    for batch in 0..50u64 {
        events.clear();
        for i in 0..1000u64 {
            let id = batch * 1000 + i;
            events.push(crate::edr_telemetry::StoredEdrEvent {
                id: 0,
                timestamp: 1730000000 + id,
                time_iso: "2026-12-23T00:00:00Z".into(),
                machine_id: format!("m{}", id % 5),
                event_type: if i % 10 == 0 {
                    "AGENT_PROC".into()
                } else {
                    "LLE_FILE".into()
                },
                pid: (id % 5000) as u32,
                process_name: "cmd.exe".into(),
                exe_path: r"C:\Windows\System32\cmd.exe".into(),
                details: None,
                raw: serde_json::json!({"k": id}),
            });
        }
        db.insert_edr_events(&mut events).unwrap();
    }
    let mut flows = Vec::with_capacity(1000);
    for batch in 0..10u64 {
        flows.clear();
        for i in 0..1000u64 {
            let id = batch * 1000 + i;
            flows.push(crate::edr_telemetry::StoredFlow {
                id: 0,
                timestamp: 1730000000 + id,
                time_iso: "2026-12-23T00:00:00Z".into(),
                machine_id: "m0".into(),
                pid: 100,
                process_name: "svchost.exe".into(),
                src_ip: "10.0.0.1".into(),
                src_port: 12345,
                dst_ip: "1.1.1.1".into(),
                dst_port: 443,
                protocol: "TCP".into(),
                hostname: None,
                dns_query: None,
                url: None,
                http_method: None,
                ja3: None,
                ja3s: None,
            });
        }
        db.insert_flows(&mut flows).unwrap();
    }
    let mut kc_rows = Vec::with_capacity(1000);
    for i in 0..10_000u64 {
        kc_rows.push(crate::edr_db::KillchainRow {
            key: format!("kc_key_{i}"),
            count: (i % 5) + 1,
            data: "{\"e\":1}".into(),
            date: "20261223".into(),
            time: "00:00:00".into(),
            event_type: "LLE_PROC".into(),
            exe: "cmd.exe".into(),
            search: "cmd.exe".into(),
        });
    }
    for chunk in kc_rows.chunks(1000) {
        db.merge_killchain("m0", "2026-12-23T00:00:00Z", chunk, &[])
            .unwrap();
    }
    drop(db);

    // Measure legacy full-table SQL scans.
    let conn = Connection::open(&db_path).unwrap();
    let t_old = Instant::now();
    let _: i64 = conn
        .query_row("SELECT COUNT(*) FROM edr_events", [], |r| r.get(0))
        .unwrap();
    let _: i64 = conn
        .query_row("SELECT COUNT(*) FROM flows", [], |r| r.get(0))
        .unwrap();
    let _: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM edr_events WHERE event_type >= 'AGENT_' AND event_type < 'AGENT`'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let _: (i64, i64) = conn
        .query_row(
            "SELECT COUNT(*), COALESCE(SUM(count), 0) FROM killchain_events",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let _: Vec<String> = conn
        .prepare(
            "SELECT machine FROM killchain_machines GROUP BY machine ORDER BY MAX(last_seen) DESC",
        )
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let old_ms = t_old.elapsed().as_secs_f64() * 1000.0;
    drop(conn);

    // Measure new O(1) persistent counters.
    let db2 = crate::edr_db::EdrDb::open(&db_path).unwrap();
    let t_new = Instant::now();
    let st = db2.stats().unwrap();
    let kt = db2.killchain_totals().unwrap();
    let km = db2.killchain_machines().unwrap();
    let new_us = t_new.elapsed().as_secs_f64() * 1_000_000.0;
    assert_eq!(st.total_events, 50_000);
    assert_eq!(st.total_sysops, 5_000);
    assert_eq!(st.total_flows, 10_000);
    assert_eq!(kt.0, 10_000);
    assert_eq!(km.len(), 1);
    println!(
        "[bench] edr_db_warmup (50k events, 10k flows, 10k kc): OLD scans={old_ms:.2} ms | NEW O(1)={new_us:.0} us ({:.0}x faster)",
        (old_ms * 1000.0) / new_us.max(1.0)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore]
fn bench_firewall_rules_cache() {
    const N: usize = 10_000;
    let dir = make_temp_dir("fw");
    let shipped = dir.join("shipped");
    let analyst = dir.join("analyst");
    let cache = dir.join("firewall_rules.cache");
    std::fs::create_dir_all(&shipped).unwrap();
    std::fs::create_dir_all(&analyst).unwrap();
    let mut yaml = String::from("rules:\n");
    for i in 0..N {
        yaml.push_str(&format!(
            "  - name: rule_{i}\n    protocol: http\n    action: block\n    domain:\n      domains:\n        - bad{i}.example.com\n    url:\n      patterns:\n        - \"/c2/{i}/*\"\n"
        ));
    }
    std::fs::write(shipped.join("rules.yaml"), &yaml).unwrap();

    let t_cold = Instant::now();
    let (n1, cached1) =
        crate::firewall_rules::bench_build_index_from_dirs(&shipped, &analyst, Some(&cache));
    let cold_ms = t_cold.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(n1, N);
    assert!(!cached1);

    let t_warm = Instant::now();
    let (n2, cached2) =
        crate::firewall_rules::bench_build_index_from_dirs(&shipped, &analyst, Some(&cache));
    let warm_ms = t_warm.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(n2, N);
    assert!(cached2);
    println!(
        "[bench] firewall_rules ({N} rules): COLD yaml={cold_ms:.1} ms | NEW cache={warm_ms:.1} ms ({:.1}x faster)",
        cold_ms / warm_ms.max(0.001)
    );
    let _ = std::fs::remove_dir_all(&dir);
}
