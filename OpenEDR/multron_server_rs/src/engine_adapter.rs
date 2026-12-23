use std::path::{Path, PathBuf};
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Instant;

use openedr_static::engine::StaticEngine;
use openedr_static::report::{ExtractedObject, StaticScanReport};
use openedr_static::signers::BinaryFuse32Filter;
use serde::{Deserialize, Serialize};

use crate::cache::Sha;

pub const ENGINE_NAME: &str = "VirusKov";

const EICAR_SHA256: &str = "275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F";

/// Pure Elasticsearch ECS (8.11+) result message for VirusKov.
/// Serializes only standard Elastic Common Schema fields over the wire.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResultMessage {
    pub r#type: String, // "result"
    pub id: i64,
    #[serde(rename = "@timestamp", skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecs: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub antivirus: Option<serde_json::Value>,
    #[serde(rename = "threat", skip_serializing_if = "Option::is_none")]
    pub threat_indicator: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<serde_json::Value>,

    // Internal engine state fields (not serialized or deserialized - no legacy wire fields)
    #[serde(default, skip)]
    pub verdict: String,
    #[serde(default, skip)]
    pub threat: Option<String>,
    #[serde(default, skip)]
    pub detail: Option<String>,
    #[serde(default, skip)]
    pub score: f64,
    #[serde(default, skip)]
    pub sha256: String,
    #[serde(default, skip)]
    pub scan_ms: i64,
    #[serde(default, skip)]
    pub source: String,
    #[serde(default, skip)]
    pub extracted_objects: Vec<ExtractedObject>,
    /// Authenticode signer seen by the engine (dashboard only, not sent to clients).
    #[serde(default, skip)]
    pub signer: Option<crate::threat_intel::SignerSummary>,
    /// Every signature that matched (dashboard only, not sent to clients).
    #[serde(default, skip)]
    pub detections: Vec<crate::threat_intel::DetectionRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineStatus {
    pub status: String, // "loading" | "ready" | "error"
    pub error: String,
    pub load_ms: i64,
    pub name: String,
    /// True while a hot reload is building the new engine in the background.
    #[serde(default)]
    pub reloading: bool,
    /// Result of the last hot reload ("" if none yet).
    #[serde(default)]
    pub reload_msg: String,
}

// Keep small-file bursts off scan workers. Queued file bytes remain independently
// capped below, so this raises metadata capacity without allowing an unbounded RAM queue.
const KEEP_QUEUE_CAPACITY: usize = 16_384;
const MAX_KEEP_QUEUE_BYTES: usize = 256 * 1024 * 1024;
const KEEP_TYPE_SNIFF_BYTES: usize = 16 * 1024;
const DISK_FREE_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(5);
const KEPT_SNAP_MAGIC: &[u8; 8] = b"KPIX\x01\0\0\0";

struct KeepJob {
    temp: Option<PathBuf>,
    data: Vec<u8>,
    type_sniff: Vec<u8>,
    size: u64,
    is_pe_or_apk: bool,
    verdict: String,
    xorfilter_hit: bool,
    sha: String,
    name: String,
    queued_bytes: Arc<AtomicUsize>,
    queued_jobs: Arc<AtomicUsize>,
    accounted_bytes: usize,
}

impl Drop for KeepJob {
    fn drop(&mut self) {
        if self.accounted_bytes > 0 {
            self.queued_bytes
                .fetch_sub(self.accounted_bytes, Ordering::Relaxed);
        }
        self.queued_jobs.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Queue pressure and synchronous disk fallback totals, exposed by `/api/memory`.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeepQueueStats {
    pub pending_jobs: usize,
    pub pending_bytes: usize,
    pub full_fallbacks: u64,
    pub memory_fallbacks: u64,
    pub synchronous_fallback_ms: u64,
}

pub struct EngineAdapter {
    engine: OnceLock<Arc<RwLock<StaticEngine>>>,
    error_msg: RwLock<String>,
    load_ms: AtomicI64,
    work_dir: Option<PathBuf>,
    file_seq: AtomicI64,
    keep_tx: OnceLock<std::sync::mpsc::SyncSender<KeepJob>>,
    keep_queued_bytes: Arc<AtomicUsize>,
    keep_queued_jobs: Arc<AtomicUsize>,
    keep_full_fallbacks: AtomicU64,
    keep_memory_fallbacks: AtomicU64,
    keep_sync_fallback_ms: AtomicU64,
    keep_pending: RwLock<std::collections::HashSet<String>>,
    malicious_sha256_xf: RwLock<Option<BinaryFuse32Filter>>,
    malicious_sha1_xf: RwLock<Option<BinaryFuse32Filter>>,
    malicious_md5_xf: RwLock<Option<BinaryFuse32Filter>>,
    xvirus_plain_md5: RwLock<std::collections::HashSet<String>>,
    whitelist_enabled: bool,
    keep_unknown: bool,
    pub keep_threats: bool,
    /// Keep clean PE / APK files (dashboard toggle, saved; `--keep-clean` turns it on).
    /// They have their own disk quota so they never crowd out unknown and threat files.
    pub keep_clean: AtomicBool,
    /// Keep files the TLSH smart whitelist called `possible_clean` (default on; dashboard
    /// toggle, saved in multron_server.json, `--no-keep-possible-clean`).
    pub keep_possible_clean: AtomicBool,
    /// Keep every file once, whatever its verdict or type: the only filter is that its
    /// SHA-256 is not kept yet, in any category (default on; dashboard toggle, saved;
    /// `--no-keep-all-unique`). The disk quotas still apply.
    pub keep_all_unique: AtomicBool,
    /// XOR-filter (BinaryFuse16) hash verdicts - the benign SHA-256 whitelist and the
    /// malicious hash filter - can be false positives. Their files are asked for once
    /// and kept in `xorfilter_clean/` / `xorfilter_malicious/` until an analyst confirms
    /// them (default on; dashboard toggle, saved; `--no-collect-xorfilter`).
    pub collect_xorfilter: AtomicBool,
    /// XOR-filter hits already asked for during this run (lower-case SHA-256), so a file
    /// that could not be kept (quota) is not requested again on every check.
    xf_requested: std::sync::Mutex<std::collections::HashSet<String>>,
    /// ML dataset folders (`dataset_paths.json`); None = off. See `dataset.rs`.
    /// ML datasets (`dataset_paths.json`); set after a seamless-update takeover when the
    /// server started in standby.
    pub dataset: OnceLock<Arc<crate::dataset::Dataset>>,
    /// LZMA2-compress kept files when space runs low (dashboard toggle, off by default).
    pub compress_low_disk: AtomicBool,
    pub low_disk_threshold_bytes: u64,
    pub kept_bytes: AtomicU64,
    pub keep_clean_limit_bytes: u64,
    pub kept_clean_bytes: AtomicU64,
    pub kept_files: AtomicI64,
    /// SHA-256 (upper case) -> path of every kept file, always live so writes made
    /// before startup scan completes are never dropped or stored a second time.
    kept_index: RwLock<std::collections::HashMap<String, PathBuf>>,
    /// True once `kept_index` was loaded from `kept_index.snap` or built by a walk.
    kept_index_warm: AtomicBool,
    /// Per-category `(files, bytes)` aligned with `KeptFile::CATEGORIES`.
    kept_cat_counts: RwLock<[(u64, u64); 7]>,
    kept_index_build: std::sync::Mutex<()>,
    /// Directories already created via `create_dir_all` so `keep-writer` avoids redundant syscalls.
    created_dirs: RwLock<std::collections::HashSet<PathBuf>>,
    /// Cached free disk space for `work_dir` (refreshed every 5s, decremented on write).
    disk_free_cache: std::sync::Mutex<Option<(Instant, u64)>>,
    /// Analyst ClamAV / HydraDragonSig signatures (analyst_signatures/), run after the main scan.
    pub analyst: crate::analyst_engine::AnalystEngine,
    /// Rules folder the engine was loaded from; reused by `reload_all`.
    rules_dir: RwLock<Option<PathBuf>>,
    reloading: AtomicBool,
    reload_msg: RwLock<String>,
}

impl EngineAdapter {
    pub fn new(
        work_dir: Option<PathBuf>,
        whitelist_enabled: bool,
        keep_unknown: bool,
        _keep_unknown_gb: u64,
        keep_threats: bool,
        keep_clean: bool,
        keep_clean_gb: u64,
        compress_low_disk: bool,
        low_disk_gb: u64,
    ) -> Arc<Self> {
        if let Some(ref dir) = work_dir {
            let _ = std::fs::create_dir_all(dir);
            for cat in KeptFile::CATEGORIES {
                let _ = std::fs::create_dir_all(dir.join(cat));
            }
        }
        // The ML dataset and leftover-upload / kept-file scan are started by main()
        // after the --handoff negotiation, when standby vs normal mode is known.
        // Doing either here blocked startup at ~1.8 MB RAM with zero output (before
        // engine.start_loading() could even begin) and risked deleting the old
        // server's in-flight uploads during a handoff standby.
        let (kept_map, kept_cat_counts, kept_warm, kept) = match work_dir.as_deref() {
            Some(d) => match try_load_kept_snap(d) {
                Some((m, cats, other_b, clean_b)) => {
                    let total_f = m.len() as i64;
                    (m, cats, true, (other_b, total_f, clean_b))
                }
                None => (
                    std::collections::HashMap::new(),
                    [(0u64, 0u64); 7],
                    false,
                    (0u64, 0i64, 0u64),
                ),
            },
            None => (
                std::collections::HashMap::new(),
                [(0u64, 0u64); 7],
                false,
                (0u64, 0i64, 0u64),
            ),
        };
        let dataset = OnceLock::new();

        let adapter = Arc::new(Self {
            engine: OnceLock::new(),
            error_msg: RwLock::new(String::new()),
            load_ms: AtomicI64::new(0),
            work_dir,
            file_seq: AtomicI64::new(0),
            keep_tx: OnceLock::new(),
            keep_queued_bytes: Arc::new(AtomicUsize::new(0)),
            keep_queued_jobs: Arc::new(AtomicUsize::new(0)),
            keep_full_fallbacks: AtomicU64::new(0),
            keep_memory_fallbacks: AtomicU64::new(0),
            keep_sync_fallback_ms: AtomicU64::new(0),
            keep_pending: RwLock::new(std::collections::HashSet::new()),
            malicious_sha256_xf: RwLock::new(None),
            malicious_sha1_xf: RwLock::new(None),
            malicious_md5_xf: RwLock::new(None),
            xvirus_plain_md5: RwLock::new(std::collections::HashSet::new()),
            whitelist_enabled,
            keep_unknown,
            keep_threats,
            keep_clean: AtomicBool::new(keep_clean),
            keep_possible_clean: AtomicBool::new(true),
            keep_all_unique: AtomicBool::new(true),
            collect_xorfilter: AtomicBool::new(true),
            xf_requested: std::sync::Mutex::new(std::collections::HashSet::new()),
            dataset,
            compress_low_disk: AtomicBool::new(compress_low_disk),
            low_disk_threshold_bytes: low_disk_gb * 1024 * 1024 * 1024,
            kept_bytes: AtomicU64::new(kept.0),
            keep_clean_limit_bytes: keep_clean_gb * 1024 * 1024 * 1024,
            kept_clean_bytes: AtomicU64::new(kept.2),
            rules_dir: RwLock::new(None),
            reloading: AtomicBool::new(false),
            reload_msg: RwLock::new(String::new()),
            kept_files: AtomicI64::new(kept.1),
            kept_index: RwLock::new(kept_map),
            kept_index_warm: AtomicBool::new(kept_warm),
            kept_cat_counts: RwLock::new(kept_cat_counts),
            kept_index_build: std::sync::Mutex::new(()),
            created_dirs: RwLock::new(std::collections::HashSet::new()),
            disk_free_cache: std::sync::Mutex::new(None),
            analyst: Default::default(),
        });
        let (tx, rx) = std::sync::mpsc::sync_channel::<KeepJob>(KEEP_QUEUE_CAPACITY);
        let _ = adapter.keep_tx.set(tx);
        let weak = Arc::downgrade(&adapter);
        let _ = std::thread::Builder::new()
            .name("keep-writer".into())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    if let Some(a) = weak.upgrade() {
                        a.keep_or_remove_inner(
                            job.temp.as_deref(),
                            &job.data,
                            &job.type_sniff,
                            job.size,
                            job.is_pe_or_apk,
                            &job.verdict,
                            job.xorfilter_hit,
                            &job.sha,
                            &job.name,
                        );
                        a.keep_pending
                            .write()
                            .unwrap()
                            .remove(&job.sha.to_ascii_uppercase());
                    } else if let Some(ref p) = job.temp {
                        let _ = std::fs::remove_file(p);
                    }
                }
            });
        adapter
    }

    pub fn start_loading(self: &Arc<Self>, custom_rules_dir: Option<PathBuf>) {
        let adapter = Arc::clone(self);
        std::thread::Builder::new()
            .name("engine-load".into())
            .stack_size(64 * 1024 * 1024)
            .spawn(move || {
                let started = Instant::now();
                let rules_dir = resolve_rules_dir(custom_rules_dir);
                eprintln!("[engine] loading from: {}", rules_dir.display());
                *adapter.rules_dir.write().unwrap() = Some(rules_dir.clone());

                // The XOR filters and the plain MD5 list are independent file reads;
                // load them on side threads while StaticEngine::init (the long pole)
                // runs on this thread, instead of one after another.
                let (sha256_xf, sha1_xf, md5_xf, xvirus, init) = std::thread::scope(|s| {
                    let h256 =
                        s.spawn(|| load_filter(&rules_dir, "malicious_sha256.xf", "SHA-256"));
                    let h1 = s.spawn(|| load_filter(&rules_dir, "malicious_sha1.xf", "SHA-1"));
                    let h5 = s.spawn(|| load_filter(&rules_dir, "malicious_md5.xf", "MD5"));
                    let hxv = s.spawn(|| load_plain_xvirus_md5(&rules_dir));
                    let init = std::panic::catch_unwind(|| StaticEngine::init(&rules_dir));
                    (
                        h256.join().unwrap_or(None),
                        h1.join().unwrap_or(None),
                        h5.join().unwrap_or(None),
                        hxv.join().unwrap_or_default(),
                        init,
                    )
                });
                *adapter.malicious_sha256_xf.write().unwrap() = sha256_xf;
                *adapter.malicious_sha1_xf.write().unwrap() = sha1_xf;
                *adapter.malicious_md5_xf.write().unwrap() = md5_xf;
                *adapter.xvirus_plain_md5.write().unwrap() = xvirus;

                match init {
                    Ok(mut engine) => {
                        load_analyst_yara_into(&mut engine);
                        load_analyst_rules_into(&mut engine);
                        adapter.analyst.reload();
                        let elapsed = started.elapsed().as_millis() as i64;
                        adapter.load_ms.store(elapsed, Ordering::Relaxed);
                        if adapter.whitelist_enabled && !engine.benign_whitelist_loaded() {
                            eprintln!("[engine] benign_sha256.xf not found in xorfilter_rules, hash whitelist is off");
                        }
                        let _ = adapter.engine.set(Arc::new(RwLock::new(engine)));
                        eprintln!("[engine] ready in {} ms", elapsed);
                    }
                    Err(_) => {
                        *adapter.error_msg.write().unwrap() = "engine failed to load (panic in init)".into();
                        eprintln!("[engine] failed to load");
                    }
                }
            })
            .expect("cannot start engine loader");
    }

    /// Seamless update standby: starts indexing the ML datasets read-only while the
    /// running server is still up; writes wait for `after_takeover`.
    pub fn start_dataset_standby(&self) -> Option<std::thread::JoinHandle<()>> {
        if self.dataset.get().is_some() {
            return None;
        }
        let (d, handle) = crate::dataset::Dataset::load_standby()?;
        let _ = self.dataset.set(d);
        Some(handle)
    }

    /// Fast cleanup of interrupted temporary upload files in the work folder root
    /// right after the old server exits and before the scan listener starts.
    pub fn cleanup_leftover_temp_files(&self) {
        if let Some(dir) = self.work_dir.as_ref() {
            delete_leftover_temp_files(dir);
        }
    }

    /// Single-pass walk of `multron_incoming`: optionally cleans leftover temp files,
    /// counts kept files & bytes (using `DirEntry::metadata` with zero extra `stat()`),
    /// populates `self.kept_index`, and returns all discovered `KeptFile`s so callers
    /// like `startup_upkeep` never re-walk the directory tree.
    pub fn scan_and_build_kept_index(&self, remove_leftovers: bool) -> Vec<KeptFile> {
        let Some(dir) = self.work_dir.as_ref() else {
            return Vec::new();
        };
        let t = Instant::now();
        for cat in KeptFile::CATEGORIES {
            self.ensure_dir_cached(&dir.join(cat));
        }
        if remove_leftovers {
            delete_leftover_temp_files(dir);
        }
        let files = self.list_kept();
        let mut bytes_other = 0u64;
        let mut bytes_clean = 0u64;
        let mut cat_counts = [(0u64, 0u64); 7];
        let mut idx = std::collections::HashMap::with_capacity(files.len());
        for k in &files {
            if k.category == "clean" {
                bytes_clean += k.size;
            } else {
                bytes_other += k.size;
            }
            if let Some(ci) = cat_index(k.category) {
                cat_counts[ci].0 += 1;
                cat_counts[ci].1 += k.size;
            }
            idx.entry(k.sha256.clone()).or_insert_with(|| k.path.clone());
        }
        let total_files = files.len() as i64;
        {
            let mut g = self.kept_index.write().unwrap();
            // Keep any live entries recorded during the walk that weren't in the snapshot yet.
            for (sha, path) in g.drain() {
                idx.entry(sha).or_insert(path);
            }
            *g = idx;
        }
        *self.kept_cat_counts.write().unwrap() = cat_counts;
        self.kept_bytes.store(bytes_other, Ordering::Relaxed);
        self.kept_files.store(total_files, Ordering::Relaxed);
        self.kept_clean_bytes.store(bytes_clean, Ordering::Relaxed);
        self.kept_index_warm.store(true, Ordering::Release);
        save_kept_snap(dir, &files);
        eprintln!(
            "[startup] kept single-pass index: {} files ({:.1} MB, clean {:.1} MB) in {:.2}s",
            total_files,
            bytes_other as f64 / (1024.0 * 1024.0),
            bytes_clean as f64 / (1024.0 * 1024.0),
            t.elapsed().as_secs_f64()
        );
        files
    }

    /// Counts kept files (and optionally deletes leftover temp uploads) synchronously.
    pub fn run_kept_scan(&self, remove_leftovers: bool) {
        let Some(dir) = self.work_dir.clone() else {
            return;
        };
        let t = Instant::now();
        let kept = remove_leftover_uploads(&dir, remove_leftovers);
        if kept.0 > 0 {
            self.kept_bytes.fetch_add(kept.0, Ordering::Relaxed);
        }
        if kept.1 > 0 {
            self.kept_files.fetch_add(kept.1, Ordering::Relaxed);
        }
        if kept.2 > 0 {
            self.kept_clean_bytes.fetch_add(kept.2, Ordering::Relaxed);
        }
        eprintln!(
            "[startup] kept files counted: {} files ({:.1} MB, clean {:.1} MB) in {:.2}s",
            kept.1,
            kept.0 as f64 / (1024.0 * 1024.0),
            kept.2 as f64 / (1024.0 * 1024.0),
            t.elapsed().as_secs_f64()
        );
    }

    /// Counts kept files (and optionally deletes leftover temp uploads) in the
    /// background so startup never blocks silently before `engine.start_loading()`.
    pub fn start_kept_scan(self: &Arc<Self>, remove_leftovers: bool) {
        if self.work_dir.is_none() {
            return;
        }
        let adapter = Arc::clone(self);
        let _ = std::thread::Builder::new()
            .name("kept-scan".into())
            .spawn(move || adapter.run_kept_scan(remove_leftovers));
    }

    /// Seamless update, after takeover: finishes the deferred ML dataset writes and
    /// cleans leftover temp uploads in the background without blocking the scan listener.
    pub fn after_takeover(&self) {
        if let Some(dir) = self.work_dir.clone() {
            let _ = std::thread::Builder::new()
                .name("leftover-clean".into())
                .spawn(move || delete_leftover_temp_files(&dir));
        }
        if let Some(d) = self.dataset.get() {
            d.finalize_takeover();
        } else if let Some(d) = crate::dataset::Dataset::load() {
            let _ = self.dataset.set(d);
        }
    }

    /// Folder the engine loads its rules from (`database/`, `yara_rules/`,
    /// `hydradragonsig_rules/`, ...). None until loading starts.
    pub fn rules_dir(&self) -> Option<PathBuf> {
        self.rules_dir.read().unwrap().clone()
    }

    /// Every signature byte range in `data` (shipped ClamAV / YARA-X / HydraDragonSig
    /// and the analyst signatures) as `(engine, signature, start, end)`, at most
    /// `limit`. For in-place disinfection; empty while the engine loads.
    pub fn match_ranges(
        &self,
        data: &[u8],
        name: &str,
        limit: usize,
    ) -> Vec<(&'static str, String, usize, usize)> {
        let mut out = match self.engine.get().and_then(|e| e.read().ok()) {
            Some(e) => e.match_ranges(data, name, limit),
            None => Vec::new(),
        };
        out.extend(
            self.analyst
                .match_ranges(data, name, limit.saturating_sub(out.len())),
        );
        out
    }

    /// Why `data` is detected: every shipped and analyst signature match explained
    /// (`StaticEngine::explain_matches`, `AnalystEngine::explain`), YARA rules with
    /// their rule file / line and source text from `yara_rules/`. Empty while the
    /// engine loads.
    pub fn explain_matches(
        &self,
        data: &[u8],
        name: &str,
        max_ranges: usize,
    ) -> Vec<openedr_static::engine::MatchExplain> {
        let mut out = match self.engine.get().and_then(|e| e.read().ok()) {
            Some(e) => e.explain_matches(data, name, max_ranges),
            None => Vec::new(),
        };
        out.extend(self.analyst.explain(data, name, max_ranges));
        if let Some(dir) = self.rules_dir() {
            let wanted: Vec<String> = out
                .iter()
                .filter(|m| m.engine == "YARA")
                .map(|m| m.rule.clone())
                .collect();
            if !wanted.is_empty() {
                let found = find_yara_rules(&dir, &wanted);
                for m in out.iter_mut().filter(|m| m.engine == "YARA") {
                    if let Some((file, line, text)) = found.get(&m.rule) {
                        m.source = Some(file.clone());
                        m.line = Some(*line);
                        m.definition = Some(text.clone());
                    }
                }
            }
        }
        // Strongest first: what decided the verdict is at the top.
        out.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        out
    }

    pub fn ready(&self) -> bool {
        self.engine.get().is_some()
    }

    /// Every kept upload: `<work>/<category>/<SHA256>_<name>[.xz]`, plus old-style
    /// `<prefix><SHA256>_<name>` files left in the work folder itself.
    pub fn list_kept(&self) -> Vec<KeptFile> {
        let Some(dir) = self.work_dir.as_ref() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut push_dir = |rd: std::fs::ReadDir, cat: Option<&'static str>, check_file: bool| {
            for e in rd.flatten() {
                if check_file && !e.file_type().is_ok_and(|t| t.is_file()) {
                    continue;
                }
                if let Some(mut k) = KeptFile::parse(e.path(), cat) {
                    k.size = e.metadata().map(|m| m.len()).unwrap_or(0);
                    out.push(k);
                }
            }
        };
        for cat in KeptFile::CATEGORIES {
            let cat_dir = dir.join(cat);
            if let Ok(rd) = std::fs::read_dir(&cat_dir) {
                push_dir(rd, Some(cat), false);
            }
            // Sorted by ClamAV file type: `<category>/<type>/` (`sort_kept_by_type`).
            for sub in type_dirs(&cat_dir) {
                if let Ok(rd) = std::fs::read_dir(sub) {
                    push_dir(rd, Some(cat), false);
                }
            }
        }
        // `threat/` from an earlier build that did not split malicious and suspicious
        // (sorted by `sort_legacy_kept`, malicious until then).
        if let Ok(rd) = std::fs::read_dir(dir.join(KeptFile::LEGACY_THREAT_DIR)) {
            push_dir(rd, Some("malicious"), false);
        }
        if let Ok(rd) = std::fs::read_dir(dir) {
            push_dir(rd, None, true);
        }
        out
    }

    /// The kept file of `sha_upper`, through the kept index: walking every category
    /// folder per file made a bulk rescan quadratic in the number of kept files.
    /// Not in the index (put there by hand, by another build): walks once and remembers it.
    pub fn find_kept(&self, sha_upper: &str) -> Option<KeptFile> {
        let Some(path) = self.kept_path_of(sha_upper) else {
            if self.kept_index_warm.load(Ordering::Acquire) {
                return None;
            }
            let k = self.find_kept_walk(sha_upper)?;
            self.kept_index_set(&k.sha256, &k.path);
            return Some(k);
        };
        let cat = category_dir_of(&path).or_else(|| {
            let parent = path.parent()?.file_name()?.to_str()?;
            (parent == KeptFile::LEGACY_THREAT_DIR).then_some("malicious")
        });
        KeptFile::parse(path, cat)
    }

    /// `find_kept` by walking the folders (the index missed or is stale).
    fn find_kept_walk(&self, sha_upper: &str) -> Option<KeptFile> {
        self.list_kept()
            .into_iter()
            .find(|k| k.sha256.eq_ignore_ascii_case(sha_upper))
    }

    /// Bytes of a kept upload (any category, plain or `.xz`).
    pub fn read_kept_sample(&self, sha_upper: &str) -> Option<Vec<u8>> {
        self.find_kept(sha_upper)?.read()
    }

    /// Bytes of a kept upload through the kept index (`kept_path_of`), for many
    /// lookups in a row; `read_kept_sample` lists every kept file each time.
    pub fn read_kept_indexed(&self, sha: &str) -> Option<Vec<u8>> {
        let p = self.kept_path_of(sha)?;
        KeptFile::parse(p.clone(), category_dir_of(&p))?.read()
    }

    /// Where this sample is kept, if it is (one stat call after the first walk).
    /// Whether the file of `sha` is kept here (through the kept index; cheap).
    pub fn is_kept(&self, sha: &str) -> bool {
        self.kept_path_of(sha).is_some()
    }

    /// Fast non-blocking check: true if the sample is queued to be written by
    /// `keep-writer` or already present in the warmed `kept_index`. Never blocks
    /// async workers on `ensure_kept_index()`, `Path::exists()`, or directory walks.
    pub fn is_kept_fast(&self, sha: &str) -> bool {
        let sha = sha.to_ascii_uppercase();
        if self.keep_pending.read().unwrap().contains(&sha) {
            return true;
        }
        self.kept_index.read().unwrap().contains_key(&sha)
    }

    /// Fast in-memory check against `kept_index` (no per-file `Path::exists()` or
    /// directory re-walk). Use in bulk loops (`ABSENT_UNKNOWN`, `sync_review_queue`,
    /// `prune_queue_without_file`) after `ensure_kept_index()`.
    pub fn is_kept_in_index(&self, sha: &str) -> bool {
        self.ensure_kept_index();
        let sha = sha.to_ascii_uppercase();
        self.kept_index.read().unwrap().contains_key(&sha)
    }

    pub fn is_kept_index_warm(&self) -> bool {
        self.kept_index_warm.load(Ordering::Acquire)
    }

    pub fn ensure_kept_index(&self) {
        if self.kept_index_warm.load(Ordering::Acquire) {
            return;
        }
        let _build = self.kept_index_build.lock().unwrap();
        if self.kept_index_warm.load(Ordering::Acquire) {
            return;
        }
        let t = Instant::now();
        let files = self.list_kept();
        let mut m = std::collections::HashMap::with_capacity(files.len());
        let mut cat_counts = [(0u64, 0u64); 7];
        let (mut bytes_other, mut bytes_clean) = (0u64, 0u64);
        for k in &files {
            if k.category == "clean" {
                bytes_clean += k.size;
            } else {
                bytes_other += k.size;
            }
            if let Some(ci) = cat_index(k.category) {
                cat_counts[ci].0 += 1;
                cat_counts[ci].1 += k.size;
            }
            m.entry(k.sha256.clone()).or_insert_with(|| k.path.clone());
        }
        let count = m.len();
        {
            let mut g = self.kept_index.write().unwrap();
            for (sha, path) in g.drain() {
                m.entry(sha).or_insert(path);
            }
            *g = m;
        }
        *self.kept_cat_counts.write().unwrap() = cat_counts;
        self.kept_bytes.store(bytes_other, Ordering::Relaxed);
        self.kept_files.store(files.len() as i64, Ordering::Relaxed);
        self.kept_clean_bytes.store(bytes_clean, Ordering::Relaxed);
        self.kept_index_warm.store(true, Ordering::Release);
        if let Some(dir) = self.work_dir.as_ref() {
            save_kept_snap(dir, &files);
        }
        eprintln!(
            "[startup] kept_index built ({count} files) in {:.2}s",
            t.elapsed().as_secs_f64()
        );
    }

    /// Pure RAM lookup in `kept_index` with zero disk `stat()` syscalls.
    fn kept_path_in_mem(&self, sha: &str) -> Option<PathBuf> {
        let sha = sha.to_ascii_uppercase();
        self.kept_index.read().unwrap().get(&sha).cloned()
    }

    fn kept_path_of(&self, sha: &str) -> Option<PathBuf> {
        let sha = sha.to_ascii_uppercase();
        self.ensure_kept_index();
        let p = self.kept_index.read().unwrap().get(&sha).cloned()?;
        if p.exists() {
            return Some(p);
        }
        // Removed externally: drop the stale entry without triggering a full HDD walk.
        self.kept_index.write().unwrap().remove(&sha);
        None
    }

    pub(crate) fn kept_index_set(&self, sha: &str, path: &Path) {
        self.kept_index
            .write()
            .unwrap()
            .insert(sha.to_ascii_uppercase(), path.to_path_buf());
    }

    pub(crate) fn record_kept_file(&self, sha: &str, path: &Path, category: &str, size: u64) {
        self.kept_index_set(sha, path);
        if let Some(ci) = cat_index(category) {
            let mut cats = self.kept_cat_counts.write().unwrap();
            cats[ci].0 += 1;
            cats[ci].1 += size;
        }
        let used = if category == "clean" {
            &self.kept_clean_bytes
        } else {
            &self.kept_bytes
        };
        used.fetch_add(size, Ordering::Relaxed);
        self.kept_files.fetch_add(1, Ordering::Relaxed);
        self.note_disk_written(size);
    }

    fn ensure_dir_cached(&self, dir: &Path) {
        if self.created_dirs.read().unwrap().contains(dir) {
            return;
        }
        let _ = std::fs::create_dir_all(dir);
        self.created_dirs.write().unwrap().insert(dir.to_path_buf());
    }

    fn cached_available_disk_space_bytes(&self, dir: &Path) -> Option<u64> {
        {
            let g = self.disk_free_cache.lock().unwrap();
            if let Some((at, free)) = *g {
                if at.elapsed() < DISK_FREE_CACHE_TTL {
                    return Some(free);
                }
            }
        }
        let free = get_available_disk_space_bytes(dir)?;
        *self.disk_free_cache.lock().unwrap() = Some((Instant::now(), free));
        Some(free)
    }

    fn note_disk_written(&self, bytes: u64) {
        let mut g = self.disk_free_cache.lock().unwrap();
        if let Some((_, ref mut free)) = *g {
            *free = free.saturating_sub(bytes);
        }
    }

    /// Removes extra copies of the same sample (the same SHA-256 kept more than once:
    /// under another file name, in two category folders, or plain and `.xz`). The copy
    /// in the folder of its current verdict stays; otherwise the plain one, then the
    /// newest. Returns (files removed, bytes freed).
    pub fn dedupe_kept(&self, verdict_of: impl Fn(&str) -> Option<String>) -> (u64, u64) {
        self.dedupe_kept_from(self.list_kept(), verdict_of)
    }

    pub fn dedupe_kept_from(
        &self,
        files: Vec<KeptFile>,
        verdict_of: impl Fn(&str) -> Option<String>,
    ) -> (u64, u64) {
        let mut by_sha: std::collections::HashMap<String, Vec<KeptFile>> =
            std::collections::HashMap::with_capacity(files.len());
        for k in files {
            by_sha.entry(k.sha256.clone()).or_default().push(k);
        }
        let (mut removed, mut bytes) = (0u64, 0u64);
        let mut updated = std::collections::HashMap::with_capacity(by_sha.len());
        let mut cat_counts = [(0u64, 0u64); 7];
        let (mut bytes_other, mut bytes_clean) = (0u64, 0u64);
        for (sha, copies) in by_sha {
            if copies.len() == 1 {
                let k = copies.into_iter().next().unwrap();
                if k.category == "clean" {
                    bytes_clean += k.size;
                } else {
                    bytes_other += k.size;
                }
                if let Some(ci) = cat_index(k.category) {
                    cat_counts[ci].0 += 1;
                    cat_counts[ci].1 += k.size;
                }
                updated.insert(sha, k.path);
                continue;
            }
            let want = verdict_of(&sha).map(|v| KeptFile::category_for(&v));
            let mtime = |k: &KeptFile| std::fs::metadata(&k.path).and_then(|m| m.modified()).ok();
            let Some(keep) = copies
                .iter()
                .max_by_key(|k| {
                    (
                        Some(k.category) == want && !k.legacy,
                        !k.xz,
                        !k.legacy,
                        mtime(k),
                    )
                })
                .cloned()
            else {
                continue;
            };
            for k in copies.iter().filter(|k| k.path != keep.path) {
                if let Some(n) = self.forget_kept(k) {
                    removed += 1;
                    bytes += n;
                }
            }
            if keep.category == "clean" {
                bytes_clean += keep.size;
            } else {
                bytes_other += keep.size;
            }
            if let Some(ci) = cat_index(keep.category) {
                cat_counts[ci].0 += 1;
                cat_counts[ci].1 += keep.size;
            }
            updated.insert(sha, keep.path);
        }
        let total = updated.len() as i64;
        *self.kept_index.write().unwrap() = updated;
        *self.kept_cat_counts.write().unwrap() = cat_counts;
        self.kept_bytes.store(bytes_other, Ordering::Relaxed);
        self.kept_files.store(total, Ordering::Relaxed);
        self.kept_clean_bytes.store(bytes_clean, Ordering::Relaxed);
        self.kept_index_warm.store(true, Ordering::Release);
        (removed, bytes)
    }

    /// ML dataset copies of kept uploads: the server-written `<SHA256>.<ext>` copies in
    /// the dataset folders whose content is in multron_incoming (which keeps the file
    /// with its telemetry). Counted (`dry_run`) or removed; multron_incoming is not
    /// touched. Err while the dataset is off or still indexing. Returns (files, bytes).
    /// `human`: SHA-256 of samples with an analyst verdict (clean / malicious). Their
    /// ML dataset copies are the human labels the models train on, so they are never
    /// moved out, even though the same file is also in multron_incoming.
    pub fn remove_dataset_copies_of_kept(
        &self,
        dry_run: bool,
        human: &std::collections::HashSet<String>,
    ) -> Result<(u64, u64), String> {
        let ds = self
            .dataset
            .get()
            .ok_or("ML datasets are off (no dataset_paths.json)")?;
        let kept: std::collections::HashSet<String> = self
            .list_kept()
            .into_iter()
            .map(|k| k.sha256.to_ascii_uppercase())
            .filter(|s| !human.contains(s))
            .collect();
        ds.remove_copies_of_kept(&kept, dry_run)
            .ok_or_else(|| "the ML dataset is still indexing, try again in a moment".to_string())
    }

    /// Type folder for `data`, from the content only (never the file name):
    /// the HydraDragonSig file type first (`javascript`, `powershell`, `pe64`, `apk`,
    /// `jar`, ...), then, where HydraDragonSig only says text / archive / unknown, the
    /// ClamAV file type (hydradragonclamav `.ftm` magic and built-in typing: `msexe`,
    /// `rar`, `html`, `text_ascii`, ...). None for an unknown type.
    fn file_type_folder(&self, data: &[u8]) -> Option<String> {
        // Skip full YARA-X parser check on tiny, huge, or binary files.
        if data.len() >= 16
            && data.len() <= 2 * 1024 * 1024
            && !data[..data.len().min(512)].contains(&0)
            && openedr_static::engine::is_yara_rule_source(data, "")
        {
            return Some("yara_rules".to_string());
        }
        if let Some(t) = hydradragonsig_type(data) {
            return Some(t);
        }
        // Electron .asar has no ClamAV type (it lands in html/ because of its JSON
        // header): use the extractor's detection, the same one that unpacks it.
        if hydradragonextractor::detect_format(data) == Some("asar") {
            return Some("asar".to_string());
        }
        let engine = self.engine.get()?.read().ok()?;
        type_folder(&engine.clamav_file_type(data)?)
    }

    /// Sorts every kept upload into `<category>/<type>/` by its HydraDragonSig /
    /// ClamAV file type (`file_type_folder`; `.xz` files are unpacked to look). Files already in the
    /// right folder stay; a file of unknown type moves back to the category folder.
    /// Nothing is overwritten. Returns how many files moved per type folder ("other"
    /// = unknown type) and how many were already in place ("unchanged").
    /// Unpacks every `.xz` kept file (written when disk space was low) to the plain
    /// file next to it, then deletes the `.xz`. Lossless: the `.xz` is deleted only
    /// after the unpacked content's SHA-256 matches the one in its name (an existing
    /// plain file with the same content counts as unpacked). Stops when free disk space
    /// would drop under the low-disk threshold. Files that fail stay as they are.
    pub fn unpack_kept_xz(&self) -> XzUnpack {
        use sha2::Digest;
        let mut r = XzUnpack::default();
        let Some(dir) = self.work_dir.as_ref() else {
            return r;
        };
        for k in self.list_kept() {
            if !k.xz || k.legacy {
                continue;
            }
            let xz_len = std::fs::metadata(&k.path).map(|m| m.len()).unwrap_or(0);
            let Some(data) = k.read() else {
                r.failed += 1;
                continue;
            };
            if !hex::encode_upper(sha2::Sha256::digest(&data)).eq_ignore_ascii_case(&k.sha256) {
                eprintln!(
                    "[kept] {} does not unpack to its SHA-256, left as it is",
                    k.path.display()
                );
                r.failed += 1;
                continue;
            }
            let Some(parent) = k.path.parent() else {
                continue;
            };
            let target = parent.join(format!("{}_{}", k.sha256, k.name));
            let already = std::fs::read(&target)
                .map(|d| {
                    hex::encode_upper(sha2::Sha256::digest(&d)).eq_ignore_ascii_case(&k.sha256)
                })
                .unwrap_or(false);
            if !already {
                if target.exists() {
                    // Another file under that name: never overwritten.
                    r.failed += 1;
                    continue;
                }
                if let Some(free) = get_available_disk_space_bytes(dir) {
                    if free < data.len() as u64 + self.low_disk_threshold_bytes {
                        r.stopped_low_disk = true;
                        break;
                    }
                }
                let tmp = parent.join(format!("{}_{}.unpacking", k.sha256, k.name));
                if std::fs::write(&tmp, &data).is_err() || std::fs::rename(&tmp, &target).is_err() {
                    let _ = std::fs::remove_file(&tmp);
                    r.failed += 1;
                    continue;
                }
            }
            if std::fs::remove_file(&k.path).is_err() {
                r.failed += 1;
                continue;
            }
            self.kept_index_set(&k.sha256, &target);
            let used = if k.category == "clean" {
                &self.kept_clean_bytes
            } else {
                &self.kept_bytes
            };
            if !already {
                used.fetch_add(data.len() as u64, Ordering::Relaxed);
            }
            sub_u64(used, xz_len);
            if let Some(ci) = cat_index(k.category) {
                let mut cats = self.kept_cat_counts.write().unwrap();
                cats[ci].1 = cats[ci].1.saturating_sub(xz_len);
                if !already {
                    cats[ci].1 += data.len() as u64;
                }
            }
            r.unpacked += 1;
            r.bytes_added += (data.len() as u64).saturating_sub(xz_len);
        }
        r
    }

    pub fn sort_kept_by_type(&self) -> Result<std::collections::BTreeMap<String, u64>, String> {
        let mut counts: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
        let Some(dir) = self.work_dir.as_ref() else {
            return Ok(counts);
        };
        if self.engine.get().is_none() {
            return Err("the engine is still loading, try again in a moment".into());
        }
        for k in self.list_kept() {
            if k.legacy {
                continue;
            }
            let data = if k.xz {
                k.read()
            } else {
                use std::io::Read;
                std::fs::File::open(&k.path).ok().and_then(|f| {
                    let mut buf = Vec::new();
                    f.take(16 * 1024 * 1024)
                        .read_to_end(&mut buf)
                        .ok()
                        .map(|_| buf)
                })
            };
            let kind = data.as_deref().and_then(|d| self.file_type_folder(d));
            if kind == k.kind_dir() {
                *counts.entry("unchanged".into()).or_default() += 1;
                continue;
            }
            let to = match &kind {
                Some(t) => dir.join(k.category).join(t),
                None => dir.join(k.category),
            };
            let _ = std::fs::create_dir_all(&to);
            let target = to.join(k.file_name());
            if target.exists() || std::fs::rename(&k.path, &target).is_err() {
                *counts.entry("unchanged".into()).or_default() += 1;
                continue;
            }
            self.kept_index_set(&k.sha256, &target);
            // The type folder it left, if now empty (remove_dir fails when not).
            if k.kind_dir().is_some() {
                if let Some(old) = k.path.parent() {
                    let _ = std::fs::remove_dir(old);
                }
            }
            *counts
                .entry(kind.unwrap_or_else(|| "other".into()))
                .or_default() += 1;
        }
        Ok(counts)
    }

    /// Moves a kept upload to the folder of its new verdict (after a rescan).
    pub fn relabel_kept(&self, sha_upper: &str, verdict: &str) {
        self.relabel_kept_to(sha_upper, KeptFile::category_for(verdict));
    }

    /// Moves a kept file to the folder `cat` (see `KeptFile::category_for_result`).
    pub fn relabel_kept_to(&self, sha_upper: &str, cat: &'static str) {
        if let Some(k) = self.find_kept(sha_upper) {
            self.move_kept(&k, cat);
        }
    }

    /// `relabel_kept` for many files with one walk of the folders (human verdicts:
    /// bulk whitelists, startup). `items` are (SHA-256, verdict). Returns files moved.
    pub fn relabel_many(&self, items: &[(String, String)]) -> usize {
        if items.is_empty() || self.work_dir.is_none() {
            return 0;
        }
        let kept: std::collections::HashMap<String, KeptFile> = self
            .list_kept()
            .into_iter()
            .map(|k| (k.sha256.clone(), k))
            .collect();
        items
            .iter()
            .filter_map(|(sha, verdict)| kept.get(&sha.to_ascii_uppercase()).map(|k| (k, verdict)))
            .filter(|(k, verdict)| self.move_kept(k, KeptFile::category_for(verdict)))
            .count()
    }

    /// Moves a kept file into the folder of `cat`, moving its bytes between the clean
    /// quota and the shared one when needed. True when it moved.
    fn move_kept(&self, k: &KeptFile, cat: &'static str) -> bool {
        let Some(dir) = self.work_dir.as_ref() else {
            return false;
        };
        if k.category == cat && !k.legacy {
            return false;
        }
        let cat_dir = match k.kind_dir() {
            Some(kind) => dir.join(cat).join(kind),
            None => dir.join(cat),
        };
        let target = cat_dir.join(k.file_name());
        self.ensure_dir_cached(&cat_dir);
        if target.exists() {
            // Already there (the same SHA-256 and name): this one is a duplicate.
            self.forget_kept(k);
            self.kept_index_set(&k.sha256, &target);
            return true;
        }
        if std::fs::rename(&k.path, &target).is_err() {
            return false;
        }
        self.kept_index_set(&k.sha256, &target);
        let len = std::fs::metadata(&target).map(|m| m.len()).unwrap_or(k.size);
        {
            let mut cats = self.kept_cat_counts.write().unwrap();
            if let Some(from_ci) = cat_index(k.category) {
                cats[from_ci].0 = cats[from_ci].0.saturating_sub(1);
                cats[from_ci].1 = cats[from_ci].1.saturating_sub(len);
            }
            if let Some(to_ci) = cat_index(cat) {
                cats[to_ci].0 += 1;
                cats[to_ci].1 += len;
            }
        }
        if (k.category == "clean") != (cat == "clean") {
            let (from, to) = if cat == "clean" {
                (&self.kept_bytes, &self.kept_clean_bytes)
            } else {
                (&self.kept_clean_bytes, &self.kept_bytes)
            };
            sub_u64(from, len);
            to.fetch_add(len, Ordering::Relaxed);
        }
        true
    }

    /// Kept files on disk per category: (category, files, bytes). O(1) in-memory read.
    pub fn kept_counts(&self) -> Vec<(&'static str, u64, u64)> {
        let cats = *self.kept_cat_counts.read().unwrap();
        KeptFile::CATEGORIES
            .iter()
            .enumerate()
            .map(|(i, c)| (*c, cats[i].0, cats[i].1))
            .collect()
    }

    pub fn work_dir(&self) -> Option<&Path> {
        self.work_dir.as_deref()
    }

    /// Deletes a kept file (it was moved elsewhere) and frees its quota. Returns the bytes freed.
    pub fn forget_kept(&self, k: &KeptFile) -> Option<u64> {
        let len = std::fs::metadata(&k.path).map(|m| m.len()).unwrap_or(k.size);
        std::fs::remove_file(&k.path).ok()?;
        let used = if k.category == "clean" {
            &self.kept_clean_bytes
        } else {
            &self.kept_bytes
        };
        sub_u64(used, len);
        dec_i64(&self.kept_files);
        if let Some(ci) = cat_index(k.category) {
            let mut cats = self.kept_cat_counts.write().unwrap();
            cats[ci].0 = cats[ci].0.saturating_sub(1);
            cats[ci].1 = cats[ci].1.saturating_sub(len);
        }
        {
            let mut idx = self.kept_index.write().unwrap();
            if idx.get(&k.sha256).is_some_and(|p| p == &k.path) {
                idx.remove(&k.sha256);
            }
        }
        Some(len)
    }

    /// Moves old-style `<prefix><SHA256>_<name>` files from the work folder root (and
    /// legacy `threat/`) into the category folders without re-walking category trees.
    pub fn sort_legacy_kept(&self, verdict_of: impl Fn(&str) -> Option<String>) {
        let Some(dir) = self.work_dir.as_ref() else {
            return;
        };
        let mut legacy_files = Vec::new();
        if let Ok(rd) = std::fs::read_dir(dir.join(KeptFile::LEGACY_THREAT_DIR)) {
            for e in rd.flatten() {
                if let Some(k) = KeptFile::parse(e.path(), Some("malicious")) {
                    legacy_files.push(k);
                }
            }
        }
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                if !e.file_type().is_ok_and(|t| t.is_file()) {
                    continue;
                }
                if let Some(k) = KeptFile::parse(e.path(), None) {
                    if k.legacy {
                        legacy_files.push(k);
                    }
                }
            }
        }
        let (mut moved, mut left) = (0usize, 0usize);
        for k in legacy_files {
            let cat = match (k.category, verdict_of(&k.sha256).as_deref()) {
                ("malicious", Some("suspicious")) => "suspicious",
                (c, _) => c,
            };
            let target = dir.join(cat).join(k.file_name());
            if !target.exists() && std::fs::rename(&k.path, &target).is_ok() {
                if self.kept_index_warm.load(Ordering::Acquire) {
                    self.kept_index_set(&k.sha256, &target);
                }
                moved += 1;
            } else {
                left += 1;
            }
        }
        if moved + left > 0 {
            eprintln!(
                "[engine] kept files sorted into category folders: {moved} moved, {left} left in place"
            );
        }
        // Remove the old threat/ folder once it is empty.
        let _ = std::fs::remove_dir(dir.join(KeptFile::LEGACY_THREAT_DIR));
    }

    /// Adds the analyst-written YARA rules (`analyst_signatures/yara/*.yar`, kept apart
    /// from the shipped rule folders) to the live engine. Returns (loaded, failed files).
    pub fn load_analyst_yara(&self) -> (usize, Vec<String>) {
        let Some(engine) = self.engine.get() else {
            return (0, Vec::new());
        };
        let Ok(mut g) = engine.write() else {
            return (0, Vec::new());
        };
        load_analyst_yara_into(&mut g)
    }

    /// Hot reload of the whole engine (compiled `.yrc`, ML models, XOR filters, YAML
    /// rules) from the rules folder, without restarting the process or the listener.
    ///
    /// The new engine is built on a background thread while the old one keeps scanning;
    /// only the final swap takes the write lock (waits for scans in progress, then
    /// is instant). If loading fails or panics, the old engine stays in place.
    /// Peak memory is roughly two engines while the new one loads.
    ///
    /// `prepare` runs first on the same thread (other data reloaded with the engine,
    /// e.g. the TLSH lists), so the caller returns at once and `reloading` stays set
    /// until everything is loaded.
    pub fn reload_all<P, F>(self: &Arc<Self>, prepare: P, on_done: F) -> Result<(), String>
    where
        P: FnOnce() + Send + 'static,
        F: FnOnce(Result<i64, String>) + Send + 'static,
    {
        if !self.ready() {
            return Err("engine is still loading".into());
        }
        let Some(rules_dir) = self.rules_dir.read().unwrap().clone() else {
            return Err("rules folder unknown".into());
        };
        if self.reloading.swap(true, Ordering::SeqCst) {
            return Err("a reload is already running".into());
        }
        *self.reload_msg.write().unwrap() = "reloading…".into();

        let adapter = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name("engine-reload".into())
            .stack_size(64 * 1024 * 1024)
            .spawn(move || {
                let started = Instant::now();
                prepare();
                eprintln!("[engine] hot reload from: {}", rules_dir.display());
                let (new_sha256, new_sha1, new_md5, new_xvirus, init) = std::thread::scope(|s| {
                    let h256 =
                        s.spawn(|| load_filter(&rules_dir, "malicious_sha256.xf", "SHA-256"));
                    let h1 = s.spawn(|| load_filter(&rules_dir, "malicious_sha1.xf", "SHA-1"));
                    let h5 = s.spawn(|| load_filter(&rules_dir, "malicious_md5.xf", "MD5"));
                    let hxv = s.spawn(|| load_plain_xvirus_md5(&rules_dir));
                    let init = std::panic::catch_unwind(|| StaticEngine::init(&rules_dir));
                    (
                        h256.join().unwrap_or(None),
                        h1.join().unwrap_or(None),
                        h5.join().unwrap_or(None),
                        hxv.join().unwrap_or_default(),
                        init,
                    )
                });
                let result = match init {
                    Ok(mut new_engine) => {
                        // Analyst signer / registry / URL / Sigma rules go into the new
                        // engine *before* the swap: a trusted-signer rule missing for even
                        // a moment would let signed clean files be judged without it.
                        load_analyst_rules_into(&mut new_engine);
                        match adapter.engine.get() {
                            Some(slot) => match slot.write() {
                                Ok(mut guard) => {
                                    let old = std::mem::replace(&mut *guard, new_engine);
                                    drop(guard);
                                    *adapter.malicious_sha256_xf.write().unwrap() = new_sha256;
                                    *adapter.malicious_sha1_xf.write().unwrap() = new_sha1;
                                    *adapter.malicious_md5_xf.write().unwrap() = new_md5;
                                    *adapter.xvirus_plain_md5.write().unwrap() = new_xvirus;
                                    drop(old); // free the old engine outside the lock
                                    adapter.load_analyst_yara();
                                    adapter.analyst.reload();
                                    let ms = started.elapsed().as_millis() as i64;
                                    adapter.load_ms.store(ms, Ordering::Relaxed);
                                    Ok(ms)
                                }
                                Err(_) => Err("engine lock poisoned".to_string()),
                            },
                            None => Err("engine not ready".to_string()),
                        }
                    }
                    Err(_) => Err("panic while loading the new engine".to_string()),
                };
                let msg = match &result {
                    Ok(ms) => format!("reloaded in {ms} ms"),
                    Err(e) => format!("reload failed, old engine kept: {e}"),
                };
                eprintln!("[engine] {msg}");
                *adapter.reload_msg.write().unwrap() = msg;
                adapter.reloading.store(false, Ordering::SeqCst);
                on_done(result);
            });
        if let Err(e) = spawned {
            self.reloading.store(false, Ordering::SeqCst);
            *self.reload_msg.write().unwrap() = String::new();
            return Err(format!("cannot start reload thread: {e}"));
        }
        Ok(())
    }

    pub async fn is_ready(&self) -> bool {
        self.ready()
    }

    /// The engine could not be loaded (it will not become ready).
    pub fn load_failed(&self) -> bool {
        !self.ready() && !self.error_msg.read().unwrap().is_empty()
    }

    pub async fn get_status(&self) -> EngineStatus {
        let error = self.error_msg.read().unwrap().clone();
        let status = if crate::config::is_archive() {
            // Not loaded on purpose (archive server).
            "off"
        } else if self.ready() {
            "ready"
        } else if !error.is_empty() {
            "error"
        } else {
            "loading"
        };
        EngineStatus {
            status: status.to_string(),
            error,
            load_ms: self.load_ms.load(Ordering::Relaxed),
            name: ENGINE_NAME.to_string(),
            reloading: self.reloading.load(Ordering::Relaxed),
            reload_msg: self.reload_msg.read().unwrap().clone(),
        }
    }

    pub fn malicious_hash_count(&self) -> usize {
        let c256 = self
            .malicious_sha256_xf
            .read()
            .unwrap()
            .as_ref()
            .map(|f| f.len())
            .unwrap_or(0);
        let c1 = self
            .malicious_sha1_xf
            .read()
            .unwrap()
            .as_ref()
            .map(|f| f.len())
            .unwrap_or(0);
        let cmd5 = self
            .malicious_md5_xf
            .read()
            .unwrap()
            .as_ref()
            .map(|f| f.len())
            .unwrap_or(0);
        let cxv = self.xvirus_plain_md5.read().unwrap().len();
        c256 + c1 + cmd5 + cxv
    }

    pub fn whitelist_active(&self) -> bool {
        self.whitelist_enabled
            && self.engine.get().is_some_and(|e| {
                e.read()
                    .map(|g| g.benign_whitelist_loaded())
                    .unwrap_or(false)
            })
    }

    /// URL model probability for each URL; None when the engine or the URL model is
    /// not loaded. ML only (no whitelist, no CIDR rules).
    pub fn url_ml_scores(&self, urls: &[String]) -> Option<Vec<(String, f32)>> {
        let engine = self.engine.get()?;
        let guard = engine.read().ok()?;
        if !guard.url_model_loaded() {
            return None;
        }
        Some(
            urls.iter()
                .filter_map(|u| guard.predict_url_raw(u).map(|p| (u.clone(), p)))
                .collect(),
        )
    }

    /// Full URL Threat Inspection through OpenEDR Static Engine.
    pub fn inspect_url(
        &self,
        raw_url: &str,
        liveness_code: i32,
        page_content: Option<&str>,
    ) -> Result<openedr_static::url_rules::UrlThreatReport, String> {
        let engine = self
            .engine
            .get()
            .ok_or_else(|| "Engine not ready".to_string())?;
        let guard = engine
            .read()
            .map_err(|_| "engine lock poisoned".to_string())?;
        Ok(guard.inspect_url_with_content(raw_url, liveness_code, page_content))
    }

    /// Difference-scan judgment: evaluates only YAML rules carrying a
    /// `content_difference` condition. Severity/score/whitelist handling come
    /// from the rules; each hit is paired with its flags for the caller.
    pub fn match_difference_rules(
        &self,
        raw_url: &str,
        difference_percent: u8,
        client_status: Option<u16>,
        server_status: Option<u16>,
        liveness_code: i32,
    ) -> Result<Vec<(openedr_static::url_rules::UrlRuleHit, bool, bool)>, String> {
        let engine = self
            .engine
            .get()
            .ok_or_else(|| "Engine not ready".to_string())?;
        let guard = engine
            .read()
            .map_err(|_| "engine lock poisoned".to_string())?;
        Ok(guard.url_engine.match_difference_rules(
            raw_url,
            difference_percent,
            client_status,
            server_status,
            liveness_code,
        ))
    }

    /// General runtime rule reload without restart. Kinds:
    /// - `url`: URL threat rules YAML (replaces the whole document)
    /// - `strings`: HydraDragonSig string-rule YAML (replaces)
    /// - `registry`: PUA registry rule YAML (replaces the registry matcher)
    /// - `yara_src`: one YARA source document (appended to the YARA set)
    /// Binary bundles (ML models, compiled `.yrc`) stay restart-only.
    pub fn reload_rules(&self, kind: &str, content: &str) -> Result<String, String> {
        let engine = self
            .engine
            .get()
            .ok_or_else(|| "Engine not ready".to_string())?;
        let mut guard = engine
            .write()
            .map_err(|_| "engine lock poisoned".to_string())?;
        match kind.to_ascii_lowercase().as_str() {
            "url" => guard
                .load_url_rules(content)
                .map(|n| format!("url rules loaded: {n} rules")),
            "strings" => {
                let n = guard.set_string_rules(content);
                if n >= 0 {
                    Ok(format!("string rules loaded: {n} rules"))
                } else {
                    Err("string rules rejected (parse error)".to_string())
                }
            }
            "registry" => {
                let n = guard.set_registry_rules(content);
                if n >= 0 {
                    Ok(format!("registry rules loaded: {n} rules"))
                } else {
                    Err("registry rules rejected (parse error)".to_string())
                }
            }
            "yara_src" => {
                if guard.add_yara_source(content) {
                    Ok("yara source compiled and added".to_string())
                } else {
                    Err("yara source rejected (compile error)".to_string())
                }
            }
            _ => Err("unknown rule kind (url|strings|registry|yara_src)".to_string()),
        }
    }

    /// Check whether a hash is in the benign whitelist (BinaryFuse32 filter, SHA-256 only).
    pub fn is_whitelisted(&self, sha_hex: &str) -> bool {
        if !self.whitelist_enabled {
            return false;
        }
        let clean = sha_hex.trim().to_ascii_lowercase();
        // 0-size / empty file check
        if clean == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            || clean == "da39a3ee5e6b4b0d3255bfef95601890afd80709"
            || clean == "d41d8cd98f00b204e9800998ecf8427e"
        {
            return false;
        }
        // Strictly SHA-256 only for benign whitelist (MD5 and SHA-1 are forbidden)
        if clean.len() != 64 {
            return false;
        }
        if let Some(engine) = self.engine.get() {
            if let Ok(guard) = engine.read() {
                return guard.is_benign(&clean);
            }
        }
        false
    }

    /// Check whether a hash is in the malicious XOR filter, taking into account
    /// any analyst blacklist removals / overrides and zero-size protection.
    pub fn is_blacklisted(&self, sha_hex: &str) -> bool {
        let clean = sha_hex.trim().to_ascii_lowercase();
        // 0-size / empty file check: Never blacklist 0-size / empty files!
        if clean == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            || clean == "da39a3ee5e6b4b0d3255bfef95601890afd80709"
            || clean == "d41d8cd98f00b204e9800998ecf8427e"
        {
            return false;
        }
        if crate::blacklist_removals::is_removed(&clean) {
            return false;
        }
        match clean.len() {
            64 => {
                if let Some(ref filter) = *self.malicious_sha256_xf.read().unwrap() {
                    return filter.contains(&clean);
                }
            }
            40 => {
                if let Some(ref filter) = *self.malicious_sha1_xf.read().unwrap() {
                    return filter.contains(&clean);
                }
            }
            32 => {
                if self.xvirus_plain_md5.read().unwrap().contains(&clean) {
                    return true;
                }
                if let Some(ref filter) = *self.malicious_md5_xf.read().unwrap() {
                    return filter.contains(&clean);
                }
            }
            _ => {}
        }
        false
    }

    /// Verdict from the SHA-256 alone, without the file: Whitelist has absolute priority
    /// over blacklist; blacklist respects analyst override removals. None = upload needed.
    pub fn hash_lookup(&self, _sha: &Sha, sha_hex: &str) -> Option<ResultMessage> {
        let clean = sha_hex.trim().to_ascii_lowercase();

        // 0. 0-size / empty file check: 0-size files are never flagged as malicious
        if clean == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            || clean == "da39a3ee5e6b4b0d3255bfef95601890afd80709"
            || clean == "d41d8cd98f00b204e9800998ecf8427e"
        {
            return Some(hash_result(
                "skipped",
                None,
                "0 KB / empty file skipped",
                0.0,
                &clean,
                "hash",
            ));
        }

        // 1. Whitelist has P0 priority over blacklist
        if self.is_whitelisted(&clean) {
            if self.want_xorfilter_upload(&clean) {
                return None;
            }
            return Some(hash_result(
                "clean",
                None,
                "Known benign file (whitelist)",
                0.0,
                &clean,
                "whitelist",
            ));
        }

        // 2. Standard EICAR test file
        if clean == EICAR_SHA256 {
            return Some(hash_result(
                "malicious",
                Some("EICAR-Test-File"),
                "EICAR standard antivirus test file (hash)",
                1.0,
                &clean,
                "hash",
            ));
        }

        // 3. Malicious XOR filter (respects override removals)
        if self.is_blacklisted(&clean) {
            // A trusted signer (`signer_rules/*.yaml` with verdict: trusted and a valid
            // signature) wins over the hash filter, but the signer is only in the file
            // (Authenticode): the file is always scanned, and the full scan gives the same
            // XOR-filter verdict unless its signer is trusted (`apply_xorfilter`).
            return None;
        }

        None
    }

    /// A cached verdict affected by a dashboard blacklist override (remove / restore):
    /// an XOR-filter hit cached before the change, or a non-malicious verdict whose
    /// SHA-256 is on the blacklist again.
    pub fn stale_for_blacklist_overrides(
        &self,
        sha_hex: &str,
        v: &crate::cache::CachedVerdict,
    ) -> bool {
        let overrides = crate::blacklist_removals::changed_at();
        if overrides == 0 || v.at > overrides {
            return false;
        }
        let xorfilter_hit = v.threat.as_deref() == Some("Malware.Hash.XorFilter");
        xorfilter_hit || (v.verdict != "malicious" && self.is_blacklisted(sha_hex))
    }

    /// An XOR-filter hit whose file is not kept yet: ask for the upload until it is kept
    /// so it can be collected and checked; the scan gives it the same verdict.
    fn want_xorfilter_upload(&self, sha_hex: &str) -> bool {
        if !self.collect_xorfilter.load(Ordering::Relaxed) || self.work_dir.is_none() {
            return false;
        }
        if self.is_kept_fast(sha_hex) {
            return false;
        }
        const MAX_REQUESTED: usize = 1_000_000;
        let key = sha_hex.to_ascii_lowercase();
        let mut g = self.xf_requested.lock().unwrap();
        g.contains(&key) || (g.len() < MAX_REQUESTED && g.insert(key))
    }

    /// The XOR-filter verdicts `hash_lookup` gives without the file, applied to a full
    /// scan (a collected file must not lose its hash verdict) and tagged with the
    /// `xorfilter/...` ruleset so it is kept in its own folder.
    fn apply_xorfilter(
        &self,
        engine: &StaticEngine,
        res: &mut ResultMessage,
        sha: &str,
        data: Option<&[u8]>,
    ) {
        let sha_l = sha.to_ascii_lowercase();

        // 1. Whitelist has absolute priority over XOR filter blacklist (SHA-256 only)
        if self.whitelist_enabled && engine.is_benign(&sha_l) {
            let was_malicious_xf = res
                .rule
                .as_ref()
                .and_then(|r| r.get("ruleset"))
                .and_then(|rs| rs.as_str())
                == Some(XORFILTER_MALICIOUS);
            if res.verdict != "malicious" || was_malicious_xf {
                let name = res
                    .rule
                    .as_ref()
                    .and_then(|r| r["name"].as_str())
                    .unwrap_or("Known benign file (whitelist)")
                    .to_string();
                // mark_clean, not only `res.verdict`: the client reads the verdict
                // from `antivirus.verdict` (`verdict` is not serialized), which
                // otherwise kept the engine's "unknown" for a whitelisted file.
                mark_clean(
                    res,
                    "Known benign file (whitelist)".to_string(),
                    XORFILTER_BENIGN,
                );
                res.rule = Some(
                    serde_json::json!({ "name": name, "verdict": "clean", "ruleset": XORFILTER_BENIGN }),
                );
            }
            return;
        }

        // 2. Malicious XOR filter: check SHA-256, SHA-1 and MD5 (respects overrides and 0-size protection).
        // A blacklist override on any one of the file's hashes takes the whole file off
        // the blacklist: removing its SHA-256 must not leave its SHA-1 / MD5 hitting.
        let mut hit_algo = None;
        let sha256_hit = self.is_blacklisted(&sha_l);
        // SHA-1 / MD5 only when needed: no SHA-256 hit, or an override may name them.
        let hashes = data
            .filter(|_| !sha256_hit || crate::blacklist_removals::any())
            .map(|d| {
                (
                    hex::encode(crate::analyzer::sha1(d)),
                    hex::encode(crate::analyzer::md5(d)),
                )
            });
        let overridden = crate::blacklist_removals::is_removed(&sha_l)
            || hashes.as_ref().is_some_and(|(s1, m5)| {
                crate::blacklist_removals::is_removed(s1)
                    || crate::blacklist_removals::is_removed(m5)
            });
        if !overridden {
            if sha256_hit {
                hit_algo = Some("SHA-256");
            } else if let Some((sha1_hex, md5_hex)) = &hashes {
                if self.is_blacklisted(sha1_hex) {
                    hit_algo = Some("SHA-1");
                } else if self.is_blacklisted(md5_hex) {
                    hit_algo = Some("MD5");
                }
            }
        }

        if let Some(algo) = hit_algo {
            // Signed by a publisher of `signer_rules/trusted_signers.yaml` with a valid
            // signature (the engine's `is_fully_trusted`): the hash filter is
            // probabilistic and does not overrule a vetted signer. Listed, not applied;
            // the engine's own verdict stays.
            if res.signer.as_ref().is_some_and(|s| s.trusted) {
                let d = crate::threat_intel::DetectionRef {
                    layer: "XOR filter (trusted signer, not applied)".to_string(),
                    name: format!("Malware.Hash.XorFilter ({algo})"),
                };
                if !res.detections.contains(&d) {
                    res.detections.push(d);
                }
                return;
            }
            if res.verdict != "malicious" {
                let detail_msg = format!("Matched malicious {} (XOR Filter)", algo);
                let h = hash_result(
                    "malicious",
                    Some("Malware.Hash.XorFilter"),
                    &detail_msg,
                    1.0,
                    &sha_l,
                    "hash",
                );
                res.verdict = h.verdict;
                res.threat = h.threat;
                res.detail = h.detail;
                res.score = h.score;
                res.event = h.event;
                res.antivirus = h.antivirus;
                res.threat_indicator = h.threat_indicator;
                res.rule = Some(
                    serde_json::json!({ "name": "Malware.Hash.XorFilter", "verdict": "malicious", "ruleset": XORFILTER_MALICIOUS }),
                );
            }
            return;
        }

        if self.whitelist_enabled && res.verdict == "clean" && engine.is_benign(&sha_l) {
            let name = res
                .rule
                .as_ref()
                .and_then(|r| r["name"].as_str())
                .unwrap_or("")
                .to_string();
            res.rule = Some(
                serde_json::json!({ "name": name, "verdict": "clean", "ruleset": XORFILTER_BENIGN }),
            );
        }
    }

    /// Runs on an engine thread. The file is written to the work folder first so the
    /// engine can check its Authenticode signature; it falls back to an in-memory scan.
    #[allow(dead_code)]
    pub fn scan_blocking(
        &self,
        data: &[u8],
        name: &str,
        sha: &str,
    ) -> Result<ResultMessage, String> {
        self.scan_blocking_with(data, name, None, sha, |_| {})
    }

    /// Like `scan_blocking`, with `refine` run on the result before the file is kept or
    /// removed (the TLSH smart whitelist uses it, so `possible_clean` files are kept
    /// under their own prefix). `client_path` is the file's full path on the
    /// client when it sent one: the engine scans the work-folder copy under that
    /// name, so path-scoped rules (`file_path`) match.
    pub fn scan_blocking_with(
        &self,
        data: &[u8],
        name: &str,
        client_path: Option<&str>,
        sha: &str,
        refine: impl FnOnce(&mut ResultMessage),
    ) -> Result<ResultMessage, String> {
        self.scan_blocking_inner(data, name, client_path, sha, true, refine)
    }

    /// `keep = false` (rescans of an already kept file): the temporary copy is always
    /// removed and nothing new is kept.
    pub fn scan_blocking_opts(
        &self,
        data: &[u8],
        name: &str,
        sha: &str,
        keep: bool,
        refine: impl FnOnce(&mut ResultMessage),
    ) -> Result<ResultMessage, String> {
        self.scan_blocking_inner(data, name, None, sha, keep, refine)
    }

    fn scan_blocking_inner(
        &self,
        data: &[u8],
        name: &str,
        client_path: Option<&str>,
        sha: &str,
        keep: bool,
        refine: impl FnOnce(&mut ResultMessage),
    ) -> Result<ResultMessage, String> {
        let engine = self
            .engine
            .get()
            .ok_or_else(|| "engine not ready".to_string())?;
        let engine = engine
            .read()
            .map_err(|_| "engine lock poisoned".to_string())?;

        let started = Instant::now();
        if data.len() <= 12 {
            let res = ResultMessage {
                r#type: "result".to_string(),
                id: 0,
                timestamp: Some(chrono::Utc::now().to_rfc3339()),
                ecs: Some(serde_json::json!({ "version": "9.5.4" })),
                event: Some(
                    serde_json::json!({ "action": "scan_skipped", "kind": "event", "category": ["malware", "file"] }),
                ),
                file: Some(
                    serde_json::json!({ "name": name, "size": data.len(), "hash": { "sha256": sha } }),
                ),
                antivirus: Some(serde_json::json!({ "engine": ENGINE_NAME, "verdict": "skipped" })),
                threat_indicator: None,
                rule: None,
                verdict: "skipped".to_string(),
                threat: None,
                detail: Some(if data.is_empty() {
                    "0 KB / empty file skipped".to_string()
                } else {
                    format!(
                        "File size {} B <= 12 B skipped (below minimum viable executable size 13 B)",
                        data.len()
                    )
                }),
                score: 0.0,
                sha256: sha.to_string(),
                scan_ms: started.elapsed().as_millis() as i64,
                source: "scan".to_string(),
                extracted_objects: Vec::new(),
                signer: None,
                detections: Vec::new(),
            };
            return Ok(res);
        }

        // Time per stage, so a slow scan shows which engine took its seconds
        // (dashboard: Engine time).
        let (out, stages) = openedr_static::memtrack::time_scan(|| {
            let safe_filename = file_system_name(name);
            let mut temp_path: Option<PathBuf> = None;

            let report = if let Some(dir) = self
                .work_dir
                .as_ref()
                .filter(|_| needs_temp_file_for_authenticode(data))
            {
                let seq = self.file_seq.fetch_add(1, Ordering::Relaxed);
                let path = dir.join(format!(
                    "{:08}_{}",
                    seq % 100_000_000,
                    temp_name(&safe_filename, data)
                ));
                let written = {
                    let _t = openedr_static::memtrack::stage("server:temp_write");
                    std::fs::write(&path, data).is_ok()
                };
                let rep = if written {
                    temp_path = Some(path.clone());
                    Some(engine.scan_file_as(&path, client_path))
                } else {
                    None
                };
                match rep {
                    Some(r) if !r.verdict.eq_ignore_ascii_case("Error") => r,
                    _ => engine.scan_bytes(data, client_path.unwrap_or(name)),
                }
            } else {
                engine.scan_bytes(data, client_path.unwrap_or(name))
            };

            if report.verdict.eq_ignore_ascii_case("Error") {
                if let Some(p) = temp_path {
                    let _ = std::fs::remove_file(p);
                }
                let err_msg = report
                    .detections
                    .first()
                    .map(|d| d.name.clone())
                    .unwrap_or_else(|| "unknown engine error".to_string());
                return Err(err_msg);
            }

            let mut res = {
                let _t = openedr_static::memtrack::stage("server:build_result");
                build_result(&report, sha)
            };
            {
                let _t = openedr_static::memtrack::stage("server:xorfilter");
                self.apply_xorfilter(&engine, &mut res, sha, Some(data));
            }
            // Analyst ClamAV / HydraDragonSig signatures can only raise the verdict, and
            // never over a trusted signer (see `apply_analyst_hit`).
            let analyst_hits = {
                let _t = openedr_static::memtrack::stage("server:analyst_signatures");
                self.analyst.scan(data, name)
            };
            for hit in analyst_hits {
                apply_analyst_hit(&mut res, &hit);
            }
            {
                let _t = openedr_static::memtrack::stage("server:threat_intel");
                // Threat intel (including the TLSH smart whitelist) runs once for the
                // scanned main file. Extracted objects in `report.extracted_objects` are
                // engine-internal results and never pass through `refine`.
                refine(&mut res);
            }
            res.scan_ms = started.elapsed().as_millis() as i64;

            let _t = openedr_static::memtrack::stage("server:keep_file");
            if keep {
                self.enqueue_keep_or_remove(temp_path, data, &res, sha, &safe_filename);
            } else if let Some(p) = temp_path {
                let _ = std::fs::remove_file(p);
            }
            Ok(res)
        });
        let ok = out.as_ref().ok();
        crate::scan_timing::record(
            name,
            sha,
            data.len(),
            started.elapsed(),
            ok.map(|r| r.verdict.as_str()),
            stages,
            ok.map_or(&[][..], |r| r.extracted_objects.as_slice()),
        );
        out
    }

    pub(crate) fn is_memory_dump_artifact(name: &str) -> bool {
        let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
        let lower = base.to_ascii_lowercase();
        (lower.starts_with("shellcode_") && lower.ends_with(".bin"))
            || lower.starts_with("vdump_")
            || lower.starts_with("rawdump_")
    }

    fn keep_category_and_wanted_meta(
        &self,
        name: &str,
        size: u64,
        pe_or_apk: bool,
        verdict: &str,
        xorfilter_hit: bool,
    ) -> (&'static str, bool, bool) {
        // Keep jobs need only the final label and XOR-filter bit. Cloning the full
        // ResultMessage here used to duplicate JSON, detections, and extracted objects
        // for every queued file, even though storage routing reads only these two fields.
        let is_threat = verdict == "malicious" || verdict == "suspicious";
        let is_unknown = verdict == "unknown";
        let is_clean = verdict == "clean";
        let is_possible_clean = verdict == "possible_clean";
        let category = if xorfilter_hit {
            match verdict {
                "clean" => "xorfilter_clean",
                "malicious" | "suspicious" => "xorfilter_malicious",
                _ => KeptFile::category_for(verdict),
            }
        } else {
            KeptFile::category_for(verdict)
        };
        let is_xorfilter = xorfilter_hit;
        if Self::is_memory_dump_artifact(name) {
            return (
                category,
                is_xorfilter,
                size > 0 && self.keep_threats && is_threat,
            );
        }
        let wanted = size > 0
            && (self.keep_all_unique.load(Ordering::Relaxed)
                || (is_xorfilter && self.collect_xorfilter.load(Ordering::Relaxed))
                || (self.keep_threats && is_threat)
                || (self.keep_unknown && is_unknown)
                || (is_clean && self.keep_clean.load(Ordering::Relaxed) && pe_or_apk)
                || (self.keep_possible_clean.load(Ordering::Relaxed) && is_possible_clean));
        (category, is_xorfilter, wanted)
    }

    fn try_reserve_keep_bytes(&self, len: usize) -> bool {
        let mut cur = self.keep_queued_bytes.load(Ordering::Relaxed);
        loop {
            let Some(next) = cur.checked_add(len) else {
                return false;
            };
            if next > MAX_KEEP_QUEUE_BYTES {
                return false;
            }
            match self.keep_queued_bytes.compare_exchange_weak(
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

    /// Queue depth and time spent in the rare synchronous compatibility path.
    /// A growing fallback counter means the writer cannot keep up with the disk.
    pub fn keep_queue_stats(&self) -> KeepQueueStats {
        KeepQueueStats {
            pending_jobs: self.keep_queued_jobs.load(Ordering::Relaxed),
            pending_bytes: self.keep_queued_bytes.load(Ordering::Relaxed),
            full_fallbacks: self.keep_full_fallbacks.load(Ordering::Relaxed),
            memory_fallbacks: self.keep_memory_fallbacks.load(Ordering::Relaxed),
            synchronous_fallback_ms: self.keep_sync_fallback_ms.load(Ordering::Relaxed),
        }
    }

    /// Offloads sample keeping to the background `keep-writer` thread so scan workers
    /// never block on `file_type_folder` classification or disk I/O after returning a verdict.
    fn enqueue_keep_or_remove(
        &self,
        temp: Option<PathBuf>,
        data: &[u8],
        res: &ResultMessage,
        sha: &str,
        name: &str,
    ) {
        let size = data.len() as u64;
        let pe_or_apk = is_pe_or_apk(data, name);
        let xorfilter_hit = is_xorfilter_result(res);
        let (category, is_xorfilter, wanted) = self.keep_category_and_wanted_meta(
            name,
            size,
            pe_or_apk,
            &res.verdict,
            xorfilter_hit,
        );
        if !wanted
            || crate::archived::is_archived(sha, category)
            || crate::sample_deletions::blocks_storing(sha)
        {
            if let Some(p) = temp {
                let _ = std::fs::remove_file(p);
            }
            return;
        }
        // Pure RAM check: zero disk `stat()` syscalls on scan worker threads.
        if let Some(existing) = self.kept_path_in_mem(sha) {
            if let Some(k) = KeptFile::parse(existing.clone(), category_dir_of(&existing)) {
                if k.category == category || (k.category.starts_with("xorfilter_") && !is_xorfilter)
                {
                    if let Some(p) = temp {
                        let _ = std::fs::remove_file(p);
                    }
                    return;
                }
            }
        }
        let sha_upper = sha.to_ascii_uppercase();
        if !self.keep_pending.write().unwrap().insert(sha_upper.clone()) {
            if let Some(p) = temp {
                let _ = std::fs::remove_file(p);
            }
            return;
        }
        if let Some(tx) = self.keep_tx.get() {
            let (job_data, type_sniff, accounted_bytes) = if temp.is_some() {
                let sniff_len = if data.len() > 512 && data[..512].contains(&0) {
                    data.len().min(4096)
                } else {
                    data.len().min(KEEP_TYPE_SNIFF_BYTES)
                };
                (Vec::new(), data[..sniff_len].to_vec(), 0)
            } else if self.try_reserve_keep_bytes(data.len()) {
                (data.to_vec(), Vec::new(), data.len())
            } else {
                let started = Instant::now();
                self.keep_memory_fallbacks.fetch_add(1, Ordering::Relaxed);
                self.keep_or_remove_inner(
                    None,
                    data,
                    &[],
                    size,
                    pe_or_apk,
                    &res.verdict,
                    xorfilter_hit,
                    sha,
                    name,
                );
                self.keep_sync_fallback_ms.fetch_add(
                    started.elapsed().as_millis() as u64,
                    Ordering::Relaxed,
                );
                self.keep_pending.write().unwrap().remove(&sha_upper);
                return;
            };
            self.keep_queued_jobs.fetch_add(1, Ordering::Relaxed);
            let job = KeepJob {
                temp,
                data: job_data,
                type_sniff,
                size,
                is_pe_or_apk: pe_or_apk,
                verdict: res.verdict.clone(),
                xorfilter_hit,
                sha: sha.to_string(),
                name: name.to_string(),
                queued_bytes: Arc::clone(&self.keep_queued_bytes),
                queued_jobs: Arc::clone(&self.keep_queued_jobs),
                accounted_bytes,
            };
            match tx.try_send(job) {
                Ok(()) => return,
                Err(std::sync::mpsc::TrySendError::Full(mut job))
                | Err(std::sync::mpsc::TrySendError::Disconnected(mut job)) => {
                    let started = Instant::now();
                    self.keep_full_fallbacks.fetch_add(1, Ordering::Relaxed);
                    let fallback_temp = job.temp.take();
                    let sniff = std::mem::take(&mut job.type_sniff);
                    drop(job);
                    self.keep_or_remove_inner(
                        fallback_temp.as_deref(),
                        data,
                        &sniff,
                        size,
                        pe_or_apk,
                        &res.verdict,
                        xorfilter_hit,
                        sha,
                        name,
                    );
                    self.keep_sync_fallback_ms.fetch_add(
                        started.elapsed().as_millis() as u64,
                        Ordering::Relaxed,
                    );
                    self.keep_pending.write().unwrap().remove(&sha_upper);
                    return;
                }
            }
        }
        let started = Instant::now();
        self.keep_memory_fallbacks.fetch_add(1, Ordering::Relaxed);
        self.keep_or_remove_inner(
            temp.as_deref(),
            data,
            &[],
            size,
            pe_or_apk,
            &res.verdict,
            xorfilter_hit,
            sha,
            name,
        );
        self.keep_sync_fallback_ms.fetch_add(
            started.elapsed().as_millis() as u64,
            Ordering::Relaxed,
        );
        self.keep_pending.write().unwrap().remove(&sha_upper);
    }

    /// Unknown, possible-clean (TLSH smart whitelist), suspicious and malicious (for
    /// false positive inspection) and, if enabled, clean PE / APK files are kept in the
    /// work folder (multron_incoming) by category: `unknown/`, `possible_clean/`,
    /// `suspicious/`, `malicious/`, `clean/`, each as `<SHA256>_<name>`. Clean files use
    /// their own quota (`--keep-clean-gb`), the rest share `--keep-unknown-gb`.
    /// When disk space is low, incoming files are automatically compressed using LZMA2 maximum preset (.xz).
    #[cfg(test)]
    pub(crate) fn enqueue_keep_or_remove_for_bench(
        &self,
        data: &[u8],
        res: &ResultMessage,
        sha: &str,
        name: &str,
    ) {
        self.enqueue_keep_or_remove(None, data, res, sha, name);
    }

    #[cfg(test)]
    fn keep_or_remove(
        &self,
        temp: Option<&Path>,
        data: &[u8],
        res: &ResultMessage,
        sha: &str,
        name: &str,
    ) {
        let xorfilter_hit = is_xorfilter_result(res);
        self.keep_or_remove_inner(
            temp,
            data,
            &[],
            data.len() as u64,
            is_pe_or_apk(data, name),
            &res.verdict,
            xorfilter_hit,
            sha,
            name,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn keep_or_remove_inner(
        &self,
        temp: Option<&Path>,
        data: &[u8],
        type_sniff: &[u8],
        size: u64,
        pe_or_apk: bool,
        verdict: &str,
        xorfilter_hit: bool,
        sha: &str,
        name: &str,
    ) {
        let (category, is_xorfilter, wanted) = self.keep_category_and_wanted_meta(
            name,
            size,
            pe_or_apk,
            verdict,
            xorfilter_hit,
        );
        // Moved by hand to an archive folder under this category (archived_dirs.json):
        // remembered there, never stored here again. Deleted on request: not again
        // either, unless the dashboard turned "never store deleted samples again" off.
        if crate::archived::is_archived(sha, category)
            || crate::sample_deletions::blocks_storing(sha)
        {
            if let Some(p) = temp {
                let _ = std::fs::remove_file(p);
            }
            return;
        }

        // No quota: the samples are the dataset, a counter must not throw them away.
        // Dropped only when the disk itself is down to the low-disk threshold (kept when
        // the free space cannot be read). `used` / `limit` are only shown in the dashboard.
        let free_bytes = self
            .work_dir
            .as_ref()
            .and_then(|d| self.cached_available_disk_space_bytes(d));
        let disk_room = free_bytes.map_or(true, |free| {
            free > self.low_disk_threshold_bytes.saturating_add(size)
        });
        let should_keep = wanted && disk_room;
        if wanted && !should_keep && self.kept_path_in_mem(sha).is_none() {
            // Used to be dropped silently: say so, and remember why the file is missing.
            let detail = format!(
                "{category}, {} KB, free disk space under {} GB",
                size / 1024,
                self.low_disk_threshold_bytes / (1024 * 1024 * 1024)
            );
            eprintln!("[kept] not kept, disk low: {sha} {name} ({detail})");
            crate::missing_files::record(sha, "quota", detail);
        }

        if should_keep {
            // Already kept (under another name or in another category): keep that copy,
            // moved to the folder of this verdict, instead of storing a second one.
            if let Some(existing) = self.kept_path_in_mem(sha) {
                if existing.exists() {
                    if let Some(k) = KeptFile::parse(existing.clone(), category_dir_of(&existing)) {
                        // A file waiting for xorfilter verification stays there until an
                        // analyst decides (an engine rescan does not move it out).
                        if !k.category.starts_with("xorfilter_") || is_xorfilter {
                            self.move_kept(&k, category);
                        }
                    }
                    if let Some(p) = temp {
                        let _ = std::fs::remove_file(p);
                    }
                    return;
                } else {
                    self.kept_index
                        .write()
                        .unwrap()
                        .remove(&sha.to_ascii_uppercase());
                }
            }
            if let Some(dir) = &self.work_dir {
                let name = if name.is_empty() { "file" } else { name };
                // By ClamAV file type: `<category>/<type>/` (e.g. `malicious/msexe/`).
                let file_type = if !data.is_empty() {
                    self.file_type_folder(data)
                } else if !type_sniff.is_empty() {
                    self.file_type_folder(type_sniff)
                } else if let Some(p) = temp {
                    use std::io::Read;
                    std::fs::File::open(p).ok().and_then(|f| {
                        let mut head = Vec::new();
                        let _ = f.take(KEEP_TYPE_SNIFF_BYTES as u64).read_to_end(&mut head);
                        (!head.is_empty())
                            .then(|| self.file_type_folder(&head))
                            .flatten()
                    })
                } else {
                    None
                };
                let cat_dir = match file_type {
                    Some(kind) => dir.join(category).join(kind),
                    None => dir.join(category),
                };
                self.ensure_dir_cached(&cat_dir);
                let low_disk = self.compress_low_disk.load(Ordering::Relaxed)
                    && free_bytes.is_some_and(|free| free <= self.low_disk_threshold_bytes);

                if low_disk {
                    // PC has low disk space: compress with LZMA2 Max (Preset 9) into .xz
                    let target_xz = cat_dir.join(format!("{}_{}.xz", sha, name));
                    if !target_xz.exists() {
                        let comp_res = if let Some(p) = temp {
                            compress_file_lzma2_max(p, &target_xz)
                        } else {
                            compress_bytes_lzma2_max(data, &target_xz)
                        };
                        if let Ok(compressed_len) = comp_res {
                            crate::missing_files::clear(sha);
                            self.record_kept_file(sha, &target_xz, category, compressed_len);
                            if let Some(p) = temp {
                                let _ = std::fs::remove_file(p);
                            }
                            return;
                        }
                    }
                } else {
                    let target = cat_dir.join(format!("{}_{}", sha, name));
                    let stored = if let Some(p) = temp {
                        // Rename is already an atomic existence check on the target.
                        std::fs::rename(p, &target).is_ok()
                    } else {
                        // Avoid a separate metadata round-trip before every small-file write.
                        // create_new preserves the old no-overwrite behavior atomically.
                        match std::fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .open(&target)
                        {
                            Ok(mut file) => {
                                if file.write_all(data).is_ok() {
                                    true
                                } else {
                                    drop(file);
                                    let _ = std::fs::remove_file(&target);
                                    false
                                }
                            }
                            Err(_) => false,
                        }
                    };
                    if stored {
                        crate::missing_files::clear(sha);
                        self.record_kept_file(sha, &target, category, size);
                        return;
                    }
                }
            }
        }
        if let Some(p) = temp {
            let _ = std::fs::remove_file(p);
        }
    }

    /// The engine's `check_registry` plus the title / description of the registry rule file that
    /// matched (`registry_match_detail`), read under the same engine lock so a reload
    /// in between cannot pair one engine's verdict with another's rule. The detail is
    /// `None` when nothing matched or the matching rule set carries no title.
    pub fn check_registry_with_detail(
        &self,
        reg_path: &str,
    ) -> Result<
        (
            openedr_static::report::RegistryCheckReport,
            Option<(String, String)>,
        ),
        String,
    > {
        let engine = self
            .engine
            .get()
            .ok_or_else(|| "engine not ready".to_string())?;
        let engine = engine
            .read()
            .map_err(|_| "engine lock poisoned".to_string())?;
        let report = engine.check_registry(reg_path);
        let detail = if report.matched_patterns.is_empty() && !report.is_pua_autostart {
            None
        } else {
            engine.registry_match_detail(reg_path)
        };
        Ok((report, detail))
    }

    pub fn get_registry_targets(&self) -> Result<Vec<String>, String> {
        let engine = self
            .engine
            .get()
            .ok_or_else(|| "engine not ready".to_string())?;
        let engine = engine
            .read()
            .map_err(|_| "engine lock poisoned".to_string())?;
        Ok(engine.get_registry_targets())
    }

    /// PUM check for one live registry write, against `pum_registry_rules.yaml`
    /// (see `StaticEngine::check_registry_content`). Called by the EDR client
    /// (via owlyshield_ransom.dll) on every `LLE_REGISTRY_VALUE_SET`.
    pub fn check_registry_content(
        &self,
        key_path: &str,
        value_name: &str,
        value_data: &str,
    ) -> Result<openedr_static::report::RegistryContentCheckReport, String> {
        let engine = self
            .engine
            .get()
            .ok_or_else(|| "engine not ready".to_string())?;
        let engine = engine
            .read()
            .map_err(|_| "engine lock poisoned".to_string())?;
        Ok(engine.check_registry_content(key_path, value_name, value_data))
    }

    pub fn scan_evtx_file(
        &self,
        path: &Path,
    ) -> Result<Vec<openedr_static::hayabusa_scanner::HayabusaEventMatch>, String> {
        let engine = self
            .engine
            .get()
            .ok_or_else(|| "engine not ready".to_string())?;
        let engine = engine
            .read()
            .map_err(|_| "engine lock poisoned".to_string())?;
        Ok(engine.scan_evtx(path))
    }

    pub fn scan_system_events(
        &self,
    ) -> Result<Vec<openedr_static::hayabusa_scanner::HayabusaEventMatch>, String> {
        let engine = self
            .engine
            .get()
            .ok_or_else(|| "engine not ready".to_string())?;
        let engine = engine
            .read()
            .map_err(|_| "engine lock poisoned".to_string())?;
        Ok(engine.scan_system_events())
    }
}

/// Result of `EngineAdapter::unpack_kept_xz`.
#[derive(Debug, Default, serde::Serialize)]
pub struct XzUnpack {
    pub unpacked: u64,
    pub failed: u64,
    /// Extra disk space used (unpacked size minus the `.xz` size).
    pub bytes_added: u64,
    /// Stopped early: free disk space would have dropped under the low-disk threshold.
    pub stopped_low_disk: bool,
}

/// A file kept in the work folder: `<category>/<SHA256>_<name>[.xz]` (older servers
/// wrote `<prefix><SHA256>_<name>[.xz]` into the work folder itself).
#[derive(Debug, Clone)]
pub struct KeptFile {
    pub path: PathBuf,
    /// "unknown", "possible_clean", "suspicious", "malicious" or "clean".
    pub category: &'static str,
    pub sha256: String,
    pub name: String,
    pub xz: bool,
    /// Old prefixed file still in the work folder root.
    pub legacy: bool,
    /// File size in bytes captured during `read_dir` (0 when not populated).
    pub size: u64,
}

impl KeptFile {
    pub const CATEGORIES: [&'static str; 7] = [
        "unknown",
        "possible_clean",
        "suspicious",
        "malicious",
        "clean",
        "xorfilter_clean",
        "xorfilter_malicious",
    ];
    /// Folder of an earlier build for malicious + suspicious together.
    pub const LEGACY_THREAT_DIR: &'static str = "threat";
    /// Type folder the file is in now (`<category>/<type>/`), if any.
    pub fn kind_dir(&self) -> Option<String> {
        kind_dir_of(&self.path)
    }
    /// Old file name prefixes. `threat_` did not tell malicious from suspicious: such files
    /// are sorted by their recorded verdict (`sort_legacy_kept`), malicious by default.
    const LEGACY_PREFIXES: [(&'static str, &'static str); 3] = [
        ("threat_", "malicious"),
        ("possible_clean_", "possible_clean"),
        ("clean_", "clean"),
    ];

    /// `category` is the folder the file is in; `None` for the work folder root, where
    /// the category comes from the old file name prefix.
    fn parse(path: PathBuf, category: Option<&'static str>) -> Option<Self> {
        let file = path.file_name()?.to_string_lossy().into_owned();
        let (category, rest) = match category {
            Some(c) => (c, file.as_str()),
            None => Self::LEGACY_PREFIXES
                .iter()
                .find_map(|(p, c)| file.strip_prefix(p).map(|r| (*c, r)))
                .unwrap_or(("unknown", file.as_str())),
        };
        let sha = rest.get(..64)?;
        if !sha.chars().all(|c| c.is_ascii_hexdigit()) || rest.as_bytes().get(64) != Some(&b'_') {
            return None;
        }
        let tail = &rest[65..];
        let (name, xz) = match tail.strip_suffix(".xz") {
            Some(n) => (n, true),
            None => (tail, false),
        };
        Some(KeptFile {
            category,
            sha256: sha.to_ascii_uppercase(),
            name: name.to_string(),
            xz,
            legacy: category_dir_of(&path).is_none(),
            size: 0,
            path,
        })
    }

    /// Folder for a scan result: XOR-filter verdicts go to `xorfilter_clean/` and
    /// `xorfilter_malicious/` (to be verified), everything else by verdict.
    pub fn category_for_result(res: &ResultMessage) -> &'static str {
        if is_xorfilter_result(res) {
            match res.verdict.as_str() {
                "clean" => return "xorfilter_clean",
                "malicious" | "suspicious" => return "xorfilter_malicious",
                _ => {}
            }
        }
        Self::category_for(&res.verdict)
    }

    pub fn category_for(verdict: &str) -> &'static str {
        match verdict {
            "malicious" => "malicious",
            "suspicious" => "suspicious",
            "possible_clean" => "possible_clean",
            "clean" => "clean",
            _ => "unknown",
        }
    }

    /// File name inside a category folder.
    pub fn file_name(&self) -> String {
        format!(
            "{}_{}{}",
            self.sha256,
            self.name,
            if self.xz { ".xz" } else { "" }
        )
    }

    pub fn read(&self) -> Option<Vec<u8>> {
        if self.xz {
            use std::io::Read;
            let f = std::fs::File::open(&self.path).ok()?;
            let mut out = Vec::new();
            lzma_rust2::XzReader::new(std::io::BufReader::new(f), false)
                .read_to_end(&mut out)
                .ok()?;
            return Some(out);
        }
        std::fs::read(&self.path).ok()
    }
}

/// TLSH smart whitelist: not proven clean, only very close to a verified clean file
/// with no sign of injection. Clients show it apart from `clean`; it never feeds the
/// hash whitelist and an analyst verdict or signature still overrides it.
pub fn mark_possible_clean(res: &mut ResultMessage, detail: String, ruleset: &str) {
    res.verdict = "possible_clean".into();
    res.threat = None;
    res.score = 0.0;
    res.detail = Some(detail.clone());
    res.threat_indicator = None;
    res.rule =
        Some(serde_json::json!({ "name": "", "verdict": "possible_clean", "ruleset": ruleset }));
    let av = res
        .antivirus
        .get_or_insert_with(|| serde_json::json!({ "engine": ENGINE_NAME }));
    if let Some(o) = av.as_object_mut() {
        o.insert("verdict".into(), serde_json::json!("possible_clean"));
        o.insert("score".into(), serde_json::json!(0.0));
        o.insert("detail".into(), serde_json::json!(detail));
    }
    if let Some(ev) = res.event.as_mut().and_then(|e| e.as_object_mut()) {
        ev.insert("kind".into(), serde_json::json!("event"));
    }
}

fn hash_result(
    verdict: &str,
    threat: Option<&str>,
    detail: &str,
    score: f64,
    sha: &str,
    source: &str,
) -> ResultMessage {
    let is_threat = verdict == "malicious" || verdict == "suspicious";
    let ecs = serde_json::json!({
        "@timestamp": chrono::Utc::now().to_rfc3339(),
        "ecs": { "version": "9.5.4" },
        "event": {
            "kind": if is_threat { "alert" } else { "event" },
            "category": ["malware", "file"],
            "type": if is_threat { vec!["info", "indicator"] } else { vec!["info"] },
            "action": format!("hash_lookup_{}", source),
            "outcome": "success",
            "duration": 0,
        },
        "file": {
            "hash": {
                "sha256": sha,
            }
        },
        "antivirus": {
            "engine": ENGINE_NAME,
            "verdict": verdict,
            "score": score,
            "source": source,
            "detail": detail,
        },
        "rule": {
            "name": threat.unwrap_or(detail),
            "verdict": verdict,
        }
    });

    let threat_indicator = if is_threat {
        Some(serde_json::json!({
            "indicator": {
                "type": "file",
                "name": threat.unwrap_or(detail),
                "confidence": score,
                "file": {
                    "hash": {
                        "sha256": sha,
                    }
                }
            }
        }))
    } else {
        None
    };

    ResultMessage {
        r#type: "result".to_string(),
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
        verdict: verdict.to_string(),
        threat: threat.map(|t| t.to_string()),
        detail: Some(detail.to_string()),
        score,
        sha256: sha.to_string(),
        scan_ms: 0,
        source: source.to_string(),
        extracted_objects: Vec::new(),
        signer: None,
        detections: if is_threat {
            vec![crate::threat_intel::DetectionRef {
                layer: format!("Hash ({source})"),
                name: threat.unwrap_or(detail).to_string(),
            }]
        } else {
            Vec::new()
        },
    }
}

fn verdict_rank(v: &str) -> u8 {
    match v {
        "malicious" => 3,
        "suspicious" => 2,
        "clean" => 1,
        _ => 0, // unknown, possible_clean
    }
}

/// Raises a result to an analyst signature's verdict (never lowers it) and keeps the
/// ECS fields the clients read (`antivirus`, `rule`, `threat`, `event.kind`) in sync.
pub fn apply_analyst_hit(res: &mut ResultMessage, hit: &crate::analyst_engine::AnalystHit) {
    // Listed even when it does not raise the verdict: it matched.
    let layer = match hit.engine {
        "tlsh_blacklist" => "TLSH blacklist".to_string(),
        "analyst_tlsh" => "Analyst TLSH".to_string(),
        "analyst_imphash" => "Analyst imphash".to_string(),
        e => format!("Analyst {e}"),
    };
    let d = crate::threat_intel::DetectionRef {
        layer,
        name: hit.name.clone(),
    };
    if !res.detections.contains(&d) {
        res.detections.insert(0, d);
    }
    // A file validly signed by a trusted signer (publisher in `signer_rules/` with
    // `verdict: trusted`, valid signature, and no adverse `SignerRule` hit:
    // `SignerSummary::trusted`) stays clean against secondary analyst heuristics
    // (ClamAV, HydraDragonSig, TLSH, imphash); the match is still listed above.
    // Only signer rules inside the static engine and human verdicts decide otherwise.
    let trusted_signer = res.signer.as_ref().is_some_and(|s| s.trusted);
    if trusted_signer || verdict_rank(hit.verdict) <= verdict_rank(&res.verdict) {
        return;
    }
    let detail = format!("Analyst signature ({}): {}", hit.engine, hit.name);
    let score = if hit.verdict == "malicious" {
        100.0
    } else {
        60.0
    };
    res.verdict = hit.verdict.to_string();
    res.threat = Some(hit.name.clone());
    res.detail = Some(match res.detail.take() {
        Some(d) if !d.is_empty() => format!("{detail} — {d}"),
        _ => detail.clone(),
    });
    res.score = res.score.max(score);
    let av = res
        .antivirus
        .get_or_insert_with(|| serde_json::json!({ "engine": ENGINE_NAME }));
    if let Some(o) = av.as_object_mut() {
        o.insert("verdict".into(), serde_json::json!(hit.verdict));
        o.insert("score".into(), serde_json::json!(res.score));
        o.insert("detail".into(), serde_json::json!(res.detail));
    }
    res.rule = Some(serde_json::json!({
        "name": hit.name,
        "verdict": hit.verdict,
        "ruleset": format!("analyst/{}", hit.engine),
    }));
    res.threat_indicator = Some(serde_json::json!({
        "indicator": {
            "type": "file",
            "name": hit.name,
            "confidence": res.score,
            "file": { "hash": { "sha256": res.sha256 } }
        }
    }));
    if let Some(ev) = res.event.as_mut().and_then(|e| e.as_object_mut()) {
        ev.insert("kind".into(), serde_json::json!("alert"));
    }
}

/// Rewrites a result as clean (keeps the ECS fields the clients read in sync).
/// Ruleset of results that come from an XOR (BinaryFuse16) hash filter.
pub const XORFILTER_BENIGN: &str = "xorfilter/benign_sha256";
pub const XORFILTER_MALICIOUS: &str = "xorfilter/malicious_sha256";

/// The verdict comes from an XOR-filter hash hit (probabilistic: may be a false positive).
pub fn is_xorfilter_result(res: &ResultMessage) -> bool {
    res.rule
        .as_ref()
        .and_then(|r| r["ruleset"].as_str())
        .is_some_and(|s| s.starts_with("xorfilter/"))
}

pub fn mark_clean(res: &mut ResultMessage, detail: String, ruleset: &str) {
    res.verdict = "clean".into();
    res.threat = None;
    res.score = 0.0;
    res.detail = Some(detail.clone());
    res.threat_indicator = None;
    res.rule = Some(serde_json::json!({ "name": "", "verdict": "clean", "ruleset": ruleset }));
    let av = res
        .antivirus
        .get_or_insert_with(|| serde_json::json!({ "engine": ENGINE_NAME }));
    if let Some(o) = av.as_object_mut() {
        o.insert("verdict".into(), serde_json::json!("clean"));
        o.insert("score".into(), serde_json::json!(0.0));
        o.insert("detail".into(), serde_json::json!(detail));
    }
    if let Some(ev) = res.event.as_mut().and_then(|e| e.as_object_mut()) {
        ev.insert("kind".into(), serde_json::json!("event"));
    }
}

fn build_result(report: &StaticScanReport, sha: &str) -> ResultMessage {
    let raw_verdict = report.verdict.to_lowercase();
    let verdict = match raw_verdict.as_str() {
        "clean" | "malicious" | "suspicious" | "unknown" | "skipped" => raw_verdict,
        _ => "unknown".to_string(),
    };

    let mut res = ResultMessage {
        r#type: "result".to_string(),
        id: 0,
        timestamp: None,
        ecs: Some(serde_json::json!({ "version": "9.5.4" })),
        event: None,
        file: None,
        antivirus: None,
        threat_indicator: None,
        rule: None,
        verdict,
        threat: None,
        detail: None,
        score: report.max_threat_score as f64,
        sha256: sha.to_string(),
        scan_ms: report.scan_time_ms as i64,
        source: "scan".to_string(),
        extracted_objects: report.extracted_objects.clone(),
        signer: report
            .signer_info
            .as_ref()
            .map(|s| crate::threat_intel::SignerSummary {
                name: s.signer_name.clone().filter(|n| !n.trim().is_empty()),
                signed: s.is_signed,
                trusted: s.is_trusted,
                catalog: s.is_catalog_signed,
                status: s.status.clone(),
                issuer: s.issuer.clone().filter(|n| !n.trim().is_empty()),
                chain_len: s.chain_len,
                thumbprint: s.thumbprint.clone().filter(|n| !n.trim().is_empty()),
                not_before: s.not_before,
                not_after: s.not_after,
                // `Option<bool>`, not `bool`: "no PKCS#7 of its own" and "PKCS#7
                // with no countersignature" are different facts, and an insight
                // file from before this existed knows neither.
                timestamped: Some(s.timestamped),
                timestamp_kind: s.timestamp_kind.clone(),
                timestamp_signer: s.timestamp_signer.clone().filter(|n| !n.trim().is_empty()),
                timestamp_time: s.timestamp_time,
                trusted_rule: s.trusted_rule.clone().filter(|n| !n.trim().is_empty()),
            }),
        detections: report
            .detections
            .iter()
            .take(32)
            .map(|d| crate::threat_intel::DetectionRef {
                layer: d.layer.clone(),
                name: d.name.clone(),
            })
            .collect(),
    };

    let mut detail_parts = Vec::new();

    if !report.detections.is_empty() {
        res.threat = Some(report.detections[0].name.clone());
        let details: Vec<String> = report
            .detections
            .iter()
            .take(8)
            .map(|d| format!("{} ({})", d.name, d.layer))
            .collect();
        detail_parts.push(details.join(", "));
    } else if let Some(ref signer) = report.signer_info {
        if signer.is_trusted {
            if let Some(ref name) = signer.signer_name {
                detail_parts.push(format!("Signed by {}", name));
            }
        }
    }

    // Certificate identity, so the issuer/TSA/thumbprint an analyst block-list
    // can now name is visible without opening the raw report.
    if let Some(ref sg) = res.signer {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if let Some(detail) = sg.certificate_detail() {
            detail_parts.push(format!("Certificate: {}", detail));
        }
        if sg.validity_problem(now) == Some(true) {
            detail_parts.push("Signer certificate outside its validity window".to_string());
        }
    }

    // Explicitly summarize extracted objects (Unicorn unpacked, archives, overlays)
    if !report.extracted_objects.is_empty() {
        let unpacked_count = report
            .extracted_objects
            .iter()
            .filter(|o| o.origin_type == "UnpackedPE")
            .count();
        let archive_count = report
            .extracted_objects
            .iter()
            .filter(|o| o.origin_type == "ArchiveMember")
            .count();
        let overlay_count = report
            .extracted_objects
            .iter()
            .filter(|o| o.origin_type == "Overlay")
            .count();

        let mut summary_tags = Vec::new();
        if unpacked_count > 0 {
            let total_unpacked_bytes: u64 = report
                .extracted_objects
                .iter()
                .filter(|o| o.origin_type == "UnpackedPE")
                .map(|o| o.size)
                .sum();
            summary_tags.push(format!(
                "Unicorn Unpacked: {} PE ({} KB)",
                unpacked_count,
                (total_unpacked_bytes + 1023) / 1024
            ));
        }
        if archive_count > 0 {
            summary_tags.push(format!("Archive: {} items", archive_count));
        }
        if overlay_count > 0 {
            summary_tags.push(format!("Overlay: {} items", overlay_count));
        }

        if !summary_tags.is_empty() {
            detail_parts.push(format!("[{}]", summary_tags.join(" | ")));
        }
    }

    if !detail_parts.is_empty() {
        res.detail = Some(detail_parts.join(" — "));
    }

    let mut ecs_val = report.to_ecs_value();
    if let Some(file_obj) = ecs_val.get_mut("file").and_then(|f| f.as_object_mut()) {
        file_obj.insert("hash".to_string(), serde_json::json!({ "sha256": sha }));
    }
    res.timestamp = ecs_val
        .get("@timestamp")
        .and_then(|t| t.as_str())
        .map(|s| s.to_string());
    res.ecs = ecs_val
        .get("ecs")
        .cloned()
        .or_else(|| Some(serde_json::json!({ "version": "9.5.4" })));
    res.event = ecs_val.get("event").cloned();
    res.file = ecs_val.get("file").cloned();
    res.antivirus = ecs_val.get("antivirus").cloned();
    res.threat_indicator = ecs_val.get("threat").cloned();
    res.rule = ecs_val.get("rule").cloned();

    res
}

/// Loads a separated BinaryFuse32 XOR filter (malicious_sha256.xf, malicious_sha1.xf, malicious_md5.xf).
fn load_filter(rules_dir: &Path, file_name: &str, label: &str) -> Option<BinaryFuse32Filter> {
    let p = rules_dir.join("xorfilter_rules").join(file_name);
    let bytes = std::fs::read(&p).ok()?;
    match BinaryFuse32Filter::load(&bytes) {
        Ok(f) => {
            eprintln!(
                "[engine] {} malicious {} signatures loaded from XOR filter {}",
                f.len(),
                label,
                p.display()
            );
            Some(f)
        }
        Err(e) => {
            eprintln!("[engine] {}: {e}", p.display());
            None
        }
    }
}

/// Ingests plain-text Xvirus database file (e.g. dailylist.db, xvirus.db, xvirus.txt).
/// Validates 32-hex format, drops 0-size empty MD5, and stores into an in-memory HashSet.
fn load_plain_xvirus_md5(rules_dir: &Path) -> std::collections::HashSet<String> {
    use std::io::BufRead;
    let mut set = std::collections::HashSet::new();
    let candidates = [
        rules_dir.join("database").join("dailylist.db"),
        rules_dir.join("xorfilter_rules").join("dailylist.db"),
        rules_dir.join("dailylist.db"),
        rules_dir.join("xvirus.db"),
        rules_dir.join("xvirus.txt"),
        PathBuf::from("allblooms").join("dailylist.db"),
        PathBuf::from("allblooms").join("dailylist_xvirus_md5.txt"),
    ];

    for path in &candidates {
        if !path.is_file() {
            continue;
        }
        if let Ok(file) = std::fs::File::open(path) {
            let reader = std::io::BufReader::with_capacity(256 * 1024, file);
            let mut line = String::with_capacity(64);
            let mut count = 0usize;
            let mut r = reader;
            while r.read_line(&mut line).unwrap_or(0) > 0 {
                let clean = line.trim().to_ascii_lowercase();
                if clean.len() == 32
                    && clean != "d41d8cd98f00b204e9800998ecf8427e"
                    && clean.chars().all(|c| c.is_ascii_hexdigit())
                {
                    set.insert(clean);
                    count += 1;
                }
                line.clear();
            }
            eprintln!(
                "[engine] {} plain-text Xvirus MD5 signatures loaded from {}",
                count,
                path.display()
            );
            break;
        }
    }
    set
}

fn resolve_rules_dir(custom: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = custom {
        if dir.is_dir() {
            return dir;
        }
    }

    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            candidates.push(parent.to_path_buf());
            candidates.push(parent.join("rules"));
            candidates.push(parent.join("OpenMalwareScannerPortable"));
            if let Some(grandparent) = parent.parent() {
                candidates.push(grandparent.join("OpenMalwareScannerPortable"));
                if let Some(ggparent) = grandparent.parent() {
                    candidates.push(ggparent.join("OpenMalwareScannerPortable"));
                }
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.clone());
        candidates.push(cwd.join("OpenMalwareScannerPortable"));
        candidates.push(cwd.join("OpenEDR"));
    }

    for c in &candidates {
        if c.join("database").is_dir()
            || c.join("yara_rules").is_dir()
            || c.join("models").is_dir()
            || c.join("xorfilter_rules").is_dir()
        {
            return c.clone();
        }
    }

    PathBuf::from(".")
}

/// Deletes temp files left by a previous run; returns (bytes, count) of kept unknown files.
/// Only PE files and Android packages are worth keeping when clean: they feed rescans
/// after engine updates and the TLSH / ML benign corpus.
fn is_pe_or_apk(data: &[u8], name: &str) -> bool {
    if data.starts_with(b"MZ") {
        return true;
    }
    if !data.starts_with(b"PK\x03\x04") {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".apk")
        || lower.ends_with(".xapk")
        || data.windows(11).any(|w| w == b"classes.dex")
}

/// `v -= n`, never below 0 (a compare-exchange loop: `fetch_update` is deprecated in
/// newer Rust and its replacement `try_update` does not exist in older versions).
fn sub_u64(v: &AtomicU64, n: u64) {
    let mut cur = v.load(Ordering::Relaxed);
    while let Err(actual) = v.compare_exchange_weak(
        cur,
        cur.saturating_sub(n),
        Ordering::Relaxed,
        Ordering::Relaxed,
    ) {
        cur = actual;
    }
}

/// `v -= 1`, never below 0.
fn dec_i64(v: &AtomicI64) {
    let mut cur = v.load(Ordering::Relaxed);
    while let Err(actual) =
        v.compare_exchange_weak(cur, (cur - 1).max(0), Ordering::Relaxed, Ordering::Relaxed)
    {
        cur = actual;
    }
}

/// Category folder (`unknown`, `malicious`, ...) a kept file is in, if any.
fn category_dir_of(path: &Path) -> Option<&'static str> {
    let mut parent = path.parent()?;
    if kind_dir_of(path).is_some() {
        parent = parent.parent()?;
    }
    let parent = parent.file_name()?.to_str()?;
    KeptFile::CATEGORIES.iter().copied().find(|c| *c == parent)
}

/// Type folder (`<category>/<type>/`, a ClamAV file type such as `msexe`) the file
/// is in, if any.
pub fn kind_dir_of(path: &Path) -> Option<String> {
    let parent = path.parent()?;
    let kind = parent.file_name()?.to_str()?;
    let cat = parent.parent()?.file_name()?.to_str()?;
    KeptFile::CATEGORIES
        .contains(&cat)
        .then(|| kind.to_string())
}

/// Source of the named YARA rules: `rule -> (file, 1-based line, rule text up to
/// 8 KB)`, from the `.yar` / `.yara` files under `<rules>/` (searched once per call).
fn find_yara_rules(
    rules_dir: &Path,
    wanted: &[String],
) -> std::collections::HashMap<String, (String, usize, String)> {
    let mut found = std::collections::HashMap::new();
    let mut stack = vec![rules_dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let ext = p
                .extension()
                .and_then(|x| x.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if ext != "yar" && ext != "yara" {
                continue;
            }
            let Ok(text) = std::fs::read(&p) else {
                continue;
            };
            let text = String::from_utf8_lossy(&text);
            let lines: Vec<&str> = text.lines().collect();
            for (i, l) in lines.iter().enumerate() {
                let t = l.trim_start();
                let t = t
                    .strip_prefix("private ")
                    .or_else(|| t.strip_prefix("global "))
                    .unwrap_or(t);
                let Some(rest) = t.strip_prefix("rule ") else {
                    continue;
                };
                let ident: String = rest
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !wanted.contains(&ident) || found.contains_key(&ident) {
                    continue;
                }
                // The rule text: from its header to the first line that is just `}`.
                let mut body = String::new();
                for l2 in &lines[i..] {
                    body.push_str(l2);
                    body.push('\n');
                    if l2.trim() == "}" || body.len() > 8 * 1024 {
                        break;
                    }
                }
                found.insert(ident, (p.display().to_string(), i + 1, body));
            }
            if found.len() == wanted.len() {
                return found;
            }
        }
    }
    found
}

/// Type folders inside a category folder.
fn type_dirs(cat_dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(cat_dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                .map(|e| e.path())
                .collect()
        })
        .unwrap_or_default()
}

/// HydraDragonSig file type of `data` by content (`classify_bytes_only`: no file
/// name), or None when it says only text / archive / binary / unknown (ClamAV then
/// decides). Script kinds win over the plain "text" primary.
fn hydradragonsig_type(data: &[u8]) -> Option<String> {
    if data.is_empty() {
        return None;
    }
    let info = hydradragonsig::scanner::filetype::classify_bytes_only(data);
    for (is, name) in [
        (info.is_javascript, "javascript"),
        (info.is_powershell, "powershell"),
        (info.is_batch, "batch"),
        (info.is_vbs, "vbs"),
        (info.is_python, "python"),
    ] {
        if is {
            return Some(name.to_string());
        }
    }
    if info.is_script {
        return Some(
            if info.tags.iter().any(|t| t == "shell") {
                "shell"
            } else {
                "script"
            }
            .to_string(),
        );
    }
    match info.primary.as_str() {
        "unknown" | "text" | "plain_text" | "binary" | "archive" => None,
        p => type_folder(p),
    }
}

/// Folder name for a ClamAV file type: `CL_TYPE_MSEXE` -> `msexe`.
fn type_folder(cl_type: &str) -> Option<String> {
    let name = cl_type
        .strip_prefix("CL_TYPE_")
        .unwrap_or(cl_type)
        .to_ascii_lowercase();
    (!name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .then_some(name)
}

/// Deletes temporary upload files left in the work folder root by an interrupted scan.
fn delete_leftover_temp_files(dir: &Path) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let b = name.as_bytes();
            if path.is_file()
                && b.len() >= 9
                && b[..8].iter().all(|c| c.is_ascii_digit())
                && b[8] == b'_'
            {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

/// At startup: deletes temp files of interrupted scans, creates the category folders
/// and counts what is kept (bytes outside clean/, files, bytes in clean/).
fn remove_leftover_uploads(dir: &Path, remove: bool) -> (u64, i64, u64) {
    for cat in KeptFile::CATEGORIES {
        let _ = std::fs::create_dir_all(dir.join(cat));
    }
    if remove {
        delete_leftover_temp_files(dir);
    }
    let mut kept = (0u64, 0i64, 0u64);
    let mut count = |rd: std::fs::ReadDir, cat: Option<&'static str>| {
        for e in rd.flatten() {
            if let Some(k) = KeptFile::parse(e.path(), cat) {
                let len = e.metadata().map(|m| m.len()).unwrap_or(0);
                if k.category == "clean" {
                    kept.2 += len;
                } else {
                    kept.0 += len;
                }
                kept.1 += 1;
            }
        }
    };
    for cat in KeptFile::CATEGORIES {
        if let Ok(rd) = std::fs::read_dir(dir.join(cat)) {
            count(rd, Some(cat));
        }
        for sub in type_dirs(&dir.join(cat)) {
            if let Ok(rd) = std::fs::read_dir(sub) {
                count(rd, Some(cat));
            }
        }
    }
    if let Ok(rd) = std::fs::read_dir(dir.join(KeptFile::LEGACY_THREAT_DIR)) {
        count(rd, Some("malicious"));
    }
    // Old-style files still in the root (sorted later by `sort_legacy_kept`).
    if let Ok(rd) = std::fs::read_dir(dir) {
        count(rd, None);
    }
    kept
}

fn compress_bytes_lzma2_max(data: &[u8], target_path: &Path) -> std::io::Result<u64> {
    use std::io::Write;
    let file = std::fs::File::create(target_path)?;
    let mut enc = lzma_rust2::XzWriter::new(file, lzma_rust2::XzOptions::with_preset(9))
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
    enc.write_all(data)?;
    let finished_file = enc
        .finish()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
    finished_file.metadata().map(|m| m.len())
}

fn compress_file_lzma2_max(src_path: &Path, target_path: &Path) -> std::io::Result<u64> {
    use std::io::{Read, Write};
    let mut src = std::fs::File::open(src_path)?;
    let file = std::fs::File::create(target_path)?;
    let mut enc = lzma_rust2::XzWriter::new(file, lzma_rust2::XzOptions::with_preset(9))
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let n = src.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        enc.write_all(&buffer[..n])?;
    }
    let finished_file = enc
        .finish()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
    finished_file.metadata().map(|m| m.len())
}

#[cfg(windows)]
fn get_available_disk_space_bytes(dir: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    let mut wide: Vec<u16> = dir.as_os_str().encode_wide().collect();
    wide.push(0);

    unsafe extern "system" {
        fn GetDiskFreeSpaceExW(
            lpDirectoryName: *const u16,
            lpFreeBytesAvailableToCaller: *mut u64,
            lpTotalNumberOfBytes: *mut u64,
            lpTotalNumberOfFreeBytes: *mut u64,
        ) -> i32;
    }

    let mut free_bytes_available: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut total_free_bytes: u64 = 0;

    let ret = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_bytes_available,
            &mut total_bytes,
            &mut total_free_bytes,
        )
    };

    if ret != 0 {
        Some(free_bytes_available)
    } else {
        None
    }
}

#[cfg(not(windows))]
fn get_available_disk_space_bytes(_dir: &Path) -> Option<u64> {
    None
}

fn cat_index(cat: &str) -> Option<usize> {
    KeptFile::CATEGORIES.iter().position(|c| *c == cat)
}

fn kept_snap_path(work_dir: &Path) -> PathBuf {
    work_dir.join("kept_index.snap")
}

fn save_kept_snap(work_dir: &Path, files: &[KeptFile]) {
    use std::io::Write;
    let snap = kept_snap_path(work_dir);
    let tmp = work_dir.join("kept_index.snap.tmp");
    let Ok(f) = std::fs::File::create(&tmp) else {
        return;
    };
    let mut w = std::io::BufWriter::with_capacity(1024 * 1024, f);
    let mut count = 0u32;
    let mut encoded: Vec<(&[u8], u8, u64, &[u8])> = Vec::with_capacity(files.len());
    for k in files {
        let Some(ci) = cat_index(k.category) else {
            continue;
        };
        let Ok(rel) = k.path.strip_prefix(work_dir) else {
            continue;
        };
        let Some(rel_str) = rel.to_str() else {
            continue;
        };
        let sha_b = k.sha256.as_bytes();
        let rel_b = rel_str.as_bytes();
        if sha_b.len() > u8::MAX as usize || rel_b.len() > u16::MAX as usize {
            continue;
        }
        encoded.push((sha_b, ci as u8, k.size, rel_b));
        count = count.saturating_add(1);
    }
    let ok = (|| -> std::io::Result<()> {
        w.write_all(KEPT_SNAP_MAGIC)?;
        w.write_all(&count.to_le_bytes())?;
        for (sha_b, ci, size, rel_b) in encoded {
            w.write_all(&[sha_b.len() as u8])?;
            w.write_all(sha_b)?;
            w.write_all(&[ci])?;
            w.write_all(&size.to_le_bytes())?;
            w.write_all(&(rel_b.len() as u16).to_le_bytes())?;
            w.write_all(rel_b)?;
        }
        w.flush()
    })();
    drop(w);
    if ok.is_ok() {
        let _ = std::fs::rename(&tmp, &snap);
    } else {
        let _ = std::fs::remove_file(&tmp);
    }
}

type KeptSnapData = (
    std::collections::HashMap<String, PathBuf>,
    [(u64, u64); 7],
    u64,
    u64,
);

fn try_load_kept_snap(work_dir: &Path) -> Option<KeptSnapData> {
    let t = Instant::now();
    let buf = std::fs::read(kept_snap_path(work_dir)).ok()?;
    if buf.len() < 12 || &buf[..8] != KEPT_SNAP_MAGIC {
        return None;
    }
    let count = u32::from_le_bytes(buf[8..12].try_into().ok()?) as usize;
    let mut pos = 12usize;
    let mut map = std::collections::HashMap::with_capacity(count);
    let mut cat_counts = [(0u64, 0u64); 7];
    let (mut other_bytes, mut clean_bytes) = (0u64, 0u64);
    for _ in 0..count {
        let sha_len = *buf.get(pos)? as usize;
        pos += 1;
        let sha = std::str::from_utf8(buf.get(pos..pos + sha_len)?).ok()?;
        pos += sha_len;
        let ci = *buf.get(pos)? as usize;
        pos += 1;
        if ci >= KeptFile::CATEGORIES.len() {
            return None;
        }
        let size = u64::from_le_bytes(buf.get(pos..pos + 8)?.try_into().ok()?);
        pos += 8;
        let rel_len = u16::from_le_bytes(buf.get(pos..pos + 2)?.try_into().ok()?) as usize;
        pos += 2;
        let rel = std::str::from_utf8(buf.get(pos..pos + rel_len)?).ok()?;
        pos += rel_len;
        let rel_path = Path::new(rel);
        if rel_path.is_absolute()
            || rel_path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return None;
        }
        cat_counts[ci].0 += 1;
        cat_counts[ci].1 += size;
        if KeptFile::CATEGORIES[ci] == "clean" {
            clean_bytes += size;
        } else {
            other_bytes += size;
        }
        map.entry(sha.to_string())
            .or_insert_with(|| work_dir.join(rel_path));
    }
    if pos != buf.len() {
        return None;
    }
    eprintln!(
        "[startup] kept_index snapshot loaded ({} files) in {:.1} ms",
        map.len(),
        t.elapsed().as_secs_f64() * 1000.0
    );
    Some((map, cat_counts, other_bytes, clean_bytes))
}

/// Free space under the low-disk threshold (a full keep quota does not count).
#[allow(dead_code)]
fn is_disk_space_low(dir: &Path, low_disk_threshold_bytes: u64) -> bool {
    if let Some(free_bytes) = get_available_disk_space_bytes(dir) {
        if free_bytes <= low_disk_threshold_bytes {
            return true;
        }
    }
    false
}

/// Name used for the temp file. Executables uploaded with a sample extension such as
/// `.vir` get `.exe` so the engine treats them as PE files.
fn temp_name(safe: &str, data: &[u8]) -> String {
    let mut name: String = safe.chars().take(80).collect();
    if name.is_empty() {
        name = "file".into();
    }
    if data.starts_with(b"MZ") {
        let lower = name.to_ascii_lowercase();
        let is_pe_ext = [
            ".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".efi", ".drv", ".com",
        ]
        .iter()
        .any(|e| lower.ends_with(e));
        if !is_pe_ext {
            name.push_str(".exe");
        }
    }
    name
}

fn load_analyst_yara_into(engine: &mut StaticEngine) -> (usize, Vec<String>) {
    let mut failed = Vec::new();
    let dir = crate::human_review::analyst_dir().join("yara");
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return (0, failed);
    };
    let mut files: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "yar" || e == "yara"))
        .collect();
    files.sort();
    let mut ok = 0;
    for p in files {
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        match std::fs::read_to_string(&p) {
            Ok(src) if engine.add_yara_source(&src) => ok += 1,
            _ => failed.push(name),
        }
    }
    if ok > 0 || !failed.is_empty() {
        eprintln!(
            "[engine] analyst YARA rules: {ok} loaded, {} failed {:?}",
            failed.len(),
            failed
        );
    }
    (ok, failed)
}

/// Analyst rule files of one YAML kind under `analyst_signatures/<folder>/`, sorted
/// so load order (and so which duplicate wins) does not depend on the file system.
fn analyst_yaml_files(folder: &str) -> Vec<PathBuf> {
    let dir = crate::human_review::analyst_dir().join(folder);
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "yaml" || e == "yml"))
        .collect();
    files.sort();
    files
}

/// Adds the analyst-written signer, registry and URL rules
/// (`analyst_signatures/{signer_rules,registry_rules,url_rules}/*.yaml`) and the
/// analyst Sigma folder (`analyst_signatures/sigma`) to an engine. Unlike YARA these
/// cannot be appended to a live engine piecemeal and stay correct after an edit or a
/// delete, so they are loaded only while an engine is being built (startup and
/// `reload_all`); the signature room triggers a full reload after every change.
/// A broken file is logged and skipped, it never stops the engine from loading.
fn load_analyst_rules_into(engine: &mut StaticEngine) {
    crate::analyst_engine::migrate_legacy_company_lists();
    type AddFn = fn(&mut StaticEngine, &str) -> Result<usize, String>;
    let kinds: [(&str, &str, AddFn); 3] = [
        (
            "signer_rules",
            "signer",
            StaticEngine::add_signer_rules_yaml,
        ),
        (
            "registry_rules",
            "registry",
            StaticEngine::add_registry_rules_yaml,
        ),
        ("url_rules", "URL", StaticEngine::add_url_rules_yaml),
    ];
    for (folder, label, add) in kinds {
        let mut ok = 0usize;
        let mut failed = Vec::new();
        for p in analyst_yaml_files(folder) {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            match std::fs::read_to_string(&p)
                .map_err(|e| e.to_string())
                .and_then(|src| add(engine, &src))
            {
                Ok(n) => ok += n,
                Err(e) => failed.push(format!("{name}: {e}")),
            }
        }
        if ok > 0 || !failed.is_empty() {
            eprintln!(
                "[engine] analyst {label} rules: {ok} loaded, {} failed {:?}",
                failed.len(),
                failed
            );
        }
    }
    let sigma = crate::human_review::analyst_dir().join("sigma");
    if sigma.is_dir() {
        eprintln!("[engine] analyst Sigma rules from {}", sigma.display());
        let _ = engine.add_hayabusa_rules_dir(sigma);
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Returns true only when `WinVerifyTrust` actually needs a file on disk:
/// - Embedded-signed PEs are verified directly in memory by `verify_authenticode_bytes`.
/// - Unsigned PEs / non-PEs only need a temp file when their hash matches a Windows Catalog
///   (`CatRoot`) entry, or for rare non-PE embedded signatures (CAB/MSI/APPX/signed scripts).
fn needs_temp_file_for_authenticode(data: &[u8]) -> bool {
    if data.starts_with(b"MZ") {
        if openedr_static::auth_timestamp::embedded_pkcs7(data).is_some() {
            return false;
        }
        return openedr_static::signers::is_in_windows_catalog_bytes(data);
    }

    // CAB (MSCF): RESERVE_PRESENT flag (0x0004) indicates header reserve / signature data.
    if data.starts_with(b"MSCF") {
        if data.len() >= 36 {
            let flags = u16::from_le_bytes([data[30], data[31]]);
            if (flags & 0x0004) != 0 {
                return true;
            }
        }
        return openedr_static::signers::is_in_windows_catalog_bytes(data);
    }

    // OLE / MSI compound document: embedded DigitalSignature stream.
    const OLE_MAGIC: &[u8] = &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    if data.starts_with(OLE_MAGIC) {
        const UTF16_DIGITAL_SIG: &[u8] = b"D\0i\0g\0i\0t\0a\0l\0S\0i\0g\0n\0a\0t\0u\0r\0e\0";
        if contains_bytes(data, UTF16_DIGITAL_SIG) {
            return true;
        }
        return openedr_static::signers::is_in_windows_catalog_bytes(data);
    }

    // APPX / MSIX (ZIP): contains AppxSignature.p7x.
    if data.starts_with(b"PK\x03\x04") {
        if contains_bytes(data, b"AppxSignature.p7x") {
            return true;
        }
        return openedr_static::signers::is_in_windows_catalog_bytes(data);
    }

    // Signed scripts (.ps1, .vbs, .js, .wsf, .bat, .cmd): signature block at tail.
    let tail = if data.len() > 65_536 {
        &data[data.len() - 65_536..]
    } else {
        data
    };
    const SIG_ASCII: &[u8] = b"SIG # Begin signature block";
    const SIG_UTF16LE: &[u8] = b"S\0I\0G\0 \0#\0 \0B\0e\0g\0i\0n\0";
    if contains_bytes(tail, SIG_ASCII) || contains_bytes(tail, SIG_UTF16LE) {
        return true;
    }

    openedr_static::signers::is_in_windows_catalog_bytes(data)
}

pub fn file_system_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    base.chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c if c.is_control() => '_',
            _ => c,
        })
        .collect::<String>()
        .trim_matches(['.', ' '])
        .to_string()
}

#[cfg(test)]
mod pc_test {
    #[test]
    fn possible_clean_wire() {
        let mut r = super::hash_result("unknown", None, "x", 0.0, "AB", "scan");
        super::mark_possible_clean(
            &mut r,
            "Smart whitelist: test".into(),
            "smart_whitelist/tlsh",
        );
        println!("WIRE {}", serde_json::to_string(&r).unwrap());
    }
}

#[cfg(test)]
mod kept_tests {
    use super::*;

    #[test]
    fn yara_rule_source_found() {
        let dir = std::env::temp_dir().join(format!("yar_src_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("yara_rules")).unwrap();
        std::fs::write(dir.join("yara_rules").join("a.yar"), "import \"pe\"\n\nprivate rule Helper { condition: true }\nrule Evil_One : tag\n{\n  strings:\n    $a = \"evil\"\n  condition:\n    $a\n}\n").unwrap();
        let f = find_yara_rules(&dir, &["Evil_One".to_string(), "Helper".to_string()]);
        let (_, line, text) = &f["Evil_One"];
        assert_eq!(*line, 4);
        assert!(text.contains("$a = \"evil\"") && text.trim_end().ends_with('}'));
        assert_eq!(f["Helper"].1, 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn xz_unpacked_verified_and_removed() {
        use sha2::Digest;
        let dir = std::env::temp_dir().join(format!("kept_xz_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ad = EngineAdapter::new(Some(dir.clone()), false, true, 1, true, false, 1, false, 1);
        let data = b"var payload = 'hello';".repeat(50);
        let sha = hex::encode_upper(sha2::Sha256::digest(&data));
        let js = dir.join("clean").join("javascript");
        std::fs::create_dir_all(&js).unwrap();
        compress_bytes_lzma2_max(&data, &js.join(format!("{sha}_a.js.xz"))).unwrap();
        // a .xz whose content does not match its name stays
        let bad = "B".repeat(64);
        compress_bytes_lzma2_max(b"other", &js.join(format!("{bad}_b.js.xz"))).unwrap();
        let r = ad.unpack_kept_xz();
        assert_eq!((r.unpacked, r.failed), (1, 1));
        assert_eq!(std::fs::read(js.join(format!("{sha}_a.js"))).unwrap(), data);
        assert!(!js.join(format!("{sha}_a.js.xz")).exists());
        assert!(js.join(format!("{bad}_b.js.xz")).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicates_removed_and_not_stored_again() {
        let dir = std::env::temp_dir().join(format!("kept_dup_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sha = "D".repeat(64);
        let ad = EngineAdapter::new(Some(dir.clone()), false, true, 1, true, false, 1, false, 1);
        for (cat, name) in [
            ("unknown", "a.exe"),
            ("malicious", "b.exe"),
            ("malicious", "c.exe.xz"),
        ] {
            std::fs::create_dir_all(dir.join(cat)).unwrap();
            std::fs::write(dir.join(cat).join(format!("{sha}_{name}")), b"MZ").unwrap();
        }
        let (n, _) = ad.dedupe_kept(|_| Some("malicious".into()));
        assert_eq!(n, 2);
        let left: Vec<_> = ad
            .list_kept()
            .into_iter()
            .map(|k| (k.category, k.name, k.xz))
            .collect();
        assert_eq!(left, vec![("malicious", "b.exe".to_string(), false)]);

        // the same sample uploaded again under another name and verdict: moved, not stored twice
        let res = hash_result("suspicious", None, "z", 0.0, &sha, "scan");
        ad.keep_or_remove(None, b"MZ", &res, &sha, "other.exe");
        let left: Vec<_> = ad
            .list_kept()
            .into_iter()
            .map(|k| (k.category, k.name))
            .collect();
        assert_eq!(left, vec![("suspicious", "b.exe".to_string())]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn categories_and_legacy() {
        let dir = std::env::temp_dir().join(format!("kept_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sha = |c: char| c.to_string().repeat(64);
        std::fs::write(dir.join(format!("threat_{}_a.exe", sha('A'))), b"x").unwrap();
        std::fs::write(dir.join(format!("threat_{}_b.exe", sha('B'))), b"x").unwrap();
        std::fs::write(dir.join(format!("possible_clean_{}_c.dll", sha('C'))), b"x").unwrap();
        std::fs::write(dir.join(format!("{}_d.js", sha('D'))), b"x").unwrap();
        std::fs::write(dir.join("00000012_tmp.exe"), b"x").unwrap();
        std::fs::create_dir_all(dir.join("threat")).unwrap();
        std::fs::write(dir.join("threat").join(format!("{}_e.exe", sha('E'))), b"x").unwrap();
        // Standby (seamless update): the running server's upload is not touched.
        let (_, n, _) = remove_leftover_uploads(&dir, false);
        assert_eq!(n, 5);
        assert!(dir.join("00000012_tmp.exe").exists());
        let (_, n, _) = remove_leftover_uploads(&dir, true);
        assert_eq!(n, 5);
        assert!(!dir.join("00000012_tmp.exe").exists());
        let ad = EngineAdapter::new(Some(dir.clone()), false, true, 1, true, false, 1, false, 1);
        ad.sort_legacy_kept(|s| (s == sha('B')).then(|| "suspicious".to_string()));
        assert!(
            dir.join("malicious")
                .join(format!("{}_a.exe", sha('A')))
                .exists()
        );
        assert!(
            dir.join("suspicious")
                .join(format!("{}_b.exe", sha('B')))
                .exists()
        );
        assert!(
            dir.join("possible_clean")
                .join(format!("{}_c.dll", sha('C')))
                .exists()
        );
        assert!(
            dir.join("unknown")
                .join(format!("{}_d.js", sha('D')))
                .exists()
        );
        assert!(
            dir.join("malicious")
                .join(format!("{}_e.exe", sha('E')))
                .exists()
        );
        assert!(!dir.join("threat").exists());
        ad.relabel_kept(&sha('D'), "clean");
        let k = ad.find_kept(&sha('D')).unwrap();
        assert_eq!(k.category, "clean");
        assert!(!k.legacy);
        assert_eq!(ad.list_kept().len(), 5);
        let moved = ad.relabel_many(&[
            (sha('a'), "clean".into()),
            (sha('C'), "possible_clean".into()),
            ("F".repeat(64), "clean".into()),
        ]);
        assert_eq!(moved, 1);
        assert!(
            dir.join("clean")
                .join(format!("{}_a.exe", sha('A')))
                .exists()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
