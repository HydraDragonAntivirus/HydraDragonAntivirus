mod alyzer;
mod analyst_engine;
mod analyzer;
mod apk;
mod app_stats;
mod archive;
mod archived;
mod blacklist_removals;
mod budget;
mod cache;
mod config;
mod dashboard;
mod dataset;
mod disasm;
mod disinfect;
mod edr_db;
mod edr_telemetry;
mod engine_adapter;
mod events;
mod fingerprint;
mod firewall_rules;
mod folder_wl;
mod fp_ignore;
mod handoff;
mod hexsha;
mod human_review;
mod imphash_sigs;
mod insight_db;
mod ip_bans;
mod istr;
mod kc_hips;
mod kv_db;
mod limits;
mod liveness;
mod memwatch;
mod missing_files;
mod naming;
mod offload;
#[cfg(test)]
mod perf_bench;
mod private_samples;
mod ratelimit;
mod remote_console;
mod reports;
mod rescan;
mod retrohunt;
mod sample_deletions;
mod sample_zip;
mod scan_server;
mod scan_timing;
mod scheduler;
mod sig_inspect;
mod similarity;
mod sslbl;
mod stamp;
mod string_wl;
mod supervised_similarity;
mod threat_intel;
mod tunnel_keepalive;
mod uptime;
mod url_intel;
mod verdict_history;
mod yara_classes;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use config::{CliArgs, app_dir};
use dashboard::{AppState, dashboard_router};
use engine_adapter::EngineAdapter;
use events::EventLog;
use scan_server::ScanServer;

/// `multron_server_exit.log` next to the executable: why the server stopped (a panic,
/// a startup error), one JSON line each. The console window closes with the message,
/// so Multron Updater reads it when a server it started stops right away.
const EXIT_LOG: &str = "multron_server_exit.log";

/// Counts heap use per engine component (dashboard Memory panel, spike events).
#[global_allocator]
static ALLOC: openedr_static::memtrack::TrackingAlloc = openedr_static::memtrack::TrackingAlloc;

fn exit_report(message: &str) {
    use std::io::Write;
    let line = serde_json::json!({ "at": chrono::Utc::now().to_rfc3339(), "pid": std::process::id(), "message": message });
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(app_dir().join(EXIT_LOG))
    {
        let _ = writeln!(f, "{line}");
    }
}

#[cfg(target_os = "windows")]
fn ignore_ctrl_c() {
    unsafe extern "system" {
        fn SetConsoleCtrlHandler(handler: *const std::ffi::c_void, add: i32) -> i32;
    }
    unsafe {
        SetConsoleCtrlHandler(std::ptr::null(), 1);
    }
}

/// Disables Windows Console QuickEdit mode so clicking or selecting text in cmd.exe
/// cannot pause `WriteConsole` and freeze threads waiting on the global stdout/stderr lock.
#[cfg(target_os = "windows")]
fn disable_console_quick_edit() {
    const STD_INPUT_HANDLE: u32 = -10i32 as u32;
    const ENABLE_QUICK_EDIT_MODE: u32 = 0x0040;
    const ENABLE_EXTENDED_FLAGS: u32 = 0x0080;
    unsafe extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> isize;
        fn GetConsoleMode(h_console_handle: isize, lp_mode: *mut u32) -> i32;
        fn SetConsoleMode(h_console_handle: isize, dw_mode: u32) -> i32;
    }
    unsafe {
        let h = GetStdHandle(STD_INPUT_HANDLE);
        if h == 0 || h == -1 {
            return;
        }
        let mut mode: u32 = 0;
        if GetConsoleMode(h, &mut mode) != 0 {
            let new_mode = (mode & !ENABLE_QUICK_EDIT_MODE) | ENABLE_EXTENDED_FLAGS;
            let _ = SetConsoleMode(h, new_mode);
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "windows")]
    {
        ignore_ctrl_c();
        disable_console_quick_edit();
    }

    // Panics are written down too (a panic on another thread may not stop the server;
    // the updater only looks when it did stop).
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current().name().unwrap_or("?").to_string();
        exit_report(&format!("panic on thread '{thread}': {info}"));
        default_hook(info);
    }));
    let r = run().await;
    if let Err(e) = &r {
        exit_report(&format!("Error: {e}"));
    }
    r
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = CliArgs::parse();
    args.enforce_limits();
    args.archive = args.archive || config::archive_in_settings();
    config::set_archive(args.archive);
    if args.index_archived {
        let dirs = archived::configured_dirs();
        if dirs.is_empty() {
            eprintln!(
                "[archived] no folders in {}",
                app_dir().join(archived::CONFIG_FILE).display()
            );
        } else {
            let (added, seen) = archived::index_dirs(&dirs);
            eprintln!(
                "[archived] {added} new of {seen} files remembered in {}",
                app_dir().join(archived::INDEX_FILE).display()
            );
        }
        if !dataset::Dataset::index_now() {
            eprintln!("[dataset] no usable {}", dataset::config_path().display());
        }
        return Ok(());
    }
    let ui_addr: SocketAddr = args
        .ui
        .parse()
        .map_err(|e| format!("invalid --ui address '{}': {}", args.ui, e))?;
    // The dashboard can give human verdicts and change the server: this computer only.
    if !ui_addr.ip().is_loopback() {
        return Err(format!(
            "--ui {ui_addr}: the dashboard only listens on this computer (127.0.0.1 or [::1]), not on the network"
        )
        .into());
    }

    // Start the engine load FIRST: a --handoff spawn must not sit idle waiting for the
    // old server's /api/handoff/begin reply before it begins loading; the handoff
    // negotiation now runs in parallel with the slow engine load.
    let events = Arc::new(EventLog::new(args.verbose));

    let work_dir = if args.memory_only {
        None
    } else if args.work_dir.is_empty() {
        Some(app_dir().join("multron_incoming"))
    } else {
        Some(PathBuf::from(&args.work_dir))
    };

    let engine = EngineAdapter::new(
        work_dir,
        !args.no_hash_whitelist,
        !args.no_keep_unknown,
        args.keep_unknown_gb,
        args.keep_threats(),
        args.keep_clean,
        args.keep_clean_gb,
        args.compress_low_disk_flag().unwrap_or(false),
        args.low_disk_gb,
    );
    let custom_rules = if args.rules.is_empty() {
        None
    } else {
        Some(PathBuf::from(&args.rules))
    };
    // The archive serves stored data only and never scans: no rules, no models, no RAM for them.
    if !args.archive {
        engine.start_loading(custom_rules);
    }

    // Seamless update (`--handoff`, started by Multron Updater next to the running
    // server): load everything while the running server keeps scanning, then take over.
    let mut handoff_from: Option<u32> = None;
    let mut beater: Option<handoff::Beater> = None;
    if args.handoff {
        match handoff::begin(ui_addr).await {
            handoff::Begin::Accepted { pid } => {
                eprintln!(
                    "[handoff] standby: the running server (pid {pid}) keeps scanning while this version loads"
                );
                config::set_standby(true);
                handoff_from = Some(pid);
                beater = Some(handoff::Beater::start(ui_addr));
            }
            handoff::Begin::NoServer => {
                eprintln!("[handoff] no server is running on {ui_addr}: normal start")
            }
            handoff::Begin::TimedOut => {
                eprintln!("[handoff] running server on {ui_addr} timed out: normal start")
            }
            handoff::Begin::Unsupported => {
                eprintln!(
                    "[handoff] the running server does not support seamless updates; exiting (the updater restarts it the usual way)"
                );
                std::process::exit(handoff::EXIT_UNSUPPORTED);
            }
        }
    }
    let standby = handoff_from.is_some();
    if !standby {
        uptime::start();
    }
    if args.archive {
        eprintln!(
            "[archive] read-only archive server: data comes from the main server's mirror in {}",
            app_dir().display()
        );
    }

    // Do NOT start heavy SQLite warm-ups (dataset_index.db, archived, human_verdicts.db,
    // threat_insights.db, multron_cache.db, edr_telemetry.db) until after the engine
    // loads uncontested (and, in --handoff mode, after the old server exits).
    let lengths = standby.then(handoff::lengths);
    let t_ti = std::time::Instant::now();
    let threat_intel = threat_intel::ThreatIntelStore::new_deferred(None);
    eprintln!(
        "[startup] threat_intel handles ready in {:.2}s (warm-up queued)",
        t_ti.elapsed().as_secs_f64()
    );
    if !standby {
        verdict_history::start();
    }
    let preloaded_cache = ScanServer::new_deferred_cache(&args);

    // Standby: wait for the engine and all read-only preloads (calling the running server
    // every few seconds and following what it writes), then ask it to hand over and take
    // its ports.
    let mut early_dashboard: Option<tokio::net::TcpListener> = None;
    let mut old_listening = false;
    let mut switch_started: Option<std::time::Instant> = None;
    let mut takeover_follow: Option<handoff::Follow> = None;
    if let (Some(old_pid), Some(lengths)) = (handoff_from, lengths) {
        let mut follow = handoff::Follow::new(lengths);
        let mut last_beat = std::time::Instant::now();
        let waited = std::time::Instant::now();
        while !args.archive && !engine.is_ready().await {
            if engine.load_failed() {
                eprintln!(
                    "[handoff] the engine failed to load; the running server stays (update cancelled)"
                );
                exit_report(
                    "the engine failed to load; the running server stays (update cancelled)",
                );
                handoff::cancel(ui_addr).await;
                std::process::exit(1);
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
            if last_beat.elapsed() >= handoff::BEAT_EVERY {
                last_beat = std::time::Instant::now();
                if let handoff::Begin::NoServer = handoff::begin(ui_addr).await {
                    eprintln!(
                        "[handoff] the running server is gone; taking over when the engine is ready"
                    );
                }
                tokio::task::block_in_place(|| {
                    follow.catch_up_fast(&threat_intel, Some(&preloaded_cache))
                });
            }
        }
        if !args.archive {
            eprintln!(
                "[handoff] engine ready after {} s; loading firewall rules, hips model and yara classes before hand-over",
                waited.elapsed().as_secs()
            );
            if let Err(e) = tokio::task::spawn_blocking(move || {
                let t = std::time::Instant::now();
                firewall_rules::preload();
                eprintln!(
                    "[startup] firewall_rules preload in {:.2}s",
                    t.elapsed().as_secs_f64()
                );
                let t = std::time::Instant::now();
                kc_hips::preload();
                eprintln!(
                    "[startup] kc_hips preload in {:.2}s",
                    t.elapsed().as_secs_f64()
                );
                let t = std::time::Instant::now();
                yara_classes::apply();
                eprintln!(
                    "[startup] yara_classes apply in {:.2}s",
                    t.elapsed().as_secs_f64()
                );
            })
            .await
            {
                eprintln!("[handoff] preload failed: {e}");
            }
            tokio::task::block_in_place(|| {
                follow.catch_up_fast(&threat_intel, Some(&preloaded_cache))
            });
        }
        if let Some(b) = beater.take() {
            b.stop();
        }
        eprintln!(
            "[handoff] ready after {} s; asking pid {old_pid} to hand over",
            waited.elapsed().as_secs()
        );
        let switch = std::time::Instant::now();
        switch_started = Some(switch);
        // Re-announce right before release in case BEAT_TIMEOUT elapsed during a stall.
        for _ in 0..3 {
            match handoff::begin(ui_addr).await {
                handoff::Begin::TimedOut => tokio::time::sleep(Duration::from_secs(1)).await,
                _ => break,
            }
        }
        let mut rel = handoff::release(ui_addr, args.handoff_drain_secs).await;
        if let Err(ref e) = rel {
            if e.starts_with("release refused") && e.contains("standby: None") {
                let _ = handoff::begin(ui_addr).await;
                rel = handoff::release(ui_addr, args.handoff_drain_secs).await;
            }
        }
        match rel {
            Ok(r) => old_listening = r.listening,
            Err(e) if e.starts_with("release refused") => {
                eprintln!("[handoff] {e}; the running server stays (update cancelled)");
                exit_report(&format!("{e}; the running server stays (update cancelled)"));
                handoff::cancel(ui_addr).await;
                std::process::exit(1);
            }
            // No answer (it may be gone already): the free port decides.
            Err(e) => {
                eprintln!("[handoff] release: {e}; waiting for the port");
                old_listening = true;
            }
        }
        match handoff::bind_when_free(ui_addr, Duration::from_secs(60)).await {
            Ok(l) => early_dashboard = Some(l),
            Err(e) => {
                eprintln!("[handoff] {e}; exiting");
                exit_report(&format!("handoff: {e}"));
                std::process::exit(1);
            }
        }
        // The old process has exited: everything it wrote is on disk now.
        config::set_standby(false);
        let lines = tokio::task::block_in_place(|| {
            follow.catch_up_fast(&threat_intel, Some(&preloaded_cache))
        });
        takeover_follow = Some(follow);
        uptime::start();
        verdict_history::start();
        if !args.archive {
            archived::flush_standby();
            engine.cleanup_leftover_temp_files();
        }
        eprintln!(
            "[handoff] took over from pid {old_pid} ({lines} new lines read, {} ms since the hand-over started)",
            switch.elapsed().as_millis()
        );
    }

    // Analyst YARA rule classes (e.g. RAT_VNC -> suspicious) before the first scan.
    if !standby || args.archive {
        yara_classes::apply();
    }
    if !standby && !args.archive {
        let _ = std::thread::Builder::new()
            .name("firewall-rules-load".into())
            .spawn(|| {
                firewall_rules::preload();
                kc_hips::preload();
            });
    }
    if !args.archive {
        // VirusKovAlyzer string whitelist: strings of the human clean files.
        // Disabled at startup: too slow on large clean corpora. Rebuild manually from
        // the dashboard Strings page (POST /api/string-wl/rebuild).
        // string_wl::start(Arc::clone(&engine), Arc::clone(&threat_intel));
    }
    let t_srv = std::time::Instant::now();
    eprintln!("[startup] initializing ScanServer (edr_telemetry)...");
    let scan_server = ScanServer::new(
        args.clone(),
        Arc::clone(&engine),
        Arc::clone(&events),
        Arc::clone(&threat_intel),
        Some(preloaded_cache),
    );
    eprintln!(
        "[startup] ScanServer ready in {:.2}s",
        t_srv.elapsed().as_secs_f64()
    );
    memwatch::spawn(Arc::clone(&scan_server));
    // One single ordered background I/O thread: waits until the engine has finished
    // reading its rules/filters, then warms every SQLite store sequentially so spinning
    // HDDs never thrash with parallel full-table scans.
    {
        let bg_eng = Arc::clone(&engine);
        let bg_ti = Arc::clone(&threat_intel);
        let bg_srv = Arc::clone(&scan_server);
        let bg_archive = args.archive;
        let mut bg_follow = takeover_follow.take();
        let bg_standby = standby;
        let _ = std::thread::Builder::new()
            .name("startup-bg-io".into())
            .spawn(move || {
                while !bg_archive && !bg_eng.ready() {
                    if bg_eng.load_failed() {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                let t_all = std::time::Instant::now();
                eprintln!("[startup-io] engine ready; starting ordered background DB warm-ups...");
                bg_srv.cache.load_from_disk_now();
                bg_ti.reviews.load_all_from_db();
                // EDR telemetry labels are not engine verdicts: forget remembered ones.
                let purged = bg_ti.purge_edr_origin_verdicts();
                if purged > 0 {
                    eprintln!("[startup] purged {purged} EDR-origin blacklist verdict(s)");
                }
                bg_ti.invalidate_stats_caches();
                bg_ti.run_telemetry_warmup();
                crate::scan_server::warm_public_stats(&bg_srv);
                bg_srv.edr_telemetry.run_warmup();
                if !bg_archive {
                    let kept_files = bg_eng.scan_and_build_kept_index(!bg_standby);
                    crate::scan_server::refresh_absent_unknown(&bg_srv);
                    if let Some(ds) = crate::dataset::Dataset::from_config() {
                        let ds = Arc::new(ds);
                        let _ = bg_eng.dataset.set(Arc::clone(&ds));
                        ds.build_index();
                    }
                    archived::run_now();
                    bg_ti.run_similarity_warmups();
                    let t_up = std::time::Instant::now();
                    if bg_standby {
                        let sigs_changed =
                            bg_follow.as_mut().is_some_and(|f| f.finish_heavy(&bg_ti));
                        bg_eng.after_takeover();
                        if sigs_changed {
                            bg_eng.analyst.reload();
                        }
                    }
                    startup_upkeep_with_kept(&bg_eng, &bg_ti, kept_files);
                    eprintln!(
                        "[upkeep] {} upkeep finished in {} ms",
                        if bg_standby {
                            "post-takeover"
                        } else {
                            "startup"
                        },
                        t_up.elapsed().as_millis()
                    );
                } else {
                    bg_ti.run_similarity_warmups();
                }
                eprintln!(
                    "[startup-io] all background warm-ups finished in {:.1}s",
                    t_all.elapsed().as_secs_f64()
                );
            });
    }
    if args.archive {
        crate::archive::spawn_reloader(Arc::clone(&scan_server));
    } else {
        let srv = Arc::clone(&scan_server);
        scan_server
            .mirror
            .set_work_dir(engine.work_dir().map(|p| p.to_path_buf()));
        let ti = Arc::clone(&threat_intel);
        scan_server
            .mirror
            .set_insights_db(Arc::clone(threat_intel.db()));
        scan_server
            .mirror
            .set_verdict_lookup(Arc::new(move |sha: &str| {
                let (verdict, source, _) = ti.effective(&sha.to_ascii_lowercase());
                (source != "unseen").then_some(verdict)
            }));
        scan_server.mirror.spawn(move |m| srv.log_info(m));
    }
    let app_state = AppState::new(
        args.clone(),
        Arc::clone(&engine),
        Arc::clone(&events),
        Arc::clone(&scan_server),
        Arc::clone(&threat_intel),
    )
    .await;
    dashboard::spawn_handoff_watchdog(Arc::clone(&app_state));

    // Keep the public tunnel path warm (cloudflared idle connections are
    // pruned; the first request through a cold one stalls for seconds). Only
    // for the live server - the read-only archive mirror has no tunnel path.
    if !crate::config::is_archive() {
        tunnel_keepalive::spawn();
    }

    // Seamless update: the old server's scan listener was up, so this one starts now
    // (the port was freed with the old process; retried briefly in case it lingers).
    if standby {
        let settings = app_state.settings.read().await.clone();
        if old_listening || settings.autostart {
            let started = std::time::Instant::now();
            loop {
                match app_state.start_listener(settings.clone()).await {
                    Ok(()) => {
                        let ms = switch_started.map_or(0, |t| t.elapsed().as_millis());
                        eprintln!(
                            "[handoff] scanning on {}:{} again, {ms} ms after the hand-over started",
                            settings.host, settings.port
                        );
                        break;
                    }
                    Err(e) if started.elapsed() < Duration::from_secs(15) => {
                        let _ = e;
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    Err(e) => {
                        eprintln!("[handoff] the scan listener could not start: {e}");
                        break;
                    }
                }
            }
        }
    }

    // Background watcher for engine ready -> auto-start scan server if configured
    let app_clone = Arc::clone(&app_state);
    let engine_clone = Arc::clone(&engine);
    let archive = args.archive;
    tokio::spawn(async move {
        if standby {
            return; // started above
        }
        while !archive && !engine_clone.is_ready().await {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }

        let settings = app_clone.settings.read().await.clone();
        if settings.autostart {
            if let Err(e) = app_clone.start_listener(settings).await {
                app_clone.events.add(crate::events::Event {
                    seq: 0,
                    time: chrono::Utc::now(),
                    kind: "info".to_string(),
                    session: None,
                    client: None,
                    verdict: None,
                    file: None,
                    size: None,
                    ms: None,
                    items: None,
                    threat: None,
                    detail: None,
                    sha256: None,
                    message: Some(format!("auto start failed: {}", e)),
                    origin_type: None,
                });
            }
        }
    });

    // Start Dashboard HTTP Server on UI port (default 127.0.0.1:9440); after a
    // seamless-update takeover it is already bound. A normal start may run while the
    // previous server is still exiting (the updater's fallback restarts without
    // --handoff right after closing it): wait for the port instead of dying with
    // `Os { code: 10048, kind: AddrInUse }`.
    let dash_listener = match early_dashboard {
        Some(l) => l,
        None => match handoff::bind_when_free(ui_addr, Duration::from_secs(900)).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("dashboard: {e}; another server may still be running on {ui_addr}");
                return Err(e.into());
            }
        },
    };
    let dash_url = format!("http://{}/", dash_listener.local_addr()?);
    eprintln!("dashboard: {}", dash_url);

    if !args.no_browser && !standby {
        #[cfg(target_os = "windows")]
        {
            let _ = std::process::Command::new("rundll32")
                .args(["url.dll,FileProtocolHandler", &dash_url])
                .spawn();
        }
    }

    let dash_router = dashboard_router(Arc::clone(&app_state));

    axum::serve(
        dash_listener,
        dash_router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

/// Kept-file and review-queue upkeep at start (legacy layouts, human verdicts,
/// duplicates), reusing the single-pass `kept_files` vector so `multron_incoming`
/// is never walked more than once.
fn startup_upkeep_with_kept(
    engine: &Arc<EngineAdapter>,
    ti: &Arc<threat_intel::ThreatIntelStore>,
    kept_files: Vec<engine_adapter::KeptFile>,
) {
    // One-off: verdict history from the existing append-only logs (background).
    verdict_history::backfill_if_missing();
    engine.sort_legacy_kept(|sha| ti.get(sha).map(|i| i.verdict.to_string()));
    // Kept files follow human verdicts (e.g. bulk whitelists made by older builds).
    let queued = ti.sync_review_queue(&|s| engine.is_kept_in_index(s));
    if queued > 0 {
        eprintln!("[review] {queued} open files added to the human analysis queue");
    }
    // Without a work folder nothing is kept: leave the queue alone.
    let pruned = if engine.work_dir().is_some() {
        ti.prune_queue_without_file(&|s| engine.is_kept_in_index(s))
    } else {
        0
    };
    if pruned > 0 {
        eprintln!("[review] {pruned} queued files removed: their file is not on the server");
    }
    let completed = ti.reviews.completed_verdicts();
    let moved = engine.relabel_many(&completed);
    if moved > 0 {
        eprintln!("[engine] {moved} kept files moved to the folder of their human verdict");
    }
    let (dups, bytes) = engine.dedupe_kept_from(kept_files, |sha| {
        let (verdict, source, _) = ti.effective(&sha.to_ascii_lowercase());
        (source != "unseen").then_some(verdict)
    });
    if dups > 0 {
        eprintln!(
            "[engine] {dups} duplicate kept files removed ({:.1} MB)",
            bytes as f64 / 1048576.0
        );
    }
    // ML dataset files follow human verdicts too (applied when the index is ready).
    if let Some(ds) = engine.dataset.get() {
        ds.apply_human_verdicts(&completed);
    }
}
