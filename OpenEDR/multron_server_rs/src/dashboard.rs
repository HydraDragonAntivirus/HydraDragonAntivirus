use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Extension, Path, Query, State};
use axum::http::header::HeaderMap;
use axum::http::{Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::{get, post};
use chrono::Utc;
use serde::Deserialize;
use tokio::sync::{Mutex, RwLock, mpsc};

use crate::config::{CliArgs, SavedSettings, app_dir};
use crate::engine_adapter::EngineAdapter;
use crate::events::EventLog;
use crate::limits::LimitSettings;
use crate::scan_server::ScanServer;
use crate::string_wl;
use crate::supervised_similarity::{self, SimLookupReq, SimTrainReq};
use crate::threat_intel::ThreatIntelStore;

static DASHBOARD_HTML: &str = include_str!("dashboard.html");

#[derive(Deserialize)]
struct StateQuery {
    #[serde(default)]
    since: i64,
}

pub struct AppState {
    pub cfg: CliArgs,
    pub engine: Arc<EngineAdapter>,
    pub events: Arc<EventLog>,
    pub scan_server: Arc<ScanServer>,
    pub threat_intel: Arc<ThreatIntelStore>,
    pub edr_telemetry: Arc<crate::edr_telemetry::EdrTelemetryStore>,
    pub settings: RwLock<SavedSettings>,
    pub settings_path: PathBuf,
    pub listener_handle: Mutex<Option<ListenerControl>>,
    pub listen_err: RwLock<String>,
    pub started_at: RwLock<Option<chrono::DateTime<Utc>>>,
    /// TTL cache for the dashboard header counters (threat intel + review stats).
    pub all_time_cache: std::sync::Mutex<Option<(std::time::Instant, serde_json::Value)>>,
}

pub struct ListenerControl {
    pub shutdown_tx: mpsc::Sender<()>,
}

impl AppState {
    pub async fn new(
        cfg: CliArgs,
        engine: Arc<EngineAdapter>,
        events: Arc<EventLog>,
        scan_server: Arc<ScanServer>,
        threat_intel: Arc<ThreatIntelStore>,
    ) -> Arc<Self> {
        let mut settings = SavedSettings::default();
        let settings_path = app_dir().join("multron_server.json");
        if let Ok(data) = std::fs::read(&settings_path) {
            if let Ok(saved) = serde_json::from_slice::<SavedSettings>(&data) {
                settings = saved;
            }
        }

        // CLI --port, --listen, or --path overrides saved address
        if let Some(port) = cfg.port {
            settings.port = port;
            settings.autostart = true;
        }
        if !cfg.listen.is_empty() {
            if let Ok(addr) = cfg.listen.parse::<SocketAddr>() {
                settings.host = addr.ip().to_string();
                settings.port = addr.port();
                settings.autostart = true;
            }
        }
        if !cfg.path.is_empty() {
            let mut p = cfg.path.clone();
            if !p.starts_with('/') {
                p = format!("/{}", p);
            }
            settings.path = p;
        }

        // Keeping possible_clean files: saved dashboard choice, unless the command line
        // turns it off.
        if cfg.no_keep_possible_clean {
            settings.keep_possible_clean = false;
        }
        engine.keep_possible_clean.store(
            settings.keep_possible_clean,
            std::sync::atomic::Ordering::Relaxed,
        );
        // Keeping every unique file / collecting XOR-filter hits: saved dashboard choice
        // (both on by default), unless the command line turns them off.
        if cfg.no_keep_all_unique {
            settings.keep_all_unique = false;
        }
        engine.keep_all_unique.store(
            settings.keep_all_unique,
            std::sync::atomic::Ordering::Relaxed,
        );
        if cfg.no_collect_xorfilter {
            settings.collect_xorfilter = false;
        }
        engine.collect_xorfilter.store(
            settings.collect_xorfilter,
            std::sync::atomic::Ordering::Relaxed,
        );
        // Keeping clean PE / APK files: saved dashboard choice; `--keep-clean` turns it on.
        if cfg.keep_clean {
            settings.keep_clean = true;
        }
        engine
            .keep_clean
            .store(settings.keep_clean, std::sync::atomic::Ordering::Relaxed);
        // Low-disk LZMA2 compression: saved dashboard choice (off by default); the
        // command line (--compress-low-disk / --no-compress-low-disk) wins.
        if let Some(on) = cfg.compress_low_disk_flag() {
            settings.lzma_low_disk = on;
        }
        engine
            .compress_low_disk
            .store(settings.lzma_low_disk, std::sync::atomic::Ordering::Relaxed);
        if cfg.no_brotli_upload {
            settings.allow_brotli_upload = false;
        }
        if let Some(on) = cfg.lzma_upload_flag() {
            settings.allow_lzma_upload = on;
        }
        scan_server.allow_brotli_upload.store(
            settings.allow_brotli_upload,
            std::sync::atomic::Ordering::Relaxed,
        );
        scan_server.allow_lzma_upload.store(
            settings.allow_lzma_upload,
            std::sync::atomic::Ordering::Relaxed,
        );
        // Deleted samples stored again or not: saved dashboard choice (on by default).
        crate::sample_deletions::set_never_store_again(settings.never_store_deleted);
        settings.tlsh_blacklist_max_dist =
            crate::similarity::set_blacklist_max_dist(settings.tlsh_blacklist_max_dist);
        openedr_static::engine::set_ml_thresholds(
            settings.ml_js_threshold,
            settings.ml_apk_threshold,
        );
        openedr_static::engine::set_pe_threshold(settings.ml_pe_threshold);
        scan_server.rescan.after_reload.store(
            settings.rescan_after_reload,
            std::sync::atomic::Ordering::Relaxed,
        );
        if !cfg.offload_dir.trim().is_empty() {
            settings.offload_target = cfg.offload_dir.trim().to_string();
        }
        *scan_server.offload.target.write().unwrap() = settings.offload_target.clone();
        if !cfg.archive_mirror.trim().is_empty() {
            settings.archive_mirror = cfg.archive_mirror.trim().to_string();
        }
        if crate::config::is_archive() {
            // Nothing is ever written here: no mirror out, no rescans after reloads.
            settings.archive_mirror.clear();
            settings.rescan_after_reload = false;
            scan_server
                .rescan
                .after_reload
                .store(false, std::sync::atomic::Ordering::Relaxed);
        }
        scan_server.mirror.set_target(&settings.archive_mirror);
        if settings.maintenance {
            scan_server.set_maintenance("maintenance");
            eprintln!(
                "[maintenance] still on from before the restart (turn it off in the dashboard)"
            );
        }

        // Limits saved from the dashboard win over the command-line defaults.
        if let Some(saved) = settings.limits.take() {
            let applied = scan_server.apply_limits(saved);
            eprintln!("[limits] loaded from multron_server.json");
            settings.limits = Some(applied);
        }

        // One EDR store for both listeners: clients post to the public API, the
        // dashboard (this computer only) reads it.
        let edr_telemetry = Arc::clone(&scan_server.edr_telemetry);
        Arc::new(Self {
            cfg,
            engine,
            events,
            scan_server,
            threat_intel,
            edr_telemetry,
            settings: RwLock::new(settings),
            settings_path,
            listener_handle: Mutex::new(None),
            listen_err: RwLock::new(String::new()),
            started_at: RwLock::new(None),
            all_time_cache: std::sync::Mutex::new(None),
        })
    }

    pub async fn save_settings(&self) {
        let guard = self.settings.read().await;
        if let Ok(data) = serde_json::to_vec_pretty(&*guard) {
            let _ = std::fs::write(&self.settings_path, data);
        }
    }

    pub async fn start_listener(self: &Arc<Self>, mut s: SavedSettings) -> Result<(), String> {
        s.host = s.host.trim().to_string();
        if s.host.is_empty() {
            s.host = "127.0.0.1".to_string();
        }
        if s.port == 0 {
            return Err("invalid port".to_string());
        }

        let mut path = s.path.trim().to_string();
        if !path.starts_with('/') {
            path = format!("/{}", path);
        }
        if path == "/" || path == "/health" {
            return Err("path must be /ws".to_string());
        }
        s.path = path.clone();

        let mut handle_guard = self.listener_handle.lock().await;
        if handle_guard.is_some() {
            return Err("the server is already running, stop it first".to_string());
        }

        let bind_addr = format!("{}:{}", s.host, s.port);
        let listener = match tokio::net::TcpListener::bind(&bind_addr).await {
            Ok(l) => l,
            Err(e) => {
                let err_str = e.to_string();
                *self.listen_err.write().await = err_str.clone();
                return Err(err_str);
            }
        };

        let scan_router = self.scan_server.router(&path);
        let (shutdown_tx, mut shutdown_rx) = mpsc::channel::<()>(1);

        let app_ref = Arc::clone(self);
        tokio::spawn(async move {
            let serve_res = axum::serve(
                listener,
                scan_router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.recv().await;
            })
            .await;

            if let Err(e) = serve_res {
                *app_ref.listen_err.write().await = e.to_string();
                app_ref.events.add(crate::events::Event {
                    seq: 0,
                    time: Utc::now(),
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
                    message: Some(format!("listener stopped: {}", e)),
                    origin_type: None,
                });
            }
        });

        *handle_guard = Some(ListenerControl { shutdown_tx });
        *self.listen_err.write().await = String::new();
        *self.started_at.write().await = Some(Utc::now());

        s.autostart = true;
        {
            let mut g = self.settings.write().await;
            s.limits = g.limits.take();
            // Not part of the listener form: keep the current choice.
            s.keep_possible_clean = g.keep_possible_clean;
            s.keep_all_unique = g.keep_all_unique;
            s.collect_xorfilter = g.collect_xorfilter;
            s.keep_clean = g.keep_clean;
            s.lzma_low_disk = g.lzma_low_disk;
            s.allow_brotli_upload = g.allow_brotli_upload;
            s.allow_lzma_upload = g.allow_lzma_upload;
            s.never_store_deleted = g.never_store_deleted;
            s.tlsh_blacklist_max_dist = g.tlsh_blacklist_max_dist;
            s.ml_pe_threshold = g.ml_pe_threshold;
            s.ml_js_threshold = g.ml_js_threshold;
            s.ml_apk_threshold = g.ml_apk_threshold;
            s.rescan_after_reload = g.rescan_after_reload;
            s.offload_target = g.offload_target.clone();
            s.offload_auto = g.offload_auto;
            s.archive_mirror = g.archive_mirror.clone();
            s.maintenance = g.maintenance;
            s.archive = g.archive;
            *g = s.clone();
        }
        self.save_settings().await;

        self.events.add(crate::events::Event {
            seq: 0,
            time: Utc::now(),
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
            message: Some(format!("listening on ws://{}{}", bind_addr, path)),
            origin_type: None,
        });

        Ok(())
    }

    pub async fn stop_listener(&self, remember: bool) {
        let mut handle_guard = self.listener_handle.lock().await;
        if let Some(ctrl) = handle_guard.take() {
            let _ = ctrl.shutdown_tx.send(()).await;
            self.scan_server.close_all_sessions().await;
            *self.started_at.write().await = None;

            if remember {
                let mut settings_guard = self.settings.write().await;
                settings_guard.autostart = false;
                drop(settings_guard);
                self.save_settings().await;
            }

            self.events.add(crate::events::Event {
                seq: 0,
                time: Utc::now(),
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
                message: Some("server stopped".to_string()),
                origin_type: None,
            });
        }
    }
}

pub fn dashboard_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(handle_index))
        .route("/api/state", get(handle_state))
        .route("/api/scan-queue", get(handle_scan_queue))
        .route("/api/memory", get(handle_memory))
        .route("/api/engine-time", get(handle_engine_time))
        .route("/api/alyzer/open", post(crate::alyzer::handle_open))
        .route(
            "/api/alyzer/upload",
            post(crate::alyzer::handle_upload)
                .route_layer(DefaultBodyLimit::max(100 * 1024 * 1024)),
        )
        .route("/api/alyzer/list", get(crate::alyzer::handle_list))
        .route("/api/alyzer/bytes", get(crate::alyzer::handle_bytes))
        .route("/api/alyzer/search", get(crate::alyzer::handle_search))
        .route("/api/alyzer/strings", get(crate::alyzer::handle_strings))
        .route("/api/alyzer/jsdeobf", get(crate::alyzer::handle_js_deobf))
        .route("/api/alyzer/disasm", get(crate::alyzer::handle_disasm))
        .route("/api/alyzer/archive", get(crate::alyzer::handle_archive))
        .route(
            "/api/alyzer/archive/open",
            post(crate::alyzer::handle_archive_open),
        )
        .route(
            "/api/alyzer/decompile",
            get(crate::alyzer::handle_decompile),
        )
        .route("/api/alyzer/unpack", post(crate::alyzer::handle_unpack))
        .route("/api/alyzer/devirt", post(crate::alyzer::handle_devirt))
        .route("/api/alyzer/scan", post(crate::alyzer::handle_scan))
        .route(
            "/api/alyzer/save",
            post(crate::alyzer::handle_save).route_layer(DefaultBodyLimit::max(64 * 1024 * 1024)),
        )
        .route("/api/alyzer/export", post(crate::alyzer::handle_export))
        .route("/api/alyzer/download", get(crate::alyzer::handle_download))
        .route("/api/events/ecs", get(handle_events_ecs))
        .route(
            "/api/v1/edr/telemetry/behavior",
            post(crate::edr_telemetry::handle_edr_telemetry_behavior),
        )
        .route(
            "/api/v1/edr/telemetry/network-flows",
            post(crate::edr_telemetry::handle_edr_telemetry_network_flows),
        )
        .route(
            "/api/v1/edr/telemetry/threat",
            post(crate::edr_telemetry::handle_edr_telemetry_threat),
        )
        .route(
            "/api/v1/edr/telemetry/report",
            post(crate::edr_telemetry::handle_edr_telemetry_report),
        )
        .route(
            "/api/v1/edr/telemetry/events",
            post(crate::edr_telemetry::handle_edr_telemetry_events)
                .get(crate::edr_telemetry::handle_get_edr_events)
                .route_layer(DefaultBodyLimit::max(32 * 1024 * 1024)),
        )
        .route(
            "/api/v1/edr/telemetry/events/export",
            get(crate::edr_telemetry::handle_export_edr_events),
        )
        .route(
            "/api/v1/edr/telemetry/system-reports",
            get(crate::edr_telemetry::handle_get_system_reports),
        )
        .route(
            "/api/v1/edr/telemetry/stats",
            get(crate::edr_telemetry::handle_get_edr_stats),
        )
        .route(
            "/api/v1/edr/telemetry/behaviors",
            get(crate::edr_telemetry::handle_get_edr_behaviors),
        )
        .route(
            "/api/v1/edr/telemetry/flows",
            get(crate::edr_telemetry::handle_get_edr_flows),
        )
        .route(
            "/api/v1/edr/telemetry/threats",
            get(crate::edr_telemetry::handle_get_edr_threats),
        )
        .route(
            "/api/v1/edr/telemetry/killchain",
            get(crate::edr_telemetry::handle_get_killchain),
        )
        .route(
            "/api/v1/edr/telemetry/mark",
            post(handle_edr_telemetry_mark),
        )
        .route(
            "/api/v1/edr/telemetry/killchain/stats",
            get(crate::edr_telemetry::handle_get_killchain_stats),
        )
        .route(
            "/api/v1/edr/telemetry/killchain/export",
            get(crate::edr_telemetry::handle_export_killchain),
        )
        .route(
            "/api/v1/edr/telemetry/killchain/machines",
            get(crate::edr_telemetry::handle_get_killchain_machines),
        )
        .route(
            "/api/v1/edr/telemetry/machines",
            get(crate::edr_telemetry::handle_get_edr_machines),
        )
        .route("/api/v1/firewall/rules", get(handle_firewall_rules_export))
        .route(
            "/api/v1/firewall/sslbl",
            get(crate::sslbl::handle_get_sslbl),
        )
        .route(
            "/api/v1/firewall/sslbl/add",
            post(crate::sslbl::handle_add_sslbl),
        )
        .route(
            "/api/v1/firewall/sslbl/delete",
            post(crate::sslbl::handle_delete_sslbl),
        )
        .route(
            "/api/v1/firewall/sslbl/import-abusech",
            post(crate::sslbl::handle_import_abusech_sslbl)
                .route_layer(DefaultBodyLimit::max(64 * 1024 * 1024)),
        )
        .route("/api/firewall/rules", get(handle_firewall_rules_export))
        .route(
            "/api/v1/edr/report",
            post(crate::edr_telemetry::handle_edr_telemetry_threat),
        )
        .route(
            "/api/v1/edr/upload/:sha256",
            post(crate::edr_telemetry::handle_edr_upload)
                .route_layer(DefaultBodyLimit::max(128 * 1024 * 1024)),
        )
        .route("/api/start", post(handle_start))
        .route("/api/stop", post(handle_stop))
        .route(
            "/api/maintenance",
            get(handle_maintenance_status).post(handle_maintenance),
        )
        .route("/api/handoff/begin", post(handle_handoff_begin))
        .route("/api/handoff/cancel", post(handle_handoff_cancel))
        .route("/api/handoff/release", post(handle_handoff_release))
        .route("/api/keep-possible-clean", post(handle_keep_possible_clean))
        .route("/api/string-wl/rebuild", post(handle_string_wl_rebuild))
        .route("/api/similarity/status", get(handle_similarity_status))
        .route("/api/similarity/train", post(handle_similarity_train))
        .route("/api/similarity/lookup", post(handle_similarity_lookup))
        .route(
            "/api/tlsh-blacklist-distance",
            post(handle_tlsh_blacklist_distance),
        )
        .route("/api/ml-thresholds", post(handle_ml_thresholds))
        .route("/api/keep-clean", post(handle_keep_clean))
        .route("/api/keep-all-unique", post(handle_keep_all_unique))
        .route("/api/collect-xorfilter", post(handle_collect_xorfilter))
        .route("/api/dataset/conflicts", get(handle_dataset_conflicts))
        .route(
            "/api/dataset/remove-incoming-duplicates",
            post(handle_remove_incoming_duplicates),
        )
        .route("/api/suspicious-moves", get(handle_suspicious_moves))
        .route("/api/suspicious-moves.csv", get(handle_suspicious_moves_csv))
        .route(
            "/api/suspicious-moves/apply",
            post(handle_suspicious_moves_apply),
        )
        .route(
            "/api/malicious-moves/apply",
            post(handle_malicious_moves_apply),
        )
        .route("/api/benign-moves/apply", post(handle_benign_moves_apply))
        .route("/api/unknown-moves/apply", post(handle_unknown_moves_apply))
        .route(
            "/api/not-scanned-moves/apply",
            post(handle_not_scanned_moves_apply),
        )
        .route("/api/kept/sort-by-type", post(handle_sort_kept_by_type))
        .route("/api/kept/unpack-xz", post(handle_unpack_kept_xz))
        .route("/api/compress-low-disk", post(handle_compress_low_disk))
        .route("/api/upload-encodings", post(handle_upload_encodings))
        .route("/api/never-store-deleted", post(handle_never_store_deleted))
        .route("/api/rescan", post(handle_rescan_one))
        .route(
            "/api/rescan/bulk",
            get(handle_rescan_status).post(handle_rescan_bulk),
        )
        .route("/api/rescan/stop", post(handle_rescan_stop))
        .route(
            "/api/rescan/audit",
            get(handle_rescan_audit).post(handle_rescan_audit_bulk),
        )
        .route(
            "/api/rescan/unkept-threats",
            get(handle_unkept_threats).post(handle_unkept_threats_apply),
        )
        .route("/api/rescan/log", get(handle_rescan_log))
        .route("/api/kept/info/:sha256", get(handle_kept_info))
        .route("/api/reviews/requeue", post(handle_reviews_requeue))
        .route("/api/kept/reveal", post(handle_kept_reveal))
        .route("/api/kept/dedupe", post(handle_kept_dedupe))
        .route("/api/rescan/after-reload", post(handle_rescan_after_reload))
        .route("/api/mirror/config", post(handle_mirror_config))
        .route("/api/mirror/run", post(handle_mirror_run))
        .route("/api/mirror/stop", post(handle_mirror_stop))
        .route("/api/mirror/dedupe", post(handle_mirror_dedupe))
        .route("/api/offload/config", post(handle_offload_config))
        .route("/api/offload/start", post(handle_offload_start))
        .route("/api/offload/stop", post(handle_offload_stop))
        .route("/api/limits", post(handle_limits))
        .route("/api/limits/reset", post(handle_limits_reset))
        .route("/api/unban", post(handle_unban))
        .route("/api/insights/stats", get(handle_dashboard_insights_stats))
        .route("/api/url-insights", get(handle_url_insights))
        .route("/api/url-review", post(handle_url_review))
        .route("/api/insights/:sha256", get(handle_dashboard_insights_hash))
        .route(
            "/api/rules",
            post(handle_rules_reload).route_layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/api/engine/reload",
            get(handle_engine_reload_status).post(handle_engine_reload),
        )
        .route("/api/reviews", get(handle_reviews_list))
        .route("/api/review", post(handle_review_save))
        .route("/api/review/delete", post(handle_review_delete))
        .route("/api/review/start", post(handle_review_start))
        .route("/api/review/release", post(handle_review_release))
        .route("/api/reviews/similar/:sha256", get(handle_review_similar))
        .route("/api/fs/list", get(handle_fs_list))
        .route("/api/folder-wl/types", post(handle_folder_types))
        .route("/api/folder-wl/start", post(handle_folder_start))
        .route("/api/folder-wl/status", get(handle_folder_status))
        .route("/api/folder-wl/stop", post(handle_folder_stop))
        .route(
            "/api/reviews/bulk",
            post(handle_reviews_bulk).route_layer(DefaultBodyLimit::max(16 * 1024 * 1024)),
        )
        .route(
            "/api/signatures",
            get(handle_signatures_list).post(handle_signature_save),
        )
        .route("/api/signatures/schema", get(handle_signatures_schema))
        .route("/api/signatures/inspect", get(handle_signature_inspect))
        .route("/api/signatures/delete", post(handle_signature_delete))
        .route(
            "/api/imphash-signatures",
            get(handle_imphash_list).post(handle_imphash_create),
        )
        .route(
            "/api/imphash-signatures/delete",
            post(handle_imphash_delete),
        )
        .route(
            "/api/private-samples",
            get(handle_private_list).post(handle_private_set),
        )
        .route(
            "/api/blacklist/removals",
            get(handle_blacklist_removals_list),
        )
        .route("/api/blacklist/remove", post(handle_blacklist_remove))
        .route("/api/blacklist/restore", post(handle_blacklist_restore))
        .route("/api/samples/deleted", get(handle_deleted_list))
        .route("/api/samples/delete", post(handle_sample_delete))
        .route(
            "/api/api-keys",
            get(crate::alyzer::handle_api_keys_list).post(crate::alyzer::handle_api_keys_create),
        )
        .route(
            "/api/api-keys/update",
            post(crate::alyzer::handle_api_keys_update),
        )
        .route(
            "/api/api-keys/delete",
            post(crate::alyzer::handle_api_keys_delete),
        )
        .route(
            "/api/yara-rule-classes",
            get(handle_yara_classes_list).post(handle_yara_class_set),
        )
        .route(
            "/api/yara-rule-classes/delete",
            post(handle_yara_class_delete),
        )
        .route("/api/fp/detections/:sha256", get(handle_fp_detections))
        .route("/api/fp/lists", get(handle_fp_lists))
        .route("/api/fp/ignore", post(handle_fp_ignore))
        .route("/api/fp/rescan", post(handle_fp_rescan))
        .route("/api/fp/unignore", post(handle_fp_unignore))
        .route("/api/fp/top-signatures", get(handle_fp_top_signatures))
        .route("/api/fp/potential", get(handle_fp_potential))
        .route("/api/not-scanned", get(handle_not_scanned))
        .route(
            "/api/edr/purge-blacklists",
            post(handle_edr_purge_blacklists),
        )
        .route(
            "/api/fp/signature-matches",
            get(handle_fp_signature_matches),
        )
        .route("/api/sources", get(handle_sources))
        .route("/api/sources/files", get(handle_source_files))
        .route("/api/bans", get(handle_bans_list))
        .route("/api/bans/add", post(handle_ban_add))
        .route("/api/bans/remove", post(handle_ban_remove))
        .route("/api/retrohunt", get(handle_retrohunt_status))
        .route("/api/retrohunt/stop", post(handle_retrohunt_stop))
        .route("/api/retrohunt/archive", post(handle_retrohunt_archive))
        .route("/api/naming", get(handle_naming_check))
        .route("/api/signer-rules/lookup", get(handle_signer_rules_lookup))
        .route(
            "/api/signer-rules/quick-add",
            post(handle_signer_rules_quick_add),
        )
        .route("/api/analyst/whoami", get(handle_analyst_whoami))
        .layer(middleware::from_fn(guard_middleware))
        .with_state(state)
}

/// Dashboard calls that change nothing in the mirrored data (archive mode).
const ARCHIVE_ALLOWED: [&str; 19] = [
    "/api/start",
    "/api/stop",
    "/api/maintenance",
    "/api/limits",
    "/api/limits/reset",
    "/api/unban",
    "/api/handoff/begin",
    "/api/handoff/cancel",
    "/api/handoff/release",
    "/api/alyzer/open",
    "/api/alyzer/bytes",
    "/api/alyzer/search",
    "/api/alyzer/strings",
    "/api/alyzer/list",
    "/api/fs/list",
    "/api/alyzer/archive/open",
    "/api/alyzer/unpack",
    "/api/retrohunt/archive",
    "/api/retrohunt/stop",
];

/// `Host` header names this computer: `localhost`, `127.0.0.1` or `[::1]` / `::1`,
/// with or without a port.
fn is_local_host(host: &str) -> bool {
    let name = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None if host.matches(':').count() > 1 => host, // bare IPv6, no port
        None => host.split(':').next().unwrap_or(""),
    };
    name.eq_ignore_ascii_case("localhost")
        || name
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Dashboard calls that write human verdicts or change what decides a verdict (rules,
/// FP lists, signer rules, bans): with `analyst_keys.txt` in place they need a valid
/// `X-Multron-Analyst-Key` (see `human_review::analyst_keys`).
const ANALYST_PATHS: &[&str] = &[
    "/api/review",
    "/api/review/start",
    "/api/review/release",
    "/api/review/delete",
    "/api/url-review",
    "/api/reviews/bulk",
    "/api/v1/edr/telemetry/mark",
    "/api/reviews/requeue",
    "/api/signatures",
    "/api/signatures/delete",
    "/api/imphash-signatures",
    "/api/imphash-signatures/delete",
    "/api/yara-rule-classes",
    "/api/yara-rule-classes/delete",
    "/api/fp/ignore",
    "/api/fp/unignore",
    "/api/signer-rules/quick-add",
    "/api/rules",
    "/api/bans/add",
    "/api/bans/remove",
    "/api/ml-thresholds",
];

/// The analyst a request was made by: the owner of its `X-Multron-Analyst-Key`.
#[derive(Clone, Debug)]
pub struct AnalystId(pub String);

/// With a key, the stored analyst name is the key's owner, not what the body says.
fn apply_analyst(id: &Option<Extension<AnalystId>>, field: &mut String) {
    if let Some(Extension(a)) = id {
        *field = a.0.clone();
    }
}

async fn guard_middleware(mut req: Request<axum::body::Body>, next: Next) -> Response {
    let forbidden = || {
        (
            StatusCode::FORBIDDEN,
            "dashboard is only available on this computer",
        )
            .into_response()
    };

    // The connection itself must come from this computer (the Host header alone is
    // sent by the client and proves nothing). No peer address = refuse.
    let peer_local = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .is_some_and(|c| c.0.ip().is_loopback());
    if !peer_local {
        return forbidden();
    }

    // Host header must name this computer too (stops DNS rebinding from a web page);
    // a request without one is refused.
    let headers = req.headers();
    if !headers
        .get("host")
        .and_then(|h| h.to_str().ok())
        .is_some_and(is_local_host)
    {
        return forbidden();
    }

    // Archive server: read-only. Only running the listener and viewing files are allowed.
    if crate::config::is_archive()
        && req.method() != Method::GET
        && !ARCHIVE_ALLOWED.contains(&req.uri().path())
    {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"ok": false, "error": "archive server: read-only (make changes on the main server; they are mirrored here)"})),
        )
            .into_response();
    }

    // State-changing calls need X-Multron-Dashboard header
    if req.method() == Method::POST {
        if headers
            .get("X-Multron-Dashboard")
            .and_then(|v| v.to_str().ok())
            != Some("1")
        {
            return (StatusCode::FORBIDDEN, "forbidden").into_response();
        }
    }

    // Analyst keys (when `analyst_keys.txt` has any): who is calling.
    let keys = crate::human_review::analyst_keys();
    if !keys.is_empty() {
        let who = headers
            .get("X-Multron-Analyst-Key")
            .and_then(|v| v.to_str().ok())
            .and_then(|k| crate::human_review::analyst_for_key(&keys, k.trim()));
        if req.method() == Method::POST
            && ANALYST_PATHS.contains(&req.uri().path())
            && who.is_none()
        {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"ok": false, "error": "analyst key required: enter your analyst key in Human analysis (X-Multron-Analyst-Key)"})),
            )
                .into_response();
        }
        if let Some(name) = who {
            req.extensions_mut().insert(AnalystId(name));
        }
    }

    next.run(req).await
}

/// The dashboard page (HTML).
async fn handle_index(req_headers: HeaderMap) -> Response {
    // The dashboard is ~350 KB of inline HTML/JS. Every refresh used to send it
    // uncompressed with `no-store`; now it is gzipped once and revalidated with an
    // ETag (304 Not Modified when unchanged).
    const ETAG: &str = "\"dashboard-v1\"";
    let mut headers = HeaderMap::new();
    headers.insert("ETag", ETAG.parse().unwrap());
    headers.insert("Cache-Control", "no-cache".parse().unwrap());
    headers.insert("Vary", "Accept-Encoding".parse().unwrap());
    if req_headers
        .get("if-none-match")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|t| t.trim() == ETAG))
    {
        return (StatusCode::NOT_MODIFIED, headers).into_response();
    }
    headers.insert("Content-Type", "text/html; charset=utf-8".parse().unwrap());
    static GZIP_BODY: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    let gz = GZIP_BODY.get_or_init(|| {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(
            Vec::with_capacity(DASHBOARD_HTML.len() / 4),
            flate2::Compression::new(6),
        );
        if enc.write_all(DASHBOARD_HTML.as_bytes()).is_err() {
            return Vec::new();
        }
        enc.finish().unwrap_or_default()
    });
    let accepts_gzip = req_headers
        .get("accept-encoding")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("gzip"));
    if accepts_gzip && !gz.is_empty() {
        headers.insert("Content-Encoding", "gzip".parse().unwrap());
        (headers, gz.clone()).into_response()
    } else {
        (headers, DASHBOARD_HTML).into_response()
    }
}

/// Kept-file counts are maintained in memory (O(1), zero disk I/O).
async fn kept_counts_cached(engine: &Arc<EngineAdapter>) -> serde_json::Value {
    let mut v = serde_json::Map::new();
    for (cat, files, bytes) in engine.kept_counts() {
        v.insert(
            cat.to_string(),
            serde_json::json!({ "files": files, "gb": bytes as f64 / (1024.0 * 1024.0 * 1024.0) }),
        );
    }
    serde_json::Value::Object(v)
}

/// Files moved to the archive folders (`archived.rs`), refreshed at most every 30 s.
static ARCHIVED_CACHE: std::sync::Mutex<Option<(std::time::Instant, serde_json::Value)>> =
    std::sync::Mutex::new(None);

async fn archived_counts_cached() -> serde_json::Value {
    if let Some((t, v)) = ARCHIVED_CACHE.lock().unwrap().as_ref() {
        if t.elapsed() < std::time::Duration::from_secs(30) {
            return v.clone();
        }
    }
    let v = tokio::task::spawn_blocking(crate::archived::counts)
        .await
        .unwrap_or_default();
    *ARCHIVED_CACHE.lock().unwrap() = Some((std::time::Instant::now(), v.clone()));
    v
}

/// Everything the dashboard header shows: engine status, listener, settings, connected
/// clients, all-time telemetry counts, kept-file counts, queue and memory figures, and
/// the event log since `since` (sequence number).
async fn handle_state(
    Query(q): Query<StateQuery>,
    State(app): State<Arc<AppState>>,
) -> impl IntoResponse {
    let eng_status = app.engine.get_status().await;
    let running = app.listener_handle.lock().await.is_some();
    let settings = app.settings.read().await.clone();
    let listen_err = app.listen_err.read().await.clone();
    let started_at = *app.started_at.read().await;

    let clients = app.scan_server.get_clients().await;
    let (events, seq) = app.events.since(q.since);
    // Whole database, not only this run of the server. `stats()` waits on the
    // telemetry writer and queries SQLite for human-review overrides, and
    // `reviews.stats()` walks every review: both run on a blocking worker, and the
    // TTL cache keeps the once-a-second poll from repeating that work.
    let app_core = Arc::clone(&app);
    let all_time_core = tokio::task::spawn_blocking(move || {
        if let Some((t, v)) = app_core.all_time_cache.lock().unwrap().as_ref() {
            if t.elapsed() < std::time::Duration::from_secs(5) {
                return v.clone();
            }
        }
        let ti = &app_core.threat_intel;
        let tstats = ti.stats_cached(std::time::Duration::from_secs(60));
        let rstats = ti.reviews.stats();
        let v = serde_json::json!({
            "hashes": tstats.total_unique_hashes,
            "sightings": tstats.total_sightings,
            "malicious": tstats.malicious_count,
            "suspicious": tstats.suspicious_count,
            "clean": tstats.clean_count,
            "possibleClean": tstats.possible_clean_count,
            "unknown": tstats.unknown_count,
            "humanVerdicts": rstats.completed,
            "humanQueue": rstats.pending,
        });
        *app_core.all_time_cache.lock().unwrap() = Some((std::time::Instant::now(), v.clone()));
        v
    })
    .await
    .unwrap_or_else(|_| serde_json::json!({}));
    let kept = kept_counts_cached(&app.engine).await;
    let archived = archived_counts_cached().await;
    let mut all_time = all_time_core;
    if let Some(obj) = all_time.as_object_mut() {
        obj.insert("kept".to_string(), kept);
        obj.insert("archived".to_string(), archived);
    }

    let srv = &app.scan_server;
    let banned_now = srv.limiter.banned_now();
    let banned_now_count = banned_now.len();
    let queued = srv.scheduler.queued();
    let inflight_mb = srv.budget.in_use_bytes() as f64 / (1024.0 * 1024.0);
    let ld = |a: &std::sync::atomic::AtomicI64| a.load(std::sync::atomic::Ordering::Relaxed);
    let checked = ld(&srv.stats.checked);
    let uploads = ld(&srv.stats.uploads);
    let saved_pct = if checked > 0 {
        100.0 * (checked - uploads).max(0) as f64 / checked as f64
    } else {
        0.0
    };

    let state = serde_json::json!({
        "engine": {
            "status": eng_status.status,
            "error": eng_status.error,
            "loadMs": eng_status.load_ms,
            "reloading": eng_status.reloading,
            "reloadMsg": eng_status.reload_msg,
            "name": eng_status.name,
        },
        "server": {
            "running": running,
            "maintenance": app.scan_server.maintenance(),
            "maintenanceMode": app.scan_server.maintenance_mode(),
            "uptimeSecs": app.scan_server.uptime_secs(),
            "host": settings.host,
            "port": settings.port,
            "path": settings.path,
            "error": listen_err,
            "startedAt": started_at,
        },
        "limits": {
            "workers": app.cfg.workers,
            "token": !app.cfg.token.is_empty(),
            "hashWhitelist": app.engine.whitelist_active(),
            "hashSignatures": app.engine.malicious_hash_count(),
            "cache": app.cfg.cache(),
            "signatureCheck": !app.cfg.memory_only,
            "maxFileMBCeiling": crate::config::MAX_FILE_MB,
            "keepThreats": app.engine.keep_threats,
            "keepClean": app.engine.keep_clean.load(std::sync::atomic::Ordering::Relaxed),
            "keepCleanGB": app.engine.keep_clean_limit_bytes / (1024 * 1024 * 1024),
            "keptCleanGB": app.engine.kept_clean_bytes.load(std::sync::atomic::Ordering::Relaxed) as f64 / (1024.0 * 1024.0 * 1024.0),
            "keepPossibleClean": app.engine.keep_possible_clean.load(std::sync::atomic::Ordering::Relaxed),
            "keepAllUnique": app.engine.keep_all_unique.load(std::sync::atomic::Ordering::Relaxed),
            "collectXorfilter": app.engine.collect_xorfilter.load(std::sync::atomic::Ordering::Relaxed),
            "dataset": app.engine.dataset.get().map(|d| d.status()),
            "compressLowDisk": app.engine.compress_low_disk.load(std::sync::atomic::Ordering::Relaxed),
            "allowBrotliUpload": app.scan_server.allow_brotli_upload.load(std::sync::atomic::Ordering::Relaxed),
            "allowLzmaUpload": app.scan_server.allow_lzma_upload.load(std::sync::atomic::Ordering::Relaxed),
            "neverStoreDeleted": crate::sample_deletions::never_store_again(),
            "lowDiskThresholdGB": app.engine.low_disk_threshold_bytes / (1024 * 1024 * 1024),
            "tlshBlacklistMaxDist": crate::similarity::blacklist_max_dist(),
            "mlThresholds": {
                "pe": openedr_static::engine::pe_tree_threshold(),
                "js": openedr_static::engine::js_tree_threshold(),
                "apk": openedr_static::engine::apk_tree_threshold(),
                "defaults": {
                    "pe": openedr_static::engine::PE_TREE_THRESHOLD,
                    "js": openedr_static::engine::JS_TREE_THRESHOLD,
                    "apk": openedr_static::engine::APK_TREE_THRESHOLD,
                },
            },
            "tlshBlacklistDistances": crate::similarity::TLSH_BLACKLIST_DISTANCES,
        },
        "editableLimits": srv.limits.get(),
        "rescan": srv.rescan.status(),
        "offload": srv.offload.status(),
        "mirror": srv.mirror.status(),
        "uptimeTotal": crate::uptime::json(),
        "archive": if crate::config::is_archive() { crate::archive::info_json() } else { serde_json::Value::Null },
        "bannedIps": banned_now,
        "lanAddresses": lan_addresses(),
        "stats": {
            "connections": clients.len(),
            "totalConnections": app.scan_server.total_connections.load(std::sync::atomic::Ordering::Relaxed),
            "scanned": app.scan_server.total_scanned.load(std::sync::atomic::Ordering::Relaxed),
            "threats": app.scan_server.total_threats.load(std::sync::atomic::Ordering::Relaxed),
            "errors": app.scan_server.total_errors.load(std::sync::atomic::Ordering::Relaxed),
            "queued": queued,
            "busy": srv.scheduler.busy(),
            "inflightMB": inflight_mb,
            "inflightFiles": srv.inflight_files(),
            "checked": checked,
            "uploads": uploads,
            "gbUploaded": ld(&srv.stats.bytes_uploaded) as f64 / (1024.0 * 1024.0 * 1024.0),
            "gbSavedByCompression": ld(&srv.stats.bytes_saved_compression) as f64 / (1024.0 * 1024.0 * 1024.0),
            "cacheHits": ld(&srv.stats.cache_hits),
            "whitelistHits": ld(&srv.stats.whitelist_hits),
            "hashSigHits": ld(&srv.stats.hash_sig_hits),
            "sharedHits": ld(&srv.stats.shared_hits),
            "engineScans": ld(&srv.stats.engine_scans),
            "engineCrashes": ld(&srv.stats.engine_crashes),
            "rejectedAuth": ld(&srv.stats.rejected_auth),
            "blocked": ld(&srv.limiter.blocked),
            "bansTotal": ld(&srv.limiter.bans),
            "bannedNow": banned_now_count,
            "cacheSize": srv.cache.len(),
            "keptUnknown": ld(&app.engine.kept_files),
            "uploadSavedPct": saved_pct,
        },
        "allTime": all_time,
        "clients": clients,
        "events": events,
        "seq": seq,
    });

    let mut headers = HeaderMap::new();
    headers.insert("Cache-Control", "no-store".parse().unwrap());
    (headers, Json(state))
}

#[derive(Deserialize)]
struct EcsQuery {
    #[serde(default)]
    since: i64,
}

/// Dashboard events since sequence number `since`, as ECS JSON. Returns `{events,
/// seq}`.
async fn handle_events_ecs(
    State(app): State<Arc<AppState>>,
    Query(query): Query<EcsQuery>,
) -> impl IntoResponse {
    let (ecs_events, seq) = app.events.since_ecs(query.since);
    let mut headers = HeaderMap::new();
    headers.insert("Cache-Control", "no-store".parse().unwrap());
    (
        headers,
        Json(serde_json::json!({
            "events": ecs_events,
            "seq": seq,
        })),
    )
}

/// Starts the scan listener (WebSocket + public API) with these settings and saves
/// them.
async fn handle_start(
    State(app): State<Arc<AppState>>,
    Json(settings): Json<SavedSettings>,
) -> impl IntoResponse {
    match app.start_listener(settings).await {
        Ok(_) => (StatusCode::OK, Json(serde_json::json!({"ok": true}))).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": err})),
        )
            .into_response(),
    }
}

/// Stops the scan listener.
async fn handle_stop(State(app): State<Arc<AppState>>) -> impl IntoResponse {
    app.stop_listener(true).await;
    Json(serde_json::json!({"ok": true}))
}

/// An analyst verdict relabels files with this content that are ALREADY in the ML
/// dataset folders (moved to the verdict's folder, nothing lost, see
/// `Dataset::apply_human_verdict`). Nothing is copied into the dataset: only files
/// put there by hand are trained on.
fn export_human_label(engine: &crate::engine_adapter::EngineAdapter, sha: &str, verdict: &str) {
    let (Some(ds), Some(label)) = (engine.dataset.get(), crate::dataset::human_label(verdict))
    else {
        return;
    };
    ds.apply_human_verdict(sha, label);
}

#[derive(Deserialize)]
struct DistanceBody {
    distance: u32,
}

/// Largest TLSH distance to a TLSH blacklist digest that still flags a file (one of
/// 5, 10, 15, 20, 30; default 10). Applies to new scans at once and is saved to
/// multron_server.json; verdicts already cached stay until those files are rescanned.
async fn handle_tlsh_blacklist_distance(
    State(app): State<Arc<AppState>>,
    Json(b): Json<DistanceBody>,
) -> impl IntoResponse {
    if !crate::similarity::TLSH_BLACKLIST_DISTANCES.contains(&b.distance) {
        return (
            StatusCode::BAD_REQUEST,
            Json(
                serde_json::json!({ "ok": false, "error": format!("distance must be one of {:?}", crate::similarity::TLSH_BLACKLIST_DISTANCES) }),
            ),
        );
    }
    let d = crate::similarity::set_blacklist_max_dist(b.distance);
    app.settings.write().await.tlsh_blacklist_max_dist = d;
    app.save_settings().await;
    info_event(
        &app,
        format!("TLSH blacklist distance: {d} or less flags a file"),
    );
    (
        StatusCode::OK,
        Json(serde_json::json!({ "ok": true, "distance": d })),
    )
}

#[derive(Deserialize)]
struct MlThresholdsBody {
    pe: Option<f32>,
    js: Option<f32>,
    apk: Option<f32>,
}

/// PE / JS / APK ML thresholds (null = the engine default; clamped to 0.50 - 0.9999).
/// Lower flags more files. Applies to new scans at once and is saved to
/// multron_server.json; verdicts already cached stay until those files are rescanned.
async fn handle_ml_thresholds(
    State(app): State<Arc<AppState>>,
    Json(b): Json<MlThresholdsBody>,
) -> impl IntoResponse {
    let (js, apk) = openedr_static::engine::set_ml_thresholds(b.js, b.apk);
    let pe = openedr_static::engine::set_pe_threshold(b.pe);
    {
        let mut s = app.settings.write().await;
        s.ml_pe_threshold = b.pe.map(|_| pe);
        s.ml_js_threshold = b.js.map(|_| js);
        s.ml_apk_threshold = b.apk.map(|_| apk);
    }
    app.save_settings().await;
    info_event(
        &app,
        format!("ML thresholds: PE {pe:.4}, JS {js:.4}, APK {apk:.4}"),
    );
    (
        StatusCode::OK,
        Json(serde_json::json!({ "ok": true, "pe": pe, "js": js, "apk": apk })),
    )
}

#[derive(Deserialize)]
struct KeepToggle {
    #[serde(default)]
    enabled: bool,
}

/// Whether `possible_clean` files (TLSH smart whitelist) are kept in the work folder.
/// Applies at once and is saved to multron_server.json.
async fn handle_keep_possible_clean(
    State(app): State<Arc<AppState>>,
    Json(t): Json<KeepToggle>,
) -> impl IntoResponse {
    app.engine
        .keep_possible_clean
        .store(t.enabled, std::sync::atomic::Ordering::Relaxed);
    app.settings.write().await.keep_possible_clean = t.enabled;
    app.save_settings().await;
    info_event(
        &app,
        format!(
            "keep possible_clean files: {}",
            if t.enabled { "on" } else { "off" }
        ),
    );
    Json(serde_json::json!({ "ok": true, "enabled": t.enabled }))
}

/// Unpacks every `.xz` file in multron_incoming and deletes the `.xz` once the
/// unpacked SHA-256 is verified.
async fn handle_unpack_kept_xz(State(app): State<Arc<AppState>>) -> Response {
    let eng = Arc::clone(&app.engine);
    match tokio::task::spawn_blocking(move || eng.unpack_kept_xz()).await {
        Ok(r) => {
            info_event(
                &app,
                format!(
                    "multron_incoming: {} .xz files unpacked ({:.1} MB more on disk), {} failed{}",
                    r.unpacked,
                    r.bytes_added as f64 / 1048576.0,
                    r.failed,
                    if r.stopped_low_disk {
                        "; stopped: low disk space"
                    } else {
                        ""
                    }
                ),
            );
            Json(serde_json::json!({ "ok": true, "result": r })).into_response()
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": "failed" })),
        )
            .into_response(),
    }
}

/// Sorts multron_incoming by ClamAV file type: `<category>/<type>/`.
async fn handle_sort_kept_by_type(State(app): State<Arc<AppState>>) -> Response {
    let eng = Arc::clone(&app.engine);
    match tokio::task::spawn_blocking(move || eng.sort_kept_by_type()).await {
        Ok(Ok(counts)) => {
            let moved: Vec<String> = counts
                .iter()
                .filter(|(k, _)| k.as_str() != "unchanged")
                .map(|(k, n)| format!("{n} {k}"))
                .collect();
            info_event(
                &app,
                format!(
                    "multron_incoming sorted by file type (HydraDragonSig / ClamAV): {} moved",
                    if moved.is_empty() {
                        "nothing".to_string()
                    } else {
                        moved.join(", ")
                    }
                ),
            );
            Json(serde_json::json!({ "ok": true, "moved": counts })).into_response()
        }
        Ok(Err(e)) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": "failed" })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct DryRun {
    #[serde(default)]
    dry_run: bool,
}

/// ML dataset copies of files in multron_incoming (server-written `<SHA256>.<ext>`):
/// `dry_run` counts them, otherwise they are moved to the backup folders.
/// multron_incoming stays. Copies of samples with an analyst verdict (clean /
/// malicious) always stay: they are the human labels the models train on.
async fn handle_remove_incoming_duplicates(
    State(app): State<Arc<AppState>>,
    Json(b): Json<DryRun>,
) -> Response {
    let eng = Arc::clone(&app.engine);
    let dry = b.dry_run;
    let human: std::collections::HashSet<String> = app
        .threat_intel
        .reviews
        .completed_verdicts()
        .into_iter()
        .filter(|(_, v)| crate::dataset::human_label(v).is_some())
        .map(|(s, _)| s.to_ascii_uppercase())
        .collect();
    match tokio::task::spawn_blocking(move || eng.remove_dataset_copies_of_kept(dry, &human)).await
    {
        Ok(Ok((files, bytes))) => {
            if !dry && files > 0 {
                info_event(
                    &app,
                    format!(
                        "moved {files} ML dataset copies of multron_incoming files to the deleted_from_* backup folders ({:.1} MB)",
                        bytes as f64 / 1048576.0
                    ),
                );
            }
            Json(serde_json::json!({ "ok": true, "dry_run": dry, "files": files, "bytes": bytes }))
                .into_response()
        }
        Ok(Err(e)) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": "failed" })),
        )
            .into_response(),
    }
}

/// ML dataset label conflicts (same content in both a malware and a clean folder),
/// newest first.
async fn handle_dataset_conflicts(State(app): State<Arc<AppState>>) -> impl IntoResponse {
    match app.engine.dataset.get() {
        Some(ds) => {
            let ds = Arc::clone(ds);
            let list = tokio::task::spawn_blocking(move || ds.recent_conflicts(500))
                .await
                .unwrap_or_default();
            Json(serde_json::json!({ "ok": true, "enabled": true, "conflicts": list }))
        }
        None => Json(serde_json::json!({ "ok": true, "enabled": false, "conflicts": [] })),
    }
}

// ---------------------------------------------------------------- suspicious moves

/// The recorded moved hashes (clean-dataset triage), as JSON.
async fn handle_suspicious_moves() -> impl IntoResponse {
    let moves = tokio::task::spawn_blocking(crate::suspicious_moves::all)
        .await
        .unwrap_or_default();
    Json(serde_json::json!({
        "ok": true,
        "read_only": crate::config::is_archive(),
        "count": moves.len(),
        "moves": moves,
    }))
}

/// The same list as a CSV file, downloaded by the dashboard.
async fn handle_suspicious_moves_csv() -> Response {
    let body = tokio::task::spawn_blocking(crate::suspicious_moves::csv)
        .await
        .unwrap_or_default();
    axum::response::Response::builder()
        .status(axum::http::StatusCode::OK)
        .header(
            axum::http::header::CONTENT_TYPE,
            "text/csv; charset=utf-8",
        )
        .header(
            axum::http::header::CONTENT_DISPOSITION,
            "attachment; filename=\"suspicious_moves.csv\"",
        )
        .header(axum::http::header::CACHE_CONTROL, "no-store")
        .body(axum::body::Body::from(body))
        .unwrap_or_else(|e| {
            (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response()
        })
}

#[derive(Debug, Deserialize)]
struct SuspiciousMovesApplyBody {
    /// The manifest itself (CSV text), or a path on this computer.
    #[serde(default)]
    csv: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    analyst: String,
    /// Optional verdict override: `suspicious` (default), `malicious`, or `benign`/`clean`.
    #[serde(default)]
    verdict: Option<String>,
}

/// Applies a moved-hash manifest to the server's stores through the same calls the
/// analyst panel makes: human verdict (`suspicious` by default, or `malicious`/`clean`),
/// verdict history, verdict cache and the dataset folders. Nothing is deleted; a hash
/// with a different completed verdict is left as it is.
async fn handle_suspicious_moves_apply(
    State(app): State<Arc<AppState>>,
    who: Option<Extension<AnalystId>>,
    Json(b): Json<SuspiciousMovesApplyBody>,
) -> Response {
    let verdict = b.verdict.clone();
    apply_moves_manifest(app, who, b, verdict.as_deref()).await
}

async fn handle_malicious_moves_apply(
    State(app): State<Arc<AppState>>,
    who: Option<Extension<AnalystId>>,
    Json(b): Json<SuspiciousMovesApplyBody>,
) -> Response {
    apply_moves_manifest(app, who, b, Some("malicious")).await
}

async fn handle_benign_moves_apply(
    State(app): State<Arc<AppState>>,
    who: Option<Extension<AnalystId>>,
    Json(b): Json<SuspiciousMovesApplyBody>,
) -> Response {
    apply_moves_manifest(app, who, b, Some("clean")).await
}

async fn handle_unknown_moves_apply(
    State(app): State<Arc<AppState>>,
    who: Option<Extension<AnalystId>>,
    Json(b): Json<SuspiciousMovesApplyBody>,
) -> Response {
    apply_moves_manifest(app, who, b, Some("unknown")).await
}

async fn handle_not_scanned_moves_apply(
    State(app): State<Arc<AppState>>,
    who: Option<Extension<AnalystId>>,
    Json(b): Json<SuspiciousMovesApplyBody>,
) -> Response {
    apply_moves_manifest(app, who, b, Some("not_scanned")).await
}

async fn apply_moves_manifest(
    app: Arc<AppState>,
    who: Option<Extension<AnalystId>>,
    mut b: SuspiciousMovesApplyBody,
    verdict_raw: Option<&str>,
) -> Response {
    let verdict = match verdict_raw {
        Some(raw) => match crate::suspicious_moves::normalize_verdict(raw) {
            Ok(v) => Some(v),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": e})),
                )
                    .into_response();
            }
        },
        None => None,
    };
    apply_analyst(&who, &mut b.analyst);
    let inline = b.csv.filter(|c| !c.trim().is_empty());
    let text = match (inline, b.path.filter(|p| !p.trim().is_empty())) {
        (Some(c), _) => c,
        (None, Some(p)) => match std::fs::read_to_string(p.trim()) {
            Ok(t) => t,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": format!("cannot read {}: {e}", p.trim())})),
                )
                    .into_response();
            }
        },
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "give the manifest as \"csv\" (text) or \"path\" (a file on this computer)"
                })),
            )
                .into_response();
        }
    };
    let server = Arc::clone(&app.scan_server);
    let analyst = b.analyst;
    let label = verdict.unwrap_or("manifest");
    let result = tokio::task::spawn_blocking(move || match verdict {
        Some(v) => crate::suspicious_moves::apply_with_verdict(&server, &text, &analyst, v),
        None => crate::suspicious_moves::apply(&server, &text, &analyst),
    })
    .await;
    match result {
        Ok(Ok(rep)) => {
            info_event(
                &app,
                format!(
                    "{label} moves applied: {} hashes ({} new), {} verdicts, {} cached, {} dataset files",
                    rep.total, rep.new, rep.verdicts, rep.cached, rep.dataset_files
                ),
            );
            Json(serde_json::json!({"ok": true, "verdict": label, "report": rep})).into_response()
        }
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("worker failed: {e}")})),
        )
            .into_response(),
    }
}

/// Keep every unique file (any category, any type; quotas still apply).
async fn handle_keep_all_unique(
    State(app): State<Arc<AppState>>,
    Json(t): Json<KeepToggle>,
) -> impl IntoResponse {
    app.engine
        .keep_all_unique
        .store(t.enabled, std::sync::atomic::Ordering::Relaxed);
    app.settings.write().await.keep_all_unique = t.enabled;
    app.save_settings().await;
    info_event(
        &app,
        format!(
            "keep every unique file: {}",
            if t.enabled { "on" } else { "off" }
        ),
    );
    Json(serde_json::json!({ "ok": true, "enabled": t.enabled }))
}

/// Collect XOR-filter hash hits (benign whitelist / malicious hash filter) for checking.
async fn handle_collect_xorfilter(
    State(app): State<Arc<AppState>>,
    Json(t): Json<KeepToggle>,
) -> impl IntoResponse {
    app.engine
        .collect_xorfilter
        .store(t.enabled, std::sync::atomic::Ordering::Relaxed);
    app.settings.write().await.collect_xorfilter = t.enabled;
    app.save_settings().await;
    info_event(
        &app,
        format!(
            "collect XOR-filter hits: {}",
            if t.enabled { "on" } else { "off" }
        ),
    );
    Json(serde_json::json!({ "ok": true, "enabled": t.enabled }))
}

/// Whether clean PE/APK files are kept in multron_incoming. Saved to
/// multron_server.json.
async fn handle_keep_clean(
    State(app): State<Arc<AppState>>,
    Json(t): Json<KeepToggle>,
) -> impl IntoResponse {
    app.engine
        .keep_clean
        .store(t.enabled, std::sync::atomic::Ordering::Relaxed);
    app.settings.write().await.keep_clean = t.enabled;
    app.save_settings().await;
    info_event(
        &app,
        format!(
            "keep clean PE/APK files: {}",
            if t.enabled { "on" } else { "off" }
        ),
    );
    Json(serde_json::json!({ "ok": true, "enabled": t.enabled }))
}

/// Whether samples deleted on request are never stored again (on) or kept again,
/// with their report, when a client sends the same file later (off). Saved.
async fn handle_never_store_deleted(
    State(app): State<Arc<AppState>>,
    Json(t): Json<KeepToggle>,
) -> impl IntoResponse {
    crate::sample_deletions::set_never_store_again(t.enabled);
    app.settings.write().await.never_store_deleted = t.enabled;
    app.save_settings().await;
    info_event(
        &app,
        format!(
            "never store deleted samples again: {}",
            if t.enabled { "on" } else { "off" }
        ),
    );
    Json(serde_json::json!({ "ok": true, "enabled": t.enabled }))
}

/// Whether kept files are stored LZMA2-compressed (`.xz`) when disk space runs low.
/// Saved.
async fn handle_compress_low_disk(
    State(app): State<Arc<AppState>>,
    Json(t): Json<KeepToggle>,
) -> impl IntoResponse {
    app.engine
        .compress_low_disk
        .store(t.enabled, std::sync::atomic::Ordering::Relaxed);
    app.settings.write().await.lzma_low_disk = t.enabled;
    app.save_settings().await;
    info_event(
        &app,
        format!(
            "LZMA2 compression of kept files when space runs low: {}",
            if t.enabled { "on" } else { "off" }
        ),
    );
    Json(serde_json::json!({ "ok": true, "enabled": t.enabled }))
}

#[derive(Deserialize)]
struct UploadEncodingsBody {
    brotli: bool,
    lzma: bool,
}

/// Controls which compressed upload encodings (`br`, `lzma`) `hello_ok` advertises
/// to clients. Saved in `multron_server.json`.
async fn handle_upload_encodings(
    State(app): State<Arc<AppState>>,
    Json(b): Json<UploadEncodingsBody>,
) -> impl IntoResponse {
    app.scan_server
        .allow_brotli_upload
        .store(b.brotli, std::sync::atomic::Ordering::Relaxed);
    app.scan_server
        .allow_lzma_upload
        .store(b.lzma, std::sync::atomic::Ordering::Relaxed);
    {
        let mut s = app.settings.write().await;
        s.allow_brotli_upload = b.brotli;
        s.allow_lzma_upload = b.lzma;
    }
    app.save_settings().await;
    info_event(
        &app,
        format!(
            "upload encodings advertised in hello_ok: br={}, lzma={}",
            if b.brotli { "on" } else { "off" },
            if b.lzma { "on" } else { "off" }
        ),
    );
    Json(serde_json::json!({ "ok": true, "brotli": b.brotli, "lzma": b.lzma }))
}

#[derive(Deserialize)]
struct RescanBody {
    sha256: String,
}

/// Rescans one file kept in multron_incoming with the current engine, analyst
/// signatures and smart whitelist; updates cache, telemetry and the website.
async fn handle_rescan_one(
    State(app): State<Arc<AppState>>,
    Json(b): Json<RescanBody>,
) -> Response {
    let srv = Arc::clone(&app.scan_server);
    let sha = b.sha256.clone();
    match tokio::task::spawn_blocking(move || crate::rescan::rescan_logged(&srv, &sha, "single", 0))
        .await
    {
        Ok(Ok(c)) => Json(serde_json::json!({ "ok": true, "change": c })).into_response(),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize, Default)]
struct BulkRescanBody {
    /// "unknown", "possible_clean", "suspicious", "malicious", "clean" ("threat" = both);
    /// empty = unknown + possible_clean for a rescan, every category for a move.
    #[serde(default)]
    categories: Vec<String>,
}

/// Rescans every kept file of the given categories (empty = all) with the current
/// engine. Returns `{queued}`; 409 when one is already running.
async fn handle_rescan_bulk(
    State(app): State<Arc<AppState>>,
    Json(b): Json<BulkRescanBody>,
) -> Response {
    match crate::rescan::start_bulk(&app.scan_server, &b.categories) {
        Ok(n) => Json(serde_json::json!({ "ok": true, "queued": n })).into_response(),
        Err(e) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response(),
    }
}

/// Duplicate / not-listed kept files per category. Walks the work folder.
async fn handle_rescan_audit(State(app): State<Arc<AppState>>) -> impl IntoResponse {
    let srv = Arc::clone(&app.scan_server);
    let v = tokio::task::spawn_blocking(move || crate::rescan::kept_audit(&srv))
        .await
        .unwrap_or_else(|e| serde_json::json!({ "ok": false, "error": e.to_string() }));
    Json(v)
}

#[derive(Deserialize, Default)]
struct UrlInsightsQuery {
    #[serde(default)]
    q: String,
    /// "" / "threat" (malicious + suspicious), "all", or one verdict.
    #[serde(default)]
    verdict: String,
    #[serde(default)]
    limit: Option<usize>,
}

/// URLs a scan found malicious or suspicious (and their later scans), newest first.
async fn handle_url_insights(Query(q): Query<UrlInsightsQuery>) -> Response {
    let qq = q.q;
    let verdict = q.verdict;
    let limit = q.limit.unwrap_or(200).min(2000);
    match tokio::task::spawn_blocking(move || crate::url_intel::list(&qq, &verdict, limit)).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct UrlReviewBody {
    url: String,
    /// malicious, suspicious, clean; empty removes the review.
    #[serde(default)]
    verdict: String,
    #[serde(default)]
    threat_name: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    analyst: String,
    /// "url" (default, exact URL) or "host" (entire domain/host).
    #[serde(default)]
    block_scope: String,
    /// When true, allows blacklisting a URL directly even if not yet listed.
    #[serde(default)]
    create_if_missing: bool,
}

/// Analyst verdict for a URL of the URL threat list (or manually blacklisted URL).
async fn handle_url_review(
    State(app): State<Arc<AppState>>,
    who: Option<Extension<AnalystId>>,
    Json(mut b): Json<UrlReviewBody>,
) -> Response {
    apply_analyst(&who, &mut b.analyst);
    let scope_opt = (!b.block_scope.trim().is_empty()).then_some(b.block_scope.as_str());
    match crate::url_intel::review_with_scope(
        &b.url,
        &b.verdict,
        Some(b.threat_name.as_str()),
        &b.note,
        &b.analyst,
        scope_opt,
        b.create_if_missing,
    ) {
        Ok(e) => {
            let by = if e.analyst.is_empty() {
                "analyst"
            } else {
                e.analyst.as_str()
            };
            let scope_tag = if e.block_scope.is_empty() {
                ""
            } else {
                e.block_scope.as_str()
            };
            info_event(
                &app,
                format!(
                    "URL analysis: {} -> {}{} by {by}",
                    e.url,
                    e.human_verdict.as_deref().unwrap_or("review removed"),
                    if scope_tag.is_empty() {
                        String::new()
                    } else {
                        format!(" (scope={scope_tag})")
                    }
                ),
            );
            Json(serde_json::json!({ "ok": true, "item": e })).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response(),
    }
}

#[derive(Deserialize, Default)]
struct UnkeptBody {
    /// "malicious", "suspicious" (empty = both).
    #[serde(default)]
    verdicts: Vec<String>,
}

#[derive(Deserialize, Default)]
struct UnkeptQuery {
    /// Comma separated, as `UnkeptBody::verdicts`.
    #[serde(default)]
    verdicts: String,
}

async fn unkept_threats(app: Arc<AppState>, verdicts: Vec<String>, apply: bool) -> Response {
    let srv = Arc::clone(&app.scan_server);
    match tokio::task::spawn_blocking(move || {
        crate::rescan::unkept_threats_report(&srv, &verdicts, apply)
    })
    .await
    {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// Engine-malicious / suspicious hashes without a kept file (a rescan cannot reach them).
async fn handle_unkept_threats(
    State(app): State<Arc<AppState>>,
    Query(q): Query<UnkeptQuery>,
) -> Response {
    let verdicts = q
        .verdicts
        .split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(String::from)
        .collect();
    unkept_threats(app, verdicts, false).await
}

/// Sets them to unknown (the dashboard button; never automatic). Nothing is deleted.
async fn handle_unkept_threats_apply(
    State(app): State<Arc<AppState>>,
    Json(b): Json<UnkeptBody>,
) -> Response {
    unkept_threats(app, b.verdicts, true).await
}

#[derive(Deserialize, Default)]
struct AuditBulkBody {
    #[serde(default)]
    categories: Vec<String>,
    /// "duplicate", "not_listed" (empty = both).
    #[serde(default)]
    kinds: Vec<String>,
}

/// Rescans the problem files found by `GET /api/rescan/audit` (duplicates and/or files
/// missing from telemetry).
async fn handle_rescan_audit_bulk(
    State(app): State<Arc<AppState>>,
    Json(b): Json<AuditBulkBody>,
) -> Response {
    let srv = Arc::clone(&app.scan_server);
    match tokio::task::spawn_blocking(move || {
        crate::rescan::start_bulk_problems(&srv, &b.categories, &b.kinds)
    })
    .await
    {
        Ok(Ok(n)) => Json(serde_json::json!({ "ok": true, "queued": n })).into_response(),
        Ok(Err(e)) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct RequeueBody {
    verdict: String,
    #[serde(default)]
    include_removed: bool,
}

/// Queues again the files with this engine verdict that have no human review
/// ("missing" in the coverage line), plus the removed ones when asked.
async fn handle_reviews_requeue(
    State(app): State<Arc<AppState>>,
    Json(b): Json<RequeueBody>,
) -> Response {
    let v = b.verdict.trim().to_ascii_lowercase();
    if !crate::human_review::AUTO_QUEUE_VERDICTS.contains(&v.as_str()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "unknown verdict" })),
        )
            .into_response();
    }
    let (ti, eng) = (Arc::clone(&app.threat_intel), Arc::clone(&app.engine));
    match tokio::task::spawn_blocking(move || {
        ti.requeue(&v, b.include_removed, &|s| eng.is_kept(s))
    })
    .await
    {
        Ok(Ok(n)) => Json(serde_json::json!({ "ok": true, "queued": n })).into_response(),
        Ok(Err(e)) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// Where a kept upload is on this server (multron_incoming/<category>/...).
async fn handle_kept_info(
    State(app): State<Arc<AppState>>,
    Path(sha256): Path<String>,
) -> impl IntoResponse {
    let sha = sha256.trim().to_ascii_uppercase();
    let eng = Arc::clone(&app.engine);
    let kept = tokio::task::spawn_blocking(move || eng.find_kept(&sha))
        .await
        .ok()
        .flatten();
    match kept {
        Some(k) => Json(serde_json::json!({
            "ok": true, "kept": true,
            "path": k.path.display().to_string(),
            "folder": k.path.parent().map(|p| p.display().to_string()),
            "category": k.category, "name": k.name, "compressed": k.xz,
        })),
        None => Json(serde_json::json!({ "ok": true, "kept": false })),
    }
}

/// Opens Explorer on this server with the kept file selected. The dashboard only
/// answers on localhost, so this is the machine the analyst is sitting at (or the
/// remote desktop of the VDS).
async fn handle_kept_reveal(
    State(app): State<Arc<AppState>>,
    Json(b): Json<RescanBody>,
) -> Response {
    let sha = b.sha256.trim().to_ascii_uppercase();
    let eng = Arc::clone(&app.engine);
    let sha_q = sha.clone();
    let Some(k) = tokio::task::spawn_blocking(move || eng.find_kept(&sha))
        .await
        .ok()
        .flatten()
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": crate::missing_files::explain(&sha_q) })),
        )
            .into_response();
    };
    let path = k.path.clone();
    let res = reveal_in_file_manager(&path);
    match res {
        Ok(()) => Json(serde_json::json!({ "ok": true, "path": path.display().to_string() }))
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e, "path": path.display().to_string() })),
        )
            .into_response(),
    }
}

#[cfg(windows)]
fn reveal_in_file_manager(path: &std::path::Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    // explorer.exe wants `/select,"C:\path"` as one raw argument (Rust's quoting would
    // wrap the whole thing in quotes, which explorer does not understand).
    std::process::Command::new("explorer.exe")
        .raw_arg(format!("/select,\"{}\"", path.display()))
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("cannot start explorer.exe: {e}"))
}

#[cfg(not(windows))]
fn reveal_in_file_manager(path: &std::path::Path) -> Result<(), String> {
    let dir = path.parent().ok_or("no parent folder")?;
    std::process::Command::new("xdg-open")
        .arg(dir)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("cannot open the folder: {e}"))
}

/// Every rescanned file (newest first, across runs) with old/new verdict and engines.
async fn handle_rescan_log(State(app): State<Arc<AppState>>) -> Response {
    let srv = Arc::clone(&app.scan_server);
    match tokio::task::spawn_blocking(move || {
        serde_json::json!({ "ok": true, "status": srv.rescan.status(), "log": srv.rescan.log() })
    })
    .await
    {
        Ok(v) => Json(v).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// Progress of the bulk rescan.
async fn handle_rescan_status(State(app): State<Arc<AppState>>) -> Response {
    let srv = Arc::clone(&app.scan_server);
    match tokio::task::spawn_blocking(move || srv.rescan.status()).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// Stops the bulk rescan.
async fn handle_rescan_stop(State(app): State<Arc<AppState>>) -> impl IntoResponse {
    app.scan_server.rescan.request_stop();
    Json(serde_json::json!({ "ok": true }))
}

/// Whether every kept file is rescanned automatically after an engine reload. Saved.
async fn handle_rescan_after_reload(
    State(app): State<Arc<AppState>>,
    Json(t): Json<KeepToggle>,
) -> impl IntoResponse {
    app.scan_server
        .rescan
        .after_reload
        .store(t.enabled, std::sync::atomic::Ordering::Relaxed);
    app.settings.write().await.rescan_after_reload = t.enabled;
    app.save_settings().await;
    Json(serde_json::json!({ "ok": true, "enabled": t.enabled }))
}

// ---------------- Folder whitelist on the server's own disk ----------------

#[derive(Deserialize)]
struct FsListQuery {
    #[serde(default)]
    path: String,
}

/// Lists a folder on the server's own disk (for the folder whitelist picker).
async fn handle_fs_list(Query(q): Query<FsListQuery>) -> Response {
    match tokio::task::spawn_blocking(move || crate::folder_wl::list_dir(&q.path)).await {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct FolderBody {
    path: String,
    #[serde(default)]
    exts: Vec<String>,
    /// Skip files larger than this (0 = no limit).
    #[serde(default)]
    max_mb: u64,
}

/// Work folder and move target: never walked (client uploads, malware included).
fn folder_exclusions(app: &AppState) -> Vec<Option<PathBuf>> {
    let target = app.scan_server.offload.target();
    vec![
        app.engine.work_dir().map(|p| p.to_path_buf()),
        if target.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(target.trim()))
        },
    ]
}

/// Counts the file types in a folder before a folder whitelist (multron_incoming and
/// the move target are never walked).
async fn handle_folder_types(
    State(app): State<Arc<AppState>>,
    Json(b): Json<FolderBody>,
) -> Response {
    let ex = folder_exclusions(&app);
    let res = tokio::task::spawn_blocking(move || {
        let refs: Vec<Option<&std::path::Path>> = ex.iter().map(|p| p.as_deref()).collect();
        crate::folder_wl::scan_types(&b.path, b.max_mb * 1024 * 1024, &refs)
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

/// Starts hashing a folder on the server's disk for a bulk whitelist (`exts` filters,
/// `max_mb` skips large files).
async fn handle_folder_start(
    State(app): State<Arc<AppState>>,
    Json(b): Json<FolderBody>,
) -> Response {
    let ex = folder_exclusions(&app);
    let refs: Vec<Option<&std::path::Path>> = ex.iter().map(|p| p.as_deref()).collect();
    let srv = Arc::clone(&app.scan_server);
    match crate::folder_wl::start(&b.path, &b.exts, b.max_mb * 1024 * 1024, &refs, move |m| {
        srv.log_info(m)
    }) {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e})),
        )
            .into_response(),
    }
}

/// Progress of the folder hashing job.
async fn handle_folder_status() -> impl IntoResponse {
    Json(crate::folder_wl::JOB.status())
}

/// Stops the folder hashing job.
async fn handle_folder_stop() -> impl IntoResponse {
    crate::folder_wl::JOB.request_stop();
    Json(serde_json::json!({"ok": true}))
}

// ---------------- Backup archive mirror ----------------

#[derive(Deserialize)]
struct MirrorConfigBody {
    #[serde(default)]
    target: String,
}

/// Sets the backup archive mirror folder (absolute path, e.g.
/// `\\\\ARCHIVEPC\\viruskov_archive`; empty = off) and starts a mirror run.
async fn handle_mirror_config(
    State(app): State<Arc<AppState>>,
    Json(b): Json<MirrorConfigBody>,
) -> Response {
    let target = b.target.trim().to_string();
    if !target.is_empty() && !std::path::Path::new(&target).is_absolute() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "use an absolute path, e.g. \\\\ARCHIVEPC\\viruskov_archive or Z:\\viruskov_archive" }))).into_response();
    }
    app.scan_server.mirror.set_target(&target);
    app.settings.write().await.archive_mirror = target.clone();
    app.save_settings().await;
    info_event(
        &app,
        format!(
            "archive mirror: {}",
            if target.is_empty() { "off" } else { &target }
        ),
    );
    if !target.is_empty() {
        app.scan_server.mirror.run_now();
    }
    Json(serde_json::json!({ "ok": true, "mirror": app.scan_server.mirror.status() }))
        .into_response()
}

/// Runs the archive mirror now.
async fn handle_mirror_run(State(app): State<Arc<AppState>>) -> Response {
    if app.scan_server.mirror.target().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "set the archive folder first" })),
        )
            .into_response();
    }
    app.scan_server.mirror.run_now();
    Json(serde_json::json!({ "ok": true })).into_response()
}

/// Removes extra copies of the same sample from this server's work folder.
async fn handle_kept_dedupe(State(app): State<Arc<AppState>>) -> Response {
    let engine = Arc::clone(&app.engine);
    let ti = Arc::clone(&app.threat_intel);
    let r = tokio::task::spawn_blocking(move || {
        engine.dedupe_kept(|sha| {
            let (verdict, source, _) = ti.effective(&sha.to_ascii_lowercase());
            (source != "unseen").then_some(verdict)
        })
    })
    .await;
    match r {
        Ok((n, bytes)) => {
            info_event(
                &app,
                format!(
                    "{n} duplicate kept file(s) removed, {:.1} MB freed",
                    bytes as f64 / 1048576.0
                ),
            );
            Json(serde_json::json!({ "ok": true, "removed": n, "bytes": bytes })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// Removes duplicate samples from the archive mirror. Returns `{removed, bytes}`.
async fn handle_mirror_dedupe(State(app): State<Arc<AppState>>) -> Response {
    let m = Arc::clone(&app.scan_server.mirror);
    match tokio::task::spawn_blocking(move || m.dedupe_now()).await {
        Ok(Ok((n, bytes))) => {
            info_event(
                &app,
                format!(
                    "archive: {n} duplicate sample(s) removed, {:.1} MB freed",
                    bytes as f64 / 1048576.0
                ),
            );
            Json(serde_json::json!({ "ok": true, "removed": n, "bytes": bytes })).into_response()
        }
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// Stops the running mirror.
async fn handle_mirror_stop(State(app): State<Arc<AppState>>) -> Response {
    app.scan_server.mirror.request_stop();
    Json(serde_json::json!({ "ok": true })).into_response()
}

// ---------------- Moving kept files to another disk / network share ----------------

#[derive(Deserialize)]
struct OffloadConfigBody {
    #[serde(default)]
    target: String,
}

/// Sets the folder kept files are moved to (another disk / network share) and whether
/// moving is automatic.
async fn handle_offload_config(
    State(app): State<Arc<AppState>>,
    Json(b): Json<OffloadConfigBody>,
) -> Response {
    let target = b.target.trim().to_string();
    if !target.is_empty() {
        let engine = Arc::clone(&app.engine);
        let t = target.clone();
        match tokio::task::spawn_blocking(move || crate::offload::check_target(&engine, &t)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": e })),
                )
                    .into_response();
            }
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
        }
    }
    let off = &app.scan_server.offload;
    *off.target.write().unwrap() = target.clone();
    {
        let mut g = app.settings.write().await;
        g.offload_target = target.clone();
        // Never automatic: kept files move only when started by hand.
        g.offload_auto = false;
    }
    app.save_settings().await;
    info_event(
        &app,
        format!(
            "move target: {}",
            if target.is_empty() { "off" } else { &target }
        ),
    );
    Json(serde_json::json!({ "ok": true, "offload": off.status() })).into_response()
}

/// Moves the kept files of the given categories to the move target now. Returns
/// `{files}`.
async fn handle_offload_start(
    State(app): State<Arc<AppState>>,
    body: Option<Json<BulkRescanBody>>,
) -> Response {
    let cats = body.map(|Json(b)| b.categories).unwrap_or_default();
    let srv = Arc::clone(&app.scan_server);
    let engine = Arc::clone(&app.engine);
    let res = tokio::task::spawn_blocking(move || {
        let log_srv = Arc::clone(&srv);
        crate::offload::start(
            &engine,
            &srv.offload,
            crate::offload::Mode::Categories(cats),
            move |m| log_srv.log_info(m),
        )
    })
    .await;
    match res {
        Ok(Ok(n)) => Json(serde_json::json!({ "ok": true, "files": n })).into_response(),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// Stops moving files.
async fn handle_offload_stop(State(app): State<Arc<AppState>>) -> impl IntoResponse {
    app.scan_server.offload.request_stop();
    Json(serde_json::json!({ "ok": true }))
}

#[derive(Deserialize)]
struct MaintenanceToggle {
    #[serde(default)]
    enabled: bool,
    /// "maintenance" (default) or "updating" (Multron Updater, before it replaces the exe).
    #[serde(default)]
    mode: String,
}

/// Files being uploaded or scanned right now (the updater waits for 0 before closing).
fn active_work(app: &AppState) -> usize {
    let srv = &app.scan_server;
    srv.inflight_files() + srv.scheduler.busy() + srv.scheduler.queued()
}

fn maintenance_json(app: &AppState) -> serde_json::Value {
    let srv = &app.scan_server;
    serde_json::json!({
        "ok": true,
        "maintenance": srv.maintenance(),
        "mode": srv.maintenance_mode(),
        "message": if srv.maintenance_mode() != "off" { srv.maintenance_message() } else { "" },
        "activeWork": active_work(app),
        // Seamless update: the updater sees the switch by the pid changing.
        "pid": std::process::id(),
        "handoff": srv.handoff.status_json(),
        "seamlessUpdate": true,
    })
}

/// Maintenance state: `{maintenance, mode, message, activeWork, pid, handoff,
/// seamlessUpdate}`. `activeWork` = files being uploaded or scanned (the updater waits
/// for 0).
async fn handle_maintenance_status(State(app): State<Arc<AppState>>) -> impl IntoResponse {
    Json(maintenance_json(&app))
}

/// Maintenance mode: the listener stays up (health answers) but new file and
/// URL scans are refused with a message while in-flight work finishes.
/// "maintenance" is the normal mode (kept across restarts); "updating" is set by
/// Multron Updater right before it closes and replaces the server, so the updated
/// server starts with scans open again.
async fn handle_maintenance(
    State(app): State<Arc<AppState>>,
    Json(toggle): Json<MaintenanceToggle>,
) -> impl IntoResponse {
    let mode = if !toggle.enabled {
        "off"
    } else if toggle.mode.eq_ignore_ascii_case("updating") {
        "updating"
    } else {
        "maintenance"
    };
    app.scan_server.set_maintenance(mode);
    // "updating" is not saved and leaves the saved choice alone: a server that was in
    // normal maintenance before the update comes back in normal maintenance.
    if mode != "updating" {
        app.settings.write().await.maintenance = mode == "maintenance";
        app.save_settings().await;
    }
    info_event(
        &app,
        match mode {
            "updating" => {
                "maintenance mode ON (updating server): new scans refused, in-flight work finishes"
                    .into()
            }
            "maintenance" => {
                "maintenance mode ON: new scans refused, in-flight work finishes".into()
            }
            _ => "maintenance mode OFF: scans accepted again".into(),
        },
    );
    Json(maintenance_json(&app))
}

/// Manually rebuild the string whitelist from all human clean files (slow on large
/// corpora; only triggered from the dashboard button, not at startup).
async fn handle_string_wl_rebuild(State(app): State<Arc<AppState>>) -> impl IntoResponse {
    let engine = Arc::clone(&app.engine);
    let ti = Arc::clone(&app.threat_intel);
    let _ = tokio::task::spawn_blocking(move || {
        let Some(wl) = string_wl::get() else {
            eprintln!("[string-wl] not initialized: rebuild skipped");
            return;
        };
        let desired: std::collections::HashSet<String> = ti
            .reviews
            .completed_verdicts()
            .into_iter()
            .filter(|(_, v)| v == "clean")
            .map(|(s, _)| s.to_ascii_uppercase())
            .collect();
        let _ = wl.sync(&desired, &|sha: &str| engine.read_kept_indexed(sha));
    });
    Json(serde_json::json!({ "ok": true, "rebuilding": true }))
}

struct SimSampleRow {
    sha256: String,
    verdict: bool,
    threat_name: Option<String>,
    size: u64,
    features: Vec<f32>,
}

/// Gathers labelled samples (completed human reviews whose kept file can be read, plus
/// any explicit samples), builds similar/dissimilar pairs and trains the multi-mapping
/// supervised hash model. Blocking (file reads + training): call from spawn_blocking.
fn similarity_train_blocking(
    store: &supervised_similarity::SimilarityStore,
    engine: &crate::engine_adapter::EngineAdapter,
    ti: &crate::threat_intel::ThreatIntelStore,
    req: SimTrainReq,
) -> Result<serde_json::Value, String> {
    use openedr_static::ml::similarity_features::{
        SIMILARITY_FEATURE_COUNT, extract_similarity_features,
    };
    use supervised_similarity::{
        FeaturePair, MappingSpec, SimilarityTrainConfig, verdict_label, verdict_name,
    };

    let mut by_sha: std::collections::BTreeMap<String, SimSampleRow> =
        std::collections::BTreeMap::new();

    if req.use_reviews.unwrap_or(true) {
        for (sha, verdict, threat) in ti.reviews.completed_overrides() {
            let Some(verdict) = verdict.as_deref() else {
                continue;
            };
            let Some(label) = verdict_label(verdict) else {
                continue;
            };
            let sha_hex = hex::encode_upper(sha);
            let Some(bytes) = engine.read_kept_indexed(&sha_hex) else {
                continue;
            };
            let features = extract_similarity_features(&bytes).to_vec();
            by_sha.insert(
                sha_hex.clone(),
                SimSampleRow {
                    sha256: sha_hex,
                    verdict: label,
                    threat_name: threat
                        .map(|t| t.trim().to_string())
                        .filter(|t| !t.is_empty()),
                    size: bytes.len() as u64,
                    features,
                },
            );
        }
    }

    for s in &req.samples {
        let Some(label) = verdict_label(&s.verdict) else {
            return Err(format!(
                "sample {} has non-binary verdict {:?} (malicious or clean)",
                s.sha256, s.verdict
            ));
        };
        if s.features.len() != SIMILARITY_FEATURE_COUNT {
            return Err(format!(
                "sample {} has {} features (expected {SIMILARITY_FEATURE_COUNT})",
                s.sha256,
                s.features.len()
            ));
        }
        if s.features.iter().any(|v| !v.is_finite()) {
            return Err(format!("sample {} has non-finite features", s.sha256));
        }
        let sha = s.sha256.trim().to_ascii_uppercase();
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("sample {} has an invalid sha256", s.sha256));
        }
        let features: Vec<f32> = s.features.iter().map(|&v| v as f32).collect();
        by_sha.insert(
            sha.clone(),
            SimSampleRow {
                sha256: sha,
                verdict: label,
                threat_name: s
                    .threat_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(str::to_string),
                size: s.size,
                features,
            },
        );
    }

    let rows: Vec<SimSampleRow> = by_sha.into_values().collect();
    let malicious = rows.iter().filter(|r| r.verdict).count();
    let clean = rows.len() - malicious;
    if malicious == 0 || clean == 0 {
        return Err(format!(
            "need both malicious and clean samples (got {malicious} malicious, {clean} clean); \
             add samples or complete human reviews of kept files, and pass use_reviews: false to skip reviews"
        ));
    }
    let index: std::collections::HashMap<String, usize> = rows
        .iter()
        .enumerate()
        .map(|(i, r)| (r.sha256.clone(), i))
        .collect();
    let labels: Vec<Option<bool>> = rows.iter().map(|r| Some(r.verdict)).collect();
    let seed = req.seed.unwrap_or(supervised_similarity::DEFAULT_SEED);
    let pairs: Vec<FeaturePair> = if req.pairs.is_empty() {
        let max_pairs = req
            .max_pairs
            .unwrap_or(supervised_similarity::DEFAULT_MAX_PAIRS);
        let generated = supervised_similarity::pairs_from_labels(&labels, max_pairs, seed);
        if generated.is_empty() {
            return Err("could not build any training pair from the samples".into());
        }
        generated
    } else {
        let mut out = Vec::with_capacity(req.pairs.len());
        for p in &req.pairs {
            let a = index
                .get(&p.sha1.trim().to_ascii_uppercase())
                .copied()
                .ok_or_else(|| format!("pair references unknown sample {}", p.sha1))?;
            let b = index
                .get(&p.sha2.trim().to_ascii_uppercase())
                .copied()
                .ok_or_else(|| format!("pair references unknown sample {}", p.sha2))?;
            if a == b {
                return Err("pair references the same sample twice".into());
            }
            out.push(FeaturePair {
                a,
                b,
                similar: p.similar,
            });
        }
        out
    };
    let similar_pairs = pairs.iter().filter(|p| p.similar).count();
    let dissimilar_pairs = pairs.len() - similar_pairs;
    if similar_pairs == 0 || dissimilar_pairs == 0 {
        return Err(format!(
            "need both similar and dissimilar pairs (got {similar_pairs} similar, {dissimilar_pairs} dissimilar)"
        ));
    }

    let bits = req.bits.unwrap_or(supervised_similarity::DEFAULT_BITS);
    let mappings: Vec<MappingSpec> =
        supervised_similarity::mapping_specs_for_groups(&req.feature_groups, bits)?;
    let cfg = SimilarityTrainConfig {
        mappings,
        epochs: req.epochs.unwrap_or(supervised_similarity::DEFAULT_EPOCHS),
        lr: req.lr.unwrap_or(supervised_similarity::DEFAULT_LR),
        batch_size: req
            .batch_size
            .unwrap_or(supervised_similarity::DEFAULT_BATCH_SIZE),
        seed,
    };
    let features: Vec<Vec<f32>> = rows.iter().map(|r| r.features.clone()).collect();
    let trained = supervised_similarity::train_similarity_model(&features, &pairs, &cfg)?;

    let save = req.save.unwrap_or(true);
    if save {
        store.install_model(&trained.model)?;
    }
    let mut indexed = 0usize;
    if req.seed_index.unwrap_or(true) && store.has_model() {
        for row in &rows {
            match store.record_features(
                &row.features,
                row.size,
                &row.sha256,
                verdict_name(row.verdict),
                row.threat_name.as_deref(),
            ) {
                Ok(Some(_)) => indexed += 1,
                Ok(None) => {}
                Err(e) => eprintln!("[similarity] seed index failed for {}: {e}", row.sha256),
            }
        }
    }

    Ok(serde_json::json!({
        "ok": true,
        "saved": save,
        "model_id": trained.model.model_id,
        "samples": rows.len(),
        "malicious_samples": malicious,
        "clean_samples": clean,
        "pairs": trained.pairs,
        "similar_pairs": similar_pairs,
        "dissimilar_pairs": dissimilar_pairs,
        "epochs": trained.epochs,
        "initial_loss": trained.initial_loss,
        "final_loss": trained.final_loss,
        "mappings": trained.mappings,
        "indexed_samples": indexed,
        "store": store.stats(),
    }))
}

/// Train the supervised similarity model from labelled pairs / samples.
/// Body: `SimTrainReq`; see `supervised_similarity.rs`. Completed human reviews whose
/// kept file can be read are added unless `use_reviews: false`.
async fn handle_similarity_train(
    State(app): State<Arc<AppState>>,
    Json(req): Json<SimTrainReq>,
) -> Response {
    let engine = Arc::clone(&app.engine);
    let ti = Arc::clone(&app.threat_intel);
    let store = Arc::clone(&app.threat_intel.similarity_hash);
    let result =
        tokio::task::spawn_blocking(move || similarity_train_blocking(&store, &engine, &ti, req))
            .await;
    match result {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "ok": false,
                "error": format!("similarity training task failed: {e}"),
            })),
        )
            .into_response(),
    }
}

/// Look up similar labelled samples for hashes / a feature vector / an indexed SHA-256.
/// Body: `SimLookupReq`. Returns the multi-mapping hashes, bucket matches and the
/// pre-detect decision (`malicious` / `clean` / `hard` / `unmatched`).
async fn handle_similarity_lookup(
    State(app): State<Arc<AppState>>,
    Json(req): Json<SimLookupReq>,
) -> Response {
    let store = &app.threat_intel.similarity_hash;
    let limit = req
        .limit
        .unwrap_or(supervised_similarity::SIMILARITY_LOOKUP_LIMIT);
    let exclude = req.sha256.as_deref();
    let result = if let Some(hashes) = req.hashes.as_ref() {
        store.lookup_hashes(hashes, exclude, limit)
    } else if let Some(features) = req.features.as_deref() {
        match store.lookup_feature_values(features, exclude, limit) {
            Ok(r) => r,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "ok": false, "error": e })),
                )
                    .into_response();
            }
        }
    } else if let Some(sha_hex) = exclude {
        let Some(entry) = store.entry(sha_hex) else {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({
                    "ok": false,
                    "error": "sha256 is not in the similarity index",
                })),
            )
                .into_response();
        };
        store.lookup_hashes(&entry.hashes, Some(sha_hex), limit)
    } else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "give hashes, features or sha256",
            })),
        )
            .into_response();
    };
    let early = result.early_hit();
    Json(serde_json::json!({
        "ok": true,
        "model_id": result.model_id,
        "hashes": result.hashes,
        "matches": result.matches,
        "decision": result.decision,
        "malicious_buckets": result.malicious_buckets,
        "clean_buckets": result.clean_buckets,
        "mixed_buckets": result.mixed_buckets,
        "low_support_buckets": result.low_support_buckets,
        "min_bucket_support": supervised_similarity::SIMILARITY_MIN_BUCKET_SUPPORT,
        "min_agreeing_mappings": supervised_similarity::SIMILARITY_MIN_AGREEING_MAPPINGS,
        "early": early,
    }))
    .into_response()
}

/// Similarity model + bucket index status.
async fn handle_similarity_status(State(app): State<Arc<AppState>>) -> impl IntoResponse {
    // `stats()` walks every entry and bucket of the similarity store; cache the
    // serialized answer briefly so repeated dashboard refreshes are free.
    static CACHE: std::sync::Mutex<Option<(std::time::Instant, serde_json::Value)>> =
        std::sync::Mutex::new(None);
    if let Some((t, v)) = CACHE.lock().unwrap().as_ref() {
        if t.elapsed() < std::time::Duration::from_secs(10) {
            return Json(v.clone());
        }
    }
    let ti = Arc::clone(&app.threat_intel);
    let v = tokio::task::spawn_blocking(move || {
        serde_json::json!({
            "ok": true,
            "loading": ti.similarity_hash.is_loading(),
            "store": ti.similarity_hash.stats(),
        })
    })
    .await
    .unwrap_or_else(|_| serde_json::json!({ "ok": false }));
    *CACHE.lock().unwrap() = Some((std::time::Instant::now(), v.clone()));
    Json(v)
}

#[derive(Deserialize)]
struct HandoffReq {
    #[serde(default)]
    pid: u32,
    #[serde(default, rename = "drainSeconds")]
    drain_seconds: Option<u64>,
}

/// Seamless update: the new version started next to this one and loads its engine.
/// Scans go on ("getting updated"); called again every few seconds as a heartbeat.
async fn handle_handoff_begin(
    State(app): State<Arc<AppState>>,
    Json(req): Json<HandoffReq>,
) -> impl IntoResponse {
    if app.scan_server.handoff.begin(&app.scan_server, req.pid) {
        info_event(
            &app,
            format!(
                "getting updated: the new version (pid {}) is loading next to this one; scans continue",
                req.pid
            ),
        );
    }
    let listening = app
        .listener_handle
        .try_lock()
        .map(|g| g.is_some())
        .unwrap_or(true);
    Json(
        serde_json::json!({ "ok": true, "pid": std::process::id(), "listening": listening, "mode": app.scan_server.maintenance_mode() }),
    )
}

/// Seamless update abandoned by the new version (it could not load).
async fn handle_handoff_cancel(
    State(app): State<Arc<AppState>>,
    Json(req): Json<HandoffReq>,
) -> impl IntoResponse {
    if app.scan_server.handoff.standby_pid() == Some(req.pid) {
        app.scan_server.handoff.abandon(&app.scan_server, false);
        info_event(
            &app,
            format!(
                "seamless update cancelled by the new version (pid {}); back to normal",
                req.pid
            ),
        );
    }
    Json(maintenance_json(&app))
}

/// Seamless update, last step: refuse new scans for a moment, let the ones in progress
/// finish, close the sessions, let the writers flush, answer and exit, so the new
/// version can bind the ports.
async fn handle_handoff_release(
    State(app): State<Arc<AppState>>,
    Json(req): Json<HandoffReq>,
) -> Response {
    let standby = app.scan_server.handoff.standby_pid();
    if req.pid == 0 || matches!(standby, Some(other) if other != req.pid) {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "ok": false, "error": format!("no seamless update from pid {} (standby: {:?})", req.pid, standby) })),
        )
            .into_response();
    }
    if standby.is_none() {
        app.scan_server.handoff.begin(&app.scan_server, req.pid);
    }
    let started = std::time::Instant::now();
    let listening = app.listener_handle.lock().await.is_some();
    if app.scan_server.maintenance_mode() != "maintenance" {
        app.scan_server.set_maintenance("switching");
    }
    info_event(
        &app,
        format!(
            "seamless update: handing over to pid {}; finishing the scans in progress",
            req.pid
        ),
    );
    let limit = std::time::Duration::from_secs(req.drain_seconds.unwrap_or(30).min(600));
    while active_work(&app) > 0 && started.elapsed() < limit {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    let left = active_work(&app);
    app.stop_listener(false).await;
    // Background jobs stop here (start them again on the new version if needed), then
    // everything buffered goes to disk before the new version reads the last lines.
    let srv = Arc::clone(&app.scan_server);
    srv.rescan.request_stop();
    srv.retrohunt.stop_all();
    srv.offload.request_stop();
    srv.mirror.request_stop();
    let flushed = tokio::task::spawn_blocking(move || {
        let t = std::time::Duration::from_secs(10);
        srv.threat_intel.flush(t) & srv.cache.flush(t)
    })
    .await
    .unwrap_or(false);
    if !flushed {
        // A writer did not answer: fall back to its own 2 s flush.
        tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    }
    crate::uptime::save_now();
    eprintln!(
        "[handoff] handed over to pid {} after {} ms ({left} scan(s) cut off); exiting",
        req.pid,
        started.elapsed().as_millis()
    );
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        std::process::exit(0);
    });
    Json(serde_json::json!({ "ok": true, "released": true, "listening": listening, "pid": std::process::id(), "cutOff": left })).into_response()
}

/// Leaves "getting updated" when the new version stopped calling (it crashed).
pub fn spawn_handoff_watchdog(app: Arc<AppState>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(crate::handoff::BEAT_EVERY).await;
            if let Some(pid) = app.scan_server.handoff.abandon(&app.scan_server, true) {
                info_event(
                    &app,
                    format!(
                        "seamless update abandoned: the new version (pid {pid}) stopped answering; back to normal"
                    ),
                );
            }
        }
    });
}

/// A false-positive / false-negative mark on an EDR telemetry record (behaviors,
/// raw events, killchain or threats), made by a human analyst from the dashboard.
/// The report lands in the human analysis queue with source
/// "false_positive"/"false_negative"/"true_positive"/"true_negative"/"unknown" (HumanReview), and once the analyst
/// completes it the verdict overrides the engine for that hash everywhere
/// (known_opts answers the completed review before any cache or engine look).
#[derive(Deserialize)]
pub struct EdrTelemetryMarkBody {
    pub sha256: String,
    /// One of the four confusion-matrix labels, or "unknown".
    pub label: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub file_name: String,
    #[serde(default)]
    pub machine_id: String,
    /// Which EDR view the mark came from (behaviors/events/killchain/threats);
    /// recorded in the review's internal note for the audit trail.
    #[serde(default)]
    pub kind: String,
    /// Owner of the analyst key overrides this (analyst middleware).
    #[serde(default)]
    pub analyst: String,
}

async fn handle_edr_telemetry_mark(
    State(app): State<Arc<AppState>>,
    who: Option<Extension<AnalystId>>,
    Json(mut b): Json<EdrTelemetryMarkBody>,
) -> Response {
    apply_analyst(&who, &mut b.analyst);
    let sha = b.sha256.trim().to_ascii_lowercase();
    let (source, label_text, expected) = match b.label.trim() {
        "false_positive" => (crate::human_review::FP_SOURCE, "False-positive report", "detected"),
        "false_negative" => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "false-negative reports are not accepted for EDR telemetry; use false positive only for malicious or suspicious results"
                })),
            )
                .into_response()
        }
        "true_positive" => (crate::human_review::TP_SOURCE, "True-positive report", "detected"),
        "true_negative" => (crate::human_review::TN_SOURCE, "True-negative report", "clean"),
        "unknown" => (crate::human_review::UNKNOWN_SOURCE, "Unknown report", "any"),
        other => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": format!("label must be false_positive, false_negative, true_positive, true_negative or unknown, got {}", other)})),
            )
                .into_response()
        }
    };
    let insight = app.threat_intel.get(&sha);
    if insight.is_none() && expected != "any" {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "scan the file first; only files seen by VirusKov can be reported"})),
        )
            .into_response();
    }
    let detected = insight
        .as_ref()
        .is_some_and(|i| i.verdict == "malicious" || i.verdict == "suspicious");
    if expected == "detected" && !detected {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "true-positive and false-positive reports require a malicious or suspicious engine verdict"})),
        )
            .into_response();
    }
    if expected == "not_detected" && detected {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "false-negative reports require a file the engine did not detect"})),
        )
            .into_response();
    }
    if expected == "clean" && !insight.as_ref().is_some_and(|i| i.verdict == "clean") {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "true-negative reports require a clean engine verdict"})),
        )
            .into_response();
    }
    let name: String = if b.file_name.trim().is_empty() {
        insight
            .as_ref()
            .and_then(|i| i.file_names.first().map(|n| n.to_string()))
            .unwrap_or_default()
    } else {
        b.file_name.trim().chars().take(260).collect()
    };
    // report_user_verdict stores "{label}: {comment}" in the review's internal
    // note; embed the telemetry context (view + machine) into the comment so the
    // analyst sees where the report came from.
    let note = if b.kind.trim().is_empty() && b.machine_id.trim().is_empty() {
        b.note.clone()
    } else {
        format!(
            "{} [EDR {} machine={}]",
            b.note.trim(),
            if b.kind.trim().is_empty() {
                "?"
            } else {
                b.kind.trim()
            },
            if b.machine_id.trim().is_empty() {
                "?"
            } else {
                b.machine_id.trim()
            }
        )
    };
    let verdict = insight.as_ref().map(|i| i.verdict.as_str());
    let analyst = if b.analyst.is_empty() {
        "analyst".to_string()
    } else {
        b.analyst.clone()
    };
    match app.threat_intel.reviews.report_user_verdict(
        &sha,
        source,
        label_text,
        verdict,
        if name.is_empty() {
            None
        } else {
            Some(name.as_str())
        },
        &note,
    ) {
        Ok((r, queued)) => {
            info_event(
                &app,
                format!(
                    "{}: {} -> human analysis queue{} by {}",
                    label_text,
                    sha,
                    if queued {
                        ""
                    } else {
                        " (already queued/completed)"
                    },
                    analyst
                ),
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "queued": queued,
                    "stage": r.stage(),
                    "review": r.to_dashboard_json(),
                })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e})),
        )
            .into_response(),
    }
}

fn info_event(app: &AppState, message: String) {
    app.events.add(crate::events::Event {
        seq: 0,
        time: Utc::now(),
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
        message: Some(message),
        origin_type: None,
    });
}

/// Saves new limits from the dashboard. They apply at once and survive a restart.
async fn handle_limits(
    State(app): State<Arc<AppState>>,
    Json(new): Json<LimitSettings>,
) -> impl IntoResponse {
    let applied = app.scan_server.apply_limits(new);
    app.settings.write().await.limits = Some(applied.clone());
    app.save_settings().await;
    info_event(
        &app,
        format!(
            "limits changed: max file {} MB, {} conn/IP, {} connects/min, {} MB upload/h, {} msg/s, {} checks/s, ban after {} strikes for {} min",
            applied.max_mb,
            applied.max_per_ip,
            applied.connects_per_min,
            applied.upload_mb_per_hour,
            applied.msgs_per_sec,
            applied.checks_per_sec,
            applied.ban_strikes,
            applied.ban_minutes
        ),
    );
    Json(serde_json::json!({"ok": true, "limits": applied}))
}

/// Back to the command-line values; the saved limits are removed.
async fn handle_limits_reset(State(app): State<Arc<AppState>>) -> impl IntoResponse {
    let applied = app
        .scan_server
        .apply_limits(LimitSettings::from_args(&app.cfg));
    app.settings.write().await.limits = None;
    app.save_settings().await;
    info_event(&app, "limits reset to the command-line values".into());
    Json(serde_json::json!({"ok": true, "limits": applied}))
}

/// Lifts every automatic (rate-limit) IP ban. Returns `{unbanned}`.
async fn handle_unban(State(app): State<Arc<AppState>>) -> impl IntoResponse {
    let n = app.scan_server.limiter.unban_all();
    info_event(&app, format!("{n} blocked IP(s) unblocked"));
    Json(serde_json::json!({"ok": true, "unbanned": n}))
}

#[derive(Deserialize)]
struct EngineReloadQuery {
    /// Keep cached verdicts (default: invalidate them so files are rescanned).
    #[serde(default)]
    keep_cache: bool,
}

/// Hot reload of the whole engine in this process; the listener and sessions stay up.
/// Answers 202 at once: everything (TLSH lists included, hundreds of MB) loads on the
/// reload thread. `GET /api/engine/reload` says when it is done.
async fn handle_engine_reload(
    State(app): State<Arc<AppState>>,
    Query(q): Query<EngineReloadQuery>,
) -> impl IntoResponse {
    let app1 = Arc::clone(&app);
    let app2 = Arc::clone(&app);
    let keep_cache = q.keep_cache;
    let prepare = move || {
        let tl = app1.threat_intel.similarity.reload_known_malware();
        let refs = app1.threat_intel.similarity.reload_corpus_refs();
        info_event(
            &app1,
            format!("TLSH blacklist: {tl} digests, smart-whitelist corpus: {refs} references"),
        );
    };
    let started = app.engine.reload_all(prepare, move |res| match res {
        Ok(ms) => {
            if !keep_cache {
                app2.scan_server.cache.invalidate_all();
            }
            info_event(
                &app2,
                format!(
                    "engine hot-reloaded in {ms} ms{}",
                    if keep_cache {
                        ""
                    } else {
                        ", verdict cache invalidated"
                    }
                ),
            );
            // New rules may settle kept unknown / possible_clean files.
            if app2
                .scan_server
                .rescan
                .after_reload
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                if let Err(e) = crate::rescan::start_bulk_from(&app2.scan_server, &[], "reload") {
                    info_event(&app2, format!("rescan after reload not started: {e}"));
                }
            }
        }
        Err(e) => info_event(&app2, format!("engine reload failed, old engine kept: {e}")),
    });
    match started {
        Ok(()) => {
            info_event(&app, "engine hot reload started".to_string());
            (
                StatusCode::ACCEPTED,
                Json(serde_json::json!({"ok": true, "detail": "reload started"})),
            )
                .into_response()
        }
        Err(e) => (StatusCode::CONFLICT, Json(serde_json::json!({"error": e}))).into_response(),
    }
}

/// Whether an engine reload is running and how the last one ended, for callers that
/// started one (the updater) without the whole dashboard state.
async fn handle_engine_reload_status(State(app): State<Arc<AppState>>) -> impl IntoResponse {
    let s = app.engine.get_status().await;
    Json(serde_json::json!({
        "status": s.status,
        "reloading": s.reloading,
        "reloadMsg": s.reload_msg,
        "loadMs": s.load_ms,
    }))
}

#[derive(Deserialize)]
struct RulesReloadQuery {
    #[serde(default)]
    kind: String,
}

/// General runtime rule reload without restart or rebuild.
///
/// POST /api/rules?kind=url|strings|registry|yara_src with the raw rule text
/// as the body (64 MB cap). Replaces the live rule set of that kind; binary
/// bundles (ML models, compiled .yrc) stay restart-only.
async fn handle_rules_reload(
    State(app): State<Arc<AppState>>,
    Query(q): Query<RulesReloadQuery>,
    body: String,
) -> impl IntoResponse {
    const MAX_RULES_BODY: usize = 64 * 1024 * 1024;
    if body.len() > MAX_RULES_BODY {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({"error": "rule body over 64 MB, refusing"})),
        )
            .into_response();
    }
    if body.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "empty rule body"})),
        )
            .into_response();
    }
    match app.engine.reload_rules(&q.kind, &body) {
        Ok(detail) => {
            info_event(
                &app,
                format!("rules reloaded ({kind}): {detail}", kind = q.kind),
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({"ok": true, "detail": detail})),
            )
                .into_response()
        }
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": err})),
        )
            .into_response(),
    }
}

fn lan_addresses() -> Vec<String> {
    // Network interface lookup involves a socket bind + route probe: cache it so
    // the once-a-second state poll does not repeat it.
    static CACHE: std::sync::Mutex<Option<(std::time::Instant, Vec<String>)>> =
        std::sync::Mutex::new(None);
    if let Some((t, v)) = CACHE.lock().unwrap().as_ref() {
        if t.elapsed() < std::time::Duration::from_secs(60) {
            return v.clone();
        }
    }
    let mut addrs = Vec::new();
    if let Ok(socket) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if socket.connect("8.8.8.8:80").is_ok() {
            if let Ok(local) = socket.local_addr() {
                let ip = local.ip();
                if !ip.is_loopback() {
                    addrs.push(ip.to_string());
                }
            }
        }
    }
    if addrs.is_empty() {
        addrs.push("127.0.0.1".to_string());
    }
    *CACHE.lock().unwrap() = Some((std::time::Instant::now(), addrs.clone()));
    addrs
}

/// Telemetry totals by verdict and the file-type statistics.
async fn handle_dashboard_insights_stats(State(app): State<Arc<AppState>>) -> impl IntoResponse {
    let srv = Arc::clone(&app.scan_server);
    let ti = Arc::clone(&app.threat_intel);
    let computed = tokio::task::spawn_blocking(move || {
        let stats = ti.stats_cached(std::time::Duration::from_secs(60));
        let types = crate::scan_server::cached_type_stats(&srv);
        serde_json::json!({
            "ok": true,
            "types": types,
            "telemetry": {
                "total_unique_hashes": stats.total_unique_hashes,
                "total_sightings": stats.total_sightings,
                "verdicts": {
                    "malicious": stats.malicious_count,
                    "suspicious": stats.suspicious_count,
                    "clean": stats.clean_count,
                    "possible_clean": stats.possible_clean_count,
                    "unknown": stats.unknown_count,
                }
            }
        })
    })
    .await;
    match computed {
        Ok(v) => Json(v).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// Everything known about one SHA-256: telemetry insight, prevalence, human review and
/// a VirusTotal link (`found: false` when never seen).
async fn handle_dashboard_insights_hash(
    State(app): State<Arc<AppState>>,
    Path(sha256): Path<String>,
) -> impl IntoResponse {
    // SQLite lookup + kept-file stats + several JSONL side stores: keep it off the
    // async worker threads so a slow hash lookup cannot stall the rest of the poll.
    let out = tokio::task::spawn_blocking(move || {
        let clean = sha256.trim().to_lowercase();
        let is_bl = app.engine.is_blacklisted(&clean);
        let is_wl = app.engine.is_whitelisted(&clean);
        let bl_removed = crate::blacklist_removals::get(&clean);
        if let Some(mut insight) = app.threat_intel.get(&clean) {
            let human_done = app
                .threat_intel
                .reviews
                .get(&clean)
                .is_some_and(|r| r.is_completed());
            let not_scanned = insight.not_scanned_since.is_some() && !human_done;
            if not_scanned {
                // Waiting for a new scan: never show the stale last verdict/threat.
                insight.verdict = "unknown".into();
                insight.threat_name = None;
                insight.detections.clear();
                insight.score = 0.0;
            }
            serde_json::json!({
                "ok": true,
                "found": true,
                "not_scanned": not_scanned,
                "prevalence": insight.prevalence(),
                "insight": insight,
                "private": crate::private_samples::get(&clean),
                "deleted": crate::sample_deletions::get(&clean),
                "kept": app.engine.is_kept(&clean),
                "review": app.threat_intel.reviews.get(&clean).map(|r| r.to_dashboard_json()),
                "virustotal": crate::human_review::virustotal_url(&clean),
                "history": crate::verdict_history::get(&clean),
                "is_blacklisted": is_bl,
                "is_whitelisted": is_wl,
                "blacklist_removed": bl_removed,
            })
        } else {
            serde_json::json!({
                "ok": true,
                "found": false,
                "sha256": clean,
                "private": crate::private_samples::get(&clean),
                "deleted": crate::sample_deletions::get(&clean),
                "kept": app.engine.is_kept(&clean),
                "review": app.threat_intel.reviews.get(&clean).map(|r| r.to_dashboard_json()),
                "virustotal": crate::human_review::virustotal_url(&clean),
                "history": crate::verdict_history::get(&clean),
                "message": "Hash has not been observed in VirusKov telemetry",
                "is_blacklisted": is_bl,
                "is_whitelisted": is_wl,
                "blacklist_removed": bl_removed,
            })
        }
    })
    .await;
    match out {
        Ok(v) => Json(v).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

// ---------------- Human analysis (Valkyrie-style queue) ----------------

/// Lower-case extension of a file name ("" when it has none).
fn file_ext(name: &str) -> String {
    let base = name.rsplit(['\\', '/']).next().unwrap_or(name);
    match base.rfind('.') {
        Some(i) if i > 0 && i + 1 < base.len() && base.len() - i <= 12 => {
            base[i + 1..].to_ascii_lowercase()
        }
        _ => String::new(),
    }
}

/// `all=1`: no length limit on the list.
#[derive(Deserialize)]
struct AllQuery {
    #[serde(default)]
    all: Option<String>,
}

impl AllQuery {
    fn all(&self) -> bool {
        self.all.as_deref().is_some_and(|v| v == "1" || v == "true")
    }
}

/// Files being scanned right now and files waiting for the engine, oldest first (500
/// each; `all=1`: all).
/// Process memory and heap use per engine / server component, largest first, plus the
/// last spike the watcher reported.
async fn handle_memory(State(app): State<Arc<AppState>>) -> impl IntoResponse {
    let mut headers = HeaderMap::new();
    headers.insert("Cache-Control", "no-store".parse().unwrap());
    (headers, Json(crate::memwatch::report(&app.scan_server)))
}

/// Time per engine stage since the start, and the stage times of recent and of the
/// slowest scans (one second or longer).
async fn handle_engine_time() -> impl IntoResponse {
    let mut headers = HeaderMap::new();
    headers.insert("Cache-Control", "no-store".parse().unwrap());
    (headers, Json(crate::scan_timing::report()))
}

async fn handle_scan_queue(
    State(app): State<Arc<AppState>>,
    Query(q): Query<AllQuery>,
) -> impl IntoResponse {
    let (scanning, waiting, ns, nw) =
        app.scan_server
            .scan_queue
            .snapshot(if q.all() { usize::MAX } else { 500 });
    Json(serde_json::json!({
        "ok": true,
        "scanning": scanning,
        "waiting": waiting,
        "scanningTotal": ns,
        "waitingTotal": nw,
        "now": Utc::now(),
    }))
}

/// `/api/reviews` paging and filters. Without any of them: the oldest 5000 pending
/// files (`all=1`: every one), as before.
#[derive(Deserialize, Default)]
struct ReviewsQuery {
    /// Omit the pending queue payload when only refreshing verdict history/stats.
    #[serde(default)]
    pending: Option<String>,
    #[serde(default)]
    all: Option<String>,
    /// Skip this many (after filtering), oldest first.
    #[serde(default)]
    offset: Option<usize>,
    /// Page size (default 5000; `all=1` = no limit).
    #[serde(default)]
    limit: Option<usize>,
    /// Extensions, comma separated, lower case without the dot ("exe,dll"; "-" = none).
    #[serde(default)]
    ext: Option<String>,
    /// Extensions to leave out, comma separated.
    #[serde(default)]
    not_ext: Option<String>,
    /// Current engine verdicts, comma separated (malicious, suspicious, unknown, clean, possible_clean).
    #[serde(default)]
    engine_verdict: Option<String>,
    /// Only files whose name or a folder contains this text (case-insensitive).
    #[serde(default)]
    folder: Option<String>,
    /// Leave out files whose name or a folder contains any of these (comma separated,
    /// case-insensitive): "found.000,\\temp\\,wp-content".
    #[serde(default)]
    not_folder: Option<String>,
    /// Include the 200 most recent verdicts ("0" leaves them out; default on the
    /// first page only).
    #[serde(default)]
    recent: Option<String>,
    /// Search every completed verdict (not only the 200 most recent) in every field
    /// the row shows: names, folders, hashes, detections, signer, notes, threat,
    /// analyst (case-insensitive).
    #[serde(default)]
    recent_q: Option<String>,
    /// Verdicts list filters, like the queue's: analyst verdict, current engine
    /// verdict ("unknown" when none), source ("auto", "user", "rescan"), malware type.
    #[serde(default)]
    recent_verdict: Option<String>,
    #[serde(default)]
    recent_engine: Option<String>,
    #[serde(default)]
    recent_source: Option<String>,
    #[serde(default)]
    recent_type: Option<String>,
}

fn csv_lower(v: &Option<String>) -> Vec<String> {
    v.as_deref()
        .unwrap_or("")
        .split(',')
        .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

/// The human analysis queue. Without parameters: the oldest 5000 pending files
/// (`all=1`: every one). With `offset` / `limit` and the filters (`ext`, `not_ext`,
/// `engine_verdict`, `folder`, `not_folder`): the pending files that pass the filters,
/// oldest first, one page at a time; `next_offset` is null on the last page.
async fn handle_reviews_list(
    State(app): State<Arc<AppState>>,
    Query(q): Query<ReviewsQuery>,
    headers: HeaderMap,
) -> Response {
    // Queue enrichment, JSON serialization and compression run off the async workers.
    // Loading the full queue can be a large response; Brotli cuts repeated JSON keys
    // substantially while leaving Chrome's fetch().json() contract unchanged.
    let accept_encoding = headers
        .get("accept-encoding")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let accepts = |name: &str| {
        accept_encoding.split(',').any(|entry| {
            let mut parts = entry.trim().split(';');
            let coding = parts.next().unwrap_or("").trim();
            let quality = parts
                .find_map(|p| p.trim().strip_prefix("q="))
                .and_then(|q| q.parse::<f32>().ok())
                .unwrap_or(1.0);
            coding == name && quality > 0.0
        })
    };
    let use_brotli = accepts("br");
    let out =
        tokio::task::spawn_blocking(move || -> Result<(Vec<u8>, Option<&'static str>), String> {
            let value = reviews_list(&app, q);
            if use_brotli {
                let mut encoder = brotli::CompressorWriter::new(Vec::new(), 64 * 1024, 9, 22);
                serde_json::to_writer(&mut encoder, &value).map_err(|e| e.to_string())?;
                return Ok((encoder.into_inner(), Some("br")));
            }
            serde_json::to_vec(&value)
                .map(|body| (body, None))
                .map_err(|e| e.to_string())
        })
        .await;
    match out {
        Ok(Ok((body, encoding))) => {
            let mut response = Response::new(axum::body::Body::from(body));
            let headers = response.headers_mut();
            headers.insert(
                "Content-Type",
                "application/json; charset=utf-8".parse().unwrap(),
            );
            headers.insert("Cache-Control", "no-store".parse().unwrap());
            headers.insert("Vary", "Accept-Encoding".parse().unwrap());
            if let Some(encoding) = encoding {
                headers.insert("Content-Encoding", encoding.parse().unwrap());
            }
            response
        }
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"ok": false, "error": e})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"ok": false, "error": e.to_string()})),
        )
            .into_response(),
    }
}

fn reviews_list(app: &AppState, q: ReviewsQuery) -> serde_json::Value {
    // Open files that are not queued yet (e.g. removed by hand, or seen before
    // auto-queueing) are added before listing. `is_kept` stats the file, so each
    // answer is remembered for the rows below (the prune asks for every pending file).
    let kept_memo: std::cell::RefCell<std::collections::HashMap<String, bool>> = Default::default();
    let is_kept = |s: &str| -> bool {
        let key = s.to_ascii_uppercase();
        if let Some(k) = kept_memo.borrow().get(&key) {
            return *k;
        }
        let k = app.engine.is_kept_in_index(&key);
        kept_memo.borrow_mut().insert(key, k);
        k
    };
    // The queue sync + prune + coverage scan the whole verdict index in SQLite
    // (hundreds of thousands of rows). The dashboard polls `/api/reviews` every
    // 10 s with no parameters, which used to re-run all three every time. Throttle
    // to once per 30 s; `all=1` (explicit "load all") still syncs immediately.
    let sync_now = if q.all.as_deref().is_some_and(|v| v == "1" || v == "true") {
        true
    } else {
        static LAST_SYNC: std::sync::Mutex<Option<std::time::Instant>> =
            std::sync::Mutex::new(None);
        let mut g = LAST_SYNC.lock().unwrap();
        match *g {
            Some(t) if t.elapsed() < std::time::Duration::from_secs(30) => false,
            _ => {
                *g = Some(std::time::Instant::now());
                true
            }
        }
    };
    if sync_now {
        // Run heavy SQLite queue sync/prune on a single deduplicated background thread
        // so `/api/reviews` responds immediately instead of blocking every 30s.
        static SYNCING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if SYNCING
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Relaxed,
            )
            .is_ok()
        {
            let ti = Arc::clone(&app.threat_intel);
            let eng = Arc::clone(&app.engine);
            let has_work_dir = eng.work_dir().is_some();
            let _ = std::thread::Builder::new()
                .name("review-queue-sync".into())
                .spawn(move || {
                    let is_kept_bg = |s: &str| eng.is_kept_in_index(&s.to_ascii_uppercase());
                    ti.sync_review_queue(&is_kept_bg);
                    if has_work_dir {
                        ti.prune_queue_without_file(&is_kept_bg);
                    }
                    SYNCING.store(false, std::sync::atomic::Ordering::Release);
                });
        }
    }
    let r = &app.threat_intel.reviews;
    let all = q.all.as_deref().is_some_and(|v| v == "1" || v == "true");
    let include_pending = !q
        .pending
        .as_deref()
        .is_some_and(|v| v == "0" || v == "false");
    let offset = q.offset.unwrap_or(0);
    let limit = if all {
        usize::MAX
    } else {
        q.limit.unwrap_or(5000).clamp(1, 5000)
    };
    let exts = csv_lower(&q.ext);
    let not_exts = csv_lower(&q.not_ext);
    let verdicts = csv_lower(&q.engine_verdict);
    let folder = q
        .folder
        .as_deref()
        .map(|f| f.trim().to_lowercase())
        .filter(|f| !f.is_empty());
    let not_folders = csv_lower(&q.not_folder);
    let filtered = !exts.is_empty()
        || !not_exts.is_empty()
        || !verdicts.is_empty()
        || folder.is_some()
        || !not_folders.is_empty();
    // Filter first (cheap fields only), then page, then build the full JSON for the page.
    let mut matched = 0usize;
    let mut page: Vec<(crate::human_review::HumanReview, Option<_>, String)> = Vec::new();
    if !include_pending {
        // Recent verdict searches refresh independently from the already-loaded queue.
    } else if !filtered {
        // Fast path: only load the requested page + fetch insights for that page alone.
        let total_pending = r.pending_count();
        matched = total_pending;
        let slice_end = offset.saturating_add(limit);
        let mut queue = r.pending(slice_end);
        if offset < queue.len() {
            let page_rvs = queue.split_off(offset);
            let mut records = app.threat_intel.get_many(
                &page_rvs
                    .iter()
                    .map(|rv| rv.sha256.as_str())
                    .collect::<Vec<_>>(),
            );
            for rv in page_rvs {
                let ins = records.remove(&rv.sha256.to_ascii_lowercase());
                let name = review_name(&rv, ins.as_ref());
                let ext = file_ext(&name);
                page.push((rv, ins, ext));
            }
        }
    } else {
        // Filtered path: pre-filter cheap fields inside HumanReviewStore read lock
        // before cloning, sorting, or querying threat_intel in 1,000-row chunks.
        let need_folder = folder.is_some() || !not_folders.is_empty();
        let queue = r.pending_filtered(|rv| {
            if !need_folder {
                if let Some(name) = rv.file_name.as_deref().filter(|s| !s.is_empty()) {
                    let ext = file_ext(name);
                    let ext_key = if ext.is_empty() { "-" } else { ext.as_str() };
                    if !exts.is_empty() && !exts.iter().any(|e| e == ext_key) {
                        return false;
                    }
                    if not_exts.iter().any(|e| e == ext_key) {
                        return false;
                    }
                }
                if !verdicts.is_empty() {
                    if let Some(ev) = rv.engine_verdict.as_deref() {
                        let ev_l = ev.to_ascii_lowercase();
                        if !verdicts.contains(&ev_l) {
                            return false;
                        }
                    }
                }
            }
            true
        });
        let mut iter = queue.into_iter();
        loop {
            let chunk: Vec<_> = iter.by_ref().take(1_000).collect();
            if chunk.is_empty() {
                break;
            }
            let mut records = app.threat_intel.get_many(
                &chunk
                    .iter()
                    .map(|rv| rv.sha256.as_str())
                    .collect::<Vec<_>>(),
            );
            for rv in chunk {
                let ins = records.remove(&rv.sha256.to_ascii_lowercase());
                let name = review_name(&rv, ins.as_ref());
                let ext = file_ext(&name);
                let ext_key = if ext.is_empty() {
                    "-".to_string()
                } else {
                    ext.clone()
                };
                if !exts.is_empty() && !exts.contains(&ext_key) {
                    continue;
                }
                if not_exts.contains(&ext_key) {
                    continue;
                }
                if !verdicts.is_empty() {
                    let v = ins
                        .as_ref()
                        .map(|i| i.verdict.to_ascii_lowercase())
                        .unwrap_or_else(|| "unknown".into());
                    if !verdicts.contains(&v) {
                        continue;
                    }
                }
                if folder.is_some() || !not_folders.is_empty() {
                    let mut hay = name.to_lowercase();
                    if let Some(i) = &ins {
                        for f in i
                            .folders
                            .iter()
                            .chain(i.full_folders.iter())
                            .chain(i.file_names.iter())
                        {
                            hay.push('\n');
                            hay.push_str(&f.to_lowercase());
                        }
                    }
                    if folder.as_ref().is_some_and(|f| !hay.contains(f.as_str())) {
                        continue;
                    }
                    if not_folders.iter().any(|f| hay.contains(f.as_str())) {
                        continue;
                    }
                }
                matched += 1;
                if matched > offset && page.len() < limit {
                    page.push((rv, ins, ext));
                }
            }
        }
    }
    let pending: Vec<serde_json::Value> = page
        .into_iter()
        .map(|(rv, ins, ext)| {
            let kept = is_kept(&rv.sha256);
            review_row(app, &rv, ins, ext, kept)
        })
        .collect();
    let with_recent = match q.recent.as_deref() {
        Some(v) => v != "0" && v != "false",
        None => offset == 0,
    };
    // Verdicts: the 200 newest, or with a search / filter every completed verdict that
    // matches (newest first, at most 500), so a wrong verdict is found by any field.
    let lc = |o: &Option<String>| {
        o.as_deref()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
    };
    let (rq, rverdict, rengine, rsource, rtype) = (
        lc(&q.recent_q),
        lc(&q.recent_verdict),
        lc(&q.recent_engine),
        lc(&q.recent_source),
        lc(&q.recent_type),
    );
    let searching = rq.is_some()
        || rverdict.is_some()
        || rengine.is_some()
        || rsource.is_some()
        || rtype.is_some();
    let mut recent: Vec<serde_json::Value> = Vec::new();
    if with_recent {
        let need_ins_filter = rq.is_some() || rengine.is_some() || rtype.is_some();
        let (pool, cap) = if searching {
            let fetch_cap = if need_ins_filter { usize::MAX } else { 500 };
            (
                r.recent_completed_filtered(rverdict.as_deref(), rsource.as_deref(), fetch_cap),
                500,
            )
        } else {
            (r.recent_completed(200), 200)
        };
        // Stream get_many in 500-row chunks so searching covers 100% of completed
        // verdicts without loading the entire insight DB into RAM at once.
        let mut iter = pool.into_iter();
        'chunks: loop {
            let chunk: Vec<_> = iter.by_ref().take(500).collect();
            if chunk.is_empty() {
                break;
            }
            let chunk_shas: Vec<String> = chunk
                .iter()
                .map(|rv| rv.sha256.to_ascii_lowercase())
                .collect();
            let mut recent_ins = app
                .threat_intel
                .get_many(&chunk_shas.iter().map(String::as_str).collect::<Vec<_>>());
            for rv in chunk {
                if rverdict.as_ref().is_some_and(|v| {
                    rv.verdict.as_deref().map(str::to_lowercase).as_deref() != Some(v.as_str())
                }) {
                    continue;
                }
                if rsource
                    .as_ref()
                    .is_some_and(|s| rv.source.to_lowercase() != *s)
                {
                    continue;
                }
                let ins = recent_ins.remove(&rv.sha256.to_ascii_lowercase());
                if let Some(e) = &rengine {
                    let cur = ins
                        .as_ref()
                        .map(|i| i.verdict.to_ascii_lowercase())
                        .unwrap_or_else(|| "unknown".into());
                    if cur != *e {
                        continue;
                    }
                }
                let ext = file_ext(&review_name(&rv, ins.as_ref()));
                let kept = is_kept(&rv.sha256);
                let mut v = review_row(app, &rv, ins, ext, kept);
                // In this list the analyst's verdict gives the malware type.
                v["classification"] = crate::scan_server::classification_json(
                    rv.verdict.as_deref().unwrap_or(""),
                    rv.threat_name.as_deref(),
                );
                if rtype.as_ref().is_some_and(|t| {
                    v["classification"]["category"]
                        .as_str()
                        .map(str::to_lowercase)
                        .as_deref()
                        != Some(t.as_str())
                }) {
                    continue;
                }
                if let Some(needle) = &rq {
                    let mut hay = String::new();
                    json_text(&v, &mut hay);
                    if !hay.to_lowercase().contains(needle.as_str()) {
                        continue;
                    }
                }
                recent.push(v);
                if recent.len() >= cap {
                    break 'chunks;
                }
            }
        }
    }
    serde_json::json!({
        "ok": true,
        "stats": r.stats(),
        "coverage": app.threat_intel.queue_coverage_cached(std::time::Duration::from_secs(30)),
        // Paging: `matched` pending files pass the filters; this page starts at
        // `offset`; `next_offset` is null on the last page.
        "matched": matched,
        "offset": offset,
        "returned": pending.len(),
        "next_offset": if offset.saturating_add(pending.len()) < matched { serde_json::json!(offset + pending.len()) } else { serde_json::Value::Null },
        "pending": pending,
        "recent": recent,
    })
}

/// Which engines flagged the file ("jpeg (YARA), MalwareNet.PE (PE_ML)"), from the
/// last engine verdict in the scan cache. Missing when the cache entry expired.
/// File name of a review: the one the client sent, else the first name seen.
fn review_name(
    rv: &crate::human_review::HumanReview,
    ins: Option<&crate::threat_intel::ThreatInsight>,
) -> String {
    rv.file_name
        .clone()
        .or_else(|| ins.and_then(|i| i.file_names.first().map(|n| n.to_string())))
        .unwrap_or_default()
}

/// One row of the analyst lists (queue and verdicts): the review plus what the
/// telemetry knows about the file (names, folders, sightings, engine verdict, signer).
fn review_row(
    app: &AppState,
    rv: &crate::human_review::HumanReview,
    ins: Option<crate::threat_intel::ThreatInsight>,
    ext: String,
    kept: bool,
) -> serde_json::Value {
    let mut v = rv.to_dashboard_json();
    v["file_name"] = serde_json::json!(review_name(rv, ins.as_ref()));
    v["ext"] = serde_json::json!(ext);
    if let Some(ins) = ins {
        // Not scanned and no human verdict: the stored verdict is stale, show unknown.
        let not_scanned = ins.not_scanned_since.is_some() && !rv.is_completed();
        v["seen_count"] = serde_json::json!(ins.seen_count);
        v["file_names"] = serde_json::json!(ins.file_names);
        v["file_size"] = serde_json::json!(ins.file_size);
        v["folders"] = serde_json::json!(ins.folders);
        v["full_folders"] = serde_json::json!(ins.full_folders);
        v["sightings"] = serde_json::json!(ins.sightings);
        v["not_scanned"] = serde_json::json!(not_scanned);
        if not_scanned {
            v["current_verdict"] = serde_json::json!("unknown");
            v["current_threat"] = serde_json::Value::Null;
            v["detections"] = serde_json::json!(Vec::<serde_json::Value>::new());
        } else {
            v["current_verdict"] = serde_json::json!(ins.verdict);
            v["current_threat"] = serde_json::json!(ins.threat_name);
            v["detections"] = serde_json::json!(ins.detections);
        }
        if let Some(sg) = &ins.signer {
            v["signer"] = serde_json::json!(sg);
        }
    }
    add_engine_detail(app, &mut v, &rv.sha256);
    // No file on the server: say why (never uploaded, keep quota full, offloaded).
    if !kept {
        v["file_missing"] = serde_json::json!(crate::missing_files::explain(&rv.sha256));
    }
    v["classification"] = crate::scan_server::classification_json(
        v["current_verdict"].as_str().unwrap_or(""),
        v["current_threat"].as_str(),
    );
    v
}

/// Every string and number in a JSON value, one per line (search haystack).
fn json_text(v: &serde_json::Value, out: &mut String) {
    match v {
        serde_json::Value::String(s) => {
            out.push_str(s);
            out.push('\n');
        }
        serde_json::Value::Number(n) => {
            out.push_str(&n.to_string());
            out.push('\n');
        }
        serde_json::Value::Array(a) => a.iter().for_each(|x| json_text(x, out)),
        serde_json::Value::Object(o) => o.values().for_each(|x| json_text(x, out)),
        _ => {}
    }
}

/// The last engine result from the scan cache. Signer and detections come from the
/// telemetry record `review_row` was given (looking it up again here was one SQLite
/// read per row: most of the time of a whole-queue load).
fn add_engine_detail(app: &AppState, v: &mut serde_json::Value, sha256: &str) {
    let not_scanned = v
        .get("not_scanned")
        .and_then(|n| n.as_bool())
        .unwrap_or(false);
    if let Some(sha) = crate::cache::parse_sha(sha256) {
        if let Some(c) = app.scan_server.cache.get(&sha) {
            if let Some(d) = c.detail.filter(|d| !d.is_empty()) {
                v["engine_detail"] = serde_json::json!(d);
            }
            if !not_scanned && v.get("current_threat").map_or(true, |t| t.is_null()) {
                if let Some(t) = c.threat {
                    v["current_threat"] = serde_json::json!(t);
                }
            }
        }
    }
}

/// Up to 5 similar files (TLSH) with their verdicts.
async fn handle_review_similar(
    State(app): State<Arc<AppState>>,
    Path(sha256): Path<String>,
) -> impl IntoResponse {
    let sha = sha256.trim().to_lowercase();
    let ti = Arc::clone(&app.threat_intel);
    let list = tokio::task::spawn_blocking(move || crate::scan_server::similar_files(&ti, &sha, 5))
        .await
        .unwrap_or_default();
    Json(serde_json::json!({"ok": true, "similar": list}))
}

/// Bulk human verdicts: a whitelist from a folder hashed in the browser, or the queue
/// entries of one extension. `dry_run` only reports what would happen, so the dashboard
/// can warn before anything is written.
#[derive(Deserialize)]
struct ReviewBulkBody {
    #[serde(default)]
    sha256s: Vec<String>,
    /// Use the hashes of the last finished server-side folder hashing (`folder_wl`).
    #[serde(default)]
    folder_job: bool,
    /// malicious | suspicious | clean, or "dismiss" (remove pending entries from the queue).
    verdict: String,
    #[serde(default)]
    threat_name: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    internal_note: String,
    #[serde(default)]
    analyst: String,
    #[serde(default)]
    dry_run: bool,
    /// Also write hashes that conflict (engine flagged them, or an analyst gave another verdict).
    #[serde(default)]
    override_conflicts: bool,
    /// Skip hashes VirusKov has never seen (a folder whitelist may hold many of them).
    #[serde(default)]
    only_seen: bool,
}

const BULK_MAX: usize = 100_000;

/// One verdict for many files at once: the given hashes, or the last finished folder
/// hashing (`folder_job`). `verdict` = malicious | suspicious | clean | dismiss
/// (dismiss = remove pending entries). A malicious verdict needs `threat_name`.
/// `dry_run` only reports what would change.
async fn handle_reviews_bulk(
    State(app): State<Arc<AppState>>,
    who: Option<Extension<AnalystId>>,
    Json(mut b): Json<ReviewBulkBody>,
) -> Response {
    apply_analyst(&who, &mut b.analyst);
    if b.folder_job {
        if crate::folder_wl::JOB.is_running() {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({"error": "the folder is still being hashed"})),
            )
                .into_response();
        }
        b.sha256s = crate::folder_wl::JOB.hashes();
    }
    let bad = |e: String| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e})),
        )
            .into_response()
    };
    let verdict = b.verdict.trim().to_ascii_lowercase();
    let dismiss = verdict == "dismiss";
    if !dismiss && !crate::human_review::VERDICTS.contains(&verdict.as_str()) {
        return bad("verdict must be malicious, suspicious, clean or dismiss".into());
    }
    if b.sha256s.len() > BULK_MAX {
        return bad(format!("at most {BULK_MAX} hashes per request"));
    }
    // A dry run only counts, so the dashboard can warn before the threat name is typed.
    if verdict == "malicious" && !b.dry_run && b.threat_name.trim().is_empty() {
        return bad("a malicious verdict needs a threat name, e.g. Trojan.Win32.Remcos.A".into());
    }
    if !dismiss && !b.threat_name.trim().is_empty() {
        if let Err(e) = crate::naming::normalize_threat_name(&b.threat_name) {
            return bad(e);
        }
    }
    let ti = Arc::clone(&app.threat_intel);
    let engine = Arc::clone(&app.engine);
    let result = tokio::task::spawn_blocking(move || {
        let adapter = Arc::clone(&engine);
        let mut relabel: Vec<(String, String)> = Vec::new();
        let mut seen_set = std::collections::HashSet::new();
        let (mut invalid, mut duplicates, mut unseen, mut pending, mut same, mut written, mut skipped, mut failed) =
            (0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
        let mut engine_flagged = 0usize;
        let mut human_conflicts = 0usize;
        let mut conflicts: Vec<serde_json::Value> = Vec::new();
        let mut errors: Vec<String> = Vec::new();
        for raw in &b.sha256s {
            let sha = raw.trim().to_ascii_lowercase();
            if sha.len() != 64 || !sha.bytes().all(|c| c.is_ascii_hexdigit()) {
                invalid += 1;
                continue;
            }
            if !seen_set.insert(sha.clone()) {
                duplicates += 1;
                continue;
            }
            let ins = ti.get(&sha);
            let review = ti.reviews.get(&sha);
            let is_pending = review.as_ref().is_some_and(|r| !r.is_completed());
            if is_pending {
                pending += 1;
            }
            if ins.is_none() {
                unseen += 1;
            }
            if dismiss {
                if !is_pending {
                    skipped += 1;
                } else if !b.dry_run {
                    if ti.reviews.remove(&sha) {
                        ti.similarity.clear_smart_wl_cache();
                        written += 1
                    } else { failed += 1 }
                }
                continue;
            }
            let human = review.as_ref().filter(|r| r.is_completed()).and_then(|r| r.verdict.clone());
            if human.as_deref() == Some(verdict.as_str()) {
                same += 1;
                continue;
            }
            let engine = ins.as_ref().map(|i| i.verdict.as_str()).unwrap_or("unknown");
            let engine_conflict = match verdict.as_str() {
                "clean" => matches!(engine, "malicious" | "suspicious"),
                _ => matches!(engine, "clean"),
            };
            let human_conflict = human.is_some();
            if engine_conflict {
                engine_flagged += 1;
            }
            if human_conflict {
                human_conflicts += 1;
            }
            if engine_conflict || human_conflict {
                if conflicts.len() < 200 {
                    conflicts.push(serde_json::json!({
                        "sha256": sha,
                        "name": ins.as_ref().and_then(|i| i.file_names.first().map(|n| n.to_string()))
                            .or_else(|| review.as_ref().and_then(|r| r.file_name.clone())),
                        "engine": engine,
                        "threat": ins.as_ref().and_then(|i| i.threat_name.clone()),
                        "human": human,
                    }));
                }
                if !b.override_conflicts {
                    skipped += 1;
                    continue;
                }
            }
            if ins.is_none() && b.only_seen {
                skipped += 1;
                continue;
            }
            if b.dry_run {
                written += 1;
                continue;
            }
            let threat = if b.threat_name.trim().is_empty() { None } else { Some(b.threat_name.as_str()) };
            match ti.reviews.complete(&sha, &verdict, threat, &b.note, &b.internal_note, &b.analyst) {
                Ok(r) => {
                    written += 1;
                    ti.similarity.clear_smart_wl_cache();
                    relabel.push((sha.clone(), verdict.clone()));
                    sync_analyst_tlsh(&adapter, &ti, &sha, &verdict, r.threat_name.as_deref(), &b.analyst);
                }
                Err(e) => {
                    failed += 1;
                    if errors.len() < 5 {
                        errors.push(e);
                    }
                }
            }
        }
        let moved = engine.relabel_many(&relabel);
        for (sha, v) in &relabel {
            export_human_label(&engine, sha, v);
        }
        serde_json::json!({
            "ok": true,
            "moved_kept": moved,
            "dry_run": b.dry_run,
            "verdict": verdict,
            "received": b.sha256s.len(),
            "valid": seen_set.len(),
            "invalid": invalid,
            "duplicates": duplicates,
            "unseen": unseen,
            "pending": pending,
            "already_same": same,
            "engine_flagged": engine_flagged,
            "human_conflicts": human_conflicts,
            "conflicts": conflicts,
            "written": written,
            "skipped": skipped,
            "failed": failed,
            "errors": errors,
        })
    })
    .await;
    match result {
        Ok(v) => {
            if !v["dry_run"].as_bool().unwrap_or(true) {
                info_event(
                    &app,
                    format!(
                        "human analysis bulk {}: {} written, {} skipped, {} failed",
                        v["verdict"].as_str().unwrap_or("?"),
                        v["written"],
                        v["skipped"],
                        v["failed"]
                    ),
                );
            }
            (StatusCode::OK, Json(v)).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct ReviewSaveBody {
    sha256: String,
    verdict: String,
    #[serde(default)]
    threat_name: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    internal_note: String,
    #[serde(default)]
    analyst: String,
}

/// Keeps the analyst TLSH signature of `sha` in step with its human verdict: created
/// for malicious (from the kept file, padding stripped; else the indexed TLSH of the
/// whole file), dropped for any other verdict. Blocking (reads the kept file).
fn sync_analyst_tlsh(
    engine: &crate::engine_adapter::EngineAdapter,
    ti: &crate::threat_intel::ThreatIntelStore,
    sha: &str,
    verdict: &str,
    threat: Option<&str>,
    analyst: &str,
) {
    let sha = sha.trim().to_ascii_lowercase();
    if verdict != "malicious" {
        ti.similarity.remove_analyst_sig(&sha);
        return;
    }
    let (tlsh, size) = match engine.read_kept_sample(&sha.to_ascii_uppercase()) {
        Some(data) => {
            let body = crate::similarity::trim_trailing_padding(&data);
            (crate::analyzer::tlsh_digest(body), body.len() as u64)
        }
        None => (ti.similarity.tlsh_of(&sha), 0),
    };
    let Some(tlsh) = tlsh else { return };
    ti.similarity
        .add_analyst_sig(crate::similarity::AnalystTlsh {
            sha256: sha,
            tlsh,
            threat: threat
                .filter(|t| !t.is_empty())
                .unwrap_or("Generic.Multi.Malware")
                .to_string(),
            analyst: analyst.to_string(),
            size,
            added: chrono::Utc::now().to_rfc3339(),
        });
}

/// Saves an analyst verdict for one file. The kept file moves to the verdict's folder,
/// the TLSH analyst list is updated and files with this content already in the ML
/// dataset folders move to the verdict's label (nothing is copied into the dataset).
async fn handle_review_save(
    State(app): State<Arc<AppState>>,
    who: Option<Extension<AnalystId>>,
    Json(mut b): Json<ReviewSaveBody>,
) -> Response {
    apply_analyst(&who, &mut b.analyst);
    let sha = b.sha256.trim().to_owned();
    let verdict = b.verdict.clone();
    let threat = if b.threat_name.trim().is_empty() {
        None
    } else {
        Some(b.threat_name.clone())
    };
    let app_for_save = Arc::clone(&app);
    let note = b.note;
    let internal_note = b.internal_note;
    let analyst = b.analyst;
    let completed = tokio::task::spawn_blocking(move || {
        let result = app_for_save.threat_intel.reviews.complete(
            &sha,
            &verdict,
            threat.as_deref(),
            &note,
            &internal_note,
            &analyst,
        );
        if result.is_ok() {
            app_for_save.threat_intel.similarity.clear_smart_wl_cache();
        }
        result
    })
    .await;
    let completed = match completed {
        Ok(result) => result,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": format!("review worker failed: {e}")})),
            )
                .into_response();
        }
    };
    match completed {
        Ok(r) => {
            if let Some(v) = r.verdict.clone() {
                let (eng, ti, sha) = (
                    Arc::clone(&app.engine),
                    Arc::clone(&app.threat_intel),
                    r.sha256.clone(),
                );
                let (threat, analyst) = (r.threat_name.clone(), r.analyst.clone());
                tokio::task::spawn_blocking(move || {
                    eng.relabel_kept(&sha.to_ascii_uppercase(), &v);
                    sync_analyst_tlsh(&eng, &ti, &sha, &v, threat.as_deref(), &analyst);
                    export_human_label(&eng, &sha, &v);
                });
            }
            info_event(
                &app,
                format!(
                    "human analysis: {} -> {} by {} ({} s)",
                    r.sha256,
                    r.verdict.as_deref().unwrap_or("?"),
                    if r.analyst.is_empty() {
                        "analyst"
                    } else {
                        r.analyst.as_str()
                    },
                    r.response_secs.unwrap_or(0)
                ),
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({"ok": true, "review": r.to_dashboard_json()})),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct ReviewStartBody {
    sha256: String,
    #[serde(default)]
    analyst: String,
    #[serde(default)]
    take_over: bool,
}

/// "Start analysis" (Valkyrie-style start date): marks the hash as being analysed.
async fn handle_review_start(
    State(app): State<Arc<AppState>>,
    who: Option<Extension<AnalystId>>,
    Json(mut b): Json<ReviewStartBody>,
) -> Response {
    apply_analyst(&who, &mut b.analyst);
    match app
        .threat_intel
        .reviews
        .start(b.sha256.trim(), &b.analyst, b.take_over)
    {
        Ok(r) => {
            info_event(
                &app,
                format!(
                    "human analysis started: {} by {}",
                    r.sha256,
                    if r.started_by.is_empty() {
                        "analyst"
                    } else {
                        &r.started_by
                    }
                ),
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({"ok": true, "review": r.to_dashboard_json()})),
            )
                .into_response()
        }
        Err(e) => (StatusCode::CONFLICT, Json(serde_json::json!({"error": e}))).into_response(),
    }
}

/// Releases a file an analyst had started (`/api/review/start`) back to the queue.
async fn handle_review_release(
    State(app): State<Arc<AppState>>,
    Json(b): Json<ReviewDeleteBody>,
) -> Response {
    match app.threat_intel.reviews.release(b.sha256.trim()) {
        Ok(r) => (
            StatusCode::OK,
            Json(serde_json::json!({"ok": true, "review": r.to_dashboard_json()})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct ReviewDeleteBody {
    sha256: String,
}

/// Deletes the human review of one file (and its TLSH analyst entry). 404 when there is
/// none.
async fn handle_review_delete(
    State(app): State<Arc<AppState>>,
    Json(b): Json<ReviewDeleteBody>,
) -> Response {
    if app.threat_intel.reviews.remove(b.sha256.trim()) {
        app.threat_intel.similarity.clear_smart_wl_cache();
        app.threat_intel
            .similarity
            .remove_analyst_sig(b.sha256.trim());
        // The human verdict no longer applies: put the kept file back in the folder of
        // the engine verdict (otherwise it stays in e.g. clean/ with no verdict behind it).
        let sha = b.sha256.trim().to_lowercase();
        let engine_verdict = app
            .threat_intel
            .get(&sha)
            .map(|i| i.verdict)
            .unwrap_or_else(|| "unknown".into());
        let eng = Arc::clone(&app.engine);
        let sha_upper = sha.to_ascii_uppercase();
        tokio::task::spawn_blocking(move || eng.relabel_kept(&sha_upper, &engine_verdict));
        info_event(&app, format!("human analysis removed: {}", sha));
        (StatusCode::OK, Json(serde_json::json!({"ok": true}))).into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "no review for this hash"})),
        )
            .into_response()
    }
}

// ---------------- Signature room (analyst YARA rules, stored apart) ----------------

#[derive(Deserialize)]
struct NamingQuery {
    #[serde(default)]
    name: String,
}

/// Normalizes a threat name to the naming scheme. Returns `{name, yara_id}` or
/// `{ok:false, error}`.
async fn handle_naming_check(Query(q): Query<NamingQuery>) -> impl IntoResponse {
    match crate::naming::normalize_threat_name(&q.name) {
        Ok(n) => Json(
            serde_json::json!({"ok": true, "name": n, "yara_id": crate::naming::yara_identifier(&n)}),
        ),
        Err(e) => Json(serde_json::json!({"ok": false, "error": e})),
    }
}

/// Analyst imphash signatures (`imphash_sigs`), newest first.
async fn handle_imphash_list() -> impl IntoResponse {
    Json(
        serde_json::json!({ "ok": true, "items": crate::imphash_sigs::list(), "min_imports": crate::imphash_sigs::MIN_IMPORTS }),
    )
}

#[derive(Deserialize)]
struct ImphashCreateBody {
    /// SHA-256 of a kept file...
    #[serde(default)]
    sha256: String,
    /// ...or a file open in VirusKovAlyzer.
    #[serde(default)]
    token: String,
    /// Category.Platform.Family[.Variant].
    threat: String,
    #[serde(default)]
    analyst: String,
}

/// Makes an analyst imphash signature from a PE (a kept file by `sha256`, or the
/// VirusKovAlyzer file of `token`). Refused for .NET programs, small import tables and
/// any imphash a clean file has (benign corpus or human clean verdict); see
/// `imphash_sigs`. Applies to new scans at once.
async fn handle_imphash_create(
    State(app): State<Arc<AppState>>,
    who: Option<Extension<AnalystId>>,
    Json(mut b): Json<ImphashCreateBody>,
) -> Response {
    apply_analyst(&who, &mut b.analyst);
    let (eng, ti) = (Arc::clone(&app.engine), Arc::clone(&app.threat_intel));
    let r =
        tokio::task::spawn_blocking(move || -> Result<crate::imphash_sigs::ImphashSig, String> {
            let (sha, data) = if !b.token.trim().is_empty() {
                let (_, data) = crate::alyzer::doc(b.token.trim())
                    .ok_or("the file is not open in VirusKovAlyzer any more")?;
                use sha2::Digest;
                (
                    hex::encode(sha2::Sha256::digest(data.as_slice())),
                    data.to_vec(),
                )
            } else {
                let sha = b.sha256.trim().to_ascii_uppercase();
                let data = eng
                    .read_kept_indexed(&sha)
                    .ok_or_else(|| crate::missing_files::explain(&sha))?;
                (sha, data)
            };
            crate::imphash_sigs::create(&ti, &sha, &data, &b.threat, &b.analyst)
        })
        .await;
    match r {
        Ok(Ok(sig)) => {
            info_event(
                &app,
                format!(
                    "imphash signature {} -> {} ({} imports, from {})",
                    sig.imphash, sig.threat, sig.imports, sig.sha256
                ),
            );
            Json(serde_json::json!({ "ok": true, "signature": sig })).into_response()
        }
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct ImphashDeleteBody {
    imphash: String,
}

/// Deletes an analyst imphash signature.
async fn handle_imphash_delete(
    State(app): State<Arc<AppState>>,
    Json(b): Json<ImphashDeleteBody>,
) -> Response {
    match crate::imphash_sigs::remove(&b.imphash) {
        Ok(true) => {
            info_event(
                &app,
                format!("imphash signature {} deleted", b.imphash.trim()),
            );
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "no such imphash signature" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_private_list(State(app): State<Arc<AppState>>) -> impl IntoResponse {
    let enriched = tokio::task::spawn_blocking(move || {
        let raw = crate::private_samples::list();
        raw.into_iter()
            .map(|s| {
                let clean = s.sha256.to_ascii_lowercase();
                let ins = app.threat_intel.get(&clean);
                let rev_json = app
                    .threat_intel
                    .reviews
                    .get(&clean)
                    .map(|r| r.to_dashboard_json());
                let file_name = ins
                    .as_ref()
                    .and_then(|i| i.file_names.first().map(|f| f.to_string()))
                    .or_else(|| {
                        rev_json
                            .as_ref()
                            .and_then(|r| r["file_name"].as_str().map(String::from))
                    })
                    .unwrap_or_default();
                let verdict = rev_json
                    .as_ref()
                    .and_then(|r| r["verdict"].as_str().map(String::from))
                    .or_else(|| ins.as_ref().map(|i| i.verdict.to_string()))
                    .unwrap_or_else(|| "unknown".into());
                let detection = ins
                    .as_ref()
                    .and_then(|i| i.threat_name.as_ref().map(|t| t.to_string()))
                    .or_else(|| {
                        rev_json
                            .as_ref()
                            .and_then(|r| r["detection"].as_str().map(String::from))
                    })
                    .unwrap_or_default();
                let kept = app.engine.is_kept(&clean);
                let size = ins.as_ref().and_then(|i| i.file_size).unwrap_or(0);
                serde_json::json!({
                    "sha256": s.sha256,
                    "analyst": s.analyst,
                    "note": s.note,
                    "added": s.added,
                    "file_name": file_name,
                    "verdict": verdict,
                    "detection": detection,
                    "kept": kept,
                    "size": size,
                })
            })
            .collect::<Vec<serde_json::Value>>()
    })
    .await
    .unwrap_or_default();

    Json(serde_json::json!({ "ok": true, "items": enriched }))
}

#[derive(Deserialize)]
struct PrivateSampleBody {
    sha256: String,
    /// false makes the sample public again.
    private: bool,
    #[serde(default)]
    note: String,
    #[serde(default)]
    analyst: String,
}

/// Marks a sample private (the public API gives its verdict only, see
/// `private_samples`) or public again. Applies to the next API request.
async fn handle_private_set(
    State(app): State<Arc<AppState>>,
    who: Option<Extension<AnalystId>>,
    Json(mut b): Json<PrivateSampleBody>,
) -> Response {
    apply_analyst(&who, &mut b.analyst);
    let sha = b.sha256.trim().to_ascii_lowercase();
    if sha.len() != 64 || !sha.bytes().all(|c| c.is_ascii_hexdigit()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "invalid sha256" })),
        )
            .into_response();
    }
    match crate::private_samples::set(&sha, b.private, &b.analyst, &b.note) {
        Ok(changed) => {
            if changed {
                info_event(
                    &app,
                    format!(
                        "sample {sha} is now {}",
                        if b.private { "private" } else { "public" }
                    ),
                );
            }
            Json(serde_json::json!({ "ok": true, "private": b.private, "changed": changed }))
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

// ---------------- Blacklist overrides management ----------------

#[derive(Deserialize)]
struct BlacklistRemoveBody {
    hash: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    analyst: String,
}

#[derive(Deserialize)]
struct BlacklistRestoreBody {
    hash: String,
    #[serde(default)]
    analyst: String,
}

async fn handle_blacklist_removals_list(State(app): State<Arc<AppState>>) -> impl IntoResponse {
    let enriched = tokio::task::spawn_blocking(move || {
        let items = crate::blacklist_removals::list();
        items
            .into_iter()
            .map(|r| {
                let clean = r.hash.to_ascii_lowercase();
                let is_bl = app.engine.is_blacklisted(&clean);
                let is_wl = app.engine.is_whitelisted(&clean);
                serde_json::json!({
                    "hash": r.hash,
                    "hash_type": r.hash_type,
                    "reason": r.reason,
                    "analyst": r.analyst,
                    "removed_at": r.removed_at,
                    "is_whitelisted": is_wl,
                    "is_blacklisted": is_bl,
                })
            })
            .collect::<Vec<serde_json::Value>>()
    })
    .await
    .unwrap_or_default();

    Json(serde_json::json!({ "ok": true, "items": enriched }))
}

async fn handle_blacklist_remove(
    State(_app): State<Arc<AppState>>,
    who: Option<Extension<AnalystId>>,
    Json(mut b): Json<BlacklistRemoveBody>,
) -> Response {
    apply_analyst(&who, &mut b.analyst);
    match crate::blacklist_removals::remove_hash(&b.hash, &b.analyst, &b.reason) {
        Ok(changed) => Json(serde_json::json!({ "ok": true, "changed": changed })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_blacklist_restore(
    State(_app): State<Arc<AppState>>,
    who: Option<Extension<AnalystId>>,
    Json(mut b): Json<BlacklistRestoreBody>,
) -> Response {
    apply_analyst(&who, &mut b.analyst);
    match crate::blacklist_removals::restore_hash(&b.hash, &b.analyst) {
        Ok(restored) => {
            Json(serde_json::json!({ "ok": true, "restored": restored })).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_deleted_list() -> impl IntoResponse {
    Json(serde_json::json!({ "ok": true, "items": crate::sample_deletions::list() }))
}

#[derive(Deserialize)]
struct SampleDeleteBody {
    sha256: String,
    reason: String,
    #[serde(default)]
    analyst: String,
}

/// Deletes a sample on request (kept file + static report, never stored again), with
/// the reason in `sample_deletions.jsonl`; see `sample_deletions`.
async fn handle_sample_delete(
    State(app): State<Arc<AppState>>,
    who: Option<Extension<AnalystId>>,
    Json(mut b): Json<SampleDeleteBody>,
) -> Response {
    apply_analyst(&who, &mut b.analyst);
    let eng = Arc::clone(&app.engine);
    let (sha, reason, analyst) = (b.sha256.clone(), b.reason.clone(), b.analyst.clone());
    let r = tokio::task::spawn_blocking(move || {
        crate::sample_deletions::delete(&eng, &sha, &reason, &analyst)
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    match r {
        Ok(d) => {
            info_event(
                &app,
                format!(
                    "sample {} deleted on request ({} files): {}",
                    d.sha256,
                    d.removed.len(),
                    d.reason
                ),
            );
            let archived = crate::sample_deletions::archived_copy(&d.sha256);
            Json(serde_json::json!({ "ok": true, "deletion": d, "archived_copy": archived }))
                .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

async fn handle_yara_classes_list() -> impl IntoResponse {
    Json(serde_json::json!({ "ok": true, "items": crate::yara_classes::list() }))
}

#[derive(Deserialize)]
struct YaraClassBody {
    rule: String,
    /// suspicious, pua or malware.
    class: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    analyst: String,
}

/// Sets what a match of a YARA rule means (e.g. `RAT_VNC` → suspicious). Cached
/// verdicts are dropped so files are judged again with it; kept files need a rescan.
async fn handle_yara_class_set(
    State(app): State<Arc<AppState>>,
    who: Option<Extension<AnalystId>>,
    Json(mut b): Json<YaraClassBody>,
) -> Response {
    apply_analyst(&who, &mut b.analyst);
    match crate::yara_classes::set(&b.rule, &b.class, &b.note, &b.analyst) {
        Ok(e) => {
            app.scan_server.cache.invalidate_all();
            info_event(
                &app,
                format!(
                    "YARA rule {} -> {} (by {})",
                    e.rule,
                    e.class,
                    if e.analyst.is_empty() {
                        "?"
                    } else {
                        &e.analyst
                    }
                ),
            );
            Json(serde_json::json!({ "ok": true, "item": e })).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct YaraClassDeleteBody {
    rule: String,
}

/// Removes an analyst rule class: the rule's own name and metadata decide again.
async fn handle_yara_class_delete(
    State(app): State<Arc<AppState>>,
    Json(b): Json<YaraClassDeleteBody>,
) -> Response {
    match crate::yara_classes::remove(&b.rule) {
        Ok(true) => {
            app.scan_server.cache.invalidate_all();
            info_event(
                &app,
                format!("YARA rule class of {} removed", b.rule.trim()),
            );
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "no class set for this rule" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

/// The analyst signatures (Signature room): kind, name, source, modified, plus the
/// naming categories and platforms.
async fn handle_signatures_list() -> impl IntoResponse {
    use crate::analyst_engine::SigKind;
    let mut items = Vec::new();
    for kind in SigKind::ALL {
        let dir = crate::human_review::analyst_dir().join(kind.folder());
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some(kind.ext()) {
                continue;
            }
            let name = p
                .file_stem()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let modified = e
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .map(|t| chrono::DateTime::<Utc>::from(t).to_rfc3339());
            items.push(serde_json::json!({
                "kind": kind.id(),
                "name": name,
                "source": std::fs::read_to_string(&p).unwrap_or_default(),
                "modified": modified,
            }));
        }
    }
    items.sort_by(|a, b| {
        (a["name"].as_str(), a["kind"].as_str()).cmp(&(b["name"].as_str(), b["kind"].as_str()))
    });
    Json(serde_json::json!({
        "ok": true,
        "folder": crate::human_review::analyst_dir().display().to_string(),
        "categories": crate::naming::CATEGORIES,
        "platforms": crate::naming::PLATFORMS,
        "items": items,
    }))
}

/// Field and enum-value description of every signature room kind, for the
/// dashboard's rule form builder (`analyst_engine::signatures_schema`). Static: GET only.
async fn handle_signatures_schema() -> impl IntoResponse {
    Json(crate::analyst_engine::signatures_schema())
}

fn default_kind() -> String {
    "yara".into()
}

#[derive(Deserialize)]
struct SignatureSaveBody {
    #[serde(default = "default_kind")]
    kind: String,
    name: String,
    source: String,
}

/// Every kind the signature room accepts, for error messages.
const SIG_KINDS_HELP: &str = "unknown kind (yara | hydradragonsig | clamav_ndb | clamav_ldb | firewall | signer | registry | url | sigma)";

/// The file name a rule of `kind` is saved under: a threat name in canonical form for
/// detection kinds, a plain safe file name for the free-named ones (signer, registry,
/// URL, Sigma), which may hold trusted publishers or several detections per file.
fn signature_file_name(kind: crate::analyst_engine::SigKind, name: &str) -> Result<String, String> {
    if kind.free_name() {
        crate::analyst_engine::normalize_rule_file_name(name)
    } else {
        crate::naming::normalize_threat_name(name)
    }
}

/// Signer / registry / URL / Sigma rules live inside the static engine and only load
/// while it is built, so a save or delete starts the same full rebuild as
/// `POST /api/engine/reload` (the old engine keeps scanning meanwhile). `reload_all`
/// returns at once and builds on its own thread. Cached verdicts are dropped when the
/// new engine is in place, not before: dropping them earlier would only let the old
/// engine cache them again. Returns the sentence for the response note.
fn rebuild_engine_for_rules(app: &Arc<AppState>, what: &str) -> String {
    let app2 = Arc::clone(app);
    let what_done = what.to_string();
    let started = app.engine.reload_all(
        || {},
        move |res| match res {
            Ok(ms) => {
                app2.scan_server.cache.invalidate_all();
                info_event(
                    &app2,
                    format!(
                        "engine rebuilt in {ms} ms after {what_done}, verdict cache invalidated"
                    ),
                );
            }
            Err(e) => info_event(
                &app2,
                format!("engine rebuild after {what_done} failed, old engine kept: {e}"),
            ),
        },
    );
    match started {
        Ok(()) => "Engine reloading, active in a few seconds.".to_string(),
        Err(e) => format!("Engine reload not started ({e}): reload the engine to apply it."),
    }
}

/// Validates the name and the source for its engine, then writes
/// `analyst_signatures/<engine>/<Name>.<ext>`. YARA is compiled into the live engine
/// (append-only); ClamAV and HydraDragonSig sets are rebuilt from disk at once;
/// signer / registry / URL / Sigma rules start a full engine rebuild.
async fn handle_signature_save(
    State(app): State<Arc<AppState>>,
    Json(b): Json<SignatureSaveBody>,
) -> Response {
    use crate::analyst_engine::{SigKind, validate_clamav, validate_hydrasig};
    let bad = |e: String| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e})),
        )
            .into_response()
    };
    let Some(kind) = SigKind::parse(&b.kind) else {
        return bad(SIG_KINDS_HELP.into());
    };
    let name = match signature_file_name(kind, &b.name) {
        Ok(n) => n,
        Err(e) => return bad(e),
    };
    if b.source.len() > 1024 * 1024 {
        return bad("rule source over 1 MB".into());
    }
    let path = kind.path(&name);
    let existed = path.exists();
    let mut sigma_title = String::new();
    let checked = match kind {
        SigKind::Yara => {
            if !b.source.contains("rule ") {
                return bad("the source does not contain a YARA rule".into());
            }
            app.engine.reload_rules("yara_src", &b.source).map(|_| 1)
        }
        SigKind::HydraSig => validate_hydrasig(&b.source),
        SigKind::ClamNdb | SigKind::ClamLdb => validate_clamav(kind, &b.source),
        SigKind::Firewall => crate::analyst_engine::validate_firewall_yaml(&b.source),
        SigKind::Signer => crate::analyst_engine::validate_signer_rules(&b.source),
        SigKind::Registry => crate::analyst_engine::validate_registry_rules(&b.source),
        SigKind::Url => crate::analyst_engine::validate_url_rules(&b.source),
        // One Sigma rule per file; its title goes into the note.
        SigKind::Sigma => crate::analyst_engine::validate_sigma(&b.source).map(|title| {
            sigma_title = title;
            1
        }),
    };
    let count = match checked {
        Ok(n) => n,
        Err(e) => return bad(e),
    };
    if let Err(e) = std::fs::write(&path, &b.source) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response();
    }
    let note = if kind.needs_engine_rebuild() {
        let what = if kind == SigKind::Sigma && !sigma_title.trim().is_empty() {
            format!("Saved Sigma rule \"{}\".", sigma_title.trim())
        } else {
            format!("Saved ({count} {} rule(s)).", kind.id())
        };
        format!(
            "{what} {}",
            rebuild_engine_for_rules(&app, &format!("saving {} rule {name}", kind.id()))
        )
    } else if kind == SigKind::Yara {
        if existed {
            "Saved. The previous version stays loaded too until the next engine reload.".to_string()
        } else {
            "Saved and active.".to_string()
        }
    } else if kind == SigKind::Firewall {
        let summary = tokio::task::spawn_blocking(crate::firewall_rules::reload)
            .await
            .unwrap_or_default();
        format!("Saved and active ({count} firewall rule(s)). {summary}")
    } else {
        let engine = Arc::clone(&app.engine);
        let summary = tokio::task::spawn_blocking(move || engine.analyst.reload())
            .await
            .unwrap_or_default();
        format!("Saved and active ({count} signature(s)). {summary}")
    };
    info_event(
        &app,
        format!(
            "signature room: {} {name} {}",
            kind.id(),
            if existed { "updated" } else { "added" }
        ),
    );
    // Retrohunt: this signature over every kept file, matches rescanned with the full engine.
    let (note, hunt) = if !kind.retrohuntable() {
        (note, 0)
    } else {
        let hunt = crate::retrohunt::start(&app.scan_server, kind, &name, &b.source);
        (
            format!("{note} Retrohunt #{hunt} queued over all kept files."),
            hunt,
        )
    };
    Json(serde_json::json!({ "ok": true, "kind": kind.id(), "name": name, "file": path.display().to_string(), "note": note, "retrohunt": hunt })).into_response()
}

/// Progress and hits of the running / last retrohunts.
async fn handle_retrohunt_status(State(app): State<Arc<AppState>>) -> impl IntoResponse {
    Json(app.scan_server.retrohunt.status())
}

/// Archive server: matches a rule (saved or only in the editor) against every file of
/// the mirrored work folder. Match only: no engine, nothing written.
async fn handle_retrohunt_archive(
    State(app): State<Arc<AppState>>,
    Json(b): Json<SignatureSaveBody>,
) -> Response {
    use crate::analyst_engine::SigKind;
    let bad = |e: &str| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e})),
        )
            .into_response()
    };
    if !crate::config::is_archive() {
        return bad("on the main server, saving the signature starts its retrohunt");
    }
    let Some(kind) = SigKind::parse(&b.kind) else {
        return bad(SIG_KINDS_HELP);
    };
    if kind == SigKind::Firewall {
        return bad("firewall rules filter network traffic, they do not scan static file archives");
    };
    if !kind.retrohuntable() {
        return bad(
            "signer, registry, URL and Sigma rules are not file content rules and cannot be retrohunted",
        );
    }
    if b.source.trim().is_empty() {
        return bad("the rule is empty");
    }
    if b.source.len() > 1024 * 1024 {
        return bad("rule source over 1 MB");
    }
    let name: String = b.name.trim().chars().take(200).collect();
    let name = if name.is_empty() {
        "(unsaved rule)".to_string()
    } else {
        name
    };
    let hunt = crate::retrohunt::start_match_only(&app.scan_server, kind, &name, &b.source);
    Json(serde_json::json!({ "ok": true, "retrohunt": hunt })).into_response()
}

/// Stops every running retrohunt.
async fn handle_retrohunt_stop(State(app): State<Arc<AppState>>) -> impl IntoResponse {
    app.scan_server.retrohunt.stop_all();
    Json(serde_json::json!({ "ok": true }))
}

#[derive(Deserialize)]
struct SignatureDeleteBody {
    #[serde(default = "default_kind")]
    kind: String,
    name: String,
}

/// Deletes an analyst signature. ClamAV / HydraDragonSig ones are unloaded at once;
/// YARA stays loaded until the next engine reload; signer / registry / URL / Sigma
/// ones start a full engine rebuild, which drops them.
async fn handle_signature_delete(
    State(app): State<Arc<AppState>>,
    Json(b): Json<SignatureDeleteBody>,
) -> Response {
    use crate::analyst_engine::SigKind;
    let Some(kind) = SigKind::parse(&b.kind) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid kind or name"})),
        )
            .into_response();
    };
    let Ok(name) = signature_file_name(kind, &b.name) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid kind or name"})),
        )
            .into_response();
    };
    if let Err(e) = std::fs::remove_file(kind.path(&name)) {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response();
    }
    let note = if kind.needs_engine_rebuild() {
        format!(
            "Deleted. {}",
            rebuild_engine_for_rules(&app, &format!("deleting {} rule {name}", kind.id()))
        )
    } else if kind == SigKind::Yara {
        "Deleted. It stays loaded until the next engine reload.".to_string()
    } else if kind == SigKind::Firewall {
        let summary = tokio::task::spawn_blocking(crate::firewall_rules::reload)
            .await
            .unwrap_or_default();
        format!("Deleted and unloaded. {summary}")
    } else {
        let engine = Arc::clone(&app.engine);
        tokio::task::spawn_blocking(move || engine.analyst.reload())
            .await
            .unwrap_or_default();
        "Deleted and unloaded.".to_string()
    };
    info_event(
        &app,
        format!("signature room: {} {name} deleted", kind.id()),
    );
    Json(serde_json::json!({"ok": true, "note": note})).into_response()
}

/// Export consolidated HydraDragon Firewall rules YAML for clients (WinDivert/OpenEDR)
pub async fn handle_firewall_rules_export() -> impl IntoResponse {
    use crate::analyst_engine::SigKind;
    // Shipped rules (`firewall_signatures/*.yaml`) first, then the analysts'.
    let dirs = [
        crate::sslbl::firewall_signatures_dir(),
        crate::human_review::analyst_dir().join(SigKind::Firewall.folder()),
    ];
    let mut all_rules = Vec::new();
    for dir in &dirs {
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut files: Vec<std::path::PathBuf> = rd.flatten().map(|e| e.path()).collect();
        files.sort();
        for p in files {
            if p.extension().and_then(|x| x.to_str()) != Some("yaml") {
                continue;
            }
            if let Ok(content) = std::fs::read_to_string(&p) {
                if let Ok(val) = yaml_serde::from_str::<yaml_serde::Value>(&content) {
                    if let Some(rules) = val.get("rules").and_then(|v| v.as_sequence()) {
                        all_rules.extend(rules.clone());
                    } else if let Some(rules) = val.as_sequence() {
                        all_rules.extend(rules.clone());
                    }
                }
            }
        }
    }
    let mut m = yaml_serde::Mapping::new();
    m.insert(
        yaml_serde::Value::String("rules".into()),
        yaml_serde::Value::Sequence(all_rules),
    );
    let root = yaml_serde::Value::Mapping(m);
    let yaml_str = yaml_serde::to_string(&root).unwrap_or_else(|_| "rules: []\n".into());
    (
        [(axum::http::header::CONTENT_TYPE, "text/yaml; charset=utf-8")],
        yaml_str,
    )
}

// ---------------- Analyst identity & signer rule quick-add ----------------

/// Who the dashboard is talking to: `enforced` = `analyst_keys.txt` has keys (verdicts
/// then need `X-Multron-Analyst-Key`), `analyst` = owner of the key sent, if valid.
async fn handle_analyst_whoami(who: Option<Extension<AnalystId>>) -> impl IntoResponse {
    let enforced = !crate::human_review::analyst_keys().is_empty();
    Json(
        serde_json::json!({ "ok": true, "enforced": enforced, "analyst": who.map(|Extension(a)| a.0) }),
    )
}

#[derive(Deserialize)]
struct SignerRuleQuickAddBody {
    verdict: String,
    #[serde(default)]
    condition_type: String,
    value: String,
    reason: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    family: String,
    #[serde(default)]
    sha256: String,
    #[serde(default)]
    sample_name: String,
    #[serde(default)]
    analyst: String,
}

/// Appends one Authenticode signer rule (`trusted`, `malware`, or `pua`) to
/// `analyst_signatures/signer_rules/analyst_signers.yaml` and triggers a full
/// engine rebuild (cached verdicts drop once the rebuilt engine is live).
async fn handle_signer_rules_quick_add(
    State(app): State<Arc<AppState>>,
    who: Option<Extension<AnalystId>>,
    Json(mut b): Json<SignerRuleQuickAddBody>,
) -> Response {
    apply_analyst(&who, &mut b.analyst);
    let verdict = b.verdict.trim().to_ascii_lowercase();
    let cond_type = b.condition_type.trim().to_string();
    let value = b.value.trim().to_string();
    let sha = b.sha256.trim().to_ascii_lowercase();
    let sample_name = b.sample_name.trim().to_string();
    let analyst = if b.analyst.trim().is_empty() {
        "analyst".to_string()
    } else {
        b.analyst.trim().to_string()
    };

    let input = crate::analyst_engine::QuickSignerRuleInput {
        verdict: b.verdict,
        condition_type: cond_type.clone(),
        value: value.clone(),
        reason: b.reason,
        title: b.title,
        family: b.family,
    };
    let added = match crate::analyst_engine::append_quick_signer_rule(input) {
        Ok(res) => res,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e })),
            )
                .into_response();
        }
    };

    let reload_note =
        rebuild_engine_for_rules(&app, &format!("adding signer rule {}", added.rule_id));
    info_event(
        &app,
        format!(
            "signer rule added ({verdict} {} = {value}): {} [by {analyst}, sha256={sha}, sample={sample_name}]",
            if cond_type.is_empty() {
                "signature_signer_equals"
            } else {
                cond_type.as_str()
            },
            added.rule_id
        ),
    );

    Json(serde_json::json!({
        "ok": true,
        "file": added.path.display().to_string(),
        "name": added.file_name,
        "rule_id": added.rule_id,
        "count": added.rule_count,
        "note": format!(
            "Added signer rule \"{}\" to {}.yaml ({} rule(s)). {reload_note}",
            added.rule_id, added.file_name, added.rule_count
        ),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct SignerLookupQuery {
    sha256: String,
}

/// Looks up stored Authenticode certificate fields (publisher, issuer, TSA, leaf
/// thumbprint) from a sample's SHA-256 in threat intel or verdict cache.
async fn handle_signer_rules_lookup(
    State(app): State<Arc<AppState>>,
    Query(q): Query<SignerLookupQuery>,
) -> Response {
    let sha = q.sha256.trim().to_ascii_lowercase();
    if sha.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "sha256 query param required"})),
        )
            .into_response();
    }

    let ti = app.threat_intel.get(&sha);
    let mut signer_name = None;
    let mut issuer = None;
    let mut timestamp_signer = None;
    let mut thumbprint = None;
    let mut status = None;
    let mut sample_name = None;
    let mut trusted = false;
    let mut threat = None;

    if let Some(info) = ti {
        sample_name = info.file_names.first().map(|n| n.as_str().to_string());
        threat = info.threat_name.map(|t| t.as_str().to_string());
        if let Some(sg) = info.signer {
            signer_name = sg.name.filter(|s| !s.trim().is_empty());
            issuer = sg.issuer.filter(|s| !s.trim().is_empty());
            timestamp_signer = sg.timestamp_signer.filter(|s| !s.trim().is_empty());
            thumbprint = sg.thumbprint.filter(|s| !s.trim().is_empty());
            trusted = sg.trusted;
            if !sg.status.trim().is_empty() {
                status = Some(sg.status);
            }
        }
    }

    // Fallback: inspect cached engine detail string for [Authenticode: ...]
    if signer_name.is_none() {
        if let Some(sha_arr) = crate::cache::parse_sha(&sha.to_ascii_uppercase()) {
            if let Some(cached) = app.scan_server.cache.get(&sha_arr) {
                if let Some(d) = cached.detail {
                    if let Some(rest) = d
                        .find("[Authenticode:")
                        .and_then(|pos| d[pos..].strip_prefix("[Authenticode:"))
                    {
                        if let Some(end) = rest.find(']') {
                            let text = rest[..end].trim();
                            if !text.is_empty() {
                                signer_name = Some(text.to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    let found = signer_name.is_some()
        || issuer.is_some()
        || timestamp_signer.is_some()
        || thumbprint.is_some();

    if found {
        Json(serde_json::json!({
            "ok": true,
            "found": true,
            "sha256": sha,
            "signer": signer_name,
            "issuer": issuer,
            "timestamp_signer": timestamp_signer,
            "thumbprint": thumbprint,
            "status": status,
            "sample_name": sample_name,
            "trusted": trusted,
            "threat": threat,
        }))
        .into_response()
    } else {
        Json(serde_json::json!({
            "ok": true,
            "found": false,
            "sha256": sha,
            "note": "No Authenticode signature info found for this sample SHA-256."
        }))
        .into_response()
    }
}

// ---------------- False-positive signature lists ----------------

fn fp_rules_dir(app: &AppState) -> Result<std::path::PathBuf, Response> {
    app.engine.rules_dir().ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "the engine has not started loading yet"})),
        )
            .into_response()
    })
}

#[derive(Deserialize)]
struct FpDetectionsQuery {
    /// Engine detail of a scan the caller just ran (VirusKovAlyzer "Scan with engine",
    /// which keeps nothing in the verdict cache).
    #[serde(default)]
    detail: String,
}

/// Signatures named in the last result for this file (`?detail=` from the caller,
/// else the verdict cache, else the rescan log), with the engine each belongs to.
async fn handle_fp_detections(
    State(app): State<Arc<AppState>>,
    Path(sha256): Path<String>,
    Query(q): Query<FpDetectionsQuery>,
) -> impl IntoResponse {
    // Off the async workers: the telemetry read can wait behind SQLite, the rescan log
    // is copied whole.
    let out = tokio::task::spawn_blocking(move || {
        let sha = sha256.trim().to_ascii_lowercase();
        let given = q.detail.trim();
        let detail = (!given.is_empty() && given.len() <= 64 * 1024)
            .then(|| given.to_string())
            .or_else(|| {
                crate::cache::parse_sha(&sha.to_ascii_uppercase())
                    .and_then(|s| app.scan_server.cache.get(&s))
                    .and_then(|c| c.detail.clone())
            })
            .or_else(|| app.scan_server.rescan.log().into_iter().find(|e| e.sha256 == sha && e.error.is_none()).and_then(|e| e.detail));
        let threat = app.threat_intel.get(&sha).and_then(|i| i.threat_name);
        match detail {
            Some(d) => serde_json::json!({"ok": true, "detail": d, "threat": threat, "detections": crate::fp_ignore::parse_detail(&d)}),
            None => serde_json::json!({"ok": true, "detail": null, "threat": threat, "detections": [],
                "note": "No engine detail for this file in memory: rescan it first."}),
        }
    })
    .await;
    match out {
        Ok(v) => Json(v).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct SourcesQuery {
    #[serde(default)]
    ip: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    limit: Option<usize>,
}

/// Client IPs that sent files, with file / path counts (bot and abuse hunting).
async fn handle_sources(
    State(app): State<Arc<AppState>>,
    Query(q): Query<SourcesQuery>,
) -> Response {
    let ti = Arc::clone(&app.threat_intel);
    let limit = q.limit.unwrap_or(200).clamp(1, 2000);
    let mut list = tokio::task::spawn_blocking(move || ti.sources(&q.ip, &q.path, limit))
        .await
        .unwrap_or_default();
    for v in &mut list {
        let banned = v["ip"]
            .as_str()
            .is_some_and(|ip| app.scan_server.ip_bans.is_banned(ip));
        v["banned"] = serde_json::json!(banned);
    }
    Json(serde_json::json!({"ok": true, "sources": list})).into_response()
}

/// Files one client IP sent, with the full paths it sent them from.
async fn handle_source_files(
    State(app): State<Arc<AppState>>,
    Query(q): Query<SourcesQuery>,
) -> Response {
    if q.ip.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok": false, "error": "ip required"})),
        )
            .into_response();
    }
    let ti = Arc::clone(&app.threat_intel);
    let limit = q.limit.unwrap_or(500).clamp(1, 5000);
    let ip = q.ip.clone();
    let (total, files) =
        tokio::task::spawn_blocking(move || ti.files_from_ip(&q.ip, &q.path, limit))
            .await
            .unwrap_or_default();
    let banned = app.scan_server.ip_bans.is_banned(&ip);
    Json(serde_json::json!({"ok": true, "ip": ip.trim(), "banned": banned, "total": total, "files": files})).into_response()
}

/// Analyst IP bans plus the automatic (rate limit) bans active now.
async fn handle_bans_list(State(app): State<Arc<AppState>>) -> Response {
    Json(serde_json::json!({
        "ok": true,
        "bans": app.scan_server.ip_bans.list(),
        "auto": app.scan_server.limiter.banned_now(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct BanBody {
    ip: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    analyst: String,
    /// 0 = until removed.
    #[serde(default)]
    minutes: u64,
}

/// Bans an IP or CIDR range on every public route and closes its open sessions.
async fn handle_ban_add(
    State(app): State<Arc<AppState>>,
    who: Option<Extension<AnalystId>>,
    Json(mut b): Json<BanBody>,
) -> Response {
    apply_analyst(&who, &mut b.analyst);
    match app
        .scan_server
        .ip_bans
        .add(&b.ip, &b.reason, &b.analyst, b.minutes)
    {
        Ok(ban) => {
            let closed = app.scan_server.close_banned_sessions().await;
            let span = if b.minutes == 0 {
                "until removed".to_string()
            } else {
                format!("for {} min", b.minutes)
            };
            info_event(
                &app,
                format!(
                    "IP ban {} {span} by {}: {} ({closed} session(s) closed)",
                    ban.rule,
                    if ban.analyst.is_empty() {
                        "analyst"
                    } else {
                        &ban.analyst
                    },
                    ban.reason
                ),
            );
            Json(serde_json::json!({"ok": true, "ban": ban, "closed": closed})).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok": false, "error": e})),
        )
            .into_response(),
    }
}

/// Removes an analyst IP ban.
async fn handle_ban_remove(State(app): State<Arc<AppState>>, Json(b): Json<BanBody>) -> Response {
    match app.scan_server.ip_bans.remove(&b.ip) {
        Ok(removed) => {
            if removed {
                info_event(&app, format!("IP ban {} removed", b.ip.trim()));
            }
            Json(serde_json::json!({"ok": true, "removed": removed})).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok": false, "error": e})),
        )
            .into_response(),
    }
}

/// The false-positive ignore lists (ClamAV `.ign2`, HydraDragonSig, YARA) with their
/// entries.
async fn handle_fp_lists(State(app): State<Arc<AppState>>) -> Response {
    let rules = match fp_rules_dir(&app) {
        Ok(r) => r,
        Err(e) => return e,
    };
    // Reads every list file (directory walks + file reads): off the async workers.
    let lists = tokio::task::spawn_blocking(move || {
        crate::fp_ignore::Kind::ALL
            .iter()
            .map(|k| crate::fp_ignore::list(&rules, *k))
            .collect::<Vec<_>>()
    })
    .await
    .unwrap_or_default();
    Json(serde_json::json!({"ok": true, "lists": lists})).into_response()
}

#[derive(Deserialize)]
struct FpIgnoreBody {
    kind: String,
    name: String,
    #[serde(default)]
    file: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    analyst: String,
    #[serde(default)]
    sha256: String,
    #[serde(default)]
    file_name: String,
}

/// Adds a signature to a false-positive ignore list (`kind` = clamav | hydrasig | yara)
/// with reason, analyst and the file it was seen on.
async fn handle_fp_ignore(
    State(app): State<Arc<AppState>>,
    who: Option<Extension<AnalystId>>,
    Json(mut b): Json<FpIgnoreBody>,
) -> Response {
    apply_analyst(&who, &mut b.analyst);
    let bad = |e: String| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e})),
        )
            .into_response()
    };
    let Some(kind) = crate::fp_ignore::Kind::parse(&b.kind) else {
        return bad("kind must be clamav, hydrasig or yara".into());
    };
    let rules = match fp_rules_dir(&app) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let sig_name = b.name.trim().to_string();
    let file = b.file.clone();
    let reason = b.reason.clone();
    let analyst = b.analyst.clone();
    let sha256 = b.sha256.clone();
    let file_name = b.file_name.clone();
    let added = tokio::task::spawn_blocking(move || {
        let req = crate::fp_ignore::AddRequest {
            kind,
            name: &sig_name,
            file: &file,
            reason: &reason,
            analyst: &analyst,
            sha256: &sha256,
            file_name: &file_name,
        };
        crate::fp_ignore::add(&rules, &req)
    })
    .await
    .map_err(|e| e.to_string())
    .and_then(|r| r);
    match added {
        Ok(path) => {
            info_event(
                &app,
                format!(
                    "FP list: {} {} added to {} ({})",
                    kind.id(),
                    b.name.trim(),
                    path.display(),
                    b.reason.trim()
                ),
            );
            Json(serde_json::json!({"ok": true, "file": path.display().to_string(), "note": kind.note()})).into_response()
        }
        Err(e) => bad(e),
    }
}

#[derive(Deserialize)]
struct TopSigsQuery {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    q: Option<String>,
}

async fn handle_fp_top_signatures(
    State(app): State<Arc<AppState>>,
    Query(q): Query<TopSigsQuery>,
) -> Response {
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let filter = q.q.unwrap_or_default();
    let ti = Arc::clone(&app.threat_intel);
    let rules = fp_rules_dir(&app).ok();
    let res = tokio::task::spawn_blocking(move || {
        let mut items = ti.top_signatures(limit, &filter);
        // Which engine family each row belongs to, whether it can be inspected
        // (only ClamAV signatures are parsed) and whether it is already turned off
        // (read back from the ignore lists, so Refresh picks it up).
        let lists: Vec<crate::fp_ignore::KindLists> = match &rules {
            Some(dir) => crate::fp_ignore::Kind::ALL
                .iter()
                .map(|k| crate::fp_ignore::list(dir, *k))
                .collect(),
            None => Vec::new(),
        };
        for it in items.iter_mut() {
            let engine = it
                .get("engine")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let name = it
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let kind = crate::fp_ignore::kind_of_layer(&engine);
            it["kind"] = serde_json::json!(kind);
            it["inspectable"] = serde_json::json!(kind == "clamav");
            let mut off: Option<(String, String)> = None;
            for l in lists.iter().filter(|l| l.kind == kind) {
                for f in &l.files {
                    if let Some(e) = f.entries.iter().find(|e| e.name == name) {
                        off = Some((f.file.clone(), e.comment.join(" \u{00b7} ")));
                        break;
                    }
                }
                if off.is_some() {
                    break;
                }
            }
            match off {
                Some((file, comment)) => {
                    it["turned_off"] = serde_json::json!(true);
                    it["ignore_file"] = serde_json::json!(file);
                    it["reason"] = serde_json::json!(comment);
                }
                None => it["turned_off"] = serde_json::json!(false),
            }
        }
        items
    })
    .await;
    match res {
        Ok(items) => Json(serde_json::json!({ "ok": true, "signatures": items })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct SigMatchesQuery {
    name: String,
    #[serde(default)]
    engine: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct SigInspectQuery {
    name: String,
}

async fn handle_signature_inspect(
    State(app): State<Arc<AppState>>,
    Query(q): Query<SigInspectQuery>,
) -> Response {
    let rules = match fp_rules_dir(&app) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let name = q.name;
    let res = tokio::task::spawn_blocking(move || crate::sig_inspect::inspect(&rules, &name)).await;
    match res {
        Ok(Ok(info)) => Json(serde_json::json!({ "ok": true, "signature": info })).into_response(),
        Ok(Err(e)) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_fp_signature_matches(
    State(app): State<Arc<AppState>>,
    Query(q): Query<SigMatchesQuery>,
) -> Response {
    let name = q.name;
    let engine = q.engine.unwrap_or_default();
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let ti = Arc::clone(&app.threat_intel);
    let res =
        tokio::task::spawn_blocking(move || ti.signature_matches(&name, &engine, limit)).await;
    match res {
        Ok(files) => Json(serde_json::json!({ "ok": true, "files": files })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct PotentialQuery {
    #[serde(default)]
    limit: Option<usize>,
}

/// Potential FP/FN list generator: signatures with a human clean verdict (candidate FP
/// rules) and files a human marked malicious/suspicious that the engine called
/// clean/unknown (candidate FN files).
async fn handle_fp_potential(
    State(app): State<Arc<AppState>>,
    Query(q): Query<PotentialQuery>,
) -> Response {
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let ti = Arc::clone(&app.threat_intel);
    let out = tokio::task::spawn_blocking(move || {
        use std::collections::HashMap;
        #[derive(Default)]
        struct Rule {
            engine: String,
            name: String,
            clean_overrides: usize,
            files: usize,
            sample_sha256: String,
            file_name: String,
            reason: String,
        }
        let mut fp_map: HashMap<(String, String), Rule> = HashMap::new();
        let mut add_rule = |engine: &str, name: &str, sha: &str, fname: &str, reason: &str| {
            let nm = name.trim();
            if nm.is_empty() {
                return;
            }
            let eng = if engine.trim().is_empty() {
                "engine"
            } else {
                engine.trim()
            };
            let key = (eng.to_string(), nm.to_string());
            let e = fp_map.entry(key).or_insert_with(|| Rule {
                engine: eng.to_string(),
                name: nm.to_string(),
                ..Default::default()
            });
            e.clean_overrides += 1;
            e.files += 1;
            if e.sample_sha256.is_empty() {
                e.sample_sha256 = sha.to_string();
                e.file_name = fname.to_string();
                e.reason = reason.to_string();
            }
        };

        // Candidate FP rules: signatures of files an analyst marked clean.
        let clean_reviews = ti
            .reviews
            .recent_completed_filtered(Some("clean"), None, 5000);
        for rv in &clean_reviews {
            let sha = rv.sha256.to_ascii_lowercase();
            let Some(ins) = ti.get(&sha) else { continue };
            let fname = rv
                .file_name
                .clone()
                .or_else(|| ins.file_names.first().map(|n| n.to_string()))
                .unwrap_or_default();
            let reason = if rv.source == crate::human_review::FP_SOURCE {
                "false positive report (human clean)"
            } else {
                "human clean overrides engine detection"
            };
            if ins.detections.is_empty() {
                if let Some(t) = ins.threat_name.as_deref() {
                    add_rule("engine", t, &sha, &fname, reason);
                }
            } else {
                for d in &ins.detections {
                    add_rule(&d.layer, &d.name, &sha, &fname, reason);
                }
            }
        }
        // Pending false-positive reports also name candidate FP rules.
        let pending_fp = ti.reviews.pending_filtered(|rv| {
            rv.source == crate::human_review::FP_SOURCE
                && rv.status == crate::human_review::ReviewStatus::Pending
        });
        for rv in pending_fp.iter().take(1000) {
            let sha = rv.sha256.to_ascii_lowercase();
            let Some(ins) = ti.get(&sha) else { continue };
            let fname = rv
                .file_name
                .clone()
                .or_else(|| ins.file_names.first().map(|n| n.to_string()))
                .unwrap_or_default();
            if ins.detections.is_empty() {
                if let Some(t) = ins.threat_name.as_deref() {
                    add_rule("engine", t, &sha, &fname, "false positive report (pending)");
                }
            } else {
                for d in &ins.detections {
                    add_rule(
                        &d.layer,
                        &d.name,
                        &sha,
                        &fname,
                        "false positive report (pending)",
                    );
                }
            }
        }
        let mut potential_fp: Vec<serde_json::Value> = fp_map
            .into_values()
            .map(|r| {
                serde_json::json!({
                    "engine": r.engine,
                    "name": r.name,
                    "clean_overrides": r.clean_overrides,
                    "files": r.files,
                    "sample_sha256": r.sample_sha256,
                    "file_name": r.file_name,
                    "reason": r.reason,
                    "suggested_action": "turn off as false-positive rule",
                })
            })
            .collect();
        potential_fp.sort_by(|a, b| {
            b["clean_overrides"]
                .as_u64()
                .cmp(&a["clean_overrides"].as_u64())
                .then_with(|| a["name"].as_str().cmp(&b["name"].as_str()))
        });
        potential_fp.truncate(limit);

        // Candidate FN files: human malicious/suspicious but the engine said clean/unknown.
        let mut seen_fn: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut potential_fn: Vec<serde_json::Value> = Vec::new();
        for verdict in ["malicious", "suspicious"] {
            for rv in ti
                .reviews
                .recent_completed_filtered(Some(verdict), None, 2000)
            {
                let sha = rv.sha256.to_ascii_lowercase();
                if !seen_fn.insert(sha.clone()) {
                    continue;
                }
                let ins = ti.get(&sha);
                let engine_verdict = ins
                    .as_ref()
                    .map(|i| i.verdict.to_string())
                    .unwrap_or_else(|| "unknown".into());
                if matches!(engine_verdict.as_str(), "malicious" | "suspicious") {
                    continue;
                }
                let fname = rv
                    .file_name
                    .clone()
                    .or_else(|| {
                        ins.as_ref()
                            .and_then(|i| i.file_names.first().map(|n| n.to_string()))
                    })
                    .unwrap_or_default();
                potential_fn.push(serde_json::json!({
                    "sha256": sha,
                    "file_name": fname,
                    "human_verdict": rv.verdict,
                    "threat_name": rv.threat_name,
                    "engine_verdict": engine_verdict,
                    "source": rv.source,
                    "reason": "human verdict overrides clean/unknown engine verdict",
                    "sample_url": format!("/api/v1/report/{}", rv.sha256.to_ascii_lowercase()),
                }));
                if potential_fn.len() >= limit {
                    break;
                }
            }
        }
        let pending_fn = ti.reviews.pending_filtered(|rv| {
            rv.source == crate::human_review::FN_SOURCE
                && rv.status == crate::human_review::ReviewStatus::Pending
        });
        for rv in pending_fn.iter().take(1000) {
            if potential_fn.len() >= limit {
                break;
            }
            let sha = rv.sha256.to_ascii_lowercase();
            if !seen_fn.insert(sha.clone()) {
                continue;
            }
            let ins = ti.get(&sha);
            let engine_verdict = ins
                .as_ref()
                .map(|i| i.verdict.to_string())
                .unwrap_or_else(|| "unknown".into());
            if matches!(engine_verdict.as_str(), "malicious" | "suspicious") {
                continue;
            }
            let fname = rv
                .file_name
                .clone()
                .or_else(|| {
                    ins.as_ref()
                        .and_then(|i| i.file_names.first().map(|n| n.to_string()))
                })
                .unwrap_or_default();
            potential_fn.push(serde_json::json!({
                "sha256": sha,
                "file_name": fname,
                "human_verdict": serde_json::Value::Null,
                "threat_name": serde_json::Value::Null,
                "engine_verdict": engine_verdict,
                "source": rv.source,
                "reason": "false negative report (engine clean/unknown)",
                "sample_url": format!("/api/v1/report/{}", rv.sha256.to_ascii_lowercase()),
            }));
        }
        serde_json::json!({
            "ok": true,
            "potential_fp": potential_fp,
            "potential_fn": potential_fn,
        })
    })
    .await;
    match out {
        Ok(v) => Json(v).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"ok": false, "error": e.to_string()})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct NotScannedQuery {
    #[serde(default)]
    limit: Option<usize>,
}

/// Files waiting for a new scan; the verdict reads unknown (stale last verdict hidden).
async fn handle_not_scanned(
    State(app): State<Arc<AppState>>,
    Query(q): Query<NotScannedQuery>,
) -> Response {
    let limit = q.limit.unwrap_or(200).clamp(1, 5000);
    let ti = Arc::clone(&app.threat_intel);
    let out = tokio::task::spawn_blocking(move || {
        ti.not_scanned_list(limit)
            .into_iter()
            .map(|i| {
                serde_json::json!({
                    "sha256": i.sha256,
                    "file_name": i.file_names.first().cloned().unwrap_or_default(),
                    "verdict": "unknown",
                    "engine_verdict": "unknown",
                    "scan_status": "not_scanned",
                    "not_scanned_since": i.not_scanned_since,
                    "last_seen": i.last_seen,
                    "seen_count": i.seen_count,
                    "file_size": i.file_size,
                })
            })
            .collect::<Vec<_>>()
    })
    .await;
    match out {
        Ok(items) => Json(serde_json::json!({"ok": true, "items": items})).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"ok": false, "error": e.to_string()})),
        )
            .into_response(),
    }
}

/// Cancels EDR-telemetry-derived blacklists/engine verdicts from stored data.
async fn handle_edr_purge_blacklists(State(app): State<Arc<AppState>>) -> Response {
    let ti = Arc::clone(&app.threat_intel);
    match tokio::task::spawn_blocking(move || ti.purge_edr_origin_verdicts()).await {
        Ok(removed) => {
            info_event(
                &app,
                format!("EDR blacklist purge: {removed} remembered verdict(s) removed"),
            );
            Json(serde_json::json!({
                "ok": true,
                "removed": removed,
                "note": "EDR telemetry verdicts are not engine blacklists; past ones removed."
            }))
            .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"ok": false, "error": e.to_string()})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct FpRescanBody {
    names: Vec<String>,
}

/// Starts a background rescan of every malicious/suspicious file whose stored
/// detections match any of `names` (used automatically after turning off FP sigs).
async fn handle_fp_rescan(
    State(app): State<Arc<AppState>>,
    Json(b): Json<FpRescanBody>,
) -> Response {
    let names: Vec<String> = b
        .names
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if names.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "names must not be empty"})),
        )
            .into_response();
    }
    let ti = Arc::clone(&app.threat_intel);
    let srv = Arc::clone(&app.scan_server);
    let label = format!("fp_ignore ({} sig)", names.len());
    let res = tokio::task::spawn_blocking(move || {
        let shas = ti.shas_matching_detections(&names);
        if shas.is_empty() {
            return Ok(0usize);
        }
        crate::rescan::start_bulk_shas(&srv, shas, label, "fp_ignore")
    })
    .await
    .map_err(|e| e.to_string())
    .and_then(|r| r);
    match res {
        Ok(queued) => Json(serde_json::json!({ "ok": true, "queued": queued })).into_response(),
        Err(e) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct FpUnignoreBody {
    kind: String,
    file: String,
    name: String,
}

/// Removes a signature from a false-positive ignore list. Active after the next engine
/// reload.
async fn handle_fp_unignore(
    State(app): State<Arc<AppState>>,
    Json(b): Json<FpUnignoreBody>,
) -> Response {
    let Some(kind) = crate::fp_ignore::Kind::parse(&b.kind) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "unknown kind"})),
        )
            .into_response();
    };
    let rules = match fp_rules_dir(&app) {
        Ok(r) => r,
        Err(e) => return e,
    };
    match crate::fp_ignore::remove(&rules, kind, &b.file, b.name.trim()) {
        Ok(()) => {
            info_event(
                &app,
                format!(
                    "FP list: {} {} removed from {}",
                    kind.id(),
                    b.name.trim(),
                    b.file
                ),
            );
            Json(serde_json::json!({"ok": true, "note": "Removed. Active after the next engine reload."})).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e})),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod guard_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn local_host_names() {
        for h in [
            "localhost",
            "localhost:9440",
            "LOCALHOST",
            "127.0.0.1",
            "127.0.0.1:9440",
            "[::1]:9440",
            "[::1]",
            "::1",
            "127.0.0.2",
        ] {
            assert!(is_local_host(h), "{h}");
        }
        for h in [
            "",
            "evil.com",
            "evil.com:9440",
            "localhost.evil.com",
            "192.168.1.5:9440",
            "[fe80::1]:9440",
            "10.0.0.1",
        ] {
            assert!(!is_local_host(h), "{h}");
        }
    }

    async fn status(addr: std::net::SocketAddr, raw: &str) -> String {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(raw.as_bytes()).await.unwrap();
        let mut buf = vec![0u8; 256];
        let n = s.read(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf[..n])
            .lines()
            .next()
            .unwrap_or("")
            .to_string()
    }

    #[tokio::test]
    async fn guard_checks_host_and_header() {
        let app = Router::new()
            .route("/x", get(|| async { "ok" }).post(|| async { "ok" }))
            .layer(middleware::from_fn(guard_middleware));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                l,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let get = |host: &str| format!("GET /x HTTP/1.1\r\n{host}Connection: close\r\n\r\n");
        assert!(
            status(addr, &get("Host: localhost\r\n"))
                .await
                .contains("200")
        );
        assert!(
            status(addr, &get("Host: evil.com\r\n"))
                .await
                .contains("403"),
            "DNS rebinding"
        );
        assert!(
            status(addr, "GET /x HTTP/1.0\r\n\r\n")
                .await
                .contains("403"),
            "no Host header"
        );
        let post = |hdr: &str| {
            format!(
                "POST /x HTTP/1.1\r\nHost: 127.0.0.1\r\n{hdr}Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
        };
        assert!(
            status(addr, &post("")).await.contains("403"),
            "POST without the dashboard header"
        );
        assert!(
            status(addr, &post("X-Multron-Dashboard: 1\r\n"))
                .await
                .contains("200")
        );
    }

    #[tokio::test]
    async fn analyst_key_required_and_names_the_analyst() {
        let file = crate::config::app_dir().join("analyst_keys.txt");
        assert!(
            !file.exists(),
            "test would overwrite a real analyst_keys.txt"
        );
        std::fs::write(&file, "test-key-0123456789abcdef Test Analyst\n").unwrap();
        let app = Router::new()
            .route(
                "/api/review",
                post(|who: Option<Extension<AnalystId>>| async move {
                    who.map(|Extension(a)| a.0).unwrap_or_default()
                }),
            )
            .layer(middleware::from_fn(guard_middleware));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                l,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let req = |key: &str| {
            format!(
                "POST /api/review HTTP/1.1\r\nHost: localhost\r\nX-Multron-Dashboard: 1\r\n{key}Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
        };
        let full = |raw: String| async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(raw.as_bytes()).await.unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            out
        };
        let no_key = full(req("")).await;
        let bad_key = full(req("X-Multron-Analyst-Key: wrong-key-0123456789\r\n")).await;
        let good = full(req("X-Multron-Analyst-Key: test-key-0123456789abcdef\r\n")).await;
        let _ = std::fs::remove_file(&file);
        assert!(no_key.starts_with("HTTP/1.1 401"), "{no_key}");
        assert!(bad_key.starts_with("HTTP/1.1 401"), "{bad_key}");
        assert!(
            good.starts_with("HTTP/1.1 200") && good.ends_with("Test Analyst"),
            "{good}"
        );
    }

    #[test]
    fn edr_telemetry_right_click_inspection_wired() {
        assert!(DASHBOARD_HTML.contains("edrInspectDlg"));
        assert!(DASHBOARD_HTML.contains("window.edrInspectRow"));
        for row in [
            "#haEdrThreatRows tr[data-edr-kind]",
            "#haEdrBehaviorRows tr[data-edr-kind]",
            "#haEdrEventRows tr[data-edr-kind]",
            "#haEdrKillchainRows tr[data-edr-kind]",
            "#haEdrFlowRows tr[data-edr-kind]",
            "#haEdrSysopRows tr[data-edr-kind]",
            "#haEdrSysReportRows tr[data-edr-kind]",
        ] {
            assert!(
                DASHBOARD_HTML.contains(row),
                "missing right-click selector {row}"
            );
        }
        assert!(DASHBOARD_HTML.contains("haEdrViewKillchain"));
        for action in [
            "edr-inspect",
            "edr-copyjson",
            "edr-copypath",
            "edr-copyname",
            "edr-copyip",
            "edr-copycmd",
            "edr-copydst",
            "edr-filterpid",
            "edr-filtermachine",
            "edr-mark-fp",
            "edr-mark-tp",
            "edr-mark-tn",
            "edr-mark-unknown",
            "buildFileItems",
        ] {
            assert!(
                DASHBOARD_HTML.contains(action),
                "missing EDR context action {action}"
            );
        }
        for wired in [
            "/api/v1/edr/telemetry/machines",
            "edrMachineIpDisplay",
            "edrMachineIpHtml",
            "extractEventPath",
            "extractEventName",
            "edrDeepSha",
        ] {
            assert!(
                DASHBOARD_HTML.contains(wired),
                "missing EDR machine/IP wiring {wired}"
            );
        }
    }
}
