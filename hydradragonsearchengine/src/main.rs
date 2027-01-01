//! Hydra Dragon Antivirus Search Engine - Rust CLI.
//!
//! A CLI-only port of the Python `antivirus.py` / `post_script.py` /
//! `MLWeb.py` / `splitfile.py` toolset with three additions:
//!   * BinaryFuse32 (`.xf`) membership filters for the HydraDragonAntivirus
//!     blacklists / whitelists,
//!   * the HydraDragon URL machine learning model (`url_trees_compact.json`),
//!   * no GUI, no Python, no NLTK - one `hdse.exe`.

mod cloud;
mod filters;
mod iputil;
mod jsml;
mod post;
mod report;
mod samples;
mod scan;
mod seeds;
mod settings;
mod split;
mod urlml;
mod webhooks;

use clap::{Parser, Subcommand};
use filters::FilterSet;
use seeds::Interner;
use settings::{default_domain_blacklist_files, default_domain_whitelist_files, Settings};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(
    name = "hdse",
    version,
    about = "Hydra Dragon Antivirus Search Engine - zero-day malicious IP/URL discovery (Rust CLI)",
    long_about = None
)]
struct Cli {
    /// settings.json (defaults to ./settings/settings.json when present)
    #[arg(long, global = true)]
    settings: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Build the BinaryFuse32 .xf filters from the HydraDragon lists
    Filters {
        /// Directory with the HydraDragon blacklist/whitelist CSVs
        #[arg(long)]
        input_dir: Option<PathBuf>,
        /// Where the .xf files are written
        #[arg(long)]
        filters_dir: Option<PathBuf>,
    },
    /// Run the deep recursive scan (the main command)
    Scan {
        /// Override ScanTimeLimitSeconds
        #[arg(long)]
        limit_secs: Option<u64>,
        /// Override MaxThreads
        #[arg(long)]
        threads: Option<usize>,
        /// Only scan this fraction of the seeds (0..1)
        #[arg(long)]
        fraction: Option<f64>,
        /// Stop after loading this many unique seeds (0 = unlimited)
        #[arg(long)]
        max_seeds: Option<usize>,
        /// Stop after discovering this many new IPs (0 = unlimited)
        #[arg(long)]
        max_discover: Option<usize>,
        /// Do not use the URL machine learning model
        #[arg(long)]
        no_url_ml: bool,
        /// Flood the queue and exit without any network request
        #[arg(long)]
        dry_run: bool,
        /// Flush the CSV reports every N results (0 = only at the end)
        #[arg(long)]
        flush_every: Option<usize>,
        /// Do not download the malicious payloads (no URLhaus samples)
        #[arg(long)]
        no_download: bool,
        /// Send collected samples / flagged URLs to the VirusKov cloud API
        #[arg(long)]
        cloud: bool,
    },
    /// Score a JavaScript file with the JS model (+ static deobfuscation)
    Js {
        file: PathBuf,
        /// Print the deobfuscated source
        #[arg(long)]
        show: bool,
    },
    /// VirusKov cloud API (ping / URL verdict / sample upload)
    Cloud {
        /// What to do: ping, url <url>, or file <path>
        action: String,
        /// URL or file path for the url / file actions
        target: Option<String>,
    },
    /// Download a malicious payload and record it in URLhaus format
    Download {
        url: String,
        /// Extra tag for the URLhaus row
        #[arg(long)]
        tag: Option<String>,
    },
    /// Score URLs / domains / IPs with the URL machine learning model
    Classify {
        items: Vec<String>,
        /// Score every URL of a text file instead
        #[arg(long)]
        file: Option<PathBuf>,
        /// Only print items at or above this probability
        #[arg(long, default_value_t = 0.0)]
        threshold: f32,
        /// Print a machine readable CSV
        #[arg(long)]
        csv: bool,
    },
    /// Find Telegram/Discord/Slack/Teams webhook API endpoints
    Webhooks {
        /// Text or URL to inspect
        items: Vec<String>,
        /// Read the content from a local file instead
        #[arg(long)]
        file: Option<PathBuf>,
        /// Fetch the URL and inspect its body
        #[arg(long)]
        fetch: bool,
    },
    /// Post processing: FilteredBulkReport.csv + AbuseIPDB_Report.csv
    Post,
    /// Split a large report into <N> MB parts
    Split {
        file: PathBuf,
        #[arg(long, default_value_t = 99.5)]
        chunk_size_mb: f64,
    },
    /// Check IPs against the blacklist / whitelist filters
    Check {
        items: Vec<String>,
        /// Read IPs from a text/CSV file instead
        #[arg(long)]
        file: Option<PathBuf>,
    },
}

fn main() {
    let cli = Cli::parse();
    let settings_path = cli
        .settings
        .clone()
        .or_else(|| {
            let p = PathBuf::from("settings/settings.json");
            p.exists().then_some(p)
        });

    // Relative paths in settings.json are resolved against the directory that
    // holds the settings file. Canonicalising it keeps `../..` paths working.
    let base = settings_path
        .as_ref()
        .and_then(|p| p.parent())
        .map(|d| std::fs::canonicalize(d).unwrap_or_else(|_| d.to_path_buf()))
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    let cfg = match settings_path.as_ref() {
        Some(p) if p.exists() => match Settings::load(p) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[error] {e}");
                std::process::exit(2);
            }
        },
        _ => {
            eprintln!("[info] no settings.json found - using built-in defaults");
            Settings::default()
        }
    };

    let result = match &cli.cmd {
        Cmd::Filters {
            input_dir,
            filters_dir,
        } => cmd_filters(&cfg, &base, input_dir.clone(), filters_dir.clone()),
        Cmd::Scan {
            limit_secs,
            threads,
            fraction,
            max_seeds,
            max_discover,
            no_url_ml,
            dry_run,
            flush_every,
            no_download,
            cloud,
        } => cmd_scan(
            &cfg,
            &base,
            *limit_secs,
            *threads,
            *fraction,
            *max_seeds,
            *max_discover,
            *no_url_ml,
            *dry_run,
            *flush_every,
            *no_download,
            *cloud,
        ),
        Cmd::Js { file, show } => cmd_js(&cfg, &base, file, *show),
        Cmd::Cloud { action, target } => cmd_cloud(&cfg, &base, action, target.as_deref()),
        Cmd::Download { url, tag } => cmd_download(&cfg, &base, url, tag.as_deref()),
        Cmd::Classify {
            items,
            file,
            threshold,
            csv,
        } => cmd_classify(&cfg, &base, items, file.as_deref(), *threshold, *csv),
        Cmd::Webhooks { items, file, fetch } => {
            cmd_webhooks(&cfg, &base, items, file.as_deref(), *fetch)
        }
        Cmd::Post => cmd_post(&cfg, &base),
        Cmd::Split {
            file,
            chunk_size_mb,
        } => split::split_file(file, *chunk_size_mb),
        Cmd::Check { items, file } => cmd_check(&cfg, &base, items, file.as_deref()),
    };

    match result {
        Ok(msg) => println!("{msg}"),
        Err(e) => {
            eprintln!("[error] {e}");
            std::process::exit(1);
        }
    }
}

/// Windows `canonicalize` returns an extended-length path (`\\?\C:\...`);
/// strip that prefix so printed paths stay readable.
pub fn disp(p: &Path) -> String {
    let s = p.display().to_string();
    match s.strip_prefix(r"\\?\") {
        Some(rest) => rest.to_string(),
        None => s,
    }
}

fn dirs(cfg: &Settings, base: &Path) -> (PathBuf, PathBuf, PathBuf) {
    (
        Settings::resolve(base, &cfg.InputDir),
        Settings::resolve(base, &cfg.FiltersDir),
        Settings::resolve(base, &cfg.ReportsDir),
    )
}

/// Split the configured input lists into the blacklist and whitelist file sets.
fn list_sets(cfg: &Settings, input_dir: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut black = Vec::new();
    let mut white = Vec::new();
    for entry in &cfg.InputFiles {
        let files = seeds::resolve_list_files(input_dir, &entry.filename);
        if entry.category.eq_ignore_ascii_case("whitelist") {
            white.extend(files);
        } else {
            black.extend(files);
        }
    }
    (black, white)
}

fn domain_list_sets(cfg: &Settings, input_dir: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let bl: Vec<String> = if cfg.DomainBlacklistFiles.is_empty() {
        default_domain_blacklist_files()
    } else {
        cfg.DomainBlacklistFiles.clone()
    };
    let wl: Vec<String> = if cfg.DomainWhitelistFiles.is_empty() {
        default_domain_whitelist_files()
    } else {
        cfg.DomainWhitelistFiles.clone()
    };
    let existing = |names: Vec<String>| -> Vec<PathBuf> {
        names
            .into_iter()
            .map(|n| input_dir.join(n))
            .filter(|p| p.exists())
            .collect()
    };
    (existing(bl), existing(wl))
}

fn load_filters(cfg: &Settings, base: &Path, force_build: bool) -> Result<FilterSet, String> {
    let (input_dir, filters_dir, _) = dirs(cfg, base);
    let (ip_bl, ip_wl) = list_sets(cfg, &input_dir);
    let (dom_bl, dom_wl) = domain_list_sets(cfg, &input_dir);
    FilterSet::load_or_build(
        &filters_dir,
        &input_dir,
        &ip_bl,
        &ip_wl,
        &dom_bl,
        &dom_wl,
        &Settings::resolve(base, &cfg.UrlWhitelistXf),
        force_build,
    )
}

fn cmd_filters(
    cfg: &Settings,
    base: &Path,
    input_dir: Option<PathBuf>,
    filters_dir: Option<PathBuf>,
) -> Result<String, String> {
    let (def_in, def_filters, _) = dirs(cfg, base);
    let input_dir = input_dir.unwrap_or(def_in);
    let filters_dir = filters_dir.unwrap_or(def_filters);
    let (ip_bl, ip_wl) = list_sets(cfg, &input_dir);
    let (dom_bl, dom_wl) = domain_list_sets(cfg, &input_dir);

    let mut lines = Vec::new();
    for (out, lists, label) in [
        ("ip_blacklist.xf", &ip_bl, "ip_blacklist"),
        ("ip_whitelist.xf", &ip_wl, "ip_whitelist"),
        ("domain_blacklist.xf", &dom_bl, "domain_blacklist"),
        ("domain_whitelist.xf", &dom_wl, "domain_whitelist"),
    ] {
        let path = filters_dir.join(out);
        match filters::build_one(&path, lists, label) {
            Ok(()) => lines.push(format!("  {label}: {} (BinaryFuse32)", disp(&path))),
            Err(e) => lines.push(format!("  {label}: skipped ({e})")),
        }
    }
    Ok(format!(
        "filters in {}\n{}",
        filters_dir.display(),
        lines.join("\n")
    ))
}

#[allow(clippy::too_many_arguments)]
fn cmd_scan(
    cfg: &Settings,
    base: &Path,
    limit_secs: Option<u64>,
    threads: Option<usize>,
    fraction: Option<f64>,
    max_seeds: Option<usize>,
    max_discover: Option<usize>,
    no_url_ml: bool,
    dry_run: bool,
    flush_every: Option<usize>,
    no_download: bool,
    cloud_flag: bool,
) -> Result<String, String> {
    let (input_dir, _filters_dir, reports_dir) = dirs(cfg, base);
    if !input_dir.exists() {
        return Err(format!(
            "input directory not found: {} (set InputDir in settings.json)",
            disp(&input_dir)
        ));
    }

    let filters = load_filters(cfg, base, false)?;

    let model = if cfg.UrlMlEnabled && !no_url_ml {
        let p = Settings::resolve(base, &cfg.UrlModelPath);
        match urlml::UrlModel::load(&p) {
            Ok(m) => {
                println!(
                    "[urlml] loaded {} trees from {}",
                    m.tree_count(),
                    disp(&p)
                );
                Some(m)
            }
            Err(e) => {
                eprintln!("[warn] URL model unavailable ({e}) - URL ML disabled");
                None
            }
        }
    } else {
        None
    };

    let js_model = match jsml::JsModel::load(&Settings::resolve(base, &cfg.JsModelPath)) {
        Some(m) => {
            println!("[jsml] loaded {}", disp(&Settings::resolve(base, &cfg.JsModelPath)));
            Some(m)
        }
        None => {
            eprintln!("[warn] JS model unavailable - script payloads fall back to the URL score");
            None
        }
    };

    let cloud = if cfg.CloudEnabled || cloud_flag {
        let c = std::sync::Arc::new(cloud::CloudClient::new(&cfg.CloudApiBase));
        println!("[cloud] VirusKov API: {}", c.base());
        Some(c)
    } else {
        None
    };

    let mut interner = Interner::new();
    let (seeds_list, stats) = seeds::load_seeds(
        &input_dir,
        &cfg.InputFiles,
        &mut interner,
        max_seeds.unwrap_or(cfg.MaxSeeds),
        cfg.SkipWhitelistedSeeds,
    );
    println!(
        "[seeds] loaded {} unique seeds ({} whitelist, {} merged duplicates, {} non-IP lines skipped{})",
        stats.unique_seeds,
        stats.whitelist_seeds,
        stats.duplicates,
        stats.skipped_not_ip,
        if stats.capped { ", capped" } else { "" }
    );
    if seeds_list.is_empty() {
        return Err("no seeds loaded - check InputDir / InputFiles".to_string());
    }

    let outputs = if cfg.OutputFiles.is_empty() {
        settings::default_output_files()
    } else {
        cfg.OutputFiles.clone()
    };
    let reporter = report::Reporter::new(&reports_dir, &outputs);

    let samples_dir = Settings::resolve(base, &cfg.SamplesDir);
    let samples = samples::SampleStore::new(
        &samples_dir,
        cfg.DownloadSamples && !no_download,
        cfg.MaxSampleBytes,
    );
    if samples.enabled {
        println!(
            "[samples] malicious payloads -> {} (URLhaus CSV: urlhaus_urls.csv / urlhaus_payloads.csv)",
            disp(&samples_dir)
        );
    }
    let webhook_log = webhooks::WebhookLog::new(&reports_dir, cfg.ReportWebhooks);

    let opts = scan::ScanOptions {
        max_threads: threads.unwrap_or(cfg.MaxThreads),
        time_limit: Duration::from_secs(limit_secs.unwrap_or(cfg.ScanTimeLimitSeconds)),
        fraction: fraction.unwrap_or(cfg.ScanFraction),
        prioritize: cfg.PrioritizeByReferences,
        randomize: cfg.RandomizeQueue,
        url_ml: model.is_some(),
        url_ml_threshold: cfg.UrlMlThreshold as f32,
        url_ml_download_threshold: cfg.UrlMlDownloadThreshold as f32,
        js_ml_threshold: cfg.JsMlThreshold as f32,
        skip_whitelisted: cfg.SkipWhitelistedSeeds,
        flush_every: flush_every.unwrap_or(cfg.FlushEvery),
        dry_run,
        quiet: false,
        max_discover: max_discover.unwrap_or(0),
    };

    let state = scan::ScanState::new(
        cfg.clone(),
        filters,
        model,
        reporter,
        samples,
        webhook_log,
        js_model,
        cloud,
        opts,
    );
    *state.interner.lock().unwrap() = interner;

    let summary = scan::run_scan(state.clone(), seeds_list);
    let counts = state.reporter.lock().unwrap().bucket_counts();
    let mut out = format!(
        "scan finished: {summary}\npayloads downloaded (URLhaus samples): {}\nwebhook API endpoints found: {}\nreports written to {}\n",
        state.downloaded.load(std::sync::atomic::Ordering::Relaxed),
        state.webhook_hits.load(std::sync::atomic::Ordering::Relaxed),
        disp(&reports_dir)
    );
    for (bucket, n) in counts {
        out.push_str(&format!("  {bucket}: {n}\n"));
    }
    Ok(out)
}

fn cmd_classify(
    cfg: &Settings,
    base: &Path,
    items: &[String],
    file: Option<&Path>,
    threshold: f32,
    csv_out: bool,
) -> Result<String, String> {
    let path = Settings::resolve(base, &cfg.UrlModelPath);
    let model = urlml::UrlModel::load(&path)?;
    let mut urls: Vec<String> = items.to_vec();
    if let Some(f) = file {
        urls.extend(seeds::read_url_file(f));
    }
    if urls.is_empty() {
        return Err("nothing to classify: pass URLs or --file <list>".to_string());
    }
    let mut out = String::new();
    if csv_out {
        out.push_str("url,probability,verdict\n");
    }
    let mut flagged = 0usize;
    for u in &urls {
        let p = model.probability(u);
        let verdict = if p >= threshold { "MALICIOUS" } else { "BENIGN" };
        if p >= threshold {
            flagged += 1;
        }
        if csv_out {
            out.push_str(&format!("\"{}\",{:.4},{}\n", u.replace('"', "'"), p, verdict));
        } else {
            out.push_str(&format!("{:.4}\t{}\t{}\n", p, verdict, u));
        }
    }
    out.push_str(&format!(
        "{} URL(s) scored, {} at or above the {:.2} threshold",
        urls.len(),
        flagged,
        threshold
    ));
    Ok(out)
}

fn cmd_download(cfg: &Settings, base: &Path, url: &str, tag: Option<&str>) -> Result<String, String> {
    let samples_dir = Settings::resolve(base, &cfg.SamplesDir);
    let store = samples::SampleStore::new(&samples_dir, true, cfg.MaxSampleBytes);
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(std::time::Duration::from_secs(10))
        .timeout_read(std::time::Duration::from_secs(cfg.RequestTimeout.max(10.0) as u64))
        .user_agent("HydraDragonAntivirusSearchEngine/0.2 (Rust CLI)")
        .build();
    // A 4xx/5xx answer is still a response we can record, not a failure.
    let resp = match agent.get(url).call() {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(e) => return Err(format!("request failed for {url}: {e}")),
    };
    let status = resp.status();
    let mime = resp
        .header("content-type")
        .unwrap_or("application/octet-stream")
        .to_string();
    let mut body = Vec::new();
    use std::io::Read;
    resp.into_reader()
        .take(cfg.MaxSampleBytes as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|e| format!("read failed: {e}"))?;
    if body.len() > cfg.MaxSampleBytes {
        return Err(format!(
            "payload is larger than MaxSampleBytes ({})",
            cfg.MaxSampleBytes
        ));
    }
    let kind = samples::detect_kind(&body, url).unwrap_or(samples::PayloadKind::Binary);
    let host = iputil::url_host(url).unwrap_or_default();
    let meta = samples::SampleMeta {
        url: url.to_string(),
        source_ip: host.clone(),
        verdict: "Manual download".to_string(),
        url_status: if (200..400).contains(&status) { "online" } else { "offline" },
        tags: tag.unwrap_or("hydradragon").to_string(),
        threat: "malware_download",
        mime,
        file_name: url
            .split(['?', '#'])
            .next()
            .and_then(|u| u.rsplit('/').next())
            .unwrap_or("payload")
            .to_string(),
    };
    let saved = store
        .save(&body, kind, &meta)
        .ok_or_else(|| "payload was empty, too large or could not be written".to_string())?;
    store.record_url(
        url,
        meta.url_status,
        "malware_download",
        &meta.tags,
    );
    Ok(format!(
        "saved {} ({} bytes, type {})
sha256: {}
md5:    {}
sha1:   {}
URLhaus CSV: {}",
        disp(Path::new(&saved.path)),
        saved.size,
        kind.extension(),
        saved.sha256,
        saved.md5,
        saved.sha1,
        disp(&samples_dir.join("urlhaus_urls.csv"))
    ))
}

fn cmd_webhooks(
    cfg: &Settings,
    base: &Path,
    items: &[String],
    file: Option<&Path>,
    fetch: bool,
) -> Result<String, String> {
    let (_, _, reports_dir) = dirs(cfg, base);
    let log = webhooks::WebhookLog::new(&reports_dir, true);
    let mut sources: Vec<(String, String)> = Vec::new(); // (source label, text)

    if let Some(f) = file {
        let text = std::fs::read_to_string(f).map_err(|e| format!("cannot read {}: {e}", f.display()))?;
        sources.push((f.display().to_string(), text));
    }
    for it in items {
        if fetch || it.starts_with("http://") || it.starts_with("https://") {
            let agent = ureq::AgentBuilder::new()
                .timeout_connect(std::time::Duration::from_secs(10))
                .timeout_read(std::time::Duration::from_secs(cfg.RequestTimeout.max(10.0) as u64))
                .user_agent("HydraDragonAntivirusSearchEngine/0.2 (Rust CLI)")
                .build();
            let resp = match agent.get(it).call() {
                Ok(r) => r,
                Err(ureq::Error::Status(_, r)) => r,
                Err(e) => {
                    eprintln!("[warn] {it}: {e}");
                    continue;
                }
            };
            let mut body = Vec::new();
            use std::io::Read;
            let _ = resp.into_reader().take(2 * 1024 * 1024).read_to_end(&mut body);
            sources.push((it.clone(), String::from_utf8_lossy(&body).to_string()));
        } else {
            sources.push(("(inline)".to_string(), it.clone()));
        }
    }

    let mut out = String::new();
    let mut total = 0usize;
    for (label, text) in &sources {
        let hits = webhooks::extract(text);
        for h in &hits {
            log.record(label, label, h);
            out.push_str(&format!("{}	{}	{}
", h.kind.name(), webhooks::redact(&h.value), label));
            total += 1;
        }
    }
    out.push_str(&format!(
        "{total} webhook/API endpoint(s) found; log: {}",
        disp(&reports_dir.join("webhooks.csv"))
    ));
    Ok(out)
}

fn cmd_js(cfg: &Settings, base: &Path, file: &Path, show: bool) -> Result<String, String> {
    let src = std::fs::read_to_string(file)
        .map_err(|e| format!("cannot read {}: {e}", file.display()))?;
    let model = jsml::JsModel::load(&Settings::resolve(base, &cfg.JsModelPath));
    if model.is_none() {
        return Err(format!(
            "JS model not found: {}",
            disp(&Settings::resolve(base, &cfg.JsModelPath))
        ));
    }
    let a = jsml::analyze(&src, model.as_ref());
    let verdict = if a.best_probability >= cfg.JsMlThreshold as f32 {
        "MALICIOUS"
    } else {
        "BENIGN"
    };
    let mut out = format!(
        "{}
  raw    : {}
  deob   : {}
  best   : {:.4} -> {verdict} (threshold {:.2})
  deobfuscated: {} ({} bytes, {} iterations, {} modifications, converged {})
",
        file.display(),
        a.raw_probability.map(|p| format!("{p:.4}")).unwrap_or_else(|| "n/a".into()),
        a.deob_probability.map(|p| format!("{p:.4}")).unwrap_or_else(|| "n/a".into()),
        a.best_probability,
        cfg.JsMlThreshold,
        a.deobfuscated,
        a.deob_bytes,
        a.iterations,
        a.modifications,
        a.converged,
    );
    if show {
        if let Some(code) = jsml::deobfuscate(&src) {
            out.push_str("\n--- deobfuscated source ---\n");
            out.push_str(&code.chars().take(20000).collect::<String>());
            out.push('\n');
        } else {
            out.push_str("\n(no deobfuscation applied)\n");
        }
    }
    Ok(out)
}

fn cmd_cloud(cfg: &Settings, _base: &Path, action: &str, target: Option<&str>) -> Result<String, String> {
    let client = cloud::CloudClient::new(&cfg.CloudApiBase);
    match action.to_ascii_lowercase().as_str() {
        "ping" => client.ping().map(|r| format!("viruskov api: {r}")),
        "url" | "scan-url" => {
            let url = target.ok_or("usage: hdse cloud url <url>")?;
            let v = client.scan_url(url, None)?;
            Ok(v.to_string())
        }
        "file" | "upload" => {
            let path = Path::new(target.ok_or("usage: hdse cloud file <path>")?);
            let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            let sha = {
                use sha2::{Digest, Sha256};
                let d = Sha256::digest(&bytes);
                d.iter().map(|b| format!("{b:02x}")).collect::<String>()
            };
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("sample");
            let v = client.upload_sample(&sha, name, "Manual upload", "", &bytes)?;
            Ok(format!("sha256 {sha}
{v}"))
        }
        other => Err(format!("unknown cloud action `{other}` (use: ping, url <url>, file <path>)")),
    }
}

fn cmd_post(cfg: &Settings, base: &Path) -> Result<String, String> {
    let (_, filters_dir, reports_dir) = dirs(cfg, base);
    post::run(cfg, &reports_dir, &filters_dir)
}

fn cmd_check(cfg: &Settings, base: &Path, items: &[String], file: Option<&Path>) -> Result<String, String> {
    let filters = load_filters(cfg, base, false)?;
    let mut ips: Vec<String> = items.to_vec();
    if let Some(f) = file {
        match filters::read_list_column(f) {
            Ok(mut v) => ips.append(&mut v),
            Err(e) => return Err(format!("cannot read {}: {e}", f.display())),
        }
    }
    if ips.is_empty() {
        return Err("nothing to check: pass IPs or --file <list>".to_string());
    }
    let mut counts: HashMap<&str, usize> = HashMap::new();
    let mut out = String::new();
    for raw in &ips {
        let ip = raw.trim();
        if ip.is_empty() {
            continue;
        }
        let (verdict, known) = if filters.ip_is_whitelisted(ip) {
            ("WHITELIST", true)
        } else if filters.ip_is_blacklisted(ip) {
            ("BLACKLIST", true)
        } else {
            ("UNKNOWN", false)
        };
        *counts.entry(verdict).or_insert(0) += 1;
        out.push_str(&format!("{ip}\t{verdict}\t{}\n", known as u8));
    }
    out.push_str(&format!(
        "checked {} entr(ies): {}",
        ips.len(),
        counts
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(" ")
    ));
    Ok(out)
}
