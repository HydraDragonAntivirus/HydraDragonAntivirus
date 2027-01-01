//! Hydra Dragon Antivirus Search Engine - Rust CLI.
//!
//! A CLI-only port of the Python `antivirus.py` / `post_script.py` /
//! `MLWeb.py` / `splitfile.py` toolset with three additions:
//!   * BinaryFuse32 (`.xf`) membership filters for the HydraDragonAntivirus
//!     blacklists / whitelists,
//!   * the HydraDragon URL machine learning model (`url_trees_compact.json`),
//!   * no GUI, no Python, no NLTK - one `hdse.exe`.

mod filters;
mod iputil;
mod post;
mod report;
mod scan;
mod seeds;
mod settings;
mod split;
mod urlml;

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
        ),
        Cmd::Classify {
            items,
            file,
            threshold,
            csv,
        } => cmd_classify(&cfg, &base, items, file.as_deref(), *threshold, *csv),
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

    let opts = scan::ScanOptions {
        max_threads: threads.unwrap_or(cfg.MaxThreads),
        time_limit: Duration::from_secs(limit_secs.unwrap_or(cfg.ScanTimeLimitSeconds)),
        fraction: fraction.unwrap_or(cfg.ScanFraction),
        prioritize: cfg.PrioritizeByReferences,
        randomize: cfg.RandomizeQueue,
        url_ml: model.is_some(),
        url_ml_threshold: cfg.UrlMlThreshold as f32,
        skip_whitelisted: cfg.SkipWhitelistedSeeds,
        flush_every: flush_every.unwrap_or(cfg.FlushEvery),
        dry_run,
        quiet: false,
        max_discover: max_discover.unwrap_or(0),
    };

    let state = scan::ScanState::new(cfg.clone(), filters, model, reporter, opts);
    *state.interner.lock().unwrap() = interner;

    let summary = scan::run_scan(state.clone(), seeds_list);
    let counts = state.reporter.lock().unwrap().bucket_counts();
    let mut out = format!(
        "scan finished: {summary}\nreports written to {}\n",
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
    let _ = filters.url_is_whitelisted("");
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
