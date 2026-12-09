//! 4-mode benchmark & exact parity verification for the Argon and Boyer–Moore
//! optimizations ported from ClamAV PR #1:
//!   https://github.com/wmetcalf/clamav/pull/1 (`0476b6103`)
//!
//! Modes compared:
//!   - `stock`    : argon_matcher=false, optimize_boyer_moore=false
//!   - `argon`    : argon_matcher=true,  optimize_boyer_moore=false
//!   - `bm`       : argon_matcher=false, optimize_boyer_moore=true
//!   - `argon+bm` : argon_matcher=true,  optimize_boyer_moore=true
//!
//! Default database: `OpenMalwareScannerPortable/database` (98 files, ~112.2 MB).
//!
//! Usage:
//!   cargo run --release --manifest-path OpenEDR/owlyshield_predict/hydradragonclamav/Cargo.toml --example bench_argon_bm -- --database OpenMalwareScannerPortable/database

use hydradragonclamav::{Engine, MatcherOptions, ScanOptions};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

#[derive(Clone, Copy)]
struct ModeSpec {
    name: &'static str,
    matcher: MatcherOptions,
}

const MODES: [ModeSpec; 4] = [
    ModeSpec {
        name: "stock",
        matcher: MatcherOptions {
            argon_matcher: false,
            optimize_boyer_moore: false,
        },
    },
    ModeSpec {
        name: "argon",
        matcher: MatcherOptions {
            argon_matcher: true,
            optimize_boyer_moore: false,
        },
    },
    ModeSpec {
        name: "bm",
        matcher: MatcherOptions {
            argon_matcher: false,
            optimize_boyer_moore: true,
        },
    },
    ModeSpec {
        name: "argon+bm",
        matcher: MatcherOptions {
            argon_matcher: true,
            optimize_boyer_moore: true,
        },
    },
];

struct Sample {
    label: String,
    data: Vec<u8>,
}

fn find_repo_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for anc in manifest_dir.ancestors() {
        if anc.join("OpenMalwareScannerPortable").is_dir() {
            return anc.to_path_buf();
        }
    }
    env::current_dir().unwrap_or(manifest_dir)
}

fn resolve_database(arg: Option<&str>, root: &Path) -> PathBuf {
    if let Some(p) = arg {
        let pb = PathBuf::from(p);
        if pb.is_dir() {
            return pb;
        }
        let joined = root.join(p);
        if joined.is_dir() {
            return joined;
        }
        return pb;
    }
    root.join("OpenMalwareScannerPortable").join("database")
}

fn prng_bytes(seed_init: u64, len: usize) -> Vec<u8> {
    let mut x = seed_init;
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let bytes = x.to_le_bytes();
        let n = chunk.len();
        chunk.copy_from_slice(&bytes[..n]);
    }
    out
}

fn build_corpus(root: &Path) -> Vec<Sample> {
    let mut samples = Vec::new();
    let real_candidates = [
        (
            "DLLs/kernel32.dll",
            root.join("OpenMalwareScannerPortable/DLLs/kernel32.dll"),
        ),
        (
            "DLLs/KernelBase.dll",
            root.join("OpenMalwareScannerPortable/DLLs/KernelBase.dll"),
        ),
        (
            "DLLs/ntdll.dll",
            root.join("OpenMalwareScannerPortable/DLLs/ntdll.dll"),
        ),
        (
            "sanctum/malware.exe",
            root.join("hydradragon/sanctum_test_malware/malware.exe"),
        ),
        (
            "multron/dashboard.html",
            root.join("OpenEDR/multron_server_rs/src/dashboard.html"),
        ),
        (
            "hdc/README.md",
            root.join("OpenEDR/owlyshield_predict/hydradragonclamav/README.md"),
        ),
        (
            "hdc/Cargo.lock",
            root.join("OpenEDR/owlyshield_predict/hydradragonclamav/Cargo.lock"),
        ),
        (
            "hdc/scanner.rs",
            root.join("OpenEDR/owlyshield_predict/hydradragonclamav/src/scanner.rs"),
        ),
    ];
    for (label, path) in real_candidates {
        if let Ok(data) = fs::read(&path) {
            samples.push(Sample {
                label: label.to_string(),
                data,
            });
        }
    }

    // Synthetic EICAR + harmless signature-positive/negative PCRE triggers
    // to exercise ordered alert parity on OpenMalwareScannerPortable/database.
    samples.push(Sample {
        label: "synth/eicar.com".to_string(),
        data: b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*".to_vec(),
    });
    samples.push(Sample {
        label: "synth/ndb_hit.txt".to_string(),
        data: b"donotfindme ... hkcr:\\installer ... screenconnect ...".to_vec(),
    });
    let mut pcre_pos = Vec::with_capacity(800);
    pcre_pos.extend_from_slice(b"XPDS");
    pcre_pos.extend(std::iter::repeat_n(b'A', 764));
    pcre_pos.extend_from_slice(b"\x00\x00Z");
    samples.push(Sample {
        label: "synth/pcre_pos.bin".to_string(),
        data: pcre_pos,
    });
    let mut pcre_neg = Vec::with_capacity(800);
    pcre_neg.extend_from_slice(b"XPDS");
    pcre_neg.extend(std::iter::repeat_n(b'A', 764));
    pcre_neg.extend_from_slice(b"\x00\x00\x01");
    samples.push(Sample {
        label: "synth/pcre_neg.bin".to_string(),
        data: pcre_neg,
    });

    // Synthetic clean binaries (512 KiB and 2 MiB)
    samples.push(Sample {
        label: "synth/clean_512k.bin".to_string(),
        data: prng_bytes(0x9e37_79b9_7f4a_7c15, 512 * 1024),
    });
    samples.push(Sample {
        label: "synth/clean_2m.bin".to_string(),
        data: prng_bytes(0xdead_beef_cafe_babe, 2 * 1024 * 1024),
    });

    // Synthetic HTML + JS script
    let mut html = b"<!doctype html><html><head><title>Bench</title></head><body>\n".to_vec();
    for i in 0..400 {
        html.extend_from_slice(
            format!("<p>Paragraph {i}: benign text content for HTML normalization.</p>\n")
                .as_bytes(),
        );
    }
    html.extend_from_slice(
        b"<script>function demo(x){return x + 'hello';} console.log(demo(1));</script></body></html>",
    );
    samples.push(Sample {
        label: "synth/clean_page.html".to_string(),
        data: html,
    });

    // Synthetic PE-shaped buffer (MZ + PE header + padding)
    let mut pe = vec![0u8; 256 * 1024];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // x64
    pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes()); // optional hdr size
    pe[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
    pe[0xa8..0xac].copy_from_slice(&0x1000u32.to_le_bytes());
    samples.push(Sample {
        label: "synth/clean_pe.bin".to_string(),
        data: pe,
    });

    // Synthetic text/script buffer with common trigger keywords (stresses PCRE + AC guards)
    let mut script = Vec::with_capacity(256 * 1024);
    for i in 0..2500 {
        script.extend_from_slice(
            format!(
                "var item_{i} = 'powershell CreateObject WScript.Shell eval document.write http://example.invalid/{i}';\n"
            )
            .as_bytes(),
        );
    }
    samples.push(Sample {
        label: "synth/script_keywords.js".to_string(),
        data: script,
    });

    samples
}

fn memory_mb() -> (f64, f64) {
    #[cfg(windows)]
    {
        #[repr(C)]
        struct ProcessMemoryCounters {
            cb: u32,
            page_fault_count: u32,
            peak_working_set_size: usize,
            working_set_size: usize,
            quota_peak_paged_pool_usage: usize,
            quota_paged_pool_usage: usize,
            quota_peak_non_paged_pool_usage: usize,
            quota_non_paged_pool_usage: usize,
            pagefile_usage: usize,
            peak_pagefile_usage: usize,
        }
        unsafe extern "system" {
            fn GetCurrentProcess() -> isize;
            fn K32GetProcessMemoryInfo(
                process: isize,
                counters: *mut ProcessMemoryCounters,
                cb: u32,
            ) -> i32;
        }
        unsafe {
            let mut c: ProcessMemoryCounters = std::mem::zeroed();
            c.cb = std::mem::size_of::<ProcessMemoryCounters>() as u32;
            if K32GetProcessMemoryInfo(GetCurrentProcess(), &mut c, c.cb) != 0 {
                return (
                    c.peak_working_set_size as f64 / (1024.0 * 1024.0),
                    c.working_set_size as f64 / (1024.0 * 1024.0),
                );
            }
        }
    }
    (0.0, 0.0)
}

struct ModeResult {
    name: String,
    load_ms: u128,
    peak_rss_mb: f64,
    steady_rss_mb: f64,
    median_scan_ms: f64,
    mean_scan_ms: f64,
    total_mb: f64,
    guard_groups: usize,
    guard_bytes: usize,
    seed_bitmaps: usize,
    pcre_summary: String,
    alerts: Vec<String>,
}

fn run_single_mode(spec: ModeSpec, db_path: &Path, iters: usize) -> ModeResult {
    let root = find_repo_root();
    let corpus = build_corpus(&root);
    let total_bytes: usize = corpus.iter().map(|s| s.data.len()).sum();
    let total_mb = total_bytes as f64 / (1024.0 * 1024.0);

    let t_load = Instant::now();
    let (engine, _report) = Engine::from_database_dir_with_options(db_path, spec.matcher)
        .expect("failed to load database");
    let load_ms = t_load.elapsed().as_millis();

    let (guard_groups, guard_bytes) = engine.guard_group_stats();
    let (seed_bitmaps, _) = engine.seed_bitmap_stats();
    let seed_density = engine.seed_bitmap_density_pct();
    let pcre_summary = match engine.argon_pcre_stats() {
        Some(s) => format!(
            "total={} port={} atom={} set={} alias={}",
            s.total_pcres,
            s.portable_count,
            s.atom_gate_covered,
            s.regex_set_covered,
            s.aliases_deduped
        ),
        None => "off".to_string(),
    };

    let scan_opts = ScanOptions {
        argon_matcher: spec.matcher.argon_matcher,
        optimize_boyer_moore: spec.matcher.optimize_boyer_moore,
        ..ScanOptions::default()
    };

    // Warmup + collect exact ordered alerts + per-file timing
    let mut alerts = Vec::new();
    let mut per_file_ms: Vec<(String, f64, usize)> = Vec::with_capacity(corpus.len());
    for sample in &corpus {
        let hits = engine.scan_bytes_named(&sample.data, &sample.label, scan_opts, &[]);
        for h in hits {
            alerts.push(format!(
                "{}|{}|{:?}|{}|{:?}",
                sample.label, h.name, h.kind, h.object_path, h.view
            ));
        }
    }

    // Timed iterations
    let mut iter_ms = Vec::with_capacity(iters);
    for it in 0..iters {
        let t0 = Instant::now();
        for (idx, sample) in corpus.iter().enumerate() {
            let tf = Instant::now();
            let hits = engine.scan_bytes_named(&sample.data, &sample.label, scan_opts, &[]);
            let fms = tf.elapsed().as_secs_f64() * 1000.0;
            if it == 0 {
                per_file_ms.push((sample.label.clone(), fms, sample.data.len()));
            } else {
                per_file_ms[idx].1 += fms;
            }
            std::hint::black_box(hits);
        }
        iter_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    for item in &mut per_file_ms {
        item.1 /= iters as f64;
    }
    for (lbl, fms, bytes) in &per_file_ms {
        println!("FILE\t{}\t{}\t{:.2}\t{}", spec.name, lbl, fms, bytes);
    }
    println!("SEED_DENSITY\t{}\t{:.2}", spec.name, seed_density);
    iter_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median_scan_ms = iter_ms[iter_ms.len() / 2];
    let mean_scan_ms = iter_ms.iter().sum::<f64>() / iter_ms.len() as f64;
    let (peak_rss_mb, steady_rss_mb) = memory_mb();

    ModeResult {
        name: spec.name.to_string(),
        load_ms,
        peak_rss_mb,
        steady_rss_mb,
        median_scan_ms,
        mean_scan_ms,
        total_mb,
        guard_groups,
        guard_bytes,
        seed_bitmaps,
        pcre_summary,
        alerts,
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut db_arg: Option<String> = None;
    let mut mode_arg = "all".to_string();
    let mut child_mode: Option<String> = None;
    let mut iters = 3usize;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--database" | "-d" => {
                i += 1;
                db_arg = args.get(i).cloned();
            }
            "--mode" => {
                i += 1;
                if let Some(m) = args.get(i) {
                    mode_arg = m.clone();
                }
            }
            "--child-mode" => {
                i += 1;
                child_mode = args.get(i).cloned();
            }
            "--iters" => {
                i += 1;
                if let Some(n) = args.get(i).and_then(|s| s.parse::<usize>().ok()) {
                    iters = n.max(1);
                }
            }
            _ => {}
        }
        i += 1;
    }

    let root = find_repo_root();
    let db_path = resolve_database(db_arg.as_deref(), &root);
    assert!(
        db_path.is_dir(),
        "database directory not found: {}",
        db_path.display()
    );

    if let Some(mname) = child_mode {
        let spec = MODES
            .iter()
            .find(|m| m.name == mname)
            .unwrap_or_else(|| panic!("unknown mode {mname}"));
        let res = run_single_mode(*spec, &db_path, iters);
        println!(
            "RESULT\t{}\t{}\t{:.1}\t{:.1}\t{:.2}\t{:.2}\t{:.2}\t{}\t{}\t{}\t{}",
            res.name,
            res.load_ms,
            res.peak_rss_mb,
            res.steady_rss_mb,
            res.median_scan_ms,
            res.mean_scan_ms,
            res.total_mb,
            res.guard_groups,
            res.guard_bytes,
            res.seed_bitmaps,
            res.pcre_summary
        );
        for a in res.alerts {
            println!("ALERT\t{a}");
        }
        return;
    }

    let selected: Vec<ModeSpec> = if mode_arg == "all" {
        MODES.to_vec()
    } else {
        vec![
            *MODES
                .iter()
                .find(|m| m.name == mode_arg)
                .unwrap_or_else(|| panic!("unknown mode {mode_arg}")),
        ]
    };

    // Preserve any existing .atomfilter.cache beside the database
    let cache_path = db_path.with_file_name(format!(
        "{}.atomfilter.cache",
        db_path.file_name().unwrap().to_string_lossy()
    ));
    let backup_cache = cache_path.with_extension("cache.benchbak");
    let had_cache = cache_path.is_file();
    if had_cache {
        let _ = fs::rename(&cache_path, &backup_cache);
    }

    let verbose = args.iter().any(|a| a == "--verbose" || a == "-v");
    let exe = env::current_exe().expect("current_exe");
    let mut results: Vec<ModeResult> = Vec::new();
    let corpus = build_corpus(&root);
    let total_mb: f64 =
        corpus.iter().map(|s| s.data.len()).sum::<usize>() as f64 / (1024.0 * 1024.0);
    println!(
        "Benchmarking hydradragonclamav (PR #1 wmetcalf/clamav#1 port) on database={} | corpus={} files ({:.2} MiB), iters={}",
        db_path.display(),
        corpus.len(),
        total_mb,
        iters
    );

    for spec in selected {
        // Remove cache between child modes so each mode measures true cold build + Peak RSS
        let _ = fs::remove_file(&cache_path);
        let out = Command::new(&exe)
            .args([
                "--database",
                &db_path.to_string_lossy(),
                "--child-mode",
                spec.name,
                "--iters",
                &iters.to_string(),
            ])
            .output()
            .expect("failed to spawn child benchmark process");
        if !out.status.success() {
            eprintln!(
                "child {} failed ({}): {}",
                spec.name,
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            std::process::exit(1);
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut parsed: Option<ModeResult> = None;
        let mut alerts = Vec::new();
        for line in stdout.lines() {
            if let Some(rest) = line.strip_prefix("RESULT\t") {
                let cols: Vec<&str> = rest.split('\t').collect();
                parsed = Some(ModeResult {
                    name: cols[0].to_string(),
                    load_ms: cols[1].parse().unwrap_or(0),
                    peak_rss_mb: cols[2].parse().unwrap_or(0.0),
                    steady_rss_mb: cols[3].parse().unwrap_or(0.0),
                    median_scan_ms: cols[4].parse().unwrap_or(0.0),
                    mean_scan_ms: cols[5].parse().unwrap_or(0.0),
                    total_mb: cols[6].parse().unwrap_or(0.0),
                    guard_groups: cols[7].parse().unwrap_or(0),
                    guard_bytes: cols[8].parse().unwrap_or(0),
                    seed_bitmaps: cols[9].parse().unwrap_or(0),
                    pcre_summary: cols[10].to_string(),
                    alerts: Vec::new(),
                });
            } else if let Some(rest) = line.strip_prefix("ALERT\t") {
                alerts.push(rest.to_string());
            } else if verbose && (line.starts_with("FILE\t") || line.starts_with("SEED_DENSITY\t"))
            {
                println!("  {line}");
            } else if let Some(rest) = line.strip_prefix("SEED_DENSITY\t") {
                let _ = rest;
            }
        }
        let mut mr = parsed.expect("missing RESULT line from child");
        mr.alerts = alerts;
        results.push(mr);
    }

    // Restore original cache state
    let _ = fs::remove_file(&cache_path);
    if had_cache {
        let _ = fs::rename(&backup_cache, &cache_path);
    }

    let stock_scan_ms = results
        .iter()
        .find(|r| r.name == "stock")
        .map(|r| r.median_scan_ms)
        .unwrap_or(results[0].median_scan_ms);
    let baseline_alerts = &results[0].alerts;

    println!();
    println!(
        "{:<10} {:>9} {:>10} {:>10} {:>11} {:>10} {:>9} {:>12} {:>12}",
        "MODE",
        "LOAD(ms)",
        "PEAK(MiB)",
        "RSS(MiB)",
        "SCAN(ms)",
        "MiB/s",
        "SPEEDUP",
        "GUARDS(grp)",
        "SEEDS"
    );
    println!("{}", "-".repeat(100));
    for r in &results {
        let mib_s = if r.median_scan_ms > 0.0 {
            r.total_mb / (r.median_scan_ms / 1000.0)
        } else {
            0.0
        };
        let speedup = if r.median_scan_ms > 0.0 {
            stock_scan_ms / r.median_scan_ms
        } else {
            1.0
        };
        println!(
            "{:<10} {:>9} {:>10.1} {:>10.1} {:>11.2} {:>10.1} {:>8.2}x {:>5}({:>5}K) {:>6}",
            r.name,
            r.load_ms,
            r.peak_rss_mb,
            r.steady_rss_mb,
            r.median_scan_ms,
            mib_s,
            speedup,
            r.guard_groups,
            r.guard_bytes / 1024,
            r.seed_bitmaps,
        );
    }
    println!();
    for r in &results {
        println!(
            "  [{}] alerts={} pcre_gate=({})",
            r.name,
            r.alerts.len(),
            r.pcre_summary
        );
    }

    // Verify exact ordered parity
    let mut diffs = 0usize;
    for r in &results[1..] {
        if &r.alerts != baseline_alerts {
            diffs += 1;
            eprintln!(
                "PARITY MISMATCH between {} ({} alerts) and {} ({} alerts)!",
                results[0].name,
                baseline_alerts.len(),
                r.name,
                r.alerts.len()
            );
        }
    }
    if diffs == 0 {
        println!(
            "PARITY: PASS (0 ordered alert differences across {} mode(s), {} total alerts)",
            results.len(),
            baseline_alerts.len()
        );
    } else {
        std::process::exit(2);
    }
}
