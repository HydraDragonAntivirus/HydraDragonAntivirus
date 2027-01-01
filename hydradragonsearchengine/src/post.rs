//! Post-scan processing (port of `post_script.py`).
//!
//!   1. `FilteredBulkReport.csv`  - BulkReport minus every IP on the whitelist
//!   2. `AbuseIPDB_Report.csv`    - AbuseIPDB category numbers for those rows

use crate::settings::Settings;
use std::collections::BTreeSet;
use std::path::Path;

/// Every report file the scanner writes (used as the whitelist source too).
fn read_first_column(path: &Path) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    let Ok(mut rdr) = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_path(path)
    else {
        return set;
    };
    for rec in rdr.records().flatten() {
        if let Some(first) = rec.get(0) {
            let v = first.trim();
            if !v.is_empty() && !v.eq_ignore_ascii_case("ip") {
                set.insert(v.to_string());
            }
        }
    }
    set
}

/// `WhitelistReport.csv` IPs, plus every whitelisted IP already known from the
/// `ip_whitelist.xf` filter, so a stale whitelist report can never leak an IP
/// back into the bulk report.
fn whitelist_ips(settings: &Settings, reports_dir: &Path, filters_dir: &Path) -> (BTreeSet<String>, usize) {
    let _ = settings;
    let mut set = read_first_column(&reports_dir.join("WhitelistReport.csv"));
    let n = set.len();
    let wl_xf = filters_dir.join("ip_whitelist.xf");
    if let Some(f) = crate::filters::load_xf(&wl_xf) {
        // The filter only answers membership, so it cannot be enumerated;
        // instead the bulk rows are checked against it while filtering.
        drop(f);
    }
    (set, n)
}

pub fn run(settings: &Settings, reports_dir: &Path, filters_dir: &Path) -> Result<String, String> {
    let bulk = reports_dir.join("BulkReport.csv");
    let filtered = reports_dir.join("FilteredBulkReport.csv");
    if !bulk.exists() {
        return Err(format!("bulk report not found: {}", bulk.display()));
    }
    let (wl, wl_count) = whitelist_ips(settings, reports_dir, filters_dir);
    let wl_filter = crate::filters::load_xf(&filters_dir.join("ip_whitelist.xf"));

    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_path(&bulk)
        .map_err(|e| format!("cannot read {}: {e}", bulk.display()))?;
    let headers = rdr.headers().map_err(|e| e.to_string())?.clone();

    let mut wtr = csv::WriterBuilder::new()
        .from_path(&filtered)
        .map_err(|e| format!("cannot write {}: {e}", filtered.display()))?;
    wtr.write_record(&headers).map_err(|e| e.to_string())?;

    let mut kept = 0usize;
    let mut dropped = 0usize;
    for rec in rdr.records().flatten() {
        let ip = rec.get(0).unwrap_or("").trim().to_string();
        if ip.is_empty() {
            continue;
        }
        let is_wl = wl.contains(&ip)
            || wl_filter
                .as_ref()
                .is_some_and(|f| f.contains(&ip));
        if is_wl {
            dropped += 1;
            continue;
        }
        wtr.write_record(&rec).map_err(|e| e.to_string())?;
        kept += 1;
    }
    wtr.flush().map_err(|e| e.to_string())?;

    // ── AbuseIPDB report ────────────────────────────────────────────────
    let abuse = reports_dir.join("AbuseIPDB_Report.csv");
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_path(&filtered)
        .map_err(|e| e.to_string())?;
    let mut wtr = csv::WriterBuilder::new()
        .from_path(&abuse)
        .map_err(|e| format!("cannot write {}: {e}", abuse.display()))?;
    wtr.write_record(["IP", "Categories", "ReportDate", "Comment"])
        .map_err(|e| e.to_string())?;

    let mut abuse_rows = 0usize;
    for rec in rdr.records().flatten() {
        let ip = rec.get(0).unwrap_or("").trim();
        if ip.is_empty() {
            continue;
        }
        let cats = rec.get(1).unwrap_or("");
        let mut numeric: Vec<String> = cats
            .split(',')
            .filter_map(|c| settings.AbuseIPDBCategories.get(c.trim()).cloned())
            .collect();
        numeric.sort();
        numeric.dedup();
        if numeric.is_empty() {
            continue;
        }
        wtr.write_record([
            ip,
            &numeric.join(","),
            rec.get(3).unwrap_or(""),
            rec.get(4).unwrap_or(""),
        ])
        .map_err(|e| e.to_string())?;
        abuse_rows += 1;
    }
    wtr.flush().map_err(|e| e.to_string())?;

    Ok(format!(
        "FilteredBulkReport.csv: kept {kept}, removed {dropped} whitelisted (whitelist report had {wl_count}); AbuseIPDB_Report.csv: {abuse_rows} rows"
    ))
}
