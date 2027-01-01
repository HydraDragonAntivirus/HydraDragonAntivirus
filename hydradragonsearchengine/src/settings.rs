//! Settings loader.
//!
//! Reads the same `settings.json` the old Python scanner used and understands
//! every existing key, so an old settings file keeps working. New keys are
//! optional and fall back to the defaults below.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn d_max_threads() -> usize {
    100
}
fn d_timeout() -> f64 {
    10.0
}
fn d_true() -> bool {
    true
}
fn d_fraction() -> f64 {
    1.0
}
fn d_time_limit() -> u64 {
    55 * 60
}
fn d_up_codes() -> String {
    "200,201,202,203,204,205,206".to_string()
}
fn d_pot_up_codes() -> String {
    "301,302,307,308,401,403,407,429".to_string()
}
fn d_pot_down_codes() -> String {
    "400,404,408,410,500,502,503,504".to_string()
}
fn d_urlml_threshold() -> f64 {
    0.5
}
fn d_urlml_download_threshold() -> f64 {
    0.85
}
fn d_input_dir() -> String {
    "../hydradragon/website".to_string()
}
fn d_model_path() -> String {
    "../hydradragon_ml_models/url_trees_compact.json".to_string()
}
fn d_js_model_path() -> String {
    "../../hydradragon_ml_models/js_trees.bin".to_string()
}
fn d_js_ml_threshold() -> f64 {
    0.90
}
fn d_cloud_base() -> String {
    "https://api.viruskov.com/api/v1".to_string()
}
fn d_false() -> bool {
    false
}
fn d_url_whitelist_xf() -> String {
    "../hydradragon_ml_models/url_whitelist.xf".to_string()
}
fn d_filters_dir() -> String {
    "filters".to_string()
}
fn d_reports_dir() -> String {
    "reports".to_string()
}

/// One entry of `InputFiles`: a CSV/TXT list of IPs (or domains) with a label.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InputFile {
    pub filename: String,
    #[serde(default = "default_category")]
    pub category: String,
}
fn default_category() -> String {
    "Unknown".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
#[allow(non_snake_case)]
pub struct Settings {
    pub MaxThreads: usize,
    pub RequestTimeout: f64,
    pub CommentTemplateZeroday: String,
    pub CommentTemplateNoZeroday: String,
    pub CommentTemplateZerodayStatus200: String,
    pub HTTPUpCodes: String,
    pub HTTPPotentiallyUpCodes: String,
    pub HTTPPotentiallyDownCodes: String,
    pub AbuseIPDBCategories: BTreeMap<String, String>,
    pub OutputFiles: BTreeMap<String, String>,
    pub InputFiles: Vec<InputFile>,
    pub ScanTimeLimitSeconds: u64,
    pub PrioritizeByReferences: bool,
    pub RandomizeQueue: bool,
    pub ScanFraction: f64,

    // ── New keys (Rust CLI) ────────────────────────────────────────────────
    /// Directory that holds the HydraDragonAntivirus blacklist/whitelist CSVs.
    pub InputDir: String,
    /// Directory where the BinaryFuse32 `.xf` filters are written/read.
    pub FiltersDir: String,
    /// Directory where the CSV reports are written.
    pub ReportsDir: String,
    /// Compact LightGBM forest (URL machine learning model).
    pub UrlModelPath: String,
    /// Optional URL whitelist filter (BinaryFuse).
    pub UrlWhitelistXf: String,
    /// JavaScript model (js_trees.bin) - used for script payloads.
    pub JsModelPath: String,
    /// Probability above which a JS payload counts as malicious (engine: 0.90).
    pub JsMlThreshold: f64,
    /// VirusKov cloud lookups / sample upload.
    pub CloudEnabled: bool,
    /// VirusKov API base.
    pub CloudApiBase: String,
    /// Probability above which a URL is called malicious.
    pub UrlMlThreshold: f64,
    /// Probability above which a flagged URL is actually downloaded and
    /// written to the URLhaus lists (higher: CDN scripts score high too).
    pub UrlMlDownloadThreshold: f64,
    /// Turn the URL machine learning classifier on/off.
    pub UrlMlEnabled: bool,
    /// Skip IPs that are on the whitelist filter (they can never be reported).
    pub SkipWhitelistedSeeds: bool,
    /// Stop the scan after this many seeds (0 = no limit).
    pub MaxSeeds: usize,
    /// Flush reports to disk every N result updates (0 = only at the end).
    pub FlushEvery: usize,
    /// Extra domain-list files (relative to InputDir) used to build the
    /// domain filters. Empty = the built-in HydraDragon list.
    pub DomainBlacklistFiles: Vec<String>,
    pub DomainWhitelistFiles: Vec<String>,
    /// Download malicious payloads and write abuse.ch URLhaus style CSVs.
    pub DownloadSamples: bool,
    /// Where the samples and the urlhaus_*.csv files are written.
    pub SamplesDir: String,
    /// Refuse payloads larger than this (bytes).
    pub MaxSampleBytes: usize,
    /// Write Telegram/Discord/Slack/Teams webhook hits to reports/webhooks.csv
    pub ReportWebhooks: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            MaxThreads: d_max_threads(),
            RequestTimeout: d_timeout(),
            CommentTemplateZeroday: "Related with IP detected by heuristics (Discovered IP: {ip}, Discovered URL: {discovered_url}, Verdict: {verdict}, HTTP Status: {status}), Zeroday: Yes".into(),
            CommentTemplateNoZeroday: "Related with IP detected by heuristics (Discovered IP: {ip}, Discovered URL: {discovered_url}, Verdict: {verdict}, HTTP Status: {status}), Zeroday: No".into(),
            CommentTemplateZerodayStatus200: "Related with IP detected by heuristics (Discovered IP: {ip}, Discovered URL: {discovered_url}, Verdict: {verdict}, HTTP Status: {status}), HTML similarity: {similarity:.2}%, Zeroday: Yes".into(),
            HTTPUpCodes: d_up_codes(),
            HTTPPotentiallyUpCodes: d_pot_up_codes(),
            HTTPPotentiallyDownCodes: d_pot_down_codes(),
            AbuseIPDBCategories: BTreeMap::new(),
            OutputFiles: BTreeMap::new(),
            InputFiles: Vec::new(),
            ScanTimeLimitSeconds: d_time_limit(),
            PrioritizeByReferences: d_true(),
            RandomizeQueue: d_true(),
            ScanFraction: d_fraction(),
            InputDir: d_input_dir(),
            FiltersDir: d_filters_dir(),
            ReportsDir: d_reports_dir(),
            UrlModelPath: d_model_path(),
            UrlWhitelistXf: d_url_whitelist_xf(),
            JsModelPath: d_js_model_path(),
            JsMlThreshold: d_js_ml_threshold(),
            CloudEnabled: d_false(),
            CloudApiBase: d_cloud_base(),
            UrlMlThreshold: d_urlml_threshold(),
            UrlMlDownloadThreshold: d_urlml_download_threshold(),
            UrlMlEnabled: d_true(),
            SkipWhitelistedSeeds: d_true(),
            MaxSeeds: 0,
            FlushEvery: 0,
            DomainBlacklistFiles: Vec::new(),
            DomainWhitelistFiles: Vec::new(),
            DownloadSamples: d_true(),
            SamplesDir: "samples".to_string(),
            MaxSampleBytes: 10 * 1024 * 1024,
            ReportWebhooks: d_true(),
        }
    }
}

impl Settings {
    /// Load a settings file. Missing keys fall back to defaults; unknown keys
    /// are ignored so the file stays compatible with the Python scanner.
    pub fn load(path: &Path) -> Result<Settings, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read settings file {}: {e}", path.display()))?;
        let mut s: Settings =
            serde_json::from_str(&raw).map_err(|e| format!("invalid settings JSON: {e}"))?;
        if s.OutputFiles.is_empty() {
            s.OutputFiles = default_output_files();
        }
        if s.InputFiles.is_empty() {
            s.InputFiles = default_input_files();
        }
        Ok(s)
    }

    /// Load or build the default settings.
    pub fn load_or_default(path: Option<&Path>) -> Result<Settings, String> {
        match path {
            Some(p) if p.exists() => Settings::load(p),
            _ => Ok(Settings::default()),
        }
    }

    /// Resolve a settings-relative path against the settings file's directory.
    pub fn resolve(base: &Path, p: &str) -> PathBuf {
        let pb = PathBuf::from(p);
        if pb.is_absolute() {
            pb
        } else {
            base.join(pb)
        }
    }

    pub fn up_codes(&self) -> Vec<String> {
        split_codes(&self.HTTPUpCodes)
    }
    pub fn potentially_up_codes(&self) -> Vec<String> {
        split_codes(&self.HTTPPotentiallyUpCodes)
    }
    pub fn potentially_down_codes(&self) -> Vec<String> {
        split_codes(&self.HTTPPotentiallyDownCodes)
    }
}

fn split_codes(s: &str) -> Vec<String> {
    s.split(',')
        .map(|c| c.trim().to_string())
        .filter(|c| !c.is_empty())
        .collect()
}

/// The output buckets, identical to the Python scanner.
pub fn default_output_files() -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for (k, v) in [
        ("bulk", "BulkReport.csv"),
        ("whitelist", "WhitelistReport.csv"),
        ("potentially_up_bulk", "PotentiallyUpBulk.csv"),
        ("potentially_down_bulk", "PotentiallyDownBulk.csv"),
        ("winerror_bulk", "WinErrorBulk.csv"),
        ("potentially_up_whitelist", "PotentiallyUpWhitelist.csv"),
        ("potentially_down_whitelist", "PotentiallyDownWhitelist.csv"),
        ("winerror_whitelist", "WinErrorWhitelist.csv"),
        ("bulk_duplicate", "BulkReport_duplicate.csv"),
        ("whitelist_duplicate", "WhitelistReport_duplicate.csv"),
        ("potentially_up_bulk_duplicate", "PotentiallyUpBulk_duplicate.csv"),
        ("potentially_down_bulk_duplicate", "PotentiallyDownBulk_duplicate.csv"),
        ("winerror_bulk_duplicate", "WinErrorBulk_duplicate.csv"),
        ("potentially_up_whitelist_duplicate", "PotentiallyUpWhitelist_duplicate.csv"),
        ("potentially_down_whitelist_duplicate", "PotentiallyDownWhitelist_duplicate.csv"),
        ("winerror_whitelist_duplicate", "WinErrorWhitelist_duplicate.csv"),
    ] {
        m.insert(k.to_string(), v.to_string());
    }
    m
}

/// The HydraDragonAntivirus IP lists used as seeds, identical to Python.
pub fn default_input_files() -> Vec<InputFile> {
    [
        ("WhiteListIPv4.csv", "Whitelist"),
        ("WhiteListIPv6.csv", "Whitelist"),
        ("IPv4Malware.csv", "Malware"),
        ("IPv6Malware.csv", "Malware"),
        ("IPv4PhishingActive.csv", "Phishing"),
        ("IPv4PhishingInActive.csv", "Phishing"),
        ("IPv4DDoS.csv", "DDoS"),
        ("IPv6DDoS.csv", "DDoS"),
        ("IPv4Spam.csv", "Spam"),
        ("IPv6Spam.csv", "Spam"),
        ("IPv4BruteForce.csv", "BruteForce"),
    ]
    .iter()
    .map(|(f, c)| InputFile {
        filename: f.to_string(),
        category: c.to_string(),
    })
    .collect()
}

/// Domain lists that feed the domain filters (HydraDragonAntivirus/website).
pub fn default_domain_blacklist_files() -> Vec<String> {
    [
        "MalwareDomains.csv",
        "MalwareSubDomains.csv",
        "PhishingDomains.csv",
        "PhishingSubDomains.csv",
        "AbuseDomains.csv",
        "AbuseSubDomains.csv",
        "MiningDomains.csv",
        "MiningSubDomains.csv",
        "SpamDomains.csv",
        "SpamSubDomains.csv",
        "MaliciousMailDomains.csv",
        "MaliciousMailSubDomains.csv",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

pub fn default_domain_whitelist_files() -> Vec<String> {
    [
        "WhiteListDomains.csv",
        "WhiteListSubDomains.csv",
        "BenignMailDomains.csv",
        "BenignMailSubDomains.csv",
        "BenignDomains.txt",
        "DomainsPopularityWhiteList.csv",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}
