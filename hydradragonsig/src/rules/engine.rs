use super::types::*;
use super::ubo_filters::{
    Block as UboBlock, DEFAULT_CATEGORY as DEFAULT_LIST_CATEGORY, ListStats, MAX_URL_LEN,
    UboFilters, read_list, split_spec, url_host_range,
};
use crate::models::{Finding, MitreTechnique, RulePerformance, ScanReport, Verdict};
use anyhow::{Context, Result};
use base64::{Engine as _, engine::general_purpose};
use daachorse::DoubleArrayAhoCorasick;
use memchr::memmem;
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

#[derive(Debug, Clone, Copy, Default)]
pub struct RuleEvalOptions {
    pub profile_rules: bool,
    pub parallel_rules: bool,
    pub stop_on_detection: bool,
    /// Minimum length of extracted strings (0 = 5). Strings are extracted lazily,
    /// the first time a rule condition needs them.
    pub min_string_len: usize,
    /// Allow `decoded: true` conditions (base64 / hex decoding of extracted strings).
    pub decode_strings: bool,
}

#[derive(Debug)]
struct ScanView {
    strings_lower: Vec<String>,
    decoded_lower: Vec<String>,
    imports_lower: Vec<String>,
    dlls_lower: Vec<String>,
    exports_lower: Vec<String>,
    /// Lazy work already done for this scan.
    strings_loaded: bool,
    /// The caller supplied `report.strings` (they may be normalized differently
    /// from the raw bytes, so raw-byte index misses are re-checked against them).
    strings_external: bool,
    decoded_loaded: bool,
    env_loaded: bool,
    features_loaded: bool,
    min_string_len: usize,
    decode_strings: bool,
    /// Ids of the rules that matched so far in this scan (`rule_match` conditions).
    matched_rules: std::collections::HashSet<String>,
    dex_loaded: bool,
    dex_strings: Vec<String>,
    /// Code regions decoded for `opcode_pattern` conditions.
    opcode_listings: super::opcode::ListingCache,
    /// .NET / ELF / Mach-O / PDF structures parsed in this scan.
    formats: super::formats::FormatCache,
    /// `domain_blocklist`: every listed host / URL the strings reference, per DB
    /// (address) and number of decoded strings seen, found once per scan for all
    /// the rules (the malware and phishing rules read the same strings).
    domain_hits: std::cell::RefCell<Vec<(usize, usize, std::rc::Rc<Vec<(String, String)>>)>>,
    /// Authenticode / first-page digests (`authentihash_any`, `page_hash_any`),
    /// computed once per scan for all the rules.
    ci_hashes: std::cell::OnceCell<Option<super::pe_extra::CiImageHashes>>,
    /// Authenticode signatures (`authenticode` signer keys), parsed once per scan.
    ci_signatures: std::cell::OnceCell<Option<Vec<super::pe_extra::CiSignature>>>,
}

/// Categorized host blocklist loaded from external text files: one
/// `domain:CATEGORY` entry per line, or several entries joined with `|`.
/// Lines starting with `#` are comments. Domains are lowercased, categories
/// uppercased. The same files may also hold uBlock Origin / Adblock Plus
/// network filters and hosts-file lines (see [`super::ubo_filters`]), which
/// take the category of their list. Used by [`RuleCondition::DomainBlocklist`].
#[derive(Debug, Default)]
pub struct DomainCategoryDb {
    map: HashMap<String, String>,
    pub entries: usize,
    legacy_entries: usize,
    ubo: UboFilters,
    /// Canonical paths of the loaded list files: scanning a list itself must
    /// not report every entry in it.
    sources: Vec<std::path::PathBuf>,
}

/// One line of the original `domain:CATEGORY` syntax (`|`-joined entries).
fn insert_legacy_line(map: &mut HashMap<String, String>, entries: &mut usize, line: &str) {
    for line in line.split('|') {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((domain, category)) = line.rsplit_once(':') else {
            continue;
        };
        let domain = domain
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if domain.is_empty() || domain.contains(|c: char| c.is_whitespace() || c == '/') {
            continue;
        }
        map.insert(domain, category.trim().to_ascii_uppercase());
        *entries += 1;
    }
}

impl DomainCategoryDb {
    /// Loads one list; `path` may also be a `CATEGORY=PATH` spec.
    pub fn load(path: &Path) -> Result<Self> {
        Self::load_spec(&path.to_string_lossy())
    }

    /// Loads one `PATH` or `CATEGORY=PATH` list. The category is given to the
    /// list's uBO-syntax entries; `domain:CATEGORY` lines keep their own.
    pub fn load_spec(spec: &str) -> Result<Self> {
        let mut db = Self::default();
        db.add_list_spec(spec)?;
        db.finish();
        Ok(db)
    }

    fn add_list_spec(&mut self, spec: &str) -> Result<()> {
        let (category, path) = split_spec(spec);
        self.add_list(Path::new(path), category.as_deref())
    }

    fn add_list(&mut self, path: &Path, category: Option<&str>) -> Result<()> {
        let text = read_list(path)
            .with_context(|| format!("failed to read blocklist DB {}", path.display()))?;
        self.add_text(
            &text,
            path.parent(),
            category.unwrap_or(DEFAULT_LIST_CATEGORY),
        );
        if let Ok(canonical) = path.canonicalize() {
            self.sources.push(canonical);
        }
        Ok(())
    }

    /// `path` is one of the list files this DB was loaded from.
    fn is_source(&self, path: &Path) -> bool {
        let Some(name) = path.file_name() else {
            return false;
        };
        self.sources.iter().any(|s| s.file_name() == Some(name))
            && path
                .canonicalize()
                .is_ok_and(|canonical| self.sources.contains(&canonical))
    }

    fn add_text(&mut self, text: &str, base_dir: Option<&Path>, category: &str) {
        let Self {
            map,
            legacy_entries,
            ubo,
            ..
        } = self;
        ubo.parse_list(text, base_dir, category, 0, &mut |line| {
            insert_legacy_line(map, legacy_entries, line)
        });
    }

    fn finish(&mut self) {
        self.ubo.finish();
        self.entries = self.legacy_entries + self.ubo.stats.blocks + self.ubo.stats.exceptions;
    }

    pub fn from_text(text: &str) -> Self {
        Self::from_text_with_category(text, DEFAULT_LIST_CATEGORY)
    }

    /// Like [`Self::from_text`], with the category of uBO-syntax entries
    /// (`!#include` needs a list directory, so it is not followed here).
    pub fn from_text_with_category(text: &str, category: &str) -> Self {
        let mut db = Self::default();
        db.add_text(text, None, category);
        db.finish();
        db
    }

    /// What loading did with uBO-syntax lines.
    pub fn list_stats(&self) -> ListStats {
        self.ubo.stats
    }

    /// The first rejected uBO-syntax lines (truncated), for load diagnostics.
    pub fn rejected_samples(&self) -> &[String] {
        &self.ubo.rejected_samples
    }

    fn legacy_category(&self, domain: &str) -> Option<&str> {
        if let Some(category) = self.map.get(domain) {
            return Some(category.as_str());
        }
        if let Some(stripped) = domain.strip_prefix("www.") {
            return self.map.get(stripped).map(|c| c.as_str());
        }
        None
    }

    /// Category of `domain`, or `None` when it is not listed or a uBO `@@`
    /// exception covers it. Accepts hostnames with a leading `www.` or `.`
    /// prefix; uBO hostname filters also cover subdomains.
    pub fn category(&self, domain: &str) -> Option<&str> {
        let domain = domain.trim().trim_start_matches('.').trim_end_matches('.');
        let ubo = self.ubo.host_block(domain);
        if !self.ubo.host_excepted(domain) {
            return self.legacy_category(domain).or(ubo.map(|b| b.category));
        }
        ubo.filter(|b| b.important).map(|b| b.category)
    }

    /// Blocking verdict for a lowercase URL whose hostname is `url[host]`:
    /// hostname entries first, then uBO URL patterns; `@@` exceptions win
    /// over everything except `$important` blocks.
    fn url_block(&self, url: &str, host: std::ops::Range<usize>) -> Option<UboBlock<'_>> {
        let host_str = url.get(host.clone())?;
        let ubo_host = self.ubo.host_block(host_str);
        let block = self
            .legacy_category(host_str)
            .map(|category| UboBlock {
                category,
                important: false,
                by_url: false,
            })
            .or(ubo_host)
            .or_else(|| self.ubo.url_block(url, host.clone(), false))?;
        if !self.ubo.host_excepted(host_str) && !self.ubo.url_excepted(url, host.clone()) {
            return Some(block);
        }
        ubo_host
            .filter(|b| b.important)
            .or_else(|| self.ubo.url_block(url, host, true))
    }
}

/// Global DB set from the CLI (`--domain-db`) and used by `domain_blocklist`
/// conditions that do not name their own `db` file.
static GLOBAL_DOMAIN_DB: Mutex<Option<Arc<DomainCategoryDb>>> = Mutex::new(None);

/// Per-`db` file cache for `domain_blocklist` conditions with a `db` field.
static DOMAIN_DB_CACHE: Lazy<Mutex<HashMap<String, Arc<DomainCategoryDb>>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

/// Loads a categorized blocklist DB and installs it as the global DB used by
/// every `domain_blocklist` condition that has no `db` field of its own.
pub fn set_global_domain_db(path: &Path) -> Result<usize> {
    set_global_domain_dbs(&[path.to_string_lossy().into_owned()]).map(|(entries, ..)| entries)
}

/// Loads several `PATH` / `CATEGORY=PATH` lists into one global DB (uBO
/// `@@` exceptions of any list apply to all of them). Returns the entry count,
/// the uBO line statistics and the first rejected lines.
pub fn set_global_domain_dbs(specs: &[String]) -> Result<(usize, ListStats, Vec<String>)> {
    let mut db = DomainCategoryDb::default();
    for spec in specs {
        db.add_list_spec(spec)?;
    }
    db.finish();
    let result = (db.entries, db.ubo.stats, db.ubo.rejected_samples.clone());
    *GLOBAL_DOMAIN_DB.lock().unwrap() = Some(Arc::new(db));
    Ok(result)
}

/// Loads the lists named by a manifest file into the global DB: one
/// `[CATEGORY=]FILE` per line (`#` comments), FILE relative to the manifest's
/// folder. Same result as [`set_global_domain_dbs`].
pub fn set_global_domain_db_manifest(manifest: &Path) -> Result<(usize, ListStats, Vec<String>)> {
    let text = read_list(manifest)
        .with_context(|| format!("failed to read domain list manifest {}", manifest.display()))?;
    let base = manifest.parent().unwrap_or_else(|| Path::new(""));
    let specs: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let (category, file) = split_spec(line);
            let path = base.join(file);
            match category {
                Some(category) => format!("{category}={}", path.display()),
                None => path.display().to_string(),
            }
        })
        .collect();
    set_global_domain_dbs(&specs)
}

/// A loaded global DB and its size (`None` when no `--domain-db` was passed).
pub fn global_domain_db() -> Option<(usize, usize)> {
    let db = GLOBAL_DOMAIN_DB.lock().unwrap().clone()?;
    Some((db.entries, db.map.len() + db.ubo.host_entries()))
}

fn domain_db_for(rule_db: Option<&str>) -> Option<Arc<DomainCategoryDb>> {
    if let Some(spec) = rule_db {
        let key = spec.trim().to_ascii_lowercase();
        let mut cache = DOMAIN_DB_CACHE.lock().unwrap();
        if let Some(db) = cache.get(&key) {
            return Some(db.clone());
        }
        let (category, path) = split_spec(spec);
        let loaded = Path::new(path).canonicalize().map(|path| {
            let mut db = DomainCategoryDb::default();
            db.add_list(&path, category.as_deref()).map(|()| {
                db.finish();
                db
            })
        });
        match loaded {
            Ok(result) => match result {
                Ok(db) => {
                    let db = Arc::new(db);
                    cache.insert(key, db.clone());
                    return Some(db);
                }
                Err(err) => {
                    eprintln!("[HydraDragonSig] Warning: domain_blocklist db `{spec}`: {err:#}");
                }
            },
            Err(err) => {
                eprintln!(
                    "[HydraDragonSig] Warning: domain_blocklist db `{spec}` not found ({err})"
                );
            }
        }
        cache
            .entry(key.clone())
            .or_insert_with(|| Arc::new(DomainCategoryDb::default()));
        return cache.get(&key).cloned();
    }
    GLOBAL_DOMAIN_DB.lock().unwrap().clone()
}

static DOMAIN_TOKEN_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?i)(?:[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})",
    )
    .unwrap()
});

/// URLs checked against uBO URL patterns (lists with uBO syntax only).
static URL_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)(?:https?|ftps?|wss?)://[^\s"'<>\\^`{}|\x00-\x1f\x7f]+"#).unwrap()
});

/// One `DOMAIN_TOKEN_RE` match, with its offsets in the whole text.
struct DomainToken<'a> {
    text: &'a str,
    start: usize,
    end: usize,
}

impl<'a> DomainToken<'a> {
    fn start(&self) -> usize {
        self.start
    }
    fn end(&self) -> usize {
        self.end
    }
    fn range(&self) -> std::ops::Range<usize> {
        self.start..self.end
    }
    fn as_str(&self) -> &'a str {
        &self.text[self.start..self.end]
    }
}

/// `DOMAIN_TOKEN_RE.find_iter(text)`, run only where it can match: every character
/// of a match is `[A-Za-z0-9_.-]` (or non-ASCII, `(?i)` folds a few letters such as
/// the Kelvin sign) and a match has a dot, so the regex runs on the dotted runs of
/// those characters alone. It has no anchors or word boundaries, so the matches and
/// their order are the same; most strings of a binary have no such run.
fn domain_tokens(text: &str) -> impl Iterator<Item = DomainToken<'_>> {
    let bytes = text.as_bytes();
    let in_run = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.') || b >= 0x80;
    let mut runs: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if !in_run(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        let mut dot = false;
        while i < bytes.len() && in_run(bytes[i]) {
            dot |= bytes[i] == b'.';
            i += 1;
        }
        if dot {
            runs.push((start, i));
        }
    }
    runs.into_iter().flat_map(move |(s, e)| {
        DOMAIN_TOKEN_RE
            .find_iter(&text[s..e])
            .map(move |m| DomainToken {
                text,
                start: s + m.start(),
                end: s + m.end(),
            })
    })
}

/// URL checks per `domain_blocklist` evaluation.
const MAX_URLS_PER_SCAN: usize = 16 * 1024;
/// Longest URL shown in the evidence.
const MAX_URL_EVIDENCE: usize = 160;

fn truncate_at_char(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// `domain_blocklist`: returns the matched `domain=CATEGORY` pairs (at most the
/// first few) when at least `min` distinct listed domains of an accepted
/// category are referenced by the file strings (plain and decoded). With uBO
/// lists loaded, URLs are also matched as a whole (hostname filters, URL
/// patterns, `@@` exceptions); a URL-pattern hit is reported as the URL.
fn domain_blocklist_evidence(
    db: &DomainCategoryDb,
    categories: &[String],
    min: usize,
    report: &ScanReport,
    view: &ScanView,
) -> Option<String> {
    let accepts = |category: &str| -> bool {
        categories.is_empty()
            || categories.iter().any(|c| {
                let c = c.trim().to_ascii_uppercase();
                c == "*" || c == "ANY" || c == category
            })
    };
    // The listed references of this file, found once per scan (every category).
    let key = (
        db as *const DomainCategoryDb as usize,
        view.decoded_lower.len(),
    );
    let cached = view
        .domain_hits
        .borrow()
        .iter()
        .find(|e| (e.0, e.1) == key)
        .map(|e| e.2.clone());
    let hits = cached.unwrap_or_else(|| {
        let hits = std::rc::Rc::new(domain_blocklist_hits(db, report, view));
        view.domain_hits
            .borrow_mut()
            .push((key.0, key.1, hits.clone()));
        hits
    });
    // In the order they were found, as many as before (the first max(min, 8)).
    let found: Vec<&(String, String)> = hits
        .iter()
        .filter(|(_, c)| accepts(c))
        .take(min.max(8))
        .collect();
    if found.len() < min {
        return None;
    }
    let evidence = found
        .iter()
        .map(|(d, c)| format!("`{d}`={c}"))
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!(
        "domain_blocklist {}/{} listed domains referenced: {}",
        found.len(),
        min,
        evidence
    ))
}

/// Most listed references kept per scan (all categories together).
const MAX_DOMAIN_HITS: usize = 1024;

/// Every listed host / URL the file strings (plain and decoded) reference, with its
/// category, in the order found, at most [`MAX_DOMAIN_HITS`]. With uBO lists loaded,
/// URLs are also matched as a whole (hostname filters, URL patterns, `@@`
/// exceptions); a URL-pattern hit is reported as the URL.
fn domain_blocklist_hits(
    db: &DomainCategoryDb,
    report: &ScanReport,
    view: &ScanView,
) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    // Lowercase already (the view keeps the strings lowercased when it has them all).
    let lowered = view.strings_lower.len() == report.strings.len();
    let mut texts: Vec<&str> = Vec::with_capacity(report.strings.len() + view.decoded_lower.len());
    for (i, hit) in report.strings.iter().enumerate() {
        texts.push(if lowered {
            &view.strings_lower[i]
        } else {
            &hit.value
        });
    }
    for value in &view.decoded_lower {
        texts.push(value);
    }
    let mut record = |label: &str, category: &str| -> bool {
        let label = truncate_at_char(label, MAX_URL_EVIDENCE);
        if seen.insert(label.to_string()) {
            found.push((label.to_string(), category.to_string()));
        }
        found.len() >= MAX_DOMAIN_HITS
    };
    let check_urls = !db.ubo.is_empty();
    let url_patterns = db.ubo.has_url_filters();
    let mut urls_checked = 0usize;
    'search: for text in texts {
        // A host name or URL has a dot or `://`: most strings of a binary have neither.
        if memchr::memchr(b'.', text.as_bytes()).is_none() && !text.contains("://") {
            continue;
        }
        // Hostnames already decided through their URL (uBO lists only).
        let mut url_hosts: Vec<std::ops::Range<usize>> = Vec::new();
        let mut url_spans: Vec<std::ops::Range<usize>> = Vec::new();
        let owned;
        let lower: &str = if !check_urls {
            ""
        } else if text.bytes().any(|b| b.is_ascii_uppercase()) {
            owned = text.to_ascii_lowercase();
            &owned
        } else {
            text
        };
        if check_urls {
            for m in URL_RE.find_iter(&lower) {
                if urls_checked >= MAX_URLS_PER_SCAN {
                    break;
                }
                urls_checked += 1;
                let url = truncate_at_char(m.as_str(), MAX_URL_LEN);
                let Some(host) = url_host_range(url) else {
                    continue;
                };
                url_spans.push(m.range());
                url_hosts.push(m.start() + host.start..m.start() + host.end);
                if let Some(block) = db.url_block(url, host.clone()) {
                    let label = if block.by_url { url } else { &url[host] };
                    if record(label, block.category) {
                        break 'search;
                    }
                }
            }
        }
        for token in domain_tokens(text) {
            if url_hosts.contains(&token.range()) {
                continue;
            }
            let domain = token.as_str().to_ascii_lowercase();
            // Scheme-less `host/path` or `host:port/...` reference.
            if url_patterns
                && urls_checked < MAX_URLS_PER_SCAN
                && lower[token.end()..].starts_with(['/', ':'])
                && !url_spans.iter().any(|s| s.contains(&token.start()))
            {
                let tail = &lower[token.start()..];
                let len = tail
                    .find(|c: char| {
                        c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`' | '|' | '\0')
                    })
                    .unwrap_or(tail.len());
                let url = format!(
                    "http://{}",
                    truncate_at_char(&tail[..len], MAX_URL_LEN - "http://".len())
                );
                if let Some(host) = url_host_range(&url) {
                    urls_checked += 1;
                    if let Some(block) = db.url_block(&url, host.clone()) {
                        let label = if block.by_url { &url[..] } else { &url[host] };
                        if record(label, block.category) {
                            break 'search;
                        }
                    }
                    continue;
                }
            }
            let Some(category) = db.category(&domain) else {
                continue;
            };
            if record(&domain, category) {
                break 'search;
            }
        }
    }
    found
}

impl ScanView {
    fn new(report: &ScanReport) -> Self {
        // Keep a complete lowercase view so case-insensitive matching stays fast
        // without dropping late strings from large files.
        let strings_lower: Vec<String> = report
            .strings
            .iter()
            .map(|hit| hit.value.to_ascii_lowercase())
            .collect();

        let decoded_lower: Vec<String> = report
            .decoded_strings
            .iter()
            .map(|hit| hit.decoded.to_ascii_lowercase())
            .collect();

        let imports_lower = report
            .pe
            .as_ref()
            .map(|pe| {
                pe.imports
                    .iter()
                    .map(|imp| imp.to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default();

        let dlls_lower = report
            .pe
            .as_ref()
            .map(|pe| pe.dlls.iter().map(|dll| dll.to_ascii_lowercase()).collect())
            .unwrap_or_default();

        let exports_lower = report
            .pe
            .as_ref()
            .map(|pe| {
                pe.exports
                    .iter()
                    .map(|exp| exp.to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default();

        Self {
            strings_loaded: !report.strings.is_empty(),
            strings_external: !report.strings.is_empty(),
            decoded_loaded: !report.decoded_strings.is_empty(),
            env_loaded: !report.env_hits.is_empty(),
            features_loaded: false,
            min_string_len: 5,
            decode_strings: true,
            matched_rules: std::collections::HashSet::new(),
            strings_lower,
            decoded_lower,
            imports_lower,
            dlls_lower,
            exports_lower,
            dex_loaded: false,
            dex_strings: Vec::new(),
            opcode_listings: Default::default(),
            formats: Default::default(),
            domain_hits: Default::default(),
            ci_hashes: Default::default(),
            ci_signatures: Default::default(),
        }
    }

    fn ci_hashes(&self, bytes: &[u8]) -> Option<&super::pe_extra::CiImageHashes> {
        self.ci_hashes
            .get_or_init(|| super::pe_extra::ci_image_hashes(bytes))
            .as_ref()
    }

    fn ci_signatures(&self, bytes: &[u8]) -> Option<&[super::pe_extra::CiSignature]> {
        self.ci_signatures
            .get_or_init(|| super::pe_extra::ci_signatures(bytes))
            .as_deref()
    }

    /// Extracts the printable ASCII / UTF-16LE strings of the file the first time a
    /// condition needs them (the scanner leaves them empty for speed).
    fn ensure_strings(&mut self, report: &mut ScanReport, bytes: &[u8]) {
        if self.strings_loaded {
            return;
        }
        self.strings_loaded = true;
        let cfg = crate::scanner::strings::ExtractConfig {
            min_len: self.min_string_len.max(1),
        };
        report.strings = crate::scanner::strings::extract_strings(bytes, &cfg);
        self.strings_lower = report
            .strings
            .iter()
            .map(|hit| hit.value.to_ascii_lowercase())
            .collect();
    }

    /// Decoded (base64 / hex) strings, when decoding is enabled.
    fn ensure_decoded(&mut self, report: &mut ScanReport, bytes: &[u8]) {
        if self.decoded_loaded {
            return;
        }
        self.ensure_strings(report, bytes);
        self.decoded_loaded = true;
        if !self.decode_strings {
            return;
        }
        report.decoded_strings = crate::scanner::strings::decode_obfuscated_strings(
            &report.strings,
            &crate::scanner::strings::DecodeConfig::default(),
        );
        // Script-level preprocessing (PowerShell -EncodedCommand /
        // FromBase64String, atob, VBScript Chr chains) appends to the same
        // list, so `decoded` conditions see script payloads like any other
        // decoded text.
        let script_cfg = crate::scanner::scripts::ScriptDecodeConfig::default();
        let mut script_hits =
            crate::scanner::scripts::script_decoded_strings(&report.strings, &script_cfg);
        // Office macros: the VBA project's compressed module sources, one
        // `vba_source` entry per line.
        if crate::scanner::cfb::is_cfb(bytes)
            && let Some(info) = crate::scanner::vba::extract(bytes)
        {
            script_hits.extend(crate::scanner::vba::decoded_strings(&info, &script_cfg));
        }
        // .NET `#US` strings, Mach-O entitlements, PDF scripts / URIs / streams.
        self.formats.ensure_all(report, bytes);
        script_hits.extend(super::formats::decoded_strings(report, &self.formats));
        if !script_hits.is_empty() {
            let seen: std::collections::HashSet<(String, String)> = report
                .decoded_strings
                .iter()
                .map(|d| (d.method.clone(), d.source.clone()))
                .collect();
            report.decoded_strings.extend(
                script_hits
                    .into_iter()
                    .filter(|d| !seen.contains(&(d.method.clone(), d.source.clone()))),
            );
        }
        self.decoded_lower = report
            .decoded_strings
            .iter()
            .map(|hit| hit.decoded.to_ascii_lowercase())
            .collect();
    }

    fn ensure_env(&mut self, report: &mut ScanReport, bytes: &[u8]) {
        if self.env_loaded {
            return;
        }
        self.ensure_decoded(report, bytes);
        self.env_loaded = true;
        report.env_hits =
            crate::scanner::env::scan_environment(&report.strings, &report.decoded_strings);
    }

    fn ensure_pe(&mut self, report: &mut ScanReport, bytes: &[u8]) {
        if report.pe.is_none()
            && is_pe_magic(bytes)
            && let Some(pe) = crate::scanner::pe::scan_pe(bytes)
        {
            self.update_pe(&pe);
            report.pe = Some(pe);
        }
    }

    /// `feature_gte` reads the report features: fill in everything they are built from.
    fn ensure_features(&mut self, report: &mut ScanReport, bytes: &[u8]) {
        if self.features_loaded {
            return;
        }
        self.features_loaded = true;
        self.ensure_env(report, bytes);
        self.ensure_pe(report, bytes);
        self.formats.ensure_all(report, bytes);
        if report.entropy == 0.0 && !bytes.is_empty() {
            report.entropy = crate::utils::entropy::byte_entropy(bytes);
        }
        crate::report::refresh_features(report);
    }

    fn ensure_dex(&mut self, report: &mut ScanReport, bytes: &[u8]) {
        if self.dex_loaded {
            return;
        }
        self.dex_loaded = true;
        if crate::scanner::dex::is_dex(bytes)
            && let Some(parsed) = crate::scanner::dex::parse_dex_full(bytes)
        {
            if report.dex.is_none() {
                report.dex = Some(parsed.info);
            }
            self.dex_strings = parsed.strings;
        }
    }

    fn update_pe(&mut self, pe: &crate::models::PeInfo) {
        self.imports_lower = pe
            .imports
            .iter()
            .map(|imp| imp.to_ascii_lowercase())
            .collect();
        self.dlls_lower = pe.dlls.iter().map(|dll| dll.to_ascii_lowercase()).collect();
        self.exports_lower = pe
            .exports
            .iter()
            .map(|exp| exp.to_ascii_lowercase())
            .collect();
    }
}

// Compiled-pattern caches, read on every rule evaluation by every scanning thread
// and written only the first time a pattern is seen: a read lock lets the engine
// workers look up at the same time (a Mutex serialized them all).
static REGEX_CACHE: Lazy<RwLock<HashMap<String, Arc<Regex>>>> =
    Lazy::new(|| RwLock::new(HashMap::new()));
static BYTE_PATTERN_CACHE: Lazy<RwLock<HashMap<String, Arc<CompiledBytePattern>>>> =
    Lazy::new(|| RwLock::new(HashMap::new()));
static STRING_SET_CACHE: Lazy<RwLock<HashMap<String, Arc<DoubleArrayAhoCorasick<u32>>>>> =
    Lazy::new(|| RwLock::new(HashMap::new()));
/// Cache for XOR text atoms: key = "<atom_cache_key>" → daachorse automaton with all key variants pre-built.
/// Patterns are stored as raw bytes (Vec<u8>), value = pattern index → (xor_key, variant_label_index).
/// Patterns are stored as raw bytes (Vec<u8>), indexed so PatternID → (xor_key, variant_label_index).
static XOR_TEXT_AC_CACHE: Lazy<RwLock<HashMap<String, Arc<XorTextAc>>>> =
    Lazy::new(|| RwLock::new(HashMap::new()));

pub(super) fn cached_regex(pattern: &str) -> Option<Arc<Regex>> {
    if let Some(found) = REGEX_CACHE.read().ok()?.get(pattern).cloned() {
        return Some(found);
    }
    let compiled = Arc::new(Regex::new(pattern).ok()?);
    REGEX_CACHE
        .write()
        .ok()?
        .insert(pattern.to_string(), compiled.clone());
    Some(compiled)
}

/// Pre-built daachorse automaton for a single XOR text atom.
/// `meta[i]` = `(xor_key, variant_label)` for the i-th pattern in the automaton.
/// (No Debug: `DoubleArrayAhoCorasick` doesn't implement it; cached by key.)
struct XorTextAc {
    ac: DoubleArrayAhoCorasick<u32>,
    meta: Vec<(u8, &'static str)>,
}

fn xor_text_ac_cache_key(value: &str, wide: bool, lo: u8, hi: u8) -> String {
    format!(
        "xor:{}:{}:{}-{}",
        if wide { "wide" } else { "ascii" },
        value,
        lo,
        hi
    )
}

fn build_xor_text_ac(atom: &SignatureAtom) -> Option<Arc<XorTextAc>> {
    let (lo, hi) = xor_key_range(atom);
    let wide = atom.wide;
    let key = xor_text_ac_cache_key(&atom.value, wide, lo, hi);

    if let Some(found) = XOR_TEXT_AC_CACHE.read().ok()?.get(&key).cloned() {
        return Some(found);
    }

    let variants = text_atom_plain_xor_variants(atom);
    if variants.is_empty() {
        return None;
    }

    let mut patterns: Vec<Vec<u8>> =
        Vec::with_capacity(variants.len() * (hi as usize - lo as usize + 1));
    let mut meta: Vec<(u8, &'static str)> = Vec::with_capacity(patterns.capacity());

    for k in lo..=hi {
        for &(label, ref plain) in &variants {
            if plain.is_empty() {
                continue;
            }
            let encoded: Vec<u8> = plain.iter().map(|b| b ^ k).collect();
            patterns.push(encoded);
            meta.push((k, label));
        }
    }

    if patterns.is_empty() {
        return None;
    }

    let patvals: Vec<(Vec<u8>, u32)> = patterns
        .into_iter()
        .enumerate()
        .map(|(i, p)| (p, i as u32))
        .collect();
    let ac = DoubleArrayAhoCorasick::<u32>::with_values(patvals).ok()?;

    let built = Arc::new(XorTextAc { ac, meta });
    XOR_TEXT_AC_CACHE.write().ok()?.insert(key, built.clone());
    Some(built)
}

pub(super) fn cached_byte_pattern(pattern: &str) -> Option<Arc<CompiledBytePattern>> {
    if let Some(found) = BYTE_PATTERN_CACHE.read().ok()?.get(pattern).cloned() {
        return Some(found);
    }
    let compiled = Arc::new(compile_byte_pattern(pattern)?);
    BYTE_PATTERN_CACHE
        .write()
        .ok()?
        .insert(pattern.to_string(), compiled.clone());
    Some(compiled)
}

fn cached_literal_set(values: &[String], nocase: bool) -> Option<Arc<DoubleArrayAhoCorasick<u32>>> {
    if values.is_empty() {
        return None;
    }
    let key = literal_set_cache_key(values, nocase);
    if let Some(found) = STRING_SET_CACHE.read().ok()?.get(&key).cloned() {
        return Some(found);
    }
    let patterns: Vec<String> = if nocase {
        values
            .iter()
            .map(|value| value.to_ascii_lowercase())
            .collect()
    } else {
        values.to_vec()
    };
    // value = index into `values` so match results map back to the rule literal.
    // Empty patterns are skipped (they would match everywhere); their `seen`
    // slot simply never fires.
    let patvals: Vec<(Vec<u8>, u32)> = patterns
        .iter()
        .enumerate()
        .filter(|(_, p)| !p.is_empty())
        .map(|(i, p)| (p.as_bytes().to_vec(), i as u32))
        .collect();
    if patvals.is_empty() {
        return None;
    }
    let compiled = Arc::new(DoubleArrayAhoCorasick::<u32>::with_values(patvals).ok()?);
    STRING_SET_CACHE.write().ok()?.insert(key, compiled.clone());
    Some(compiled)
}

fn literal_set_cache_key(values: &[String], nocase: bool) -> String {
    let mut key = if nocase { "i:" } else { "s:" }.to_string();
    for value in values {
        key.push_str(value);
        key.push('\u{1f}');
    }
    key
}

#[derive(Debug, Clone)]
pub struct PatternTarget {
    pub rule_idx: usize,
    pub cond_idx: usize,
    pub item_idx: usize,
    pub value: String,
    pub is_wide: bool,
    #[allow(dead_code)]
    pub is_hex: bool,
}

#[derive(Debug, Clone)]
pub struct MatchedItem {
    pub item_idx: usize,
    pub offset: usize,
    pub value: String,
    pub is_wide: bool,
}

#[derive(Debug, Default)]
pub struct RuleScanMatches {
    pub rules: Vec<HashMap<usize, Vec<MatchedItem>>>,
    /// The literal index ran (the rules' literals are in it): a literal it did not
    /// find is not in the raw bytes.
    pub indexed: bool,
    /// The same index over the strings the caller supplied (`string_contains` falls
    /// back to them when the value is not in the raw bytes): ASCII / other strings,
    /// and UTF-16LE strings. Offsets are the strings' own offsets. Empty when the
    /// scan extracted the strings itself.
    pub in_strings: Vec<HashMap<usize, Vec<MatchedItem>>>,
    pub in_wide_strings: Vec<HashMap<usize, Vec<MatchedItem>>>,
}

/// Literal index, built like YARA's atoms: every literal (case-insensitive or exact)
/// gets one short "atom" (its rarest window of up to `ATOM_LEN` bytes); one
/// Aho-Corasick automaton over all atoms (every upper/lower case form of the atoms of
/// case-insensitive literals) runs once over the raw bytes, without a lowercased
/// copy, and each atom hit is then verified against the whole literal.
pub struct GlobalRuleIndex {
    ac: Option<DoubleArrayAhoCorasick<u32>>,
    /// Per automaton pattern (atom form): the literals that use it.
    pattern_targets: Vec<Vec<u32>>,
    targets: Vec<IndexedLiteral>,
}

struct IndexedLiteral {
    target: PatternTarget,
    /// The literal: exact bytes, or ASCII-lowercased for a case-insensitive one.
    bytes: Vec<u8>,
    exact: bool,
    /// Where the atom starts inside the literal.
    atom_off: usize,
}

/// Atom length: short enough that a case-insensitive atom has at most 64 forms.
const ATOM_LEN: usize = 4;

/// How common each (lowercased) byte is in executables: about log2 of its share of
/// the bytes of a set of native and .NET Windows binaries (higher = more common).
/// Atoms are the windows with the lowest sum, i.e. the rarest byte sequences.
const ATOM_BYTE_COST: [u8; 256] = [
    30, 27, 26, 26, 26, 25, 26, 25, 25, 24, 25, 24, 24, 24, 24, 25, 25, 25, 25, 24, 24, 26, 24, 23,
    24, 24, 23, 23, 23, 24, 23, 23, 25, 23, 23, 23, 25, 23, 23, 23, 25, 23, 24, 23, 23, 23, 23, 22,
    24, 23, 23, 24, 23, 23, 23, 22, 23, 24, 23, 24, 23, 23, 23, 23, 24, 6, 6, 6, 6, 6, 6, 6, 6, 6,
    6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 23, 23, 24, 23, 24, 23, 26, 24, 25, 25, 26,
    24, 24, 27, 26, 23, 24, 26, 25, 25, 25, 25, 23, 25, 25, 26, 25, 24, 24, 24, 24, 23, 24, 23, 24,
    23, 23, 25, 24, 23, 25, 23, 24, 23, 22, 23, 25, 22, 27, 22, 25, 22, 22, 24, 23, 23, 23, 23, 23,
    23, 22, 22, 22, 22, 22, 22, 22, 22, 21, 23, 22, 23, 22, 23, 23, 22, 22, 23, 22, 22, 22, 23, 22,
    22, 22, 23, 22, 22, 22, 22, 22, 22, 22, 23, 23, 23, 22, 22, 22, 22, 22, 25, 23, 23, 24, 24, 22,
    23, 23, 23, 23, 22, 22, 26, 22, 22, 22, 24, 22, 22, 22, 22, 22, 22, 22, 23, 22, 22, 22, 22, 22,
    22, 22, 24, 22, 22, 22, 22, 22, 22, 22, 24, 23, 22, 23, 23, 22, 22, 21, 24, 22, 22, 22, 22, 22,
    23, 23, 24, 22, 22, 23, 22, 22, 24, 27,
];

/// The rarest window of `lower`: (offset, length).
fn choose_atom(lower: &[u8]) -> (usize, usize) {
    let k = lower.len().min(ATOM_LEN);
    (0..=lower.len() - k)
        .min_by_key(|&s| {
            lower[s..s + k]
                .iter()
                .map(|&b| ATOM_BYTE_COST[b as usize] as u32)
                .sum::<u32>()
        })
        .map_or((0, k), |s| (s, k))
}

/// Every ASCII upper/lower case form of `atom` (lowercase input).
fn case_forms(atom: &[u8]) -> Vec<Vec<u8>> {
    let letters: Vec<usize> = (0..atom.len())
        .filter(|&i| atom[i].is_ascii_alphabetic())
        .collect();
    (0..1u32 << letters.len())
        .map(|m| {
            let mut v = atom.to_vec();
            for (bit, &i) in letters.iter().enumerate() {
                if m >> bit & 1 == 1 {
                    v[i] = v[i].to_ascii_uppercase();
                }
            }
            v
        })
        .collect()
}

impl std::fmt::Debug for GlobalRuleIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GlobalRuleIndex")
            .field("atom_forms", &self.pattern_targets.len())
            .field("targets", &self.targets.len())
            .finish()
    }
}

fn to_wide_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

fn to_wide_ascii_lowercase(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        let b = if u < 128 {
            (u as u8).to_ascii_lowercase() as u16
        } else {
            u
        };
        out.extend_from_slice(&b.to_le_bytes());
    }
    out
}

impl GlobalRuleIndex {
    pub fn build(rules: &[Rule]) -> Self {
        let mut exact_pats: Vec<Vec<u8>> = Vec::new();
        let mut exact_meta: Vec<PatternTarget> = Vec::new();
        let mut nocase_pats: Vec<Vec<u8>> = Vec::new();
        let mut nocase_meta: Vec<PatternTarget> = Vec::new();

        for (rule_idx, rule) in rules.iter().enumerate() {
            for (cond_idx, cond) in rule.conditions.iter().enumerate() {
                match cond {
                    RuleCondition::StringSet {
                        values,
                        nocase,
                        wide,
                        ascii,
                        regex,
                        ..
                    } if !*regex => {
                        for (item_idx, val) in values.iter().enumerate() {
                            if val.is_empty() {
                                continue;
                            }
                            if *nocase {
                                if *ascii {
                                    nocase_pats.push(val.to_ascii_lowercase().into_bytes());
                                    nocase_meta.push(PatternTarget {
                                        rule_idx,
                                        cond_idx,
                                        item_idx,
                                        value: val.clone(),
                                        is_wide: false,
                                        is_hex: false,
                                    });
                                }
                                if *wide {
                                    nocase_pats.push(to_wide_ascii_lowercase(val));
                                    nocase_meta.push(PatternTarget {
                                        rule_idx,
                                        cond_idx,
                                        item_idx,
                                        value: val.clone(),
                                        is_wide: true,
                                        is_hex: false,
                                    });
                                }
                            } else {
                                if *ascii {
                                    exact_pats.push(val.as_bytes().to_vec());
                                    exact_meta.push(PatternTarget {
                                        rule_idx,
                                        cond_idx,
                                        item_idx,
                                        value: val.clone(),
                                        is_wide: false,
                                        is_hex: false,
                                    });
                                }
                                if *wide {
                                    exact_pats.push(to_wide_bytes(val));
                                    exact_meta.push(PatternTarget {
                                        rule_idx,
                                        cond_idx,
                                        item_idx,
                                        value: val.clone(),
                                        is_wide: true,
                                        is_hex: false,
                                    });
                                }
                            }
                        }
                    }
                    RuleCondition::StringContains {
                        value,
                        nocase,
                        ascii,
                        wide,
                        utf8,
                        ..
                    } if !value.is_empty() => {
                        let mut forms: Vec<(Vec<u8>, bool)> = Vec::new();
                        if *ascii || *utf8 {
                            forms.push((
                                if *nocase {
                                    value.to_ascii_lowercase().into_bytes()
                                } else {
                                    value.as_bytes().to_vec()
                                },
                                false,
                            ));
                        }
                        if *wide {
                            forms.push((
                                if *nocase {
                                    to_wide_ascii_lowercase(value)
                                } else {
                                    to_wide_bytes(value)
                                },
                                true,
                            ));
                        }
                        for (bytes, is_wide) in forms {
                            let target = PatternTarget {
                                rule_idx,
                                cond_idx,
                                item_idx: 0,
                                value: value.clone(),
                                is_wide,
                                is_hex: false,
                            };
                            if *nocase {
                                nocase_pats.push(bytes);
                                nocase_meta.push(target);
                            } else {
                                exact_pats.push(bytes);
                                exact_meta.push(target);
                            }
                        }
                    }
                    RuleCondition::ByteSet { patterns, .. } => {
                        for (item_idx, pat_str) in patterns.iter().enumerate() {
                            if let Some(compiled) = compile_byte_pattern(pat_str)
                                && let Some(exact) = compiled.exact
                                && !exact.is_empty()
                            {
                                exact_pats.push(exact);
                                exact_meta.push(PatternTarget {
                                    rule_idx,
                                    cond_idx,
                                    item_idx,
                                    value: pat_str.clone(),
                                    is_wide: false,
                                    is_hex: true,
                                });
                            }
                        }
                    }
                    RuleCondition::BytePattern { pattern, .. } => {
                        if let Some(compiled) = compile_byte_pattern(pattern)
                            && let Some(exact) = compiled.exact
                            && !exact.is_empty()
                        {
                            exact_pats.push(exact);
                            exact_meta.push(PatternTarget {
                                rule_idx,
                                cond_idx,
                                item_idx: 0,
                                value: pattern.clone(),
                                is_wide: false,
                                is_hex: true,
                            });
                        }
                    }
                    _ => {}
                }
            }
        }

        let mut targets: Vec<IndexedLiteral> = Vec::new();
        let mut by_form: HashMap<Vec<u8>, usize> = HashMap::new();
        let mut forms: Vec<Vec<u8>> = Vec::new();
        let mut pattern_targets: Vec<Vec<u32>> = Vec::new();
        let mut add = |bytes: Vec<u8>, target: PatternTarget, exact: bool| {
            if bytes.is_empty() {
                return;
            }
            let lower = bytes.to_ascii_lowercase();
            let (off, len) = choose_atom(&lower);
            let atom_forms = if exact {
                vec![bytes[off..off + len].to_vec()]
            } else {
                case_forms(&lower[off..off + len])
            };
            let id = targets.len() as u32;
            for form in atom_forms {
                let fi = *by_form.entry(form.clone()).or_insert_with(|| {
                    forms.push(form);
                    pattern_targets.push(Vec::new());
                    forms.len() - 1
                });
                pattern_targets[fi].push(id);
            }
            targets.push(IndexedLiteral {
                target,
                bytes: if exact { bytes } else { lower },
                exact,
                atom_off: off,
            });
        };
        for (p, t) in exact_pats.into_iter().zip(exact_meta) {
            add(p, t, true);
        }
        for (p, t) in nocase_pats.into_iter().zip(nocase_meta) {
            add(p, t, false);
        }
        let ac = if forms.is_empty() {
            None
        } else {
            let patvals: Vec<(Vec<u8>, u32)> = forms
                .into_iter()
                .enumerate()
                .map(|(i, p)| (p, i as u32))
                .collect();
            DoubleArrayAhoCorasick::<u32>::with_values(patvals).ok()
        };

        Self {
            ac,
            pattern_targets,
            targets,
        }
    }

    /// Every literal found in `hay` with its start offset: atom hits on the raw bytes,
    /// each verified against the whole literal.
    fn for_each_match(&self, hay: &[u8], mut f: impl FnMut(&PatternTarget, usize)) {
        let Some(ac) = &self.ac else { return };
        for mat in ac.find_overlapping_iter(hay) {
            let Some(ids) = self.pattern_targets.get(mat.value() as usize) else {
                continue;
            };
            for &t in ids {
                let lit = &self.targets[t as usize];
                let Some(start) = mat.start().checked_sub(lit.atom_off) else {
                    continue;
                };
                let Some(window) = hay.get(start..start + lit.bytes.len()) else {
                    continue;
                };
                let ok = if lit.exact {
                    window == lit.bytes.as_slice()
                } else {
                    window.eq_ignore_ascii_case(&lit.bytes)
                };
                if ok {
                    f(&lit.target, start);
                }
            }
        }
    }

    pub fn scan(&self, bytes: &[u8], num_rules: usize) -> RuleScanMatches {
        let mut matches = RuleScanMatches {
            rules: (0..num_rules).map(|_| HashMap::new()).collect(),
            indexed: self.ac.is_some(),
            ..Default::default()
        };
        self.for_each_match(bytes, |target, start| {
            if target.rule_idx < matches.rules.len() {
                let cond_entry = matches.rules[target.rule_idx]
                    .entry(target.cond_idx)
                    .or_default();
                if !cond_entry.iter().any(|m| m.item_idx == target.item_idx) {
                    cond_entry.push(MatchedItem {
                        item_idx: target.item_idx,
                        offset: start,
                        value: target.value.clone(),
                        is_wide: target.is_wide,
                    });
                }
            }
        });
        matches
    }

    /// Runs the text forms of the patterns (not the UTF-16 byte forms) over `texts`
    /// joined with NUL separators, so one Aho-Corasick pass replaces a substring
    /// search per rule per string. Returns, per rule and condition, the matched items
    /// with the offset of the string they were found in.
    fn scan_texts(
        &self,
        texts: &[(&str, usize)],
        num_rules: usize,
    ) -> Vec<HashMap<usize, Vec<MatchedItem>>> {
        let mut out: Vec<HashMap<usize, Vec<MatchedItem>>> =
            (0..num_rules).map(|_| HashMap::new()).collect();
        if texts.is_empty() {
            return out;
        }
        let mut buf: Vec<u8> = Vec::with_capacity(texts.iter().map(|t| t.0.len() + 1).sum());
        let mut starts: Vec<usize> = Vec::with_capacity(texts.len());
        for (t, _) in texts {
            starts.push(buf.len());
            buf.extend_from_slice(t.as_bytes());
            buf.push(0);
        }
        let string_offset = |pos: usize| {
            let i = starts.partition_point(|&s| s <= pos).saturating_sub(1);
            texts[i].1
        };
        let mut add = |target: &PatternTarget, pos: usize| {
            if target.is_wide || target.is_hex || target.rule_idx >= out.len() {
                return;
            }
            let e = out[target.rule_idx].entry(target.cond_idx).or_default();
            if !e.iter().any(|m| m.item_idx == target.item_idx) {
                e.push(MatchedItem {
                    item_idx: target.item_idx,
                    offset: string_offset(pos),
                    value: target.value.clone(),
                    is_wide: false,
                });
            }
        };
        self.for_each_match(&buf, |t, pos| add(t, pos));
        out
    }
}

#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    rules: Vec<Rule>,
    index: Option<Arc<GlobalRuleIndex>>,
    /// Problems found while loading (unknown keys, invalid regexes / byte
    /// patterns / expressions, conditions that can never match, ...).
    warnings: Vec<String>,
}

/// Highest score a `PUA.*` rule can give: the engines' PUA score (0.60), between
/// the Suspicious (0.50) and Malicious (0.85) cut-offs.
pub const PUA_MAX_SCORE: u32 = 60;

/// A rule whose family is `PUA.*` names potentially unwanted software, not malware:
/// its verdict is at most `Pua` and its score at most [`PUA_MAX_SCORE`], whatever
/// the YAML says, so a hit never makes a file malicious on its own.
fn cap_pua_rule(rule: &mut Rule) {
    let pua = rule
        .family
        .as_deref()
        .and_then(|f| f.get(..4))
        .is_some_and(|p| p.eq_ignore_ascii_case("PUA."));
    if pua {
        if rule.verdict == Verdict::Malware {
            rule.verdict = Verdict::Pua;
        }
        rule.score = rule.score.min(PUA_MAX_SCORE);
    }
}

impl RuleSet {
    pub fn empty() -> Self {
        Self {
            rules: Vec::new(),
            index: None,
            warnings: Vec::new(),
        }
    }

    /// Problems found while loading. The rules are kept, but an affected
    /// condition may never match.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Like [`Self::from_yaml_str`], but any load warning is an error. Use it to
    /// check a rule before it is saved.
    pub fn from_yaml_str_strict(yaml: &str) -> Result<Self> {
        let set = Self::from_yaml_str(yaml)?;
        if !set.warnings.is_empty() {
            anyhow::bail!("{}", set.warnings.join("\n"));
        }
        Ok(set)
    }

    pub fn compile(&mut self) {
        self.index = Some(Arc::new(GlobalRuleIndex::build(&self.rules)));
    }

    /// Parses a YAML rule document. Problems that do not stop parsing are listed
    /// in [`Self::warnings`].
    pub fn from_yaml_str(yaml: &str) -> Result<Self> {
        Self::from_yaml_str_after(yaml, &std::collections::HashSet::new())
    }

    /// `known_ids`: rules loaded before this document (for `rule_match`).
    fn from_yaml_str_after(
        yaml: &str,
        known_ids: &std::collections::HashSet<String>,
    ) -> Result<Self> {
        let file: YamlRulesFile = yaml_serde::from_str(yaml).context("invalid YAML rule file")?;
        let mut warnings = super::validate::unknown_keys(yaml);
        warnings.extend(super::validate::check_rules(&file.rules, known_ids));
        let mut rules = file.rules;
        for rule in &rules {
            warm_rule_caches(rule);
        }
        for rule in &mut rules {
            rule.compute_required_types();
            cap_pua_rule(rule);
        }
        let mut ruleset = Self {
            rules,
            index: None,
            warnings,
        };
        ruleset.compile();
        Ok(ruleset)
    }

    /// Loads a rule file and its `!include`s. Load warnings are printed to stderr
    /// and kept in [`Self::warnings`].
    pub fn from_yaml_file(path: &Path) -> Result<Self> {
        let mut ruleset =
            Self::from_yaml_file_recursive(path, 0, &std::collections::HashSet::new())?;
        for w in &ruleset.warnings {
            eprintln!("[HydraDragonSig] Warning: {}: {w}", path.display());
        }
        ruleset.compile();
        Ok(ruleset)
    }

    /// `known_ids`: rules loaded before this file (earlier includes of the including
    /// file), so a `rule_match` on a rule from an earlier sibling include is valid.
    fn from_yaml_file_recursive(
        path: &Path,
        depth: u32,
        known_ids: &std::collections::HashSet<String>,
    ) -> Result<Self> {
        if depth > 20 {
            anyhow::bail!(
                "Max recursion depth (20) reached! Possible circular include: {}",
                path.display()
            );
        }

        let content = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read rule file {}", path.display()))?;

        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let mut combined_rules = Self::empty();

        // First, handle !include directives
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.contains("!include ") {
                let include_part = if trimmed.starts_with("- ") {
                    trimmed.strip_prefix("- ").unwrap_or(trimmed).trim()
                } else {
                    trimmed
                };

                if let Some(include_path_str) = include_part.strip_prefix("!include ") {
                    let include_path_str = include_path_str.trim();
                    let include_path = parent.join(include_path_str);

                    if include_path.exists() {
                        let mut known = known_ids.clone();
                        known.extend(combined_rules.rules.iter().map(|r| r.id.clone()));
                        match Self::from_yaml_file_recursive(&include_path, depth + 1, &known) {
                            Ok(sub_rules) => {
                                combined_rules.extend(sub_rules);
                            }
                            Err(e) => {
                                eprintln!(
                                    "[HydraDragonSig] Warning: Failed to load include {}: {e:#}",
                                    include_path.display(),
                                );
                            }
                        }
                    } else {
                        eprintln!(
                            "[HydraDragonSig] Warning: Include path does not exist: {}",
                            include_path.display()
                        );
                    }
                }
            }
        }

        // Now parse the content as YAML, skipping !include lines
        let filtered_content: String = content
            .lines()
            .filter(|line| {
                !line.trim().starts_with("!include") && !line.trim().starts_with("- !include")
            })
            .collect::<Vec<_>>()
            .join("\n");

        if !filtered_content.trim().is_empty() {
            let mut known = known_ids.clone();
            known.extend(combined_rules.rules.iter().map(|r| r.id.clone()));
            let mut current_rules = Self::from_yaml_str_after(&filtered_content, &known)?;
            // `bytecode` programs are named relative to their rule file.
            for rule in &mut current_rules.rules {
                for cond in &mut rule.conditions {
                    super::bytecode::rebase_program(cond, parent);
                }
            }
            combined_rules.extend(current_rules);
        }

        Ok(combined_rules)
    }

    /// Appends the rules of `other` (they run after these). `rule_match` ids may
    /// refer to rules of either set.
    pub fn extend(&mut self, other: RuleSet) {
        self.rules.extend(other.rules);
        self.warnings.extend(other.warnings);
        // Rebuilt here once: without an index every scan would build it again
        // (`evaluate_into` falls back to building one per call).
        self.compile();
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Some rule reads the emulation trace (`emulated_*` conditions): callers only
    /// need to run the emulator when this is true.
    pub fn needs_behavior(&self) -> bool {
        self.rules
            .iter()
            .any(|r| r.conditions.iter().any(RuleCondition::is_emulated))
    }

    /// Drops the rules whose `id` is in `ids` (false-positive ignore lists, like
    /// ClamAV `.ign2`). Returns how many were removed.
    pub fn remove_ids(&mut self, ids: &std::collections::HashSet<String>) -> usize {
        let before = self.rules.len();
        self.rules.retain(|r| !ids.contains(&r.id));
        let removed = before - self.rules.len();
        if removed > 0 {
            self.compile();
        }
        removed
    }

    pub fn evaluate_into(&self, report: &mut ScanReport, bytes: &[u8], options: RuleEvalOptions) {
        let index = self
            .index
            .clone()
            .unwrap_or_else(|| Arc::new(GlobalRuleIndex::build(&self.rules)));
        let mut matches = index.scan(bytes, self.rules.len());
        let mut view = ScanView::new(report);
        if view.strings_external {
            // Supplied strings (e.g. code references and stack strings a decompiler
            // recovered) may hold values that are not in the raw bytes: index them once.
            let mut other: Vec<(&str, usize)> = Vec::new();
            let mut wide: Vec<(&str, usize)> = Vec::new();
            for h in &report.strings {
                if h.encoding == "utf16le" {
                    &mut wide
                } else {
                    &mut other
                }
                .push((h.value.as_str(), h.offset));
            }
            matches.in_strings = index.scan_texts(&other, self.rules.len());
            matches.in_wide_strings = index.scan_texts(&wide, self.rules.len());
        }
        if options.min_string_len > 0 {
            view.min_string_len = options.min_string_len;
        }
        view.decode_strings = options.decode_strings;
        if options.parallel_rules {
            self.evaluate_parallel_into(report, &mut view, bytes, options, &matches);
        } else {
            self.evaluate_sequential_into(report, &mut view, bytes, options, &matches);
        }
    }

    fn evaluate_sequential_into(
        &self,
        report: &mut ScanReport,
        view: &mut ScanView,
        bytes: &[u8],
        options: RuleEvalOptions,
        matches: &RuleScanMatches,
    ) {
        for (rule_idx, rule) in self.rules.iter().enumerate() {
            if !options.profile_rules
                && cannot_match(rule, rule_idx, report, matches, view.strings_external)
            {
                continue;
            }
            let start = options.profile_rules.then(Instant::now);
            let result = evaluate_rule_with_matches(rule, rule_idx, report, view, bytes, matches);
            let elapsed_micros = start
                .map(|instant| instant.elapsed().as_micros().min(u64::MAX as u128) as u64)
                .unwrap_or(0);
            let matched = result.is_some();

            if options.profile_rules && elapsed_micros >= 20_000 {
                eprintln!(
                    "[SLOW-RULE] {}ms {} ({} conditions, {} atoms) matched={}",
                    elapsed_micros / 1000,
                    rule.id,
                    rule.conditions.len(),
                    rule_signature_atom_count(rule),
                    matched,
                );
            }

            let performance = options.profile_rules.then(|| RulePerformance {
                rule_id: rule.id.clone(),
                title: rule.title.clone(),
                severity: rule.severity,
                verdict: rule.verdict,
                matched,
                condition_count: rule.conditions.len(),
                signature_atom_count: rule_signature_atom_count(rule),
                elapsed_micros,
            });

            let finding = if rule.private {
                None
            } else {
                result.map(|evidence| {
                    let evidence_summary = evidence.first().cloned().unwrap_or_default();
                    let mitre = rule
                        .mitre
                        .iter()
                        .map(|m| MitreTechnique {
                            id: m.id.clone(),
                            name: m.name.clone(),
                            tactic: m.tactic.clone(),
                            evidence: evidence_summary.clone(),
                            confidence: rule.confidence.min(100),
                        })
                        .collect::<Vec<_>>();
                    Finding {
                        rule_id: rule.id.clone(),
                        title: rule.title.clone(),
                        description: rule.description.clone(),
                        severity: rule.severity,
                        verdict: rule.verdict,
                        confidence: rule.confidence.min(100),
                        score: rule.score,
                        tags: rule.tags.clone(),
                        family: rule.family.clone(),
                        evidence,
                        mitre,
                        references: rule.references.clone(),
                    }
                })
            };

            let eval_res = RuleEvalResult {
                finding,
                performance,
            };
            push_rule_eval_result(report, eval_res);
            if matched {
                view.matched_rules.insert(rule.id.clone());
                apply_assign_types(rule, report);
            }
            // A private rule only feeds `rule_match`: it never ends the scan.
            if options.stop_on_detection && matched && !rule.private {
                break;
            }
        }
    }

    fn evaluate_parallel_into(
        &self,
        report: &mut ScanReport,
        view: &mut ScanView,
        bytes: &[u8],
        options: RuleEvalOptions,
        matches: &RuleScanMatches,
    ) {
        for (rule_idx, rule) in self.rules.iter().enumerate() {
            if !options.profile_rules
                && cannot_match(rule, rule_idx, report, matches, view.strings_external)
            {
                continue;
            }
            let start = options.profile_rules.then(Instant::now);
            let result = evaluate_rule_with_matches(rule, rule_idx, report, view, bytes, matches);
            let elapsed_micros = start
                .map(|instant| instant.elapsed().as_micros().min(u64::MAX as u128) as u64)
                .unwrap_or(0);
            let matched = result.is_some();

            let performance = options.profile_rules.then(|| RulePerformance {
                rule_id: rule.id.clone(),
                title: rule.title.clone(),
                severity: rule.severity,
                verdict: rule.verdict,
                matched,
                condition_count: rule.conditions.len(),
                signature_atom_count: rule_signature_atom_count(rule),
                elapsed_micros,
            });

            let finding = if rule.private {
                None
            } else {
                result.map(|evidence| {
                    let evidence_summary = evidence.first().cloned().unwrap_or_default();
                    let mitre = rule
                        .mitre
                        .iter()
                        .map(|m| MitreTechnique {
                            id: m.id.clone(),
                            name: m.name.clone(),
                            tactic: m.tactic.clone(),
                            evidence: evidence_summary.clone(),
                            confidence: rule.confidence.min(100),
                        })
                        .collect::<Vec<_>>();
                    Finding {
                        rule_id: rule.id.clone(),
                        title: rule.title.clone(),
                        description: rule.description.clone(),
                        severity: rule.severity,
                        verdict: rule.verdict,
                        confidence: rule.confidence.min(100),
                        score: rule.score,
                        tags: rule.tags.clone(),
                        family: rule.family.clone(),
                        evidence,
                        mitre,
                        references: rule.references.clone(),
                    }
                })
            };

            let eval_res = RuleEvalResult {
                finding,
                performance,
            };
            push_rule_eval_result(report, eval_res);
            if matched {
                view.matched_rules.insert(rule.id.clone());
                apply_assign_types(rule, report);
            }
            // A private rule only feeds `rule_match`: it never ends the scan.
            if options.stop_on_detection && matched && !rule.private {
                break;
            }
        }
    }
}

/// Rule-declared file type tags (`assign_types`) are pushed into
/// `report.file_type.tags` when the rule matches, so a rule pack acts as a
/// file type classifier: later rules can depend on the new tag with a
/// `file_type` condition, the report output shows it and external components
/// (emulator, secondary engines) route on it.
fn apply_assign_types(rule: &Rule, report: &mut ScanReport) {
    for ty in &rule.assign_types {
        let tag = crate::scanner::filetype::normalize_file_type_alias(ty);
        if tag.is_empty() {
            continue;
        }
        if !report
            .file_type
            .tags
            .iter()
            .any(|existing| existing == &tag)
        {
            report.file_type.tags.push(tag.clone());
            report.file_type.is_binary = !report.file_type.is_plain_text;
        }
        if report.file_type.primary == "unknown" || report.file_type.primary.is_empty() {
            report.file_type.primary = tag;
        }
    }
}

/// True when an `all` rule cannot match, decided without evaluating it: a plain
/// `string_contains` literal or wildcard-free `byte_pattern` the index found neither
/// in the raw bytes nor in the supplied strings, or a failed file-size limit. Such
/// rules (most of a large literal rule set) are skipped, like YARA skips rules whose
/// atoms did not hit. Mirrors the fast paths of `evaluate_rule_with_matches`.
fn cannot_match(
    rule: &Rule,
    rule_idx: usize,
    report: &ScanReport,
    matches: &RuleScanMatches,
    strings_external: bool,
) -> bool {
    if rule.logic != RuleLogic::All {
        return false;
    }
    let size_fails = rule.conditions.iter().any(|c| match c {
        RuleCondition::FileSizeGte { bytes } => report.file_size < *bytes,
        RuleCondition::FileSizeLte { bytes } => report.file_size > *bytes,
        _ => false,
    });
    if size_fails {
        return true;
    }
    if report.behavior.is_none() && rule.conditions.iter().any(RuleCondition::is_emulated) {
        return true;
    }
    if !matches.indexed {
        return false;
    }
    let hit = |list: &Vec<HashMap<usize, Vec<MatchedItem>>>, cond_idx: usize| {
        list.get(rule_idx)
            .and_then(|r| r.get(&cond_idx))
            .is_some_and(|v| !v.is_empty())
    };
    rule.conditions
        .iter()
        .enumerate()
        .any(|(cond_idx, cond)| match cond {
            RuleCondition::StringContains {
                value,
                decoded: false,
                utf16: false,
                ascii,
                wide,
                utf8,
                ..
            } if !value.is_empty() => {
                if !(*ascii || *utf8 || *wide) {
                    return false;
                }
                if hit(&matches.rules, cond_idx) {
                    return false;
                }
                if strings_external {
                    // Wide-only values are searched in the UTF-16LE strings directly.
                    if *wide && !*ascii && !*utf8 {
                        return false;
                    }
                    if (*ascii && hit(&matches.in_strings, cond_idx))
                        || (*wide && hit(&matches.in_wide_strings, cond_idx))
                    {
                        return false;
                    }
                }
                true
            }
            RuleCondition::BytePattern {
                pattern,
                scope: None,
                excludes,
            } if excludes.is_empty() => {
                is_indexed_byte_pattern(pattern) && !hit(&matches.rules, cond_idx)
            }
            _ => false,
        })
}

fn warm_rule_caches(rule: &Rule) {
    for condition in &rule.conditions {
        match condition {
            RuleCondition::StringRegex { pattern, .. }
            | RuleCondition::ImportRegex { pattern }
            | RuleCondition::DllRegex { pattern }
            | RuleCondition::SectionNameRegex { pattern }
            | RuleCondition::PathRegex { pattern }
            | RuleCondition::DexStringRegex { pattern }
            | RuleCondition::DexClassRegex { pattern, .. }
            | RuleCondition::DexMethodRegex { pattern, .. } => {
                let _ = cached_regex(pattern);
            }
            RuleCondition::PeSection {
                name_regex: Some(pattern),
                ..
            } => {
                let _ = cached_regex(pattern);
            }
            RuleCondition::EmulatedArgRegex { pattern, .. } => {
                let _ = cached_regex(pattern);
            }
            RuleCondition::EmulatedSequence { steps, .. } => {
                for pattern in steps.iter().filter_map(|st| st.pattern.as_deref()) {
                    let _ = cached_regex(pattern);
                }
            }
            RuleCondition::StringSet {
                values,
                nocase,
                regex: true,
                ..
            } => {
                for value in values {
                    let pattern = if *nocase {
                        format!("(?i){}", value)
                    } else {
                        value.clone()
                    };
                    let _ = cached_regex(&pattern);
                }
            }
            RuleCondition::StringSet {
                values,
                nocase,
                regex: false,
                ..
            } => {
                let _ = cached_literal_set(values, *nocase);
            }
            RuleCondition::BytePattern {
                pattern, excludes, ..
            } => {
                let _ = cached_byte_pattern(pattern);
                for exclusion in excludes {
                    let _ = cached_byte_pattern(exclusion);
                }
            }
            RuleCondition::ByteSet {
                patterns, excludes, ..
            } => {
                for pattern in patterns {
                    let _ = cached_byte_pattern(pattern);
                }
                for exclusion in excludes {
                    let _ = cached_byte_pattern(exclusion);
                }
            }
            RuleCondition::NativeSignature { atoms, .. } => {
                for atom in atoms {
                    match atom.kind {
                        SignatureAtomKind::Regex => {
                            let pattern = if atom.nocase {
                                format!("(?i){}", atom.value)
                            } else {
                                atom.value.clone()
                            };
                            let _ = cached_regex(&pattern);
                        }
                        SignatureAtomKind::Bytes => {
                            let _ = cached_byte_pattern(&atom.value);
                        }
                        SignatureAtomKind::Text => {
                            // Pre-build the XOR daachorse automaton at rule load time
                            // so the first scan pays zero construction cost.
                            if atom.xor {
                                let _ = build_xor_text_ac(atom);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

#[derive(Debug, Clone)]
struct RuleEvalResult {
    finding: Option<Finding>,
    performance: Option<RulePerformance>,
}

#[allow(dead_code)]
fn evaluate_one_rule(
    rule: &Rule,
    report: &ScanReport,
    view: &ScanView,
    bytes: &[u8],
    profile_rules: bool,
) -> RuleEvalResult {
    let start = profile_rules.then(Instant::now);
    let result = evaluate_rule(rule, report, view, bytes);
    let elapsed_micros = start
        .map(|instant| instant.elapsed().as_micros().min(u64::MAX as u128) as u64)
        .unwrap_or(0);
    let matched = result.is_some();

    // Print slow rules when profiling is enabled (like ClamAV's [SLOW-*] output).
    if profile_rules && elapsed_micros >= 20_000 {
        eprintln!(
            "[SLOW-RULE] {}ms {} ({} conditions, {} atoms) matched={}",
            elapsed_micros / 1000,
            rule.id,
            rule.conditions.len(),
            rule_signature_atom_count(rule),
            matched,
        );
    }

    let performance = profile_rules.then(|| RulePerformance {
        rule_id: rule.id.clone(),
        title: rule.title.clone(),
        severity: rule.severity,
        verdict: rule.verdict,
        matched,
        condition_count: rule.conditions.len(),
        signature_atom_count: rule_signature_atom_count(rule),
        elapsed_micros,
    });

    // Private rules don't generate findings (YARA-style behavior)
    let finding = if rule.private {
        None
    } else {
        result.map(|evidence| {
            // Convert lightweight MitreMapping entries from the rule definition into
            // full MitreTechnique structs, using the first evidence line as context.
            let evidence_summary = evidence.first().cloned().unwrap_or_default();
            let mitre = rule
                .mitre
                .iter()
                .map(|m| MitreTechnique {
                    id: m.id.clone(),
                    name: m.name.clone(),
                    tactic: m.tactic.clone(),
                    evidence: evidence_summary.clone(),
                    confidence: rule.confidence.min(100),
                })
                .collect::<Vec<_>>();
            Finding {
                rule_id: rule.id.clone(),
                title: rule.title.clone(),
                description: rule.description.clone(),
                severity: rule.severity,
                verdict: rule.verdict,
                confidence: rule.confidence.min(100),
                score: rule.score,
                tags: rule.tags.clone(),
                family: rule.family.clone(),
                evidence,
                mitre,
                references: rule.references.clone(),
            }
        })
    };

    RuleEvalResult {
        finding,
        performance,
    }
}

fn push_rule_eval_result(report: &mut ScanReport, result: RuleEvalResult) {
    if let Some(performance) = result.performance {
        report.rule_performance.push(performance);
    }
    if let Some(finding) = result.finding {
        // Propagate MITRE techniques to the top-level report, deduplicating by technique ID.
        for technique in &finding.mitre {
            if !report.mitre_techniques.iter().any(|t| t.id == technique.id) {
                report.mitre_techniques.push(technique.clone());
            }
        }
        report.findings.push(finding);
    }
}

fn rule_signature_atom_count(rule: &Rule) -> usize {
    rule.conditions
        .iter()
        .map(|condition| match condition {
            RuleCondition::NativeSignature { atoms, .. } => atoms.len(),
            RuleCondition::StringSet { values, .. } => values.len(),
            RuleCondition::ByteSet { patterns, .. } => patterns.len(),
            RuleCondition::UnpackerAny { signatures } => signatures.len(),
            RuleCondition::ImageFuzzyHashAny { hashes, .. } => hashes.len(),
            RuleCondition::ImportAny { names }
            | RuleCondition::ImportAll { names }
            | RuleCondition::ImportSet { names, .. }
            | RuleCondition::DllAny { names } => names.len(),
            RuleCondition::ImphashAny { values } => values.len(),
            RuleCondition::EmulatedApiAny { names } => names.len(),
            RuleCondition::EmulatedSequence { steps, .. } => steps.len(),
            RuleCondition::PeAnchorPattern { patterns, .. }
            | RuleCondition::SectorPattern { patterns, .. } => patterns.len().max(1),
            RuleCondition::ResourceMatch { data_patterns, .. } => data_patterns.len().max(1),
            RuleCondition::ResourceHashAny { values } | RuleCondition::ExportHashAny { values } => {
                values.len().max(1)
            }
            RuleCondition::Clsid { guids, .. } => guids.len().max(1),
            RuleCondition::FeatureBounds { bounds, .. } => bounds.len().max(1),
            _ => 1,
        })
        .sum()
}

/// A value inside a decoded (base64 / hex) string. Plain strings are left out:
/// the raw-byte index already covers them. Returns the decoding method.
fn find_in_decoded(
    report: &ScanReport,
    view: &ScanView,
    value: &str,
    nocase: bool,
) -> Option<String> {
    let needle = if nocase {
        value.to_ascii_lowercase()
    } else {
        value.to_string()
    };
    report
        .decoded_strings
        .iter()
        .enumerate()
        .find_map(|(i, hit)| {
            if hit.method == "plaintext" {
                return None;
            }
            let hay = if nocase {
                view.decoded_lower.get(i)?.as_str()
            } else {
                hit.decoded.as_str()
            };
            hay.contains(&needle).then(|| hit.method.clone())
        })
}

/// Members a group condition (`string_set`, `byte_set`, `rule_match`) needs:
/// `min`, or every member when `min` is not given.
fn set_needed(min: Option<usize>, len: usize) -> usize {
    min.unwrap_or(len).max(1)
}

/// Wildcard-free byte patterns are searched through the global index.
fn is_indexed_byte_pattern(pattern: &str) -> bool {
    cached_byte_pattern(pattern).is_some_and(|c| c.exact.as_ref().is_some_and(|e| !e.is_empty()))
}

/// Expression words that need the parsed PE (imports) rather than the magic bytes.
fn expression_needs_pe(expression: &str) -> bool {
    static RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\b(dotnet|entrypoint)\b").unwrap());
    RE.is_match(expression)
}

fn evaluate_rule_with_matches(
    rule: &Rule,
    rule_idx: usize,
    report: &mut ScanReport,
    view: &mut ScanView,
    bytes: &[u8],
    matches: &RuleScanMatches,
) -> Option<Vec<String>> {
    if rule.conditions.is_empty() {
        return None;
    }

    // File-type pre-filter
    if let Some(ref types) = rule.required_types
        && !types.iter().any(|t| report.file_type.matches_type(t))
    {
        return None;
    }

    // Path filter
    if let Some(ref required) = rule.required_path
        && !path_matches_required(&report.path, required)
    {
        return None;
    }

    // Quick precondition check for RuleLogic::All: an indexed group that cannot
    // reach its minimum rejects the rule before anything expensive runs.
    if rule.logic == RuleLogic::All {
        for (cond_idx, cond) in rule.conditions.iter().enumerate() {
            let hit_count = || {
                matches
                    .rules
                    .get(rule_idx)
                    .and_then(|r| r.get(&cond_idx))
                    .map(|v| v.len())
                    .unwrap_or(0)
            };
            match cond {
                RuleCondition::StringSet {
                    values,
                    min,
                    regex: false,
                    decoded: false,
                    utf16: false,
                    ..
                } => {
                    if hit_count() < set_needed(*min, values.len()) {
                        return None;
                    }
                }
                RuleCondition::ByteSet {
                    patterns,
                    min,
                    scope: None,
                    excludes,
                } if excludes.is_empty() => {
                    // Patterns with wildcards are not in the index: they may still match.
                    let unindexed = patterns
                        .iter()
                        .filter(|p| !is_indexed_byte_pattern(p))
                        .count();
                    if hit_count() + unindexed < set_needed(*min, patterns.len()) {
                        return None;
                    }
                }
                _ => {}
            }
        }
    }

    let eval_cond = |cond_idx: usize,
                     cond: &RuleCondition,
                     report: &mut ScanReport,
                     view: &mut ScanView|
     -> Option<String> {
        let indexed = matches.rules.get(rule_idx).and_then(|r| r.get(&cond_idx));
        // Fast paths over the global Aho-Corasick index (raw file bytes).
        match cond {
            RuleCondition::StringContains {
                value,
                nocase,
                decoded,
                utf16,
                ascii,
                wide,
                utf8,
            } => {
                if let Some(h) = indexed.and_then(|v| v.first()) {
                    let label = if h.is_wide { " wide" } else { "" };
                    return Some(format!(
                        "string_contains{label} `{value}` at 0x{:x}",
                        h.offset
                    ));
                }
                // The supplied strings, from the same index (see `RuleSet::evaluate_into`):
                // ASCII / other strings count for `ascii`, UTF-16LE strings for `wide`.
                if view.strings_external {
                    let in_list = |v: &Vec<HashMap<usize, Vec<MatchedItem>>>| {
                        v.get(rule_idx)
                            .and_then(|r| r.get(&cond_idx))
                            .and_then(|m| m.first())
                            .map(|h| h.offset)
                    };
                    let hit = ascii
                        .then(|| in_list(&matches.in_strings))
                        .flatten()
                        .or_else(|| wide.then(|| in_list(&matches.in_wide_strings)).flatten());
                    if let Some(offset) = hit {
                        return Some(format!("string_contains `{value}` at 0x{offset:x}"));
                    }
                    // Wide-only values have no text form in the index: search the
                    // UTF-16LE strings directly (few rules, few strings).
                    if *wide && !*ascii && !*utf8 {
                        let needle = if *nocase {
                            value.to_ascii_lowercase()
                        } else {
                            value.clone()
                        };
                        for (idx, h) in report
                            .strings
                            .iter()
                            .enumerate()
                            .filter(|(_, h)| h.encoding == "utf16le")
                        {
                            let hay = if *nocase {
                                view.strings_lower
                                    .get(idx)
                                    .map(String::as_str)
                                    .unwrap_or("")
                            } else {
                                h.value.as_str()
                            };
                            if hay.contains(&needle) {
                                return Some(format!(
                                    "string_contains `{value}` at 0x{:x}",
                                    h.offset
                                ));
                            }
                        }
                    }
                }
                // Not in the raw bytes: only decoded strings, UTF-16BE or strings the
                // caller supplied (possibly normalized) can still hold it.
                if *decoded {
                    view.ensure_decoded(report, bytes);
                    if let Some(hit) = find_in_decoded(report, view, value, *nocase) {
                        return Some(format!("decoded_string_contains `{value}` via {}", hit));
                    }
                }
                if *utf16
                    && let Some(offset) =
                        find_text_bytes(bytes, &utf16be_bytes(value), *nocase, false)
                {
                    return Some(format!("string_contains utf16 `{value}` at 0x{offset:x}"));
                }
                // Raw bytes (all encodings), decoded strings and the supplied strings
                // were all checked above.
                return None;
            }
            RuleCondition::StringSet {
                values,
                min,
                regex: false,
                nocase,
                decoded,
                utf16,
                ..
            } => {
                let needed = set_needed(*min, values.len());
                let hits = indexed.map(|v| v.as_slice()).unwrap_or(&[]);
                let mut ev_items: Vec<String> = hits
                    .iter()
                    .take(8)
                    .map(|h| {
                        let label = if h.is_wide { " wide" } else { "" };
                        format!("literal{label} `{}` at 0x{:x}", h.value, h.offset)
                    })
                    .collect();
                let mut count = hits.len();
                if count < needed && (*decoded || *utf16) {
                    // UTF-16BE forms and decoded (base64 / hex) strings are not in the index.
                    let found: std::collections::HashSet<usize> =
                        hits.iter().map(|h| h.item_idx).collect();
                    if *decoded {
                        view.ensure_decoded(report, bytes);
                    }
                    for (i, value) in values.iter().enumerate() {
                        if count >= needed {
                            break;
                        }
                        if found.contains(&i) || value.is_empty() {
                            continue;
                        }
                        let extra = if *decoded {
                            find_in_decoded(report, view, value, *nocase)
                                .map(|m| format!("decoded literal `{value}` via {m}"))
                        } else {
                            None
                        }
                        .or_else(|| {
                            utf16
                                .then(|| {
                                    find_text_bytes(bytes, &utf16be_bytes(value), *nocase, false)
                                })
                                .flatten()
                                .map(|o| format!("literal utf16 `{value}` at 0x{o:x}"))
                        });
                        if let Some(ev) = extra {
                            count += 1;
                            if ev_items.len() < 8 {
                                ev_items.push(ev);
                            }
                        }
                    }
                }
                return (count >= needed).then(|| {
                    format!(
                        "string_set matched {}/{}: {}",
                        count,
                        needed,
                        ev_items.join("; ")
                    )
                });
            }
            RuleCondition::ByteSet {
                patterns,
                min,
                scope: None,
                excludes,
            } if excludes.is_empty() => {
                let needed = set_needed(*min, patterns.len());
                let hits = indexed.map(|v| v.as_slice()).unwrap_or(&[]);
                let mut ev_items: Vec<String> = hits
                    .iter()
                    .take(8)
                    .map(|h| format!("`{}` at 0x{:x}", h.value, h.offset))
                    .collect();
                let mut count = hits.len();
                // Wildcard patterns are searched directly.
                for pattern in patterns.iter().filter(|p| !is_indexed_byte_pattern(p)) {
                    if count >= needed {
                        break;
                    }
                    if let Some(compiled) = cached_byte_pattern(pattern)
                        && let Some(offset) = find_byte_pattern(bytes, compiled.as_ref())
                    {
                        count += 1;
                        if ev_items.len() < 8 {
                            ev_items.push(format!("`{}` at 0x{:x}", pattern, offset));
                        }
                    }
                }
                return (count >= needed).then(|| {
                    format!(
                        "byte_set matched {}/{}: {}",
                        count,
                        needed,
                        ev_items.join("; ")
                    )
                });
            }
            RuleCondition::BytePattern {
                pattern,
                scope: None,
                excludes,
            } if excludes.is_empty() => {
                if let Some(h) = indexed.and_then(|v| v.first()) {
                    return Some(format!(
                        "byte_pattern matched `{}` at 0x{:x}",
                        h.value, h.offset
                    ));
                }
                // A wildcard-free pattern is in the index: not found there, not in the file.
                if matches.indexed && is_indexed_byte_pattern(pattern) {
                    return None;
                }
            }
            _ => {}
        }

        // Data the scanner leaves out for speed, loaded the first time a condition needs it.
        ensure_condition_data(cond, report, view, bytes);

        evaluate_condition(cond, report, view, bytes)
    };

    match rule.logic {
        RuleLogic::Any => {
            for (cond_idx, cond) in rule.conditions.iter().enumerate() {
                if let Some(ev) = eval_cond(cond_idx, cond, report, view) {
                    return Some(vec![ev]);
                }
            }
            None
        }
        RuleLogic::All => {
            let mut evidence = Vec::with_capacity(rule.conditions.len());
            for (cond_idx, cond) in rule.conditions.iter().enumerate() {
                let ev = eval_cond(cond_idx, cond, report, view)?;
                evidence.push(ev);
            }
            Some(evidence)
        }
        RuleLogic::Threshold => {
            let needed = rule.threshold.unwrap_or(1).max(1);
            let mut evidence = Vec::with_capacity(needed);
            for (cond_idx, cond) in rule.conditions.iter().enumerate() {
                if let Some(ev) = eval_cond(cond_idx, cond, report, view) {
                    evidence.push(ev);
                    if evidence.len() >= needed {
                        return Some(evidence);
                    }
                }
                let remaining = rule.conditions.len().saturating_sub(cond_idx + 1);
                if evidence.len() + remaining < needed {
                    return None;
                }
            }
            None
        }
    }
}

#[allow(dead_code)]
fn evaluate_rule(
    rule: &Rule,
    report: &ScanReport,
    view: &ScanView,
    bytes: &[u8],
) -> Option<Vec<String>> {
    if rule.conditions.is_empty() {
        return None;
    }

    // File-type pre-filter: if the rule requires specific file types, skip
    // files whose type doesn't match.
    if let Some(ref types) = rule.required_types
        && !types.iter().any(|t| report.file_type.matches_type(t))
    {
        return None;
    }

    // Path filter: if the rule specifies a required path, skip files that
    // don't match. Supports %VAR% environment-variable placeholders.
    if let Some(ref required) = rule.required_path
        && !path_matches_required(&report.path, required)
    {
        return None;
    }

    match rule.logic {
        RuleLogic::Any => {
            for cond in &rule.conditions {
                if let Some(ev) = evaluate_condition(cond, report, view, bytes) {
                    return Some(vec![ev]);
                }
            }
            None
        }
        RuleLogic::All => {
            let mut evidence = Vec::with_capacity(rule.conditions.len());
            for cond in &rule.conditions {
                let ev = evaluate_condition(cond, report, view, bytes)?;
                evidence.push(ev);
            }
            Some(evidence)
        }
        RuleLogic::Threshold => {
            let needed = rule.threshold.unwrap_or(1).max(1);
            let remaining_total = rule.conditions.len();
            if needed > remaining_total {
                return None;
            }
            let mut evidence = Vec::with_capacity(needed);
            for (idx, cond) in rule.conditions.iter().enumerate() {
                if let Some(ev) = evaluate_condition(cond, report, view, bytes) {
                    evidence.push(ev);
                    if evidence.len() >= needed {
                        return Some(evidence);
                    }
                }
                let remaining = rule.conditions.len().saturating_sub(idx + 1);
                if evidence.len() + remaining < needed {
                    return None;
                }
            }
            None
        }
    }
}

/// Data the scanner leaves out for speed, loaded the first time a condition needs it.
fn ensure_condition_data(
    cond: &RuleCondition,
    report: &mut ScanReport,
    view: &mut ScanView,
    bytes: &[u8],
) {
    match cond {
        RuleCondition::ImportAny { .. }
        | RuleCondition::ImportAll { .. }
        | RuleCondition::ImportSet { .. }
        | RuleCondition::ImportRegex { .. }
        | RuleCondition::ExportAny { .. }
        | RuleCondition::ExportAll { .. }
        | RuleCondition::ExportSet { .. }
        | RuleCondition::DllAny { .. }
        | RuleCondition::DllRegex { .. }
        | RuleCondition::SuspiciousImportCount { .. }
        | RuleCondition::ImphashAny { .. }
        | RuleCondition::SectionEntropy { .. }
        | RuleCondition::SectionNameRegex { .. }
        | RuleCondition::PeSection { .. }
        | RuleCondition::PackedPe
        | RuleCondition::PeAnchorPattern { .. }
        | RuleCondition::ByteRepeat { .. }
        | RuleCondition::Authenticode { .. }
        | RuleCondition::AuthentihashAny { .. }
        | RuleCondition::PeSubsystem { .. }
        | RuleCondition::VersionInfo { .. }
        | RuleCondition::ResourceMatch { .. }
        | RuleCondition::ResourceHashAny { .. }
        | RuleCondition::ResourcesAbsent
        | RuleCondition::PeSectionsSummary { .. }
        | RuleCondition::ExportHashAny { .. }
        | RuleCondition::PeTimestamp { .. }
        | RuleCondition::OpcodePattern { arch: None, .. } => view.ensure_pe(report, bytes),
        // Only the hash the condition reads, once per scan (all four took ~0.3 s on 15 MB).
        RuleCondition::HashSha256 { .. }
            if report.hashes.sha256.is_empty() && !bytes.is_empty() =>
        {
            report.hashes.sha256 = crate::utils::hash::sha256_hex(bytes);
        }
        RuleCondition::HashMd5 { .. } if report.hashes.md5.is_empty() && !bytes.is_empty() => {
            report.hashes.md5 = crate::utils::hash::md5_hex(bytes);
        }
        RuleCondition::HashSha1 { .. } if report.hashes.sha1.is_empty() && !bytes.is_empty() => {
            report.hashes.sha1 = crate::utils::hash::sha1_hex(bytes);
        }
        RuleCondition::HashCrc32 { .. } if report.hashes.crc32.is_empty() && !bytes.is_empty() => {
            report.hashes.crc32 = crate::utils::hash::crc32_hex(bytes);
        }
        RuleCondition::FileEntropy { .. } => {
            if report.entropy == 0.0 && !bytes.is_empty() {
                report.entropy = crate::utils::entropy::byte_entropy(bytes);
            }
        }
        RuleCondition::StringContains { decoded, .. }
        | RuleCondition::StringRegex { decoded, .. }
        | RuleCondition::StringSet { decoded, .. } => {
            if *decoded {
                view.ensure_decoded(report, bytes);
            } else {
                view.ensure_strings(report, bytes);
            }
        }
        RuleCondition::NativeSignature { atoms, expression } => {
            if atoms.iter().any(|a| a.decoded) {
                view.ensure_decoded(report, bytes);
            } else if atoms.iter().any(|a| a.kind == SignatureAtomKind::Regex) {
                view.ensure_strings(report, bytes);
            }
            if expression_needs_pe(expression) {
                view.ensure_pe(report, bytes);
                // `entrypoint` of an ELF / Mach-O.
                view.formats
                    .ensure(super::formats::Format::Elf, report, bytes);
                view.formats
                    .ensure(super::formats::Format::Macho, report, bytes);
            }
        }
        RuleCondition::EnvReference { .. } => view.ensure_env(report, bytes),
        RuleCondition::DomainBlocklist { decoded, .. } => {
            view.ensure_strings(report, bytes);
            if *decoded {
                view.ensure_decoded(report, bytes);
            }
        }
        RuleCondition::FeatureGte { .. }
        | RuleCondition::FeatureLte { .. }
        | RuleCondition::FeatureDeltaGte { .. }
        | RuleCondition::FeatureBounds { .. } => view.ensure_features(report, bytes),
        RuleCondition::DexStringRegex { .. }
        | RuleCondition::DexClassRegex { .. }
        | RuleCondition::DexMethodRegex { .. }
        | RuleCondition::DexClassCount { .. }
        | RuleCondition::DexMethodCount { .. } => view.ensure_dex(report, bytes),
        RuleCondition::NewImportSet { .. } => view.ensure_pe(report, bytes),
        // `arch` gives ELF / Mach-O regions too.
        RuleCondition::OpcodePattern { arch: Some(_), .. } => {
            view.ensure_pe(report, bytes);
            view.formats
                .ensure(super::formats::Format::Elf, report, bytes);
            view.formats
                .ensure(super::formats::Format::Macho, report, bytes);
        }
        RuleCondition::Bytecode { apis, .. } => {
            // `pe_rawaddr` / `get_pe_section` and the facts read the PE.
            view.ensure_pe(report, bytes);
            for api in apis.values() {
                if let Some(c) = api.condition.as_deref() {
                    ensure_condition_data(c, report, view, bytes);
                } else if api.fact.as_deref() == Some("strings.count") {
                    view.ensure_strings(report, bytes);
                }
            }
        }
        other => {
            if let Some(format) = super::formats::condition_format(other) {
                view.formats.ensure(format, report, bytes);
            }
        }
    }
}

fn evaluate_condition(
    cond: &RuleCondition,
    report: &ScanReport,
    view: &ScanView,
    bytes: &[u8],
) -> Option<String> {
    match cond {
        RuleCondition::StringContains {
            value,
            nocase,
            decoded,
            ascii,
            wide,
            utf8,
            utf16,
        } => {
            let needle = if *nocase {
                value.to_ascii_lowercase()
            } else {
                value.clone()
            };
            for (idx, hit) in report.strings.iter().enumerate() {
                let enc_ok = match hit.encoding.as_str() {
                    "ascii" => *ascii,
                    "utf16le" => *wide,
                    _ => *ascii,
                };
                if !enc_ok {
                    continue;
                }
                let hay = if *nocase {
                    view.strings_lower.get(idx)?
                } else {
                    &hit.value
                };
                if hay.contains(&needle) {
                    return Some(format!("string_contains `{}` at 0x{:x}", value, hit.offset));
                }
            }
            if *wide || *utf8 || *utf16 {
                for (variant_bytes, label) in encoding_variants(value, *wide, *utf8, *utf16) {
                    if let Some(offset) = find_text_bytes(bytes, &variant_bytes, *nocase, false) {
                        return Some(format!(
                            "string_contains {} `{}` at 0x{:x}",
                            label, value, offset
                        ));
                    }
                }
            }
            if *decoded {
                let needle_dec = if *nocase {
                    value.to_ascii_lowercase()
                } else {
                    value.clone()
                };
                for (idx, hit) in report.decoded_strings.iter().enumerate() {
                    let hay = if *nocase {
                        &view.decoded_lower[idx]
                    } else {
                        &hit.decoded
                    };
                    if hay.contains(&needle_dec) {
                        return Some(format!(
                            "decoded_string_contains `{}` via {}",
                            value, hit.method
                        ));
                    }
                }
            }
            None
        }
        RuleCondition::StringRegex { pattern, decoded } => {
            let re = cached_regex(pattern)?;
            if let Some(hit) = report.strings.iter().find(|s| re.is_match(&s.value)) {
                return Some(format!("string_regex `{}` at 0x{:x}", pattern, hit.offset));
            }
            if *decoded
                && let Some(hit) = report
                    .decoded_strings
                    .iter()
                    .find(|s| re.is_match(&s.decoded))
            {
                return Some(format!(
                    "decoded_string_regex `{}` via {}",
                    pattern, hit.method
                ));
            }
            None
        }
        RuleCondition::StringSet {
            values,
            min,
            nocase,
            decoded,
            regex,
            ascii,
            wide,
            utf8,
            utf16,
        } => {
            let needed = set_needed(*min, values.len());
            if !regex {
                return match_string_set_literals(
                    report, view, bytes, values, needed, *nocase, *decoded, *ascii, *wide, *utf8,
                    *utf16,
                );
            }
            let mut evidence = Vec::new();
            for value in values {
                if let Some(ev) = match_string_value(report, view, value, *nocase, *decoded, *regex)
                {
                    evidence.push(ev);
                }
                if evidence.len() >= needed {
                    return Some(format!(
                        "string_set matched {}/{}: {}",
                        evidence.len(),
                        needed,
                        evidence.join("; ")
                    ));
                }
            }
            None
        }
        RuleCondition::NativeSignature { atoms, expression } => {
            evaluate_native_signature(report, view, bytes, atoms, expression)
        }
        RuleCondition::ImportAny { names } => {
            let pe = report.pe.as_ref()?;
            names.iter().find_map(|name| {
                let needle = name.to_ascii_lowercase();
                view.imports_lower
                    .iter()
                    .position(|imp| imp.ends_with(&needle))
                    .map(|idx| format!("import_any matched {}", pe.imports[idx]))
            })
        }
        RuleCondition::ImportAll { names } => {
            let _pe = report.pe.as_ref()?;
            let found: Vec<_> = names
                .iter()
                .filter(|name| {
                    let needle = name.to_ascii_lowercase();
                    view.imports_lower.iter().any(|imp| imp.ends_with(&needle))
                })
                .cloned()
                .collect();
            (found.len() == names.len()).then(|| format!("import_all matched {}", found.join(", ")))
        }
        RuleCondition::ImportSet { names, min } => {
            let pe = report.pe.as_ref()?;
            let needed = min.unwrap_or(1).max(1);
            let mut found = Vec::new();
            for name in names {
                let needle = name.to_ascii_lowercase();
                if let Some(idx) = view
                    .imports_lower
                    .iter()
                    .position(|imp| imp.ends_with(&needle))
                {
                    found.push(pe.imports[idx].clone());
                }
                if found.len() >= needed {
                    return Some(format!(
                        "import_set matched {}/{}: {}",
                        found.len(),
                        needed,
                        found.join(", ")
                    ));
                }
            }
            None
        }
        RuleCondition::ImportRegex { pattern } => {
            let pe = report.pe.as_ref()?;
            let re = cached_regex(pattern)?;
            pe.imports
                .iter()
                .find(|imp| re.is_match(imp))
                .map(|imp| format!("import_regex `{}` matched {}", pattern, imp))
        }
        RuleCondition::ExportAny { names } => {
            let pe = report.pe.as_ref()?;
            names.iter().find_map(|name| {
                let needle = name.to_ascii_lowercase();
                view.exports_lower
                    .iter()
                    .position(|exp| exp == &needle)
                    .map(|idx| format!("export_any matched {}", pe.exports[idx]))
            })
        }
        RuleCondition::ExportAll { names } => {
            let _pe = report.pe.as_ref()?;
            let found: Vec<_> = names
                .iter()
                .filter(|name| {
                    let needle = name.to_ascii_lowercase();
                    view.exports_lower.iter().any(|exp| exp == &needle)
                })
                .cloned()
                .collect();
            (found.len() == names.len()).then(|| format!("export_all matched {}", found.join(", ")))
        }
        RuleCondition::ExportSet { names, min } => {
            let pe = report.pe.as_ref()?;
            let needed = min.unwrap_or(1).max(1);
            let mut found = Vec::new();
            for name in names {
                let needle = name.to_ascii_lowercase();
                if let Some(idx) = view.exports_lower.iter().position(|exp| exp == &needle) {
                    found.push(pe.exports[idx].clone());
                }
                if found.len() >= needed {
                    return Some(format!(
                        "export_set matched {}/{}: {}",
                        found.len(),
                        needed,
                        found.join(", ")
                    ));
                }
            }
            None
        }
        RuleCondition::DllAny { names } => {
            let pe = report.pe.as_ref()?;
            names.iter().find_map(|name| {
                let needle = name.to_ascii_lowercase();
                view.dlls_lower
                    .iter()
                    .position(|dll| dll == &needle)
                    .map(|idx| format!("dll_any matched {}", pe.dlls[idx]))
            })
        }
        RuleCondition::DllRegex { pattern } => {
            let pe = report.pe.as_ref()?;
            // DLL names are stored lowercased: match without regard to case.
            let re = cached_regex(&format!("(?i){pattern}"))?;
            pe.dlls
                .iter()
                .find(|dll| re.is_match(dll))
                .map(|dll| format!("dll_regex `{}` matched {}", pattern, dll))
        }
        RuleCondition::SuspiciousImportCount { min } => {
            let pe = report.pe.as_ref()?;
            (pe.suspicious_imports.len() >= *min).then(|| {
                format!(
                    "suspicious_import_count={} >= {}",
                    pe.suspicious_imports.len(),
                    min
                )
            })
        }
        RuleCondition::FileEntropy { min } => (report.entropy >= *min)
            .then(|| format!("file_entropy={:.3} >= {:.3}", report.entropy, min)),
        RuleCondition::FileSizeGte { bytes } => (report.file_size >= *bytes)
            .then(|| format!("file_size={} >= {}", report.file_size, bytes)),
        RuleCondition::FileSizeLte { bytes } => (report.file_size <= *bytes)
            .then(|| format!("file_size={} <= {}", report.file_size, bytes)),
        RuleCondition::SectionEntropy { min } => {
            let pe = report.pe.as_ref()?;
            pe.sections
                .iter()
                .find(|section| section.entropy >= *min)
                .map(|section| {
                    format!(
                        "section_entropy {}={:.3} >= {:.3}",
                        section.name, section.entropy, min
                    )
                })
        }
        RuleCondition::SectionNameRegex { pattern } => {
            let pe = report.pe.as_ref()?;
            let re = cached_regex(pattern)?;
            pe.sections
                .iter()
                .find(|section| re.is_match(&section.name))
                .map(|section| format!("section_name_regex `{}` matched {}", pattern, section.name))
        }
        RuleCondition::PeSection { .. } => {
            super::pe_section::evaluate(cond, report.pe.as_ref()?, bytes)
        }
        RuleCondition::OpcodePattern { .. } => {
            let exe = super::opcode::Exe {
                pe: report.pe.as_ref(),
                elf: report.elf.as_ref(),
                macho: report.macho.as_ref(),
            };
            super::opcode::evaluate(cond, exe, bytes, &view.opcode_listings)
        }
        RuleCondition::PackedPe => {
            let pe = report.pe.as_ref()?;
            pe.likely_packed
                .then(|| "packed_pe heuristic matched".to_string())
        }
        RuleCondition::EnvReference { min } => {
            let threshold = (*min).max(1);
            (report.env_hits.len() >= threshold)
                .then(|| format!("env_hits={} >= {}", report.env_hits.len(), threshold))
        }
        RuleCondition::PathRegex { pattern } => {
            let re = cached_regex(pattern)?;
            let path = report.path.to_string_lossy();
            re.is_match(&path)
                .then(|| format!("path_regex matched {}", path))
        }
        RuleCondition::FileType { values } => values
            .iter()
            .find(|value| report.file_type.matches_type(value))
            .map(|value| {
                format!(
                    "file_type matched {} primary={} tags={}",
                    value,
                    report.file_type.primary,
                    report.file_type.tags.join(",")
                )
            }),
        RuleCondition::HashSha256 { value } => report
            .hashes
            .sha256
            .eq_ignore_ascii_case(value.trim())
            .then(|| "sha256 hash matched".to_string()),
        RuleCondition::HashMd5 { value } => {
            let got = if report.hashes.md5.is_empty() {
                crate::utils::hash::md5_hex(bytes)
            } else {
                report.hashes.md5.clone()
            };
            got.eq_ignore_ascii_case(value.trim())
                .then(|| "md5 hash matched".to_string())
        }
        RuleCondition::HashSha1 { value } => {
            let got = if report.hashes.sha1.is_empty() {
                crate::utils::hash::sha1_hex(bytes)
            } else {
                report.hashes.sha1.clone()
            };
            got.eq_ignore_ascii_case(value.trim())
                .then(|| "sha1 hash matched".to_string())
        }
        RuleCondition::HashCrc32 { value } => {
            let clean = value
                .trim()
                .trim_start_matches("0x")
                .trim_start_matches("0X");
            let got = if report.hashes.crc32.is_empty() {
                crate::utils::hash::crc32_hex(bytes)
            } else {
                report.hashes.crc32.clone()
            };
            got.eq_ignore_ascii_case(clean)
                .then(|| format!("crc32 hash matched {got}"))
        }
        RuleCondition::ImphashAny { values } => {
            let h = report.pe.as_ref()?.imphash.as_deref()?;
            values
                .iter()
                .any(|v| v.trim().eq_ignore_ascii_case(h))
                .then(|| format!("imphash_any matched {h}"))
        }
        RuleCondition::FeatureGte { name, value } => {
            let current = report.features.get(name)?.as_f64()?;
            (current >= *value).then(|| format!("feature {}={} >= {}", name, current, value))
        }
        RuleCondition::FeatureLte { name, value } => {
            let current = report.features.get(name)?.as_f64()?;
            (current <= *value).then(|| format!("feature {}={} <= {}", name, current, value))
        }
        RuleCondition::EmulatedApiAny { names } => {
            let trace = report.behavior.as_ref()?;
            let call = trace
                .calls
                .iter()
                .find(|c| names.iter().any(|n| api_matches(n, &c.api)))?;
            Some(format!("emulated call {}", describe_call(call)))
        }
        RuleCondition::EmulatedArgRegex { api, pattern } => {
            let trace = report.behavior.as_ref()?;
            let re = cached_regex(pattern)?;
            trace.calls.iter().find_map(|c| {
                (api_matches(api, &c.api) && c.args.iter().any(|a| re.is_match(a)))
                    .then(|| format!("emulated call {} matches /{}/", describe_call(c), pattern))
            })
        }
        RuleCondition::EmulatedSequence { steps, within } => {
            let trace = report.behavior.as_ref()?;
            emulated_sequence(&trace.calls, steps, *within)
        }
        RuleCondition::EmulatedCountGte { api, min, distinct } => {
            let trace = report.behavior.as_ref()?;
            let calls = trace.calls.iter().filter(|c| api_matches(api, &c.api));
            let count = if *distinct {
                calls
                    .map(|c| c.args.as_slice())
                    .collect::<std::collections::HashSet<_>>()
                    .len()
            } else {
                calls.count()
            };
            (count >= *min).then(|| {
                format!(
                    "emulated {api} called {count} time(s){} >= {min}",
                    if *distinct {
                        " with distinct arguments"
                    } else {
                        ""
                    }
                )
            })
        }
        RuleCondition::HasParent => {
            let parent = report.parent.as_ref()?;
            Some(format!("scanned as child of `{}`", parent.identifier))
        }
        RuleCondition::ParentFeatureGte { name, value } => {
            let current = *report.parent.as_ref()?.features.get(name)?;
            (current >= *value).then(|| format!("parent feature {}={} >= {}", name, current, value))
        }
        RuleCondition::ParentFeatureLte { name, value } => {
            let current = *report.parent.as_ref()?.features.get(name)?;
            (current <= *value).then(|| format!("parent feature {}={} <= {}", name, current, value))
        }
        RuleCondition::FeatureDeltaGte { name, value } => {
            let parent = *report.parent.as_ref()?.features.get(name)?;
            let current = report.features.get(name)?.as_f64()?;
            let delta = current - parent;
            (delta >= *value).then(|| {
                format!(
                    "feature {} grew {} -> {} (+{}) >= +{}",
                    name, parent, current, delta, value
                )
            })
        }
        RuleCondition::NewImportSet { names, min } => {
            let parent = report.parent.as_ref()?;
            let pe = report.pe.as_ref()?;
            let needed = min.unwrap_or(1).max(1);
            let mut found = Vec::new();
            for name in names {
                let needle = name.to_ascii_lowercase();
                let in_child = view
                    .imports_lower
                    .iter()
                    .position(|imp| imp.ends_with(&needle));
                let in_parent = parent.imports.iter().any(|imp| imp.ends_with(&needle));
                if let (Some(idx), false) = (in_child, in_parent) {
                    found.push(pe.imports[idx].clone());
                }
            }
            (found.len() >= needed).then(|| {
                format!(
                    "new_import_set {}/{} not in parent: {}",
                    found.len(),
                    needed,
                    found.join(", ")
                )
            })
        }
        RuleCondition::BytePattern {
            pattern,
            scope,
            excludes,
        } => {
            if let Some(hit) = find_excluded_byte(excludes, bytes) {
                let _ = hit;
                return None;
            }
            let compiled = cached_byte_pattern(pattern)?;
            let (start, end) = resolve_scope(bytes.len(), scope.as_ref());
            find_byte_pattern_in(bytes, compiled.as_ref(), start, end)
                .map(|offset| format!("byte_pattern `{}` at 0x{:x}", pattern, offset))
        }
        RuleCondition::ByteSet {
            patterns,
            min,
            scope,
            excludes,
        } => {
            if find_excluded_byte(excludes, bytes).is_some() {
                return None;
            }
            let needed = set_needed(*min, patterns.len());
            let (start, end) = resolve_scope(bytes.len(), scope.as_ref());
            let mut evidence = Vec::new();
            for pattern in patterns {
                if let Some(compiled) = cached_byte_pattern(pattern)
                    && let Some(offset) = find_byte_pattern_in(bytes, compiled.as_ref(), start, end)
                {
                    evidence.push(format!("`{}` at 0x{:x}", pattern, offset));
                }
                if evidence.len() >= needed {
                    return Some(format!(
                        "byte_set matched {}/{}: {}",
                        evidence.len(),
                        needed,
                        evidence.join("; ")
                    ));
                }
            }
            None
        }
        // The rules matched so far (the rule loop runs rules in order).
        RuleCondition::RuleMatch { ids, min } => {
            let needed = set_needed(*min, ids.len());
            let found: Vec<&str> = ids
                .iter()
                .filter(|id| view.matched_rules.contains(id.as_str()))
                .map(String::as_str)
                .collect();
            (found.len() >= needed).then(|| {
                format!(
                    "rule_match {}/{}: {}",
                    found.len(),
                    needed,
                    found.join(", ")
                )
            })
        }
        RuleCondition::Bytecode { .. } => super::bytecode::evaluate(cond, report, bytes, &|c| {
            evaluate_condition(c, report, view, bytes).is_some()
        }),
        RuleCondition::UnpackerAny { signatures } => {
            for signature in signatures {
                let Some(compiled) = cached_byte_pattern(&signature.pattern) else {
                    continue;
                };
                if let Some(offset) = find_byte_pattern(bytes, compiled.as_ref()) {
                    return Some(format!(
                        "unpacker `{}` matched `{}` at 0x{:x}",
                        signature.name, signature.pattern, offset
                    ));
                }
            }
            None
        }
        RuleCondition::ImageFuzzyHashAny {
            hashes,
            max_distance,
        } => {
            let actual = crate::fuzzy::calculate_image(bytes)?;
            let limit = max_distance.unwrap_or(0);
            let mut best: Option<(u32, &str)> = None;
            for raw in hashes {
                let Ok(candidate) = parse_image_hash(raw) else {
                    continue;
                };
                let distance = crate::fuzzy::hamming_distance(&actual, &candidate);
                if distance > limit {
                    continue;
                }
                if best.is_none_or(|(current, _)| distance < current) {
                    best = Some((distance, raw));
                }
            }
            best.map(|(distance, raw)| {
                format!(
                    "image pHash {} within {distance} bit(s) of `{raw}`",
                    hex::encode(actual)
                )
            })
        }
        RuleCondition::PeIconAny {
            dhash,
            dhash_max_distance,
            phash,
            phash_max_distance,
            idb,
            idb_groups,
        } => {
            let pe = match pefile_rs::PE::parse(bytes) {
                Ok(pe) => pe,
                Err(_) => return None,
            };
            let icons = crate::rules::icon::extract_icons(&pe);
            if icons.is_empty() {
                return None;
            }

            // A fingerprint only counts if the rule accepts the group it is in.
            let group_ok = |sig: &crate::rules::icon_metric::IconMetric| -> bool {
                if idb_groups.is_empty() {
                    return true;
                }
                idb_groups
                    .iter()
                    .any(|wanted| sig.groups.iter().flatten().any(|g| g == wanted))
            };

            let sigs: Vec<crate::rules::icon_metric::IconMetric> = idb
                .iter()
                .filter_map(|line| crate::rules::icon_metric::parse_idb_line(line).ok())
                .filter(group_ok)
                .collect();

            let dhash_limit = dhash_max_distance.unwrap_or(0);
            let phash_limit = phash_max_distance.unwrap_or(0);
            let mut best: Option<String> = None;

            for icon in &icons {
                let Some(prints) = crate::rules::icon::IconFingerprints::compute(icon) else {
                    continue;
                };

                for wanted in dhash {
                    let Ok(candidate) = parse_dhash(wanted) else {
                        continue;
                    };
                    let distance = crate::rules::icon::dhash_distance(prints.dhash, candidate);
                    if distance <= dhash_limit && best.as_ref().is_none_or(|b| !b.contains("dhash"))
                    {
                        best = Some(format!(
                            "icon dhash {} within {distance} bit(s) of `{wanted}` ({side}x{side})",
                            prints.dhash_hex(),
                            side = icon.side
                        ));
                    }
                }

                for wanted in phash {
                    let Ok(candidate) = parse_image_hash(wanted) else {
                        continue;
                    };
                    let distance = crate::fuzzy::hamming_distance(&prints.phash, &candidate);
                    if distance <= phash_limit && best.as_ref().is_none_or(|b| !b.contains("phash"))
                    {
                        best = Some(format!(
                            "icon phash {} within {distance} bit(s) of `{wanted}` ({side}x{side})",
                            prints.phash_hex(),
                            side = icon.side
                        ));
                    }
                }

                if sigs.is_empty() {
                    continue;
                }
                let Some((width, metrics)) = crate::rules::icon_metric::compute_metrics(icon)
                else {
                    continue;
                };
                let bucket = crate::rules::icon_metric::enginesize(width);
                for sig in &sigs {
                    if sig.size as u32 != width {
                        continue;
                    }
                    if let Some(confidence) =
                        crate::rules::icon_metric::confident_match(width, bucket, &metrics, sig)
                    {
                        best = Some(format!(
                            "icon metric `{}` matched at confidence {confidence} ({side}x{side})",
                            sig.name,
                            side = icon.side
                        ));
                        break;
                    }
                }
                if best.is_some() {
                    break;
                }
            }

            best
        }
        RuleCondition::PeAnchorPattern {
            anchor,
            section,
            offset,
            range,
            count,
            patterns,
            min,
            negate,
            excludes,
        } => {
            if patterns.is_empty() {
                return None;
            }
            for excl in excludes {
                if let Some(units) = super::pe_anchor::compile(excl)
                    && super::pe_anchor::find_in_range(&units, bytes).is_some()
                {
                    return None;
                }
            }
            let kind = super::pe_anchor::parse_anchor_with_section(anchor, *section)?;
            let base_pos =
                super::pe_anchor::resolve(kind, *offset, report.pe.as_ref(), bytes.len() as u64)?;
            let want_count = count.unwrap_or(1).max(1);
            let needed = min.unwrap_or(1).max(1);
            let mut matched_count = 0usize;
            let mut detail: Vec<String> = Vec::new();
            let mut any_valid_window = false;

            for pat in patterns {
                let Some(units) = super::pe_anchor::compile(pat) else {
                    continue;
                };
                let (start, end) = if kind == super::pe_anchor::AnchorKind::Eof && *offset == 0 {
                    let Some(s) = bytes.len().checked_sub(units.len()) else {
                        continue;
                    };
                    (s, bytes.len())
                } else {
                    if base_pos < 0 {
                        continue;
                    }
                    let s = base_pos as usize;
                    if s >= bytes.len() {
                        continue;
                    }
                    let e = match range {
                        Some(r) if *r > 0 => {
                            let span = if *r >= units.len() {
                                *r
                            } else {
                                r.saturating_add(units.len())
                            };
                            s.saturating_add(span).min(bytes.len())
                        }
                        _ => s.saturating_add(units.len()).min(bytes.len()),
                    };
                    if e - s < units.len() {
                        continue;
                    }
                    (s, e)
                };
                any_valid_window = true;
                let window = &bytes[start..end];
                if want_count <= 1 {
                    if let Some(rel) = super::pe_anchor::find_in_range(&units, window) {
                        matched_count += 1;
                        if detail.len() < 4 {
                            detail.push(format!("`{pat}` at 0x{:x}", start + rel));
                        }
                    }
                } else {
                    let occ = super::pe_anchor::count_in_range(&units, window);
                    if occ >= want_count {
                        matched_count += 1;
                        if detail.len() < 4 {
                            detail.push(format!("`{pat}` x{occ} from 0x{start:x}"));
                        }
                    }
                }
            }

            if !any_valid_window {
                return None;
            }
            if *negate {
                (matched_count < needed).then(|| {
                    format!(
                        "pe_anchor_pattern negated at 0x{:x} ({anchor})",
                        base_pos.max(0)
                    )
                })
            } else {
                (matched_count >= needed).then(|| {
                    format!(
                        "pe_anchor_pattern matched {matched_count}/{needed}: {}",
                        detail.join(", ")
                    )
                })
            }
        }
        RuleCondition::ByteRepeat {
            anchor,
            section,
            offset,
            length,
            min,
        } => {
            if *length == 0 {
                return None;
            }
            let kind = super::pe_anchor::parse_anchor_with_section(anchor, *section)?;
            let pos =
                super::pe_anchor::resolve(kind, *offset, report.pe.as_ref(), bytes.len() as u64)?;
            if pos < 0 {
                return None;
            }
            let start = pos as usize;
            let end = start.checked_add(*length)?;
            if end > bytes.len() {
                return None;
            }
            let sample = &bytes[start..end];
            let count_non_overlapping = |hay: &[u8]| -> usize {
                let mut n = 0usize;
                let mut from = 0usize;
                while from + sample.len() <= hay.len() {
                    if let Some(rel) = memchr::memmem::find(&hay[from..], sample) {
                        n += 1;
                        from += rel + sample.len();
                    } else {
                        break;
                    }
                }
                n
            };
            let repeats =
                count_non_overlapping(&bytes[end..]) + count_non_overlapping(&bytes[..start]);
            let needed = min.unwrap_or(1).max(1);
            (repeats >= needed).then(|| {
                format!(
                    "byte_repeat {} bytes at 0x{:x} repeated {} time(s)",
                    length, start, repeats
                )
            })
        }
        RuleCondition::NotMz => {
            (!bytes.starts_with(b"MZ")).then(|| "not_mz (file does not start with MZ)".to_string())
        }
        RuleCondition::Authenticode {
            signed,
            tampered,
            subject_glob,
            cert_tbs_any,
            publisher,
            oem_id,
        } => {
            let pe = report.pe.as_ref()?;
            let auth = super::pe_extra::authenticode(bytes, pe)?;
            if let Some(want_signed) = signed
                && auth.has_certificate != *want_signed
            {
                return None;
            }
            let mut why = Vec::new();
            if let Some(want_tampered) = tampered {
                let is_tampered = super::pe_extra::signature_tampered(bytes);
                if is_tampered != *want_tampered {
                    return None;
                }
                why.push(format!("authenticode tampered={is_tampered}"));
            }
            if let Some(glob) = subject_glob.as_deref().filter(|g| !g.is_empty()) {
                if !auth.has_certificate {
                    return None;
                }
                let hit = auth
                    .subjects
                    .iter()
                    .find(|s| super::glob::glob_match(glob, s))?;
                why.push(format!("authenticode subject `{hit}` matched `{glob}`"));
            }
            let publisher = publisher
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty());
            let oem_id = oem_id.as_deref().map(str::trim).filter(|p| !p.is_empty());
            if !cert_tbs_any.is_empty() || publisher.is_some() || oem_id.is_some() {
                // Every given key must hold on the same signature.
                let same = |want: Option<&str>, got: &Option<String>| {
                    want.is_none_or(|w| got.as_deref().is_some_and(|g| g.eq_ignore_ascii_case(w)))
                };
                let (sig, tbs) = view.ci_signatures(bytes)?.iter().find_map(|sig| {
                    if !same(publisher, &sig.publisher) || !same(oem_id, &sig.oem_id) {
                        return None;
                    }
                    if cert_tbs_any.is_empty() {
                        return Some((sig, None));
                    }
                    let hit = cert_tbs_any
                        .iter()
                        .map(|v| v.trim())
                        .find(|v| sig.chain_tbs.iter().any(|t| t.eq_ignore_ascii_case(v)))?;
                    Some((sig, Some(hit)))
                })?;
                let mut parts = Vec::new();
                if let Some(t) = tbs {
                    parts.push(format!("cert tbs {}", t.to_ascii_lowercase()));
                }
                if let Some(p) = sig.publisher.as_deref().filter(|_| publisher.is_some()) {
                    parts.push(format!("publisher `{p}`"));
                }
                if let Some(o) = sig.oem_id.as_deref().filter(|_| oem_id.is_some()) {
                    parts.push(format!("oem_id `{o}`"));
                }
                why.push(format!("authenticode signer {}", parts.join(", ")));
            }
            if why.is_empty() {
                return Some(format!("authenticode signed={}", auth.has_certificate));
            }
            Some(why.join("; "))
        }
        RuleCondition::AuthentihashAny { values, pages } => {
            report.pe.as_ref()?;
            let h = view.ci_hashes(bytes)?;
            let find = |list: &[String], a: &str, b: &str| {
                list.iter()
                    .map(|v| v.trim())
                    .find(|v| v.eq_ignore_ascii_case(a) || v.eq_ignore_ascii_case(b))
                    .map(str::to_ascii_lowercase)
            };
            if let Some(hit) = find(values, &h.authentihash_sha1, &h.authentihash_sha256) {
                return Some(format!("authentihash matched {hit}"));
            }
            let (p1, p256) = (h.page_sha1.as_deref()?, h.page_sha256.as_deref()?);
            find(pages, p1, p256).map(|hit| format!("first page hash matched {hit}"))
        }
        RuleCondition::PeSubsystem { values } => {
            report.pe.as_ref()?;
            let got = super::pe_extra::pe_subsystem(bytes)?;
            values
                .iter()
                .any(|v| pe_subsystem_value(v) == Some(got))
                .then(|| format!("pe subsystem {got}"))
        }
        RuleCondition::VersionInfo {
            fields,
            absent,
            file_version_min,
            file_version_max,
            product_version_min,
            product_version_max,
        } => {
            let pe = report.pe.as_ref()?;
            let parsed = pefile_rs::PE::parse(bytes).ok()?;
            let info = parsed
                .resources
                .as_ref()
                .and_then(|dir| super::pe_extra::version_info(pe, bytes, dir));
            if *absent {
                return info
                    .as_ref()
                    .is_none_or(|v| !v.present)
                    .then(|| "version_info absent".to_string());
            }
            let info = info.filter(|v| v.present)?;
            let mut matched_pairs = Vec::with_capacity(fields.len());
            // Numeric bounds: a file without that version never matches them.
            let bounds = [
                (
                    "fileversion",
                    info.file_version4(),
                    file_version_min,
                    file_version_max,
                ),
                (
                    "productversion",
                    info.product_version4(),
                    product_version_min,
                    product_version_max,
                ),
            ];
            for (what, actual, lo, hi) in bounds {
                if lo.is_none() && hi.is_none() {
                    continue;
                }
                let v = actual?;
                if let Some(lo) = lo.as_deref()
                    && v < super::pe_extra::parse_version_bound(lo)?
                {
                    return None;
                }
                if let Some(hi) = hi.as_deref()
                    && v > super::pe_extra::parse_version_bound(hi)?
                {
                    return None;
                }
                matched_pairs.push(format!(
                    "{what}={}.{}.{}.{} in [{}, {}]",
                    v.0,
                    v.1,
                    v.2,
                    v.3,
                    lo.as_deref().unwrap_or("*"),
                    hi.as_deref().unwrap_or("*")
                ));
            }
            if fields.is_empty() && matched_pairs.is_empty() {
                return Some("version_info present".to_string());
            }
            for (raw_key, pat) in fields {
                let canonical = normalize_version_field_key(raw_key);
                let fallback: String;
                let actual = if let Some(val) = info.fields.get(&canonical) {
                    val.as_str()
                } else if canonical == "fileversion"
                    && let Some((a, b, c, d)) = info.file_version
                {
                    fallback = format!("{a}.{b}.{c}.{d}");
                    fallback.as_str()
                } else if canonical == "productversion"
                    && let Some((a, b, c, d)) = info.product_version
                {
                    fallback = format!("{a}.{b}.{c}.{d}");
                    fallback.as_str()
                } else {
                    ""
                };
                let ok = if pat.eq_ignore_ascii_case("%NULL%") {
                    actual.is_empty()
                } else if let Some(neg) = pat.strip_prefix('!') {
                    if neg.eq_ignore_ascii_case("%NULL%") {
                        !actual.is_empty()
                    } else {
                        !super::glob::glob_match(neg, actual)
                    }
                } else {
                    !actual.is_empty() && super::glob::glob_match(pat, actual)
                };
                if !ok {
                    return None;
                }
                matched_pairs.push(format!("{canonical}=`{actual}`"));
            }
            Some(format!(
                "version_info matched: {}",
                matched_pairs.join(", ")
            ))
        }
        RuleCondition::ResourceMatch {
            type_glob,
            size_min,
            size_max,
            data_patterns,
            min,
        } => {
            let pe = report.pe.as_ref()?;
            let parsed = pefile_rs::PE::parse(bytes).ok()?;
            let dir = parsed.resources.as_ref()?;
            let blobs = super::pe_extra::resource_blobs(pe, bytes, dir);
            let needed = min.unwrap_or(1).max(1);
            let compiled_pats: Vec<Vec<super::pe_anchor::ByteUnit>> = data_patterns
                .iter()
                .filter_map(|p| super::pe_anchor::compile(p))
                .collect();
            if !data_patterns.is_empty() && compiled_pats.is_empty() {
                return None;
            }
            let mut hits = Vec::new();
            for blob in &blobs {
                if let Some(tglob) = type_glob.as_deref().filter(|s| !s.is_empty()) {
                    let raw_id = blob.type_id & 0x7fff_ffff;
                    let candidates = [
                        blob.type_label.clone(),
                        blob.name.clone(),
                        format!("#{raw_id}"),
                        format!("{raw_id:04x}"),
                        format!("{}:{:04x}", blob.type_label, blob.lang_id),
                        format!("{raw_id:04x}:{:04x}", blob.lang_id),
                    ];
                    if !candidates.iter().any(|c| super::glob::glob_match(tglob, c)) {
                        continue;
                    }
                }
                if size_min.is_some_and(|lo| blob.data_size < lo) {
                    continue;
                }
                if size_max.is_some_and(|hi| blob.data_size > hi) {
                    continue;
                }
                if !compiled_pats.is_empty() {
                    let data = blob.data(bytes);
                    if !compiled_pats
                        .iter()
                        .any(|u| super::pe_anchor::find_in_range(u, data).is_some())
                    {
                        continue;
                    }
                }
                hits.push(format!(
                    "{}/{} ({}B @0x{:x})",
                    blob.type_label, blob.name, blob.data_size, blob.data_offset
                ));
                if hits.len() >= needed {
                    break;
                }
            }
            (hits.len() >= needed).then(|| {
                format!(
                    "resource_match matched {}/{}: {}",
                    hits.len(),
                    needed,
                    hits.join(", ")
                )
            })
        }
        RuleCondition::ResourceHashAny { values } => {
            let pe = report.pe.as_ref()?;
            let parsed = pefile_rs::PE::parse(bytes).ok()?;
            let dir = parsed.resources.as_ref()?;
            let blobs = super::pe_extra::resource_blobs(pe, bytes, dir);
            let need_sha256 = values.iter().any(|v| v.trim().len() == 64);
            for blob in &blobs {
                let data = blob.data(bytes);
                let md5 = super::system_windows::md5_hex(data);
                let sha256 = need_sha256.then(|| super::system_windows::sha256_hex(data));
                for want in values {
                    let w = want.trim();
                    if w.eq_ignore_ascii_case(&md5)
                        || sha256.as_ref().is_some_and(|s| w.eq_ignore_ascii_case(s))
                    {
                        return Some(format!(
                            "resource_hash_any {}/{} matched `{w}`",
                            blob.type_label, blob.name
                        ));
                    }
                }
            }
            None
        }
        RuleCondition::ResourcesAbsent => {
            let pe = report.pe.as_ref()?;
            let parsed = pefile_rs::PE::parse(bytes).ok()?;
            let empty = match parsed.resources.as_ref() {
                None => true,
                Some(dir) => super::pe_extra::resource_blobs(pe, bytes, dir).is_empty(),
            };
            empty.then(|| "resources_absent (no PE resources)".to_string())
        }
        RuleCondition::RegistryKey {
            key,
            recursive,
            value_pattern,
        } => {
            super::system_windows::registry_key_evidence(key, *recursive, value_pattern.as_deref())
        }
        RuleCondition::RegistryValue {
            key,
            recursive,
            value_regex,
            data_regex,
            data_not_regex,
            data_hex,
            md5,
            sha256,
            min,
        } => {
            let query = super::system_windows::RegistryQuery {
                key: key.clone(),
                recursive: *recursive,
                value_regex: value_regex.clone(),
                data_regex: data_regex.clone(),
                data_not_regex: data_not_regex.clone(),
                data_hex: data_hex.clone(),
                md5: md5.clone(),
                sha256: sha256.clone(),
                min: min.unwrap_or(1),
            };
            // A supplied EDR write is judged instead of the live registry: the
            // scanner may run on another machine (cloud) than the one written to.
            match &report.registry_event {
                Some(event) => super::system_windows::registry_event_evidence(event, &query),
                None => super::system_windows::registry_value_evidence(&query),
            }
        }
        RuleCondition::Clsid {
            guids,
            inproc_regex,
        } => super::system_windows::clsid_evidence(guids, inproc_regex.as_deref()),
        RuleCondition::HostsEntry { ip, host } => {
            let host_re = match host.as_deref().filter(|s| !s.is_empty()) {
                Some(p) => Some(cached_regex(p)?),
                None => None,
            };
            let ip_glob = ip.as_deref().filter(|s| !s.is_empty());
            // When the scanned file IS a hosts file, judge its bytes: a cloud
            // server scanning an endpoint's upload must not read its own hosts.
            if super::system_windows::is_hosts_file_path(&report.path) {
                return super::system_windows::hosts_scan(
                    &String::from_utf8_lossy(bytes),
                    ip_glob,
                    host_re.as_deref(),
                );
            }
            super::system_windows::hosts_entry_evidence(ip_glob, host_re.as_deref())
        }
        RuleCondition::SectorPattern {
            device,
            lba,
            count,
            patterns,
            min,
            excludes,
        } => {
            let query = super::system_windows::SectorQuery {
                device: device.clone(),
                lba: *lba,
                count: (*count).max(1),
            };
            super::system_windows::sector_pattern_evidence(
                &query,
                patterns,
                min.unwrap_or(1),
                excludes,
            )
        }
        RuleCondition::PathGlob { pattern } => {
            let path_str = report.path.to_string_lossy();
            let expanded = super::system_windows::expand_windows_vars(pattern);
            let matched = super::glob::glob_match(&expanded, &path_str)
                || super::glob::glob_match(pattern, &path_str);
            matched.then(|| format!("path_glob `{pattern}` matched `{path_str}`"))
        }
        RuleCondition::FeatureBounds { bounds, min } => {
            if bounds.is_empty() {
                return None;
            }
            let needed = min.unwrap_or(bounds.len()).max(1);
            let mut matched = Vec::new();
            for b in bounds {
                let val = report.features.get(&b.feature).and_then(|v| v.as_f64()).or(
                    match b.feature.as_str() {
                        "entropy" | "file_entropy" => Some(report.entropy),
                        "size" | "file_size" => Some(bytes.len() as f64),
                        _ => None,
                    },
                );
                let Some(val) = val else { continue };
                if b.min.is_none_or(|lo| val >= lo) && b.max.is_none_or(|hi| val <= hi) {
                    matched.push(format!("{}={:.2}", b.feature, val));
                }
            }
            (matched.len() >= needed).then(|| {
                format!(
                    "feature_bounds matched {}/{}: {}",
                    matched.len(),
                    needed,
                    matched.join(", ")
                )
            })
        }
        RuleCondition::PeSectionsSummary { .. } => {
            super::pe_section::evaluate_sections_summary(cond, report.pe.as_ref()?, bytes)
        }
        RuleCondition::ExportHashAny { values } => {
            super::pe_section::evaluate_export_hash_any(values, report.pe.as_ref()?, bytes)
        }
        RuleCondition::PeTimestamp {
            value,
            hex,
            min,
            max,
        } => {
            let ts = report.pe.as_ref()?.time_date_stamp;
            if value.is_some_and(|want| ts != want)
                || min.is_some_and(|lo| ts < lo)
                || max.is_some_and(|hi| ts > hi)
            {
                return None;
            }
            if let Some(hex_str) = hex {
                let clean = hex_str
                    .trim()
                    .trim_start_matches("0x")
                    .trim_start_matches("0X");
                let want = u32::from_str_radix(clean, 16).ok()?;
                if ts != want {
                    return None;
                }
            }
            Some(format!("pe_timestamp 0x{ts:08x} ({ts})"))
        }
        RuleCondition::FileTimestamp {
            equals,
            after,
            before,
            raw_hex,
            age_days_min,
            age_days_max,
        } => super::system_windows::file_timestamp_evidence(
            &report.path,
            equals.as_deref(),
            after.as_deref(),
            before.as_deref(),
            raw_hex.as_deref(),
            *age_days_min,
            *age_days_max,
        ),
        RuleCondition::FileAttributes {
            spec,
            required,
            forbidden,
        } => super::system_windows::file_attributes_evidence(
            &report.path,
            spec.as_deref(),
            required,
            forbidden,
        ),
        RuleCondition::DomainBlocklist {
            db,
            categories,
            min,
            ..
        } => {
            let db = domain_db_for(db.as_deref())?;
            if db.is_source(&report.path) {
                return None;
            }
            domain_blocklist_evidence(&db, categories, min.unwrap_or(1).max(1), report, view)
        }
        RuleCondition::DexStringRegex { pattern } => {
            let _dex = report.dex.as_ref()?;
            let re = cached_regex(pattern)?;
            if let Some(hit) = view.dex_strings.iter().find(|s| re.is_match(s)) {
                return Some(format!("dex_string_regex `{pattern}` matched `{hit}`"));
            }
            if view.dex_strings.is_empty()
                && crate::scanner::dex::is_dex(bytes)
                && let Some(strings) = crate::scanner::dex::parse_dex_string_table(bytes)
                && let Some(hit) = strings.iter().find(|s| re.is_match(s))
            {
                return Some(format!("dex_string_regex `{pattern}` matched `{hit}`"));
            }
            None
        }
        RuleCondition::DexClassRegex { pattern, min } => {
            let dex = report.dex.as_ref()?;
            let re = cached_regex(pattern)?;
            let needed = min.unwrap_or(1);
            let hits: Vec<&str> = dex
                .class_names
                .iter()
                .filter(|c| re.is_match(c))
                .map(String::as_str)
                .collect();
            if hits.len() >= needed && !hits.is_empty() {
                let sample = hits.iter().take(3).copied().collect::<Vec<_>>().join(", ");
                Some(format!(
                    "dex_class_regex `{pattern}` matched {} classes: {sample}",
                    hits.len()
                ))
            } else {
                None
            }
        }
        RuleCondition::DexMethodRegex { pattern, min } => {
            let dex = report.dex.as_ref()?;
            let re = cached_regex(pattern)?;
            let needed = min.unwrap_or(1);
            let hits: Vec<&str> = dex
                .method_names
                .iter()
                .filter(|m| re.is_match(m))
                .map(String::as_str)
                .collect();
            if hits.len() >= needed && !hits.is_empty() {
                let sample = hits.iter().take(3).copied().collect::<Vec<_>>().join(", ");
                Some(format!(
                    "dex_method_regex `{pattern}` matched {} methods: {sample}",
                    hits.len()
                ))
            } else {
                None
            }
        }
        RuleCondition::DexClassCount { min } => {
            let dex = report.dex.as_ref()?;
            let needed = min.unwrap_or(1);
            if dex.classes >= needed {
                Some(format!("dex_class_count {} >= {needed}", dex.classes))
            } else {
                None
            }
        }
        RuleCondition::DexMethodCount { min } => {
            let dex = report.dex.as_ref()?;
            let needed = min.unwrap_or(1);
            if dex.methods >= needed {
                Some(format!("dex_method_count {} >= {needed}", dex.methods))
            } else {
                None
            }
        }
        RuleCondition::DotnetGuidAny { .. }
        | RuleCondition::DotnetTypeRegex { .. }
        | RuleCondition::DotnetMethodRegex { .. }
        | RuleCondition::DotnetPinvokeAny { .. }
        | RuleCondition::DotnetPinvokeSet { .. }
        | RuleCondition::DotnetStreamAny { .. }
        | RuleCondition::DotnetUserStringRegex { .. }
        | RuleCondition::ElfImportAny { .. }
        | RuleCondition::ElfImportSet { .. }
        | RuleCondition::ElfImportRegex { .. }
        | RuleCondition::ElfExportAny { .. }
        | RuleCondition::ElfExportSet { .. }
        | RuleCondition::ElfNeededAny { .. }
        | RuleCondition::ElfSection { .. }
        | RuleCondition::ElfSegment { .. }
        | RuleCondition::ElfBuildIdAny { .. }
        | RuleCondition::NewElfImportSet { .. }
        | RuleCondition::MachoDylibAny { .. }
        | RuleCondition::MachoSymAny { .. }
        | RuleCondition::MachoSymRegex { .. }
        | RuleCondition::MachoSegment { .. }
        | RuleCondition::MachoUuidAny { .. }
        | RuleCondition::MachoSigned { .. }
        | RuleCondition::MachoEntitlementAny { .. }
        | RuleCondition::PdfKeyword { .. }
        | RuleCondition::PdfStreamMatch { .. } => {
            super::formats::evaluate(cond, report, &view.formats, bytes)
        }
    }
}

/// `pe_subsystem` value: a name (`native`, `windows_gui`, ...) or a number.
pub(crate) fn pe_subsystem_value(v: &str) -> Option<u16> {
    let v = v.trim().to_ascii_lowercase().replace(['-', ' '], "_");
    Some(match v.as_str() {
        "unknown" => 0,
        "native" => 1,
        "windows_gui" | "gui" => 2,
        "windows_cui" | "cui" | "console" => 3,
        "os2_cui" => 5,
        "posix_cui" => 7,
        "native_windows" => 8,
        "windows_ce_gui" => 9,
        "efi_application" => 10,
        "efi_boot_service_driver" => 11,
        "efi_runtime_driver" => 12,
        "efi_rom" => 13,
        "xbox" => 14,
        "windows_boot_application" => 16,
        n => {
            return n
                .strip_prefix("0x")
                .map_or_else(|| n.parse().ok(), |h| u16::from_str_radix(h, 16).ok());
        }
    })
}

fn normalize_version_field_key(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "0" => "comments".to_string(),
        "1" | "company" => "companyname".to_string(),
        "2" | "description" => "filedescription".to_string(),
        "3" => "fileversion".to_string(),
        "4" => "internalname".to_string(),
        "5" | "copyright" => "legalcopyright".to_string(),
        "6" | "trademarks" => "legaltrademarks".to_string(),
        "7" => "originalfilename".to_string(),
        "8" | "product" => "productname".to_string(),
        "9" => "productversion".to_string(),
        "10" => "privatebuild".to_string(),
        "11" => "specialbuild".to_string(),
        _ => lower,
    }
}

/// Parse a 64-bit dHash written as 16 hex characters.
/// `spec` is an API name or `A|B|C` alternatives, compared case-insensitively.
fn api_matches(spec: &str, api: &str) -> bool {
    spec.split('|').any(|n| n.trim().eq_ignore_ascii_case(api))
}

fn describe_call(call: &crate::models::ApiCall) -> String {
    let args: Vec<String> = call
        .args
        .iter()
        .map(|a| truncate_for_evidence(a, 120))
        .collect();
    format!("{}({})", call.api, args.join(", "))
}

/// The steps occur in order in `calls` (other calls may come in between), spanning
/// at most `within` calls from the first step to the last when given.
fn emulated_sequence(
    calls: &[crate::models::ApiCall],
    steps: &[EmulatedStep],
    within: Option<usize>,
) -> Option<String> {
    if steps.is_empty() {
        return None;
    }
    // An invalid regex (reported at load time) never matches.
    let mut regexes: Vec<Option<Arc<Regex>>> = Vec::with_capacity(steps.len());
    for st in steps {
        regexes.push(match st.pattern.as_deref() {
            Some(p) => Some(cached_regex(p)?),
            None => None,
        });
    }
    let step_hits = |i: usize, call: &crate::models::ApiCall| {
        api_matches(&steps[i].api, &call.api)
            && regexes[i]
                .as_ref()
                .is_none_or(|re| call.args.iter().any(|a| re.is_match(a)))
    };
    // Earliest-match greedy scan: optimal for "in order" without a window. With a
    // window every possible first step is tried, each bounded by the window.
    for start in 0..calls.len() {
        if !step_hits(0, &calls[start]) {
            continue;
        }
        let mut found = vec![start];
        for (k, call) in calls.iter().enumerate().skip(start + 1) {
            if found.len() == steps.len() {
                break;
            }
            if within.is_some_and(|w| k - start > w) {
                break;
            }
            if step_hits(found.len(), call) {
                found.push(k);
            }
        }
        if found.len() == steps.len() {
            let parts: Vec<String> = found
                .iter()
                .map(|&k| format!("#{k} {}", describe_call(&calls[k])))
                .collect();
            return Some(format!("emulated sequence: {}", parts.join(" -> ")));
        }
        within?;
    }
    None
}

fn parse_dhash(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    let hex = trimmed.strip_prefix("dhash#").unwrap_or(trimmed);
    if hex.len() != 16 {
        return Err(format!("dHash must be 16 hex characters: {trimmed}"));
    }
    u64::from_str_radix(hex, 16).map_err(|_| format!("invalid dHash hex: {trimmed}"))
}

/// Accept a bare 16-hex image hash or a full ClamAV `fuzzy_img#<hex>` subsignature.
fn parse_image_hash(raw: &str) -> Result<[u8; 8], String> {
    let trimmed = raw.trim();
    if trimmed.starts_with("fuzzy_img#") {
        crate::fuzzy::parse_fuzzy_img(trimmed)
    } else {
        crate::fuzzy::parse_fuzzy_img(&format!("fuzzy_img#{trimmed}"))
    }
}

/// Returns the offset of the first known-benign blob that vetoes a byte
/// condition, or `None` when no exclusion is configured or none of them matched.
fn find_excluded_byte(excludes: &[String], bytes: &[u8]) -> Option<usize> {
    for exclusion in excludes {
        if let Some(compiled) = cached_byte_pattern(exclusion)
            && let Some(offset) = find_byte_pattern(bytes, compiled.as_ref())
        {
            return Some(offset);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn match_string_set_literals(
    report: &ScanReport,
    view: &ScanView,
    bytes: &[u8],
    values: &[String],
    needed: usize,
    nocase: bool,
    decoded: bool,
    ascii: bool,
    wide: bool,
    utf8: bool,
    utf16: bool,
) -> Option<String> {
    let ac = cached_literal_set(values, nocase)?;
    let mut seen = vec![false; values.len()];
    let mut evidence = Vec::with_capacity(needed.min(values.len()));

    for (idx, hit) in report.strings.iter().enumerate() {
        let enc_ok = match hit.encoding.as_str() {
            "ascii" => ascii,
            "utf16le" => wide,
            _ => ascii,
        };
        if !enc_ok {
            continue;
        }
        let hay = if nocase {
            view.strings_lower.get(idx)?.as_str()
        } else {
            hit.value.as_str()
        };
        for mat in ac.find_overlapping_iter(hay.as_bytes()) {
            let pattern_id = mat.value() as usize;
            if pattern_id >= seen.len() || seen[pattern_id] {
                continue;
            }
            seen[pattern_id] = true;
            evidence.push(format!(
                "literal `{}` at 0x{:x}",
                values
                    .get(pattern_id)
                    .map(String::as_str)
                    .unwrap_or("<pattern>"),
                hit.offset + mat.start()
            ));
            if evidence.len() >= needed {
                return Some(format!(
                    "string_set matched {}/{}: {}",
                    evidence.len(),
                    needed,
                    evidence.join("; ")
                ));
            }
        }
    }

    // Raw-bytes fallback for encoding variants not covered by extracted strings.
    if wide || utf8 || utf16 {
        let already_found: Vec<bool> = seen.clone();
        for (i, value) in values.iter().enumerate() {
            if already_found[i] {
                continue;
            }
            // If report.strings is populated, any UTF-16LE string >= 5 was already extracted and checked.
            // Only fall back to raw scanning for short strings (< 5) or non-standard encodings.
            if !report.strings.is_empty() && value.len() >= 5 && !utf8 && !utf16 {
                continue;
            }
            for (variant_bytes, label) in encoding_variants(value, wide, utf8, utf16) {
                if let Some(offset) = find_text_bytes(bytes, &variant_bytes, nocase, false) {
                    seen[i] = true;
                    evidence.push(format!("literal {} `{}` at 0x{:x}", label, value, offset));
                    if evidence.len() >= needed {
                        return Some(format!(
                            "string_set matched {}/{}: {}",
                            evidence.len(),
                            needed,
                            evidence.join("; ")
                        ));
                    }
                }
            }
        }
    }

    if decoded {
        for (idx, hit) in report.decoded_strings.iter().enumerate() {
            let hay = if nocase {
                view.decoded_lower.get(idx)?.as_str()
            } else {
                hit.decoded.as_str()
            };
            for mat in ac.find_overlapping_iter(hay.as_bytes()) {
                let pattern_id = mat.value() as usize;
                if pattern_id >= seen.len() || seen[pattern_id] {
                    continue;
                }
                seen[pattern_id] = true;
                evidence.push(format!(
                    "decoded literal `{}` via {}",
                    values
                        .get(pattern_id)
                        .map(String::as_str)
                        .unwrap_or("<pattern>"),
                    hit.method
                ));
                if evidence.len() >= needed {
                    return Some(format!(
                        "string_set matched {}/{}: {}",
                        evidence.len(),
                        needed,
                        evidence.join("; ")
                    ));
                }
            }
        }
    }

    None
}

fn match_string_value(
    report: &ScanReport,
    view: &ScanView,
    value: &str,
    nocase: bool,
    decoded: bool,
    regex: bool,
) -> Option<String> {
    if regex {
        let pattern = if nocase {
            format!("(?i){}", value)
        } else {
            value.to_string()
        };
        let re = cached_regex(&pattern)?;
        if let Some(hit) = report.strings.iter().find(|s| re.is_match(&s.value)) {
            return Some(format!("regex `{}` at 0x{:x}", value, hit.offset));
        }
        if decoded
            && let Some(hit) = report
                .decoded_strings
                .iter()
                .find(|s| re.is_match(&s.decoded))
        {
            return Some(format!("decoded regex `{}` via {}", value, hit.method));
        }
        return None;
    }

    if nocase {
        let needle = value.to_ascii_lowercase();
        for (hit, hay) in report.strings.iter().zip(&view.strings_lower) {
            if hay.contains(&needle) {
                return Some(format!("literal `{}` at 0x{:x}", value, hit.offset));
            }
        }
        if decoded {
            for (hit, hay) in report.decoded_strings.iter().zip(&view.decoded_lower) {
                if hay.contains(&needle) {
                    return Some(format!("decoded literal `{}` via {}", value, hit.method));
                }
            }
        }
    } else {
        for hit in &report.strings {
            if hit.value.contains(value) {
                return Some(format!("literal `{}` at 0x{:x}", value, hit.offset));
            }
        }
        if decoded {
            for hit in &report.decoded_strings {
                if hit.decoded.contains(value) {
                    return Some(format!("decoded literal `{}` via {}", value, hit.method));
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone, Default)]
struct AtomMatch {
    matched: bool,
    evidence: Vec<String>,
    offsets: Vec<usize>,
}

fn evaluate_native_signature(
    report: &ScanReport,
    view: &ScanView,
    bytes: &[u8],
    atoms: &[SignatureAtom],
    expression: &str,
) -> Option<String> {
    if let Some(result) = evaluate_simple_native_signature(report, view, bytes, atoms, expression) {
        return result;
    }
    if let Some(node) = level5_expression(expression, atoms) {
        return evaluate_level5_signature(report, view, bytes, atoms, expression, &node);
    }

    let mut atom_hits = HashMap::new();
    let wants_offsets = expression_uses_offsets(expression);
    for atom in atoms {
        let mut hit = match_signature_atom(report, view, bytes, atom);
        // `at`, `in` and `@a` comparisons need every occurrence, not only the first.
        if wants_offsets && hit.matched {
            for offset in atom_all_offsets(bytes, atom) {
                if !hit.offsets.contains(&offset) {
                    hit.offsets.push(offset);
                }
            }
        }
        atom_hits.insert(atom.id.clone(), hit);
    }

    let matched = evaluate_signature_expression(expression, &atom_hits, report, bytes, atoms);
    if !matched {
        return None;
    }

    let mut evidence = Vec::new();
    evidence.push(format!(
        "native_signature expression matched: {}",
        truncate_for_evidence(expression, 220)
    ));
    for atom in atoms {
        if let Some(hit) = atom_hits.get(&atom.id)
            && hit.matched
        {
            let first = hit
                .evidence
                .first()
                .cloned()
                .unwrap_or_else(|| format!("${} matched", atom.id));
            evidence.push(first);
        }
        if evidence.len() >= 10 {
            break;
        }
    }
    Some(evidence.join("; "))
}

/// The parsed Level-5 form of an expression (see `expr`), or None when the
/// original evaluator understands it (it then keeps evaluating it) or it does
/// not parse either.
fn level5_expression(expression: &str, atoms: &[SignatureAtom]) -> Option<Arc<super::expr::Node>> {
    static CACHE: Lazy<RwLock<HashMap<String, Option<Arc<super::expr::Node>>>>> =
        Lazy::new(|| RwLock::new(HashMap::new()));
    let ids: Vec<String> = atoms.iter().map(|a| a.id.clone()).collect();
    let key = format!("{expression}\u{0}{}", ids.join(","));
    if let Some(found) = CACHE.read().unwrap_or_else(|e| e.into_inner()).get(&key) {
        return found.clone();
    }
    let parsed = match validate_legacy_expression(expression, atoms) {
        Ok(()) => None,
        Err(_) => super::expr::parse(expression, &ids).ok().map(Arc::new),
    };
    CACHE
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key, parsed.clone());
    parsed
}

/// Raw file offset of the entry point of a PE, ELF or Mach-O.
fn entrypoint_offset(report: &ScanReport, bytes: &[u8]) -> Option<u64> {
    if let Some(pe) = &report.pe {
        return super::pe_anchor::entry_file_offset(pe, bytes.len() as u64);
    }
    if let Some(elf) = &report.elf {
        return elf.entry_offset;
    }
    report
        .macho
        .as_ref()?
        .slices
        .iter()
        .find_map(|s| s.entry_offset)
}

fn evaluate_level5_signature(
    report: &ScanReport,
    view: &ScanView,
    bytes: &[u8],
    atoms: &[SignatureAtom],
    expression: &str,
    node: &super::expr::Node,
) -> Option<String> {
    let mut atom_hits = HashMap::new();
    let mut hits = HashMap::new();
    for atom in atoms {
        let hit = match_signature_atom(report, view, bytes, atom);
        let mut occurrences: Vec<(u64, Option<u64>)> = Vec::new();
        if hit.matched {
            occurrences.extend(
                atom_all_matches(bytes, atom)
                    .into_iter()
                    .map(|(o, l)| (o as u64, Some(l as u64))),
            );
            // Regex atoms report where in the extracted strings they matched.
            for off in &hit.offsets {
                if !occurrences.iter().any(|(o, _)| *o == *off as u64) {
                    occurrences.push((*off as u64, None));
                }
            }
            occurrences.sort_unstable_by_key(|(o, _)| *o);
        }
        hits.insert(
            atom.id.clone(),
            super::expr::AtomHits {
                matched: hit.matched,
                occurrences,
            },
        );
        atom_hits.insert(atom.id.clone(), hit);
    }
    let words = |w: &str| file_type_word(w, report, bytes);
    let ctx = super::expr::Context {
        hits: &hits,
        bytes,
        filesize: report.file_size.max(bytes.len() as u64),
        entrypoint: entrypoint_offset(report, bytes),
        type_word: &words,
    };
    let (matched, aborted) = super::expr::evaluate(node, &ctx);
    if let Some(why) = aborted {
        log::debug!(
            "native_signature `{}`: {why}",
            truncate_for_evidence(expression, 120)
        );
    }
    if !matched {
        return None;
    }
    let mut evidence = vec![format!(
        "native_signature expression matched: {}",
        truncate_for_evidence(expression, 220)
    )];
    for atom in atoms {
        if let Some(hit) = atom_hits.get(&atom.id).filter(|h| h.matched) {
            evidence.push(
                hit.evidence
                    .first()
                    .cloned()
                    .unwrap_or_else(|| format!("${} matched", atom.id)),
            );
        }
        if evidence.len() >= 10 {
            break;
        }
    }
    Some(evidence.join("; "))
}

/// Most occurrences collected per atom for offset comparisons.
const MAX_ATOM_OFFSETS: usize = 4096;

fn expression_uses_offsets(expression: &str) -> bool {
    static RE: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"(?i)@[A-Za-z0-9_]|\$[A-Za-z0-9_]+\s+(at|in)\b").unwrap());
    RE.is_match(expression)
}

/// Every raw-byte occurrence of an atom (plain text forms, base64 forms or byte
/// pattern), up to `MAX_ATOM_OFFSETS`.
fn atom_all_offsets(bytes: &[u8], atom: &SignatureAtom) -> Vec<usize> {
    atom_all_matches(bytes, atom)
        .into_iter()
        .map(|(offset, _)| offset)
        .collect()
}

/// [`atom_all_offsets`] with the length of each match.
fn atom_all_matches(bytes: &[u8], atom: &SignatureAtom) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    match atom.kind {
        SignatureAtomKind::Text => {
            let mut needles: Vec<(Vec<u8>, bool)> = if text_atom_matches_plain(atom) {
                text_atom_raw_variants(atom)
                    .into_iter()
                    .map(|(_, n)| (n, atom.nocase))
                    .collect()
            } else {
                Vec::new()
            };
            if atom.base64 {
                needles.extend(
                    base64_needles(atom.value.as_bytes())
                        .into_iter()
                        .map(|n| (n, false)),
                );
            }
            if atom.base64wide {
                needles.extend(
                    base64_needles(&utf16le_bytes(&atom.value))
                        .into_iter()
                        .map(|n| (n, false)),
                );
            }
            for (needle, nocase) in needles {
                let mut pos = 0usize;
                while pos < bytes.len() && out.len() < MAX_ATOM_OFFSETS {
                    let Some(rel) = find_text_bytes(&bytes[pos..], &needle, nocase, false) else {
                        break;
                    };
                    let abs = pos + rel;
                    if !atom.fullword || byte_word_boundary_at(bytes, abs, needle.len()) {
                        out.push((abs, needle.len()));
                    }
                    pos = abs + 1;
                }
            }
            if atom.xor
                && out.len() < MAX_ATOM_OFFSETS
                && let Some(xor_ac) = build_xor_text_ac(atom)
            {
                for mat in xor_ac.ac.find_overlapping_iter(bytes) {
                    if out.len() >= MAX_ATOM_OFFSETS {
                        break;
                    }
                    if !atom.fullword
                        || byte_word_boundary_at(bytes, mat.start(), mat.end() - mat.start())
                    {
                        out.push((mat.start(), mat.end() - mat.start()));
                    }
                }
            }
        }
        SignatureAtomKind::Bytes => {
            if let Some(pattern) = cached_byte_pattern(&atom.value) {
                let mut pos = 0usize;
                while out.len() < MAX_ATOM_OFFSETS {
                    let Some(abs) = find_byte_pattern_in(bytes, pattern.as_ref(), pos, bytes.len())
                    else {
                        break;
                    };
                    out.push((
                        abs,
                        byte_match_len(bytes, pattern.as_ref(), abs).unwrap_or(0),
                    ));
                    pos = abs + 1;
                }
            }
        }
        // Regex atoms match inside extracted strings: their first offset is kept.
        SignatureAtomKind::Regex => {}
    }
    out.sort_unstable();
    out.dedup_by_key(|(offset, _)| *offset);
    out
}

/// Length of the match of `pattern` that starts at `start`.
fn byte_match_len(bytes: &[u8], pattern: &CompiledBytePattern, start: usize) -> Option<usize> {
    let Some(units) = &pattern.program else {
        return Some(pattern.tokens.len());
    };
    let end = std::cell::Cell::new(None);
    let mut budget = BYTE_MATCH_BUDGET;
    let record = |p: usize, _: &mut usize| {
        end.set(Some(p));
        true
    };
    match_units(units, &record, bytes, start, &mut budget)
        .then(|| end.get())
        .flatten()
        .map(|e| e - start)
}

fn evaluate_simple_native_signature(
    report: &ScanReport,
    view: &ScanView,
    bytes: &[u8],
    atoms: &[SignatureAtom],
    expression: &str,
) -> Option<Option<String>> {
    let expr = expression.trim();
    static THEM_RE: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"(?i)^(any|all|\d+)\s+of\s+them$").unwrap());
    static GROUP_RE: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"(?i)^(any|all|\d+)\s+of\s*\(\s*([^\)]*\$[^\)]*)\s*\)$").unwrap());

    let (quant, selected): (&str, Vec<&SignatureAtom>) = if let Some(caps) = THEM_RE.captures(expr)
    {
        (caps.get(1).unwrap().as_str(), atoms.iter().collect())
    } else {
        let caps = GROUP_RE.captures(expr)?;
        let spec = caps.get(2).unwrap().as_str();
        // An id that names no atom counts as unmatched: leave that to the general path.
        let selected = select_signature_atoms(spec, atoms)?;
        (caps.get(1).unwrap().as_str(), selected)
    };

    if selected.is_empty() {
        return Some(None);
    }

    let needed = match quant.to_ascii_lowercase().as_str() {
        "any" => 1,
        "all" => selected.len(),
        value => value.parse::<usize>().unwrap_or(1).max(1),
    };
    if needed > selected.len() {
        return Some(None);
    }

    let mut hits: Vec<(&SignatureAtom, AtomMatch)> = Vec::with_capacity(needed);
    for (idx, atom) in selected.iter().enumerate() {
        let hit = match_signature_atom(report, view, bytes, atom);
        if hit.matched {
            hits.push((*atom, hit));
            if hits.len() >= needed {
                return Some(Some(native_signature_evidence(expression, &hits)));
            }
        }
        let remaining = selected.len().saturating_sub(idx + 1);
        if hits.len() + remaining < needed {
            return Some(None);
        }
    }

    Some(None)
}

/// Atoms named by an `of (...)` list. None when an explicit id names no atom.
fn select_signature_atoms<'a>(
    spec: &str,
    atoms: &'a [SignatureAtom],
) -> Option<Vec<&'a SignatureAtom>> {
    let mut selected = Vec::new();
    for part in spec.split(',').map(|p| p.trim()).filter(|p| !p.is_empty()) {
        let part = part.trim_start_matches('$').trim();
        if let Some(prefix) = part.strip_suffix('*') {
            selected.extend(atoms.iter().filter(|atom| atom.id.starts_with(prefix)));
        } else {
            selected.push(atoms.iter().find(|atom| atom.id == part)?);
        }
    }
    Some(selected)
}

fn native_signature_evidence(expression: &str, hits: &[(&SignatureAtom, AtomMatch)]) -> String {
    let mut evidence = Vec::with_capacity(hits.len().min(9) + 1);
    evidence.push(format!(
        "native_signature expression matched: {}",
        truncate_for_evidence(expression, 220)
    ));
    for (atom, hit) in hits.iter().take(9) {
        let first = hit
            .evidence
            .first()
            .cloned()
            .unwrap_or_else(|| format!("${} matched", atom.id));
        evidence.push(first);
    }
    evidence.join("; ")
}

fn match_signature_atom(
    report: &ScanReport,
    view: &ScanView,
    bytes: &[u8],
    atom: &SignatureAtom,
) -> AtomMatch {
    // Timeout detection: track start time for slow operation detection
    let start = Instant::now();
    const ATOM_TIMEOUT_MS: u128 = 5000; // 5 second timeout per atom

    let result = match atom.kind {
        SignatureAtomKind::Text => match_text_atom(report, view, bytes, atom),
        SignatureAtomKind::Regex => match_regex_atom(report, atom),
        SignatureAtomKind::Bytes => match_byte_atom(bytes, atom),
    };

    let elapsed = start.elapsed().as_millis();
    if elapsed > ATOM_TIMEOUT_MS {
        log::warn!(
            "Slow atom detected: ${} took {}ms (file_size={} type={})",
            atom.id,
            elapsed,
            bytes.len(),
            match atom.kind {
                SignatureAtomKind::Text => "text",
                SignatureAtomKind::Regex => "regex",
                SignatureAtomKind::Bytes => "bytes",
            }
        );
    }

    result
}

fn match_text_atom(
    report: &ScanReport,
    view: &ScanView,
    bytes: &[u8],
    atom: &SignatureAtom,
) -> AtomMatch {
    // Fast normal extracted-string path. This covers ASCII and UTF-16LE strings
    // because the scanner normalizes UTF-16LE into StringHit values.
    let mut out = AtomMatch::default();
    // Plain text only when no modifier excludes it (base64-only / xor without key 0).
    if text_atom_matches_plain(atom) {
        if atom.nocase {
            let needle = atom.value.to_ascii_lowercase();
            for (hit, hay) in report.strings.iter().zip(&view.strings_lower) {
                if let Some(pos) = find_literal(hay, &needle, atom.fullword) {
                    out.matched = true;
                    out.offsets.push(hit.offset + pos);
                    out.evidence.push(format!(
                        "${} text `{}` at 0x{:x}",
                        atom.id,
                        truncate_for_evidence(&atom.value, 80),
                        hit.offset + pos
                    ));
                    return out;
                }
            }
            if atom.decoded {
                for (hit, hay) in report.decoded_strings.iter().zip(&view.decoded_lower) {
                    if find_literal(hay, &needle, atom.fullword).is_some() {
                        out.matched = true;
                        out.evidence.push(format!(
                            "${} decoded text `{}` via {}",
                            atom.id,
                            truncate_for_evidence(&atom.value, 80),
                            hit.method
                        ));
                        return out;
                    }
                }
            }
        } else {
            for hit in &report.strings {
                if let Some(pos) = find_literal(&hit.value, &atom.value, atom.fullword) {
                    out.matched = true;
                    out.offsets.push(hit.offset + pos);
                    out.evidence.push(format!(
                        "${} text `{}` at 0x{:x}",
                        atom.id,
                        truncate_for_evidence(&atom.value, 80),
                        hit.offset + pos
                    ));
                    return out;
                }
            }
            if atom.decoded {
                for hit in &report.decoded_strings {
                    if find_literal(&hit.decoded, &atom.value, atom.fullword).is_some() {
                        out.matched = true;
                        out.evidence.push(format!(
                            "${} decoded text `{}` via {}",
                            atom.id,
                            truncate_for_evidence(&atom.value, 80),
                            hit.method
                        ));
                        return out;
                    }
                }
            }
        }

        // Raw-byte modifier path for Yamdle equivalents of YARA ascii/wide/xor/base64/base64wide.
        // These are kept here so no external YARA runtime is required.
        let variants = text_atom_raw_variants(atom);
        for (label, needle) in variants {
            if let Some(offset) = find_text_bytes(bytes, &needle, atom.nocase, atom.fullword) {
                out.matched = true;
                out.offsets.push(offset);
                out.evidence.push(format!(
                    "${} {} text `{}` at 0x{:x}",
                    atom.id,
                    label,
                    truncate_for_evidence(&atom.value, 80),
                    offset
                ));
                return out;
            }
        }
    }

    if atom.xor {
        // YARA-equivalent approach: all XOR key variants are pre-built into a single
        // daachorse automaton at rule load time. A single O(file_len) scan finds
        // the first matching variant regardless of the key range size, instead of
        // performing O(range × file_len) searches with per-key allocations.
        if let Some(xor_ac) = build_xor_text_ac(atom) {
            // fullword check: daachorse finds the match position; we then verify word-boundary
            // constraints post-match so AC stays fast (no per-byte fullword logic needed
            // inside the automaton itself).
            let search_result = if atom.fullword {
                xor_ac.ac.find_iter(bytes).find(|mat| {
                    let start = mat.start();
                    let end = mat.end();
                    let len = end - start;
                    byte_word_boundary_at(bytes, start, len)
                })
            } else {
                xor_ac.ac.find_iter(bytes).next()
            };

            if let Some(mat) = search_result {
                let pid = mat.value() as usize;
                let (key, label) = xor_ac.meta.get(pid).copied().unwrap_or((0, "xor"));
                out.matched = true;
                out.offsets.push(mat.start());
                out.evidence.push(format!(
                    "${} xor(0x{:02x}) {} text `{}` at 0x{:x}",
                    atom.id,
                    key,
                    label,
                    truncate_for_evidence(&atom.value, 80),
                    mat.start()
                ));
                return out;
            }
        }
    }

    // base64 / base64wide: the value can sit at any of the three byte alignments
    // of the encoded stream (as in YARA); base64 text is case-sensitive.
    for (enabled, label, plain) in [
        (atom.base64, "base64", atom.value.as_bytes().to_vec()),
        (atom.base64wide, "base64wide", utf16le_bytes(&atom.value)),
    ] {
        if !enabled {
            continue;
        }
        for needle in base64_needles(&plain) {
            if let Some(offset) = find_text_bytes(bytes, &needle, false, false) {
                out.matched = true;
                out.offsets.push(offset);
                out.evidence.push(format!(
                    "${} {label} `{}` at 0x{:x}",
                    atom.id,
                    truncate_for_evidence(&atom.value, 80),
                    offset
                ));
                return out;
            }
        }
    }

    out
}

fn match_regex_atom(report: &ScanReport, atom: &SignatureAtom) -> AtomMatch {
    let mut out = AtomMatch::default();
    let pattern = if atom.nocase {
        format!("(?i){}", atom.value)
    } else {
        atom.value.clone()
    };
    let Some(re) = cached_regex(&pattern) else {
        return out;
    };
    for hit in &report.strings {
        if let Some(m) = re.find(&hit.value) {
            // UTF-16LE strings hold one ASCII character per two file bytes.
            let unit = if hit.encoding == "utf16le" { 2 } else { 1 };
            let offset = hit.offset + m.start() * unit;
            out.matched = true;
            out.offsets.push(offset);
            out.evidence.push(format!(
                "${} regex `{}` at 0x{:x}",
                atom.id,
                truncate_for_evidence(&atom.value, 80),
                offset
            ));
            return out;
        }
    }
    if atom.decoded {
        for hit in &report.decoded_strings {
            if re.is_match(&hit.decoded) {
                out.matched = true;
                out.evidence.push(format!(
                    "${} decoded regex `{}` via {}",
                    atom.id,
                    truncate_for_evidence(&atom.value, 80),
                    hit.method
                ));
                return out;
            }
        }
    }
    out
}

fn match_byte_atom(bytes: &[u8], atom: &SignatureAtom) -> AtomMatch {
    let mut out = AtomMatch::default();
    if let Some(pattern) = cached_byte_pattern(&atom.value) {
        if let Some(offset) = find_byte_pattern(bytes, pattern.as_ref()) {
            out.matched = true;
            out.offsets.push(offset);
            out.evidence.push(format!(
                "${} bytes `{}` at 0x{:x}",
                atom.id,
                truncate_for_evidence(&atom.value, 80),
                offset
            ));
            return out;
        }

        // xor is applied to fixed-width patterns only (no jumps / alternations).
        if atom.xor && pattern.program.is_none() {
            let (lo, hi) = xor_key_range(atom);

            // Fast path: if all tokens are exact (no wildcards) the XOR'd pattern is a
            // plain byte string. Build one daachorse automaton for all key variants
            // and do a single O(file_len) pass — same strategy as text XOR above.
            if pattern.tokens.iter().all(|t| t.mask == 0xff) {
                let plain: Vec<u8> = pattern.tokens.iter().map(|t| t.value).collect();
                let mut patvals: Vec<(Vec<u8>, u32)> =
                    Vec::with_capacity(hi as usize - lo as usize + 1);
                let mut keys: Vec<u8> = Vec::with_capacity(patvals.capacity());
                for k in lo..=hi {
                    let encoded: Vec<u8> = plain.iter().map(|b| b ^ k).collect();
                    patvals.push((encoded, keys.len() as u32));
                    keys.push(k);
                }
                if let Ok(ac) = DoubleArrayAhoCorasick::<u32>::with_values(patvals)
                    && let Some(mat) = ac.find_iter(bytes).next()
                {
                    let key = keys[mat.value() as usize];
                    out.matched = true;
                    out.offsets.push(mat.start());
                    out.evidence.push(format!(
                        "${} xor(0x{:02x}) bytes `{}` at 0x{:x}",
                        atom.id,
                        key,
                        truncate_for_evidence(&atom.value, 80),
                        mat.start()
                    ));
                    return out;
                }
            } else {
                // Wildcard pattern: must verify full mask per position.
                // Re-use the same token slice but XOR only the value field — no new
                // Vec<ByteToken> allocation per key; stack-allocate via a fixed buffer
                // using the existing find_byte_pattern logic.
                let tokens_len = pattern.tokens.len();
                let mut xored_tokens: Vec<ByteToken> = pattern.tokens.clone();
                for k in lo..=hi {
                    for (i, src) in pattern.tokens.iter().enumerate() {
                        xored_tokens[i] = ByteToken {
                            value: src.value ^ k,
                            mask: src.mask,
                        };
                    }
                    let xored_pat = CompiledBytePattern::from_tokens(xored_tokens.clone());
                    if let Some(offset) = find_byte_pattern(bytes, &xored_pat) {
                        out.matched = true;
                        out.offsets.push(offset);
                        out.evidence.push(format!(
                            "${} xor(0x{:02x}) bytes `{}` at 0x{:x}",
                            atom.id,
                            k,
                            truncate_for_evidence(&atom.value, 80),
                            offset
                        ));
                        return out;
                    }
                }
                let _ = tokens_len; // suppress unused warning
            }
        }
    }
    out
}

/// YARA semantics: `base64` / `base64wide` search only the encoded forms.
/// `xor` alone is YARA `xor` = xor(0x00-0xff), which includes the plain text;
/// an explicit `xor_min` >= 1 is YARA `xor(1-255)` and searches only XORed
/// forms, so an atom on the DOS stub text does not hit every PE header.
fn text_atom_matches_plain(atom: &SignatureAtom) -> bool {
    if atom.base64 || atom.base64wide {
        return false;
    }
    !(atom.xor && atom.xor_min.is_some_and(|m| m > 0))
}

fn text_atom_raw_variants(atom: &SignatureAtom) -> Vec<(&'static str, Vec<u8>)> {
    let mut variants = Vec::new();
    if atom.ascii || !atom.wide {
        variants.push(("ascii", atom.value.as_bytes().to_vec()));
    }
    if atom.wide {
        variants.push(("wide", utf16le_bytes(&atom.value)));
    }
    variants
}

fn text_atom_plain_xor_variants(atom: &SignatureAtom) -> Vec<(&'static str, Vec<u8>)> {
    // YARA `xor` is applied to the encoded string representation. If both ascii
    // and wide are set, both encodings are tried. If neither is specified,
    // ASCII is used as the default practical representation.
    text_atom_raw_variants(atom)
}

/// Base64 forms of `data` at the three possible alignments inside a longer encoded
/// stream, without the characters that depend on the neighbouring bytes.
fn base64_needles(data: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(3);
    for pad in 0..3usize {
        let mut buf = vec![0u8; pad];
        buf.extend_from_slice(data);
        let enc = general_purpose::STANDARD_NO_PAD.encode(&buf);
        let skip = [0, 2, 3][pad];
        // The last character is incomplete unless the length is a multiple of 3.
        let stable = buf.len() * 8 / 6;
        if stable > skip {
            let needle = enc.as_bytes()[skip..stable.min(enc.len())].to_vec();
            if needle.len() >= 2 && !out.contains(&needle) {
                out.push(needle);
            }
        }
    }
    out
}

fn utf16le_bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 2);
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn utf16be_bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 2);
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_be_bytes());
    }
    out
}

/// Generate raw byte encoding variants for a string value.
/// Returns `(bytes, label)` pairs.
fn encoding_variants(
    value: &str,
    wide: bool,
    utf8: bool,
    utf16: bool,
) -> Vec<(Vec<u8>, &'static str)> {
    let mut variants = Vec::new();
    if wide {
        variants.push((utf16le_bytes(value), "wide"));
    }
    if utf8 {
        variants.push((value.as_bytes().to_vec(), "utf8"));
    }
    if utf16 {
        variants.push((utf16be_bytes(value), "utf16"));
    }
    variants
}

fn xor_key_range(atom: &SignatureAtom) -> (u8, u8) {
    let lo = atom.xor_min.unwrap_or(1);
    // YARA default: xor without range = xor(1,255). The previous cap of 32 was a
    // performance workaround that is no longer needed now that we use Aho-Corasick.
    let hi = atom.xor_max.unwrap_or(255);
    if lo <= hi { (lo, hi) } else { (hi, lo) }
}

fn find_text_bytes(hay: &[u8], needle: &[u8], nocase: bool, fullword: bool) -> Option<usize> {
    if nocase {
        find_bytes_nocase_ascii(hay, needle, fullword)
    } else {
        find_bytes(hay, needle, fullword)
    }
}

fn find_bytes(hay: &[u8], needle: &[u8], fullword: bool) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    if !fullword {
        return memmem::find(hay, needle);
    }

    let mut search_from = 0usize;
    while search_from < hay.len() {
        let rel = memmem::find(&hay[search_from..], needle)?;
        let pos = search_from + rel;
        if byte_word_boundary_at(hay, pos, needle.len()) {
            return Some(pos);
        }
        search_from = pos + 1;
    }
    None
}

fn find_bytes_nocase_ascii(hay: &[u8], needle: &[u8], fullword: bool) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    let first = needle[0];
    let first_lower = first.to_ascii_lowercase();
    let first_upper = first.to_ascii_uppercase();

    let mut search_from = 0usize;
    let max_start = hay.len() - needle.len();

    while search_from <= max_start {
        let rel = if first_lower == first_upper {
            memchr::memchr(first_lower, &hay[search_from..=max_start])?
        } else {
            memchr::memchr2(first_lower, first_upper, &hay[search_from..=max_start])?
        };
        let pos = search_from + rel;
        if hay[pos..pos + needle.len()].eq_ignore_ascii_case(needle)
            && (!fullword || byte_word_boundary_at(hay, pos, needle.len()))
        {
            return Some(pos);
        }
        search_from = pos + 1;
    }
    None
}

fn byte_word_boundary_at(hay: &[u8], start: usize, len: usize) -> bool {
    let before = start.checked_sub(1).and_then(|i| hay.get(i)).copied();
    let after = hay.get(start + len).copied();
    !is_word_byte(before) && !is_word_byte(after)
}

fn is_word_byte(b: Option<u8>) -> bool {
    b.map(|ch| ch.is_ascii_alphanumeric() || ch == b'_')
        .unwrap_or(false)
}

fn find_literal(hay: &str, needle: &str, fullword: bool) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    if !fullword {
        return hay.find(needle);
    }
    let mut start = 0usize;
    while let Some(pos) = hay[start..].find(needle) {
        let abs = start + pos;
        let before = hay[..abs].chars().next_back();
        let after = hay[abs + needle.len()..].chars().next();
        if !is_word_char(before) && !is_word_char(after) {
            return Some(abs);
        }
        start = abs + needle.len();
    }
    None
}

fn is_word_char(c: Option<char>) -> bool {
    c.map(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        .unwrap_or(false)
}

fn evaluate_signature_expression(
    expression: &str,
    atom_hits: &HashMap<String, AtomMatch>,
    report: &ScanReport,
    bytes: &[u8],
    atoms: &[SignatureAtom],
) -> bool {
    let mut expr = expression.to_string();
    expr = expr.replace(['\n', '\r'], " ");

    expr = replace_group_of(&expr, atom_hits, atoms);
    expr = replace_them_of(&expr, atom_hits, atoms);
    expr = replace_relative_offsets(&expr, atom_hits);
    expr = replace_atom_locations(&expr, atom_hits);
    expr = replace_plain_atoms(&expr, atom_hits);
    expr = replace_filesize(&expr, report.file_size);
    expr = replace_magic_uints(&expr, bytes);
    expr = replace_file_type_words(&expr, report, bytes);

    BoolParser::new(&expr).parse_expression()
}

fn replace_group_of(
    expr: &str,
    atom_hits: &HashMap<String, AtomMatch>,
    atoms: &[SignatureAtom],
) -> String {
    static RE: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"(?i)\b(any|all|\d+)\s+of\s*\(\s*([^\)]*\$[^\)]*)\s*\)").unwrap());
    let mut out = expr.to_string();
    while let Some(caps) = RE.captures(&out) {
        let m = caps.get(0).unwrap();
        let quant = caps.get(1).unwrap().as_str();
        let spec = caps.get(2).unwrap().as_str();
        let value = eval_of_spec(quant, spec, atom_hits, atoms);
        out.replace_range(m.start()..m.end(), bool_lit(value));
    }
    out
}

fn replace_them_of(
    expr: &str,
    atom_hits: &HashMap<String, AtomMatch>,
    atoms: &[SignatureAtom],
) -> String {
    static RE: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"(?i)\b(any|all|\d+)\s+of\s+them\b").unwrap());
    let mut out = expr.to_string();
    while let Some(caps) = RE.captures(&out) {
        let m = caps.get(0).unwrap();
        let quant = caps.get(1).unwrap().as_str();
        let value = eval_of_atoms(
            quant,
            atoms.iter().map(|a| a.id.as_str()).collect(),
            atom_hits,
        );
        out.replace_range(m.start()..m.end(), bool_lit(value));
    }
    out
}

/// Relative-offset correlation between two atoms.
///
/// Supported forms, all rewritten to a boolean literal before the boolean
/// parser runs:
///   `$a at $b + 40` / `$a at $b - 4`   readable alias
///   `@a[-4] == @b`, `@a[8] < 0x100`     YARA-compatible anchors
fn replace_relative_offsets(expr: &str, atom_hits: &HashMap<String, AtomMatch>) -> String {
    static ALIAS_RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"\$([A-Za-z0-9_]+)\s+at\s+\$([A-Za-z0-9_]+)\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)")
            .unwrap()
    });
    static YARA_RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(
            r"@([A-Za-z0-9_]+)\s*(?:\[\s*([+-]?\d+)?\s*\])?\s*(==|!=|<=|>=|<|>)\s*@([A-Za-z0-9_]+)\s*(?:\[\s*([+-]?\d+)?\s*\])?",
        )
        .unwrap()
    });
    static YARA_NUM_RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(
            r"@([A-Za-z0-9_]+)\s*(?:\[\s*([+-]?\d+)?\s*\])?\s*(==|!=|<=|>=|<|>)\s*(0x[0-9a-fA-F]+|\d+)",
        )
        .unwrap()
    });
    let mut out = expr.to_string();

    while let Some(caps) = YARA_RE.captures(&out) {
        let m = caps.get(0).unwrap();
        let left = caps.get(1).unwrap().as_str();
        let left_delta = caps
            .get(2)
            .and_then(|c| c.as_str().parse::<i64>().ok())
            .unwrap_or(0);
        let op = caps.get(3).unwrap().as_str();
        let right = caps.get(4).unwrap().as_str();
        let right_delta = caps
            .get(5)
            .and_then(|c| c.as_str().parse::<i64>().ok())
            .unwrap_or(0);
        let value =
            relative_offsets_match(atom_hits, left, left_delta, right, right_delta, op, None);
        out.replace_range(m.start()..m.end(), bool_lit(value));
    }

    while let Some(caps) = YARA_NUM_RE.captures(&out) {
        let m = caps.get(0).unwrap();
        let id = caps.get(1).unwrap().as_str();
        let delta = caps
            .get(2)
            .and_then(|c| c.as_str().parse::<i64>().ok())
            .unwrap_or(0);
        let op = caps.get(3).unwrap().as_str();
        let expected = parse_int(caps.get(4).unwrap().as_str());
        let value = relative_offsets_match(atom_hits, id, delta, "", 0, op, expected);
        out.replace_range(m.start()..m.end(), bool_lit(value));
    }

    while let Some(caps) = ALIAS_RE.captures(&out) {
        let m = caps.get(0).unwrap();
        let left = caps.get(1).unwrap().as_str();
        let right = caps.get(2).unwrap().as_str();
        let sign = if caps.get(3).unwrap().as_str() == "-" {
            -1i64
        } else {
            1i64
        };
        let magnitude = parse_int(caps.get(4).unwrap().as_str()).unwrap_or(0) as i64;
        let value = relative_offsets_match(atom_hits, left, 0, right, sign * magnitude, "==", None);
        out.replace_range(m.start()..m.end(), bool_lit(value));
    }

    out
}

/// True when some pair of anchor positions satisfies the comparison.
/// With `expected` set the right-hand side is a literal instead of a second atom.
fn relative_offsets_match(
    atom_hits: &HashMap<String, AtomMatch>,
    left: &str,
    left_delta: i64,
    right: &str,
    right_delta: i64,
    op: &str,
    expected: Option<u64>,
) -> bool {
    let Some(hit) = atom_hits.get(left) else {
        return false;
    };
    hit.offsets.iter().any(|lo| {
        let value = *lo as i64 + left_delta;
        if value < 0 {
            return false;
        }
        match expected {
            Some(n) => compare_i64(value, op, n as i64),
            None => {
                let Some(other) = atom_hits.get(right) else {
                    return false;
                };
                other.offsets.iter().any(|ro| {
                    let candidate = *ro as i64 + right_delta;
                    candidate >= 0 && compare_i64(value, op, candidate)
                })
            }
        }
    })
}

fn compare_i64(left: i64, op: &str, right: i64) -> bool {
    match op {
        "==" => left == right,
        "!=" => left != right,
        "<" => left < right,
        "<=" => left <= right,
        ">" => left > right,
        ">=" => left >= right,
        _ => false,
    }
}

fn replace_atom_locations(expr: &str, atom_hits: &HashMap<String, AtomMatch>) -> String {
    static AT_RE: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"\$([A-Za-z0-9_]+)\s+at\s+(0x[0-9a-fA-F]+|\d+)").unwrap());
    static IN_RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"\$([A-Za-z0-9_]+)\s+in\s*\(\s*(0x[0-9a-fA-F]+|\d+)\s*\.\.\s*(0x[0-9a-fA-F]+|\d+)\s*\)").unwrap()
    });
    let mut out = expr.to_string();
    while let Some(caps) = IN_RE.captures(&out) {
        let m = caps.get(0).unwrap();
        let id = caps.get(1).unwrap().as_str();
        let start = parse_int(caps.get(2).unwrap().as_str()).unwrap_or(0);
        let end = parse_int(caps.get(3).unwrap().as_str()).unwrap_or(0);
        let value = atom_hits
            .get(id)
            .map(|hit| {
                hit.offsets
                    .iter()
                    .any(|off| (*off as u64) >= start && (*off as u64) <= end)
            })
            .unwrap_or(false);
        out.replace_range(m.start()..m.end(), bool_lit(value));
    }
    while let Some(caps) = AT_RE.captures(&out) {
        let m = caps.get(0).unwrap();
        let id = caps.get(1).unwrap().as_str();
        let expected = parse_int(caps.get(2).unwrap().as_str()).unwrap_or(0) as usize;
        let value = atom_hits
            .get(id)
            .map(|hit| hit.offsets.contains(&expected))
            .unwrap_or(false);
        out.replace_range(m.start()..m.end(), bool_lit(value));
    }
    out
}

fn replace_plain_atoms(expr: &str, atom_hits: &HashMap<String, AtomMatch>) -> String {
    static RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\$([A-Za-z0-9_]+)").unwrap());
    let mut out = expr.to_string();
    while let Some(caps) = RE.captures(&out) {
        let m = caps.get(0).unwrap();
        let id = caps.get(1).unwrap().as_str();
        let value = atom_hits.get(id).map(|hit| hit.matched).unwrap_or(false);
        out.replace_range(m.start()..m.end(), bool_lit(value));
    }
    out
}

fn replace_filesize(expr: &str, file_size: u64) -> String {
    static RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(?i)\bfilesize\s*(<=|>=|==|!=|<|>)\s*(\d+)\s*(KB|MB|GB)?").unwrap()
    });
    let mut out = expr.to_string();
    while let Some(caps) = RE.captures(&out) {
        let m = caps.get(0).unwrap();
        let op = caps.get(1).unwrap().as_str();
        let mut n = caps.get(2).unwrap().as_str().parse::<u64>().unwrap_or(0);
        match caps
            .get(3)
            .map(|x| x.as_str().to_ascii_uppercase())
            .as_deref()
        {
            Some("KB") => n *= 1024,
            Some("MB") => n *= 1024 * 1024,
            Some("GB") => n *= 1024 * 1024 * 1024,
            _ => {}
        }
        let value = compare_u64(file_size, op, n);
        out.replace_range(m.start()..m.end(), bool_lit(value));
    }
    out
}

fn replace_magic_uints(expr: &str, bytes: &[u8]) -> String {
    static U16_RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(?i)uint16\s*\(\s*(0x[0-9a-fA-F]+|\d+)\s*\)\s*==\s*(0x[0-9a-fA-F]+|\d+)")
            .unwrap()
    });
    static U32_RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(?i)uint32\s*\(\s*(0x[0-9a-fA-F]+|\d+)\s*\)\s*==\s*(0x[0-9a-fA-F]+|\d+)")
            .unwrap()
    });
    static PE_RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(?i)uint32\s*\(\s*uint32\s*\(\s*0x3c\s*\)\s*\)\s*==\s*0x4550").unwrap()
    });
    let mut out = expr.to_string();
    while let Some(m) = PE_RE.find(&out) {
        out.replace_range(m.start()..m.end(), bool_lit(is_pe_magic(bytes)));
    }
    while let Some(caps) = U16_RE.captures(&out) {
        let m = caps.get(0).unwrap();
        let off = parse_int(caps.get(1).unwrap().as_str()).unwrap_or(0) as usize;
        let expected = parse_int(caps.get(2).unwrap().as_str()).unwrap_or(0) as u16;
        let value = read_u16_le(bytes, off)
            .map(|v| v == expected)
            .unwrap_or(false);
        out.replace_range(m.start()..m.end(), bool_lit(value));
    }
    while let Some(caps) = U32_RE.captures(&out) {
        let m = caps.get(0).unwrap();
        let off = parse_int(caps.get(1).unwrap().as_str()).unwrap_or(0) as usize;
        let expected = parse_int(caps.get(2).unwrap().as_str()).unwrap_or(0) as u32;
        let value = read_u32_le(bytes, off)
            .map(|v| v == expected)
            .unwrap_or(false);
        out.replace_range(m.start()..m.end(), bool_lit(value));
    }
    out
}

/// Value of a file type word of a native signature expression.
fn file_type_word(word: &str, report: &ScanReport, bytes: &[u8]) -> Option<bool> {
    let w = word.to_ascii_lowercase();
    let value = match w.as_str() {
        "macho" => report.file_type.is_macho || is_macho_magic(bytes),
        "pe" => report.file_type.is_pe || report.pe.is_some() || is_pe_magic(bytes),
        "pe32" => report.file_type.is_pe32,
        "pe64" => report.file_type.is_pe64,
        "elf" => report.file_type.is_elf || bytes.starts_with(b"\x7fELF"),
        "elf32" => report.file_type.is_elf32,
        "elf64" => report.file_type.is_elf64,
        "apk" => report.file_type.is_apk,
        "zip" => report.file_type.is_zip,
        "archive" => report.file_type.is_archive,
        "jar" => report.file_type.is_jar,
        "dex" => report.file_type.is_dex,
        "text" | "plaintext" => report.file_type.is_plain_text,
        "script" => report.file_type.is_script,
        "dotnet" => is_dotnet_like(report, bytes),
        "pdf" => report.file_type.is_pdf || crate::scanner::pdf::header_offset(bytes).is_some(),
        "ole" => report.file_type.is_microsoft_compound || crate::scanner::cfb::is_cfb(bytes),
        "office" => report.file_type.is_office,
        "macho64" => is_macho64(bytes),
        "arm64" => is_arm64(bytes),
        _ => return None,
    };
    Some(value)
}

/// A 64-bit thin Mach-O, or a Universal binary with a 64-bit slice.
fn is_macho64(bytes: &[u8]) -> bool {
    match bytes.get(0..4) {
        Some([0xfe, 0xed, 0xfa, 0xcf]) | Some([0xcf, 0xfa, 0xed, 0xfe]) => true,
        _ => {
            crate::scanner::macho::is_universal(bytes)
                && crate::scanner::macho::parse_macho(bytes)
                    .is_some_and(|m| m.slices.iter().any(|s| s.is_64))
        }
    }
}

/// AArch64 code: PE machine `0xAA64`, ELF `EM_AARCH64`, Mach-O `CPU_TYPE_ARM64`
/// (thin or any Universal slice).
fn is_arm64(bytes: &[u8]) -> bool {
    if is_pe_magic(bytes) {
        let Some(at) = read_u32_le(bytes, 0x3c).map(|v| v as usize) else {
            return false;
        };
        return at.checked_add(4).and_then(|m| read_u16_le(bytes, m)) == Some(0xaa64);
    }
    if bytes.starts_with(b"\x7fELF") {
        let machine = bytes.get(18..20).map(|m| {
            if bytes.get(5) == Some(&2) {
                u16::from_be_bytes([m[0], m[1]])
            } else {
                u16::from_le_bytes([m[0], m[1]])
            }
        });
        return machine == Some(183);
    }
    if is_macho_magic(bytes) || crate::scanner::macho::is_universal(bytes) {
        return crate::scanner::macho::parse_macho(bytes).is_some_and(|m| {
            m.slices
                .iter()
                .any(|s| s.cputype == crate::scanner::macho::CPU_TYPE_ARM64)
        });
    }
    false
}

fn replace_file_type_words(expr: &str, report: &ScanReport, bytes: &[u8]) -> String {
    let mut out = expr.to_string();
    for (word, value) in [
        ("Macho", report.file_type.is_macho || is_macho_magic(bytes)),
        ("MachO", report.file_type.is_macho || is_macho_magic(bytes)),
        (
            "PE",
            report.file_type.is_pe || report.pe.is_some() || is_pe_magic(bytes),
        ),
        ("PE32", report.file_type.is_pe32),
        ("PE64", report.file_type.is_pe64),
        (
            "ELF",
            report.file_type.is_elf || bytes.starts_with(b"\x7fELF"),
        ),
        ("ELF32", report.file_type.is_elf32),
        ("ELF64", report.file_type.is_elf64),
        ("APK", report.file_type.is_apk),
        ("ZIP", report.file_type.is_zip),
        ("Archive", report.file_type.is_archive),
        ("JAR", report.file_type.is_jar),
        ("DEX", report.file_type.is_dex),
        ("Text", report.file_type.is_plain_text),
        ("PlainText", report.file_type.is_plain_text),
        ("Script", report.file_type.is_script),
        ("DotNet", is_dotnet_like(report, bytes)),
    ] {
        out = replace_type_word(&out, word, value);
    }
    // Words the original list did not have.
    for word in ["PDF", "OLE", "Office", "MachO64", "ARM64"] {
        out = replace_type_word(
            &out,
            word,
            file_type_word(word, report, bytes).unwrap_or(false),
        );
    }
    out
}

/// File-type words of native signature expressions.
pub(super) const EXPRESSION_TYPE_WORDS: [&str; 22] = [
    "Macho",
    "MachO",
    "PE",
    "PE32",
    "PE64",
    "ELF",
    "ELF32",
    "ELF64",
    "APK",
    "ZIP",
    "Archive",
    "JAR",
    "DEX",
    "Text",
    "PlainText",
    "Script",
    "DotNet",
    "PDF",
    "OLE",
    "Office",
    "MachO64",
    "ARM64",
];

fn replace_type_word(expr: &str, word: &str, value: bool) -> String {
    let pattern = format!(r"(?i)\b{}\b", regex::escape(word));
    match cached_regex(&pattern) {
        Some(re) => re.replace_all(expr, bool_lit(value)).to_string(),
        None => expr.to_string(),
    }
}

/// Checks a native signature expression at load time: the original evaluator
/// understands it, or the Level-5 parser (`expr`) does. The error is the
/// original evaluator's for a structural mistake, else the Level-5 parser's.
pub(crate) fn validate_signature_expression(
    expression: &str,
    atoms: &[SignatureAtom],
) -> Result<(), String> {
    let legacy = match validate_legacy_expression(expression, atoms) {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };
    let ids: Vec<String> = atoms.iter().map(|a| a.id.clone()).collect();
    match super::expr::parse(expression, &ids) {
        Ok(_) => Ok(()),
        // Level-5 syntax the original evaluator rejects: the Level-5 error says more.
        Err(e) if legacy.contains("supported") || legacy.contains("without an atom id") => Err(e),
        Err(_) => Err(legacy),
    }
}

/// The original evaluator's check: every `$id` / `@id` names an atom, and after
/// the supported constructs are evaluated only `true`, `false`, `and`, `or`,
/// `not` and balanced parentheses are left.
fn validate_legacy_expression(expression: &str, atoms: &[SignatureAtom]) -> Result<(), String> {
    if expression.trim().is_empty() {
        return Err("empty expression".into());
    }
    static REF_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"([$@#!])([A-Za-z0-9_]*)(\*?)").unwrap());
    for caps in REF_RE.captures_iter(expression) {
        let sigil = caps.get(1).unwrap().as_str();
        let id = caps.get(2).unwrap().as_str();
        let star = !caps.get(3).unwrap().as_str().is_empty();
        match sigil {
            "#" => return Err(format!("`#{id}` (match count) is not supported")),
            "!" if !id.is_empty() => {
                return Err(format!("`!{id}` (match length) is not supported"));
            }
            "!" => {}
            _ if star => {
                if !atoms.iter().any(|a| a.id.starts_with(id)) {
                    return Err(format!("`{sigil}{id}*` matches no atom"));
                }
            }
            _ => {
                if id.is_empty() {
                    return Err(format!("`{sigil}` without an atom id"));
                }
                if !atoms.iter().any(|a| a.id == id) {
                    return Err(format!("`{sigil}{id}` names no atom"));
                }
            }
        }
    }
    if Regex::new(r"(?i)\bthem\b").unwrap().is_match(expression) && atoms.is_empty() {
        return Err("`them` with no atoms".into());
    }
    // Evaluate the supported constructs with every atom matched at offset 0.
    let hits: HashMap<String, AtomMatch> = atoms
        .iter()
        .map(|a| {
            (
                a.id.clone(),
                AtomMatch {
                    matched: true,
                    evidence: Vec::new(),
                    offsets: vec![0],
                },
            )
        })
        .collect();
    let mut expr = expression.replace(['\n', '\r'], " ");
    expr = replace_group_of(&expr, &hits, atoms);
    expr = replace_them_of(&expr, &hits, atoms);
    expr = replace_relative_offsets(&expr, &hits);
    expr = replace_atom_locations(&expr, &hits);
    expr = replace_plain_atoms(&expr, &hits);
    expr = replace_filesize(&expr, 0);
    expr = replace_magic_uints(&expr, &[]);
    for word in EXPRESSION_TYPE_WORDS {
        expr = replace_type_word(&expr, word, false);
    }
    // Strict lexing of what is left.
    let mut depth = 0i32;
    let mut prev_operand = false;
    for raw in expr
        .replace('(', " ( ")
        .replace(')', " ) ")
        .split_whitespace()
    {
        let tok = raw.to_ascii_lowercase();
        match tok.as_str() {
            "true" | "false" => {
                if prev_operand {
                    return Err("two operands without `and` / `or` between them".into());
                }
                prev_operand = true;
            }
            "and" | "or" => {
                if !prev_operand {
                    return Err(format!("`{tok}` without a left operand"));
                }
                prev_operand = false;
            }
            "not" => {
                if prev_operand {
                    return Err("`not` after an operand (missing `and` / `or`?)".into());
                }
            }
            "(" => {
                if prev_operand {
                    return Err("`(` after an operand (missing `and` / `or`?)".into());
                }
                depth += 1;
            }
            ")" => {
                if !prev_operand {
                    return Err("empty `( )` or operator before `)`".into());
                }
                depth -= 1;
                if depth < 0 {
                    return Err("unbalanced `)`".into());
                }
            }
            other => return Err(format!("unsupported expression text `{other}`")),
        }
    }
    if depth != 0 {
        return Err("unbalanced `(`".into());
    }
    if !prev_operand {
        return Err("expression ends with an operator".into());
    }
    Ok(())
}

fn eval_of_spec(
    quant: &str,
    spec: &str,
    atom_hits: &HashMap<String, AtomMatch>,
    atoms: &[SignatureAtom],
) -> bool {
    let mut ids = Vec::new();
    for part in spec.split(',').map(|p| p.trim()).filter(|p| !p.is_empty()) {
        let part = part.trim_start_matches('$').trim();
        if let Some(prefix) = part.strip_suffix('*') {
            ids.extend(
                atoms
                    .iter()
                    .filter(|atom| atom.id.starts_with(prefix))
                    .map(|atom| atom.id.as_str()),
            );
        } else {
            ids.push(part);
        }
    }
    eval_of_atoms(quant, ids, atom_hits)
}

fn eval_of_atoms(quant: &str, ids: Vec<&str>, atom_hits: &HashMap<String, AtomMatch>) -> bool {
    if ids.is_empty() {
        return false;
    }
    let matched = ids
        .iter()
        .filter(|id| atom_hits.get(**id).map(|hit| hit.matched).unwrap_or(false))
        .count();
    match quant.to_ascii_lowercase().as_str() {
        "any" => matched >= 1,
        "all" => matched == ids.len(),
        n => matched >= n.parse::<usize>().unwrap_or(1),
    }
}

fn bool_lit(value: bool) -> &'static str {
    if value { " true " } else { " false " }
}

fn compare_u64(lhs: u64, op: &str, rhs: u64) -> bool {
    match op {
        "<" => lhs < rhs,
        "<=" => lhs <= rhs,
        ">" => lhs > rhs,
        ">=" => lhs >= rhs,
        "==" => lhs == rhs,
        "!=" => lhs != rhs,
        _ => false,
    }
}

fn parse_int(text: &str) -> Option<u64> {
    let t = text.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let slice = bytes.get(off..off + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn is_pe_magic(bytes: &[u8]) -> bool {
    if !bytes.starts_with(b"MZ") {
        return false;
    }
    let Some(e_lfanew) = read_u32_le(bytes, 0x3c).map(|v| v as usize) else {
        return false;
    };
    bytes
        .get(e_lfanew..e_lfanew + 4)
        .map(|s| s == b"PE\0\0")
        .unwrap_or(false)
}

fn is_macho_magic(bytes: &[u8]) -> bool {
    let Some(magic) = bytes.get(0..4) else {
        return false;
    };
    magic == [0xfe, 0xed, 0xfa, 0xce].as_slice()
        || magic == [0xce, 0xfa, 0xed, 0xfe].as_slice()
        || magic == [0xfe, 0xed, 0xfa, 0xcf].as_slice()
        || magic == [0xcf, 0xfa, 0xed, 0xfe].as_slice()
}

fn is_dotnet_like(report: &ScanReport, bytes: &[u8]) -> bool {
    if !is_pe_magic(bytes) {
        return false;
    }
    let imports_clr = report.pe.as_ref().is_some_and(|pe| {
        pe.imports.iter().any(|i| {
            i.to_ascii_lowercase().contains("_corexemain")
                || i.to_ascii_lowercase().contains("_cordllmain")
        }) || pe
            .dlls
            .iter()
            .any(|dll| dll.eq_ignore_ascii_case("mscoree.dll"))
    });
    // CLI metadata root signature ("BSJB") or the runtime DLL name in the file.
    imports_clr
        || memmem::find(bytes, b"BSJB").is_some()
        || memmem::find(bytes, b"mscoree.dll").is_some()
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BoolTok {
    True,
    False,
    And,
    Or,
    Not,
    LParen,
    RParen,
}

struct BoolParser {
    tokens: Vec<BoolTok>,
    pos: usize,
}

impl BoolParser {
    fn new(input: &str) -> Self {
        Self {
            tokens: lex_bool(input),
            pos: 0,
        }
    }

    fn parse_expression(&mut self) -> bool {
        self.parse_or()
    }

    fn parse_or(&mut self) -> bool {
        let mut value = self.parse_and();
        while self.match_tok(&BoolTok::Or) {
            value = value || self.parse_and();
        }
        value
    }

    fn parse_and(&mut self) -> bool {
        let mut value = self.parse_not();
        while self.match_tok(&BoolTok::And) {
            value = value && self.parse_not();
        }
        value
    }

    fn parse_not(&mut self) -> bool {
        if self.match_tok(&BoolTok::Not) {
            !self.parse_not()
        } else {
            self.parse_primary()
        }
    }

    fn parse_primary(&mut self) -> bool {
        if self.match_tok(&BoolTok::True) {
            return true;
        }
        if self.match_tok(&BoolTok::False) {
            return false;
        }
        if self.match_tok(&BoolTok::LParen) {
            let value = self.parse_or();
            let _ = self.match_tok(&BoolTok::RParen);
            return value;
        }
        false
    }

    fn match_tok(&mut self, tok: &BoolTok) -> bool {
        if self.tokens.get(self.pos) == Some(tok) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
}

fn lex_bool(input: &str) -> Vec<BoolTok> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let flush = |word: &mut String, tokens: &mut Vec<BoolTok>| {
        if word.is_empty() {
            return;
        }
        match word.to_ascii_lowercase().as_str() {
            "true" => tokens.push(BoolTok::True),
            "false" => tokens.push(BoolTok::False),
            "and" => tokens.push(BoolTok::And),
            "or" => tokens.push(BoolTok::Or),
            "not" => tokens.push(BoolTok::Not),
            _ => tokens.push(BoolTok::False),
        }
        word.clear();
    };

    for ch in input.chars() {
        match ch {
            '(' => {
                flush(&mut current, &mut tokens);
                tokens.push(BoolTok::LParen);
            }
            ')' => {
                flush(&mut current, &mut tokens);
                tokens.push(BoolTok::RParen);
            }
            c if c.is_whitespace() => flush(&mut current, &mut tokens),
            c if c.is_ascii_alphanumeric() || c == '_' => current.push(c),
            _ => flush(&mut current, &mut tokens),
        }
    }
    flush(&mut current, &mut tokens);
    tokens
}

#[derive(Debug, Clone, Copy)]
struct ByteToken {
    value: u8,
    mask: u8,
}

#[derive(Debug, Clone)]
pub(super) struct CompiledBytePattern {
    tokens: Vec<ByteToken>,
    exact: Option<Vec<u8>>,
    anchor: Option<(usize, Vec<u8>)>,
    /// Patterns with jumps `[n-m]`, alternations `( a | b )` or negations `~XX`:
    /// matched by `match_units` instead of the fixed-width `tokens`.
    program: Option<Vec<ByteUnit>>,
}

/// One element of a byte pattern with variable parts.
#[derive(Debug, Clone)]
enum ByteUnit {
    Byte(ByteToken),
    /// `~XX`: any byte except XX (nibble wildcards allowed: `~4?`).
    NotByte(ByteToken),
    /// `[n]`, `[n-m]`, `[n-]`, `[-]`: skip between `min` and `max` bytes.
    Jump {
        min: usize,
        max: usize,
    },
    /// `( A | B | ... )`
    Alt(Vec<Vec<ByteUnit>>),
}

/// Upper bound of an open jump `[n-]` / `[-]`.
const BYTE_JUMP_MAX: usize = 4096;
/// Backtracking steps allowed per candidate offset.
const BYTE_MATCH_BUDGET: usize = 200_000;

/// Parses a byte pattern with variable parts. Err explains the syntax error.
fn parse_byte_program(text: &str) -> Result<Vec<ByteUnit>, String> {
    let chars: Vec<char> = text.chars().collect();
    let mut pos = 0usize;
    let units = parse_byte_seq(&chars, &mut pos, 0)?;
    if pos < chars.len() {
        return Err(format!("unexpected `{}` at column {}", chars[pos], pos + 1));
    }
    if units.is_empty() {
        return Err("empty byte pattern".into());
    }
    Ok(units)
}

fn parse_byte_seq(chars: &[char], pos: &mut usize, depth: usize) -> Result<Vec<ByteUnit>, String> {
    if depth > 8 {
        return Err("alternations nested too deeply".into());
    }
    let mut out = Vec::new();
    while *pos < chars.len() {
        let c = chars[*pos];
        if c.is_whitespace() {
            *pos += 1;
            continue;
        }
        match c {
            ')' | '|' => break,
            '(' => {
                *pos += 1;
                let mut alts = vec![parse_byte_seq(chars, pos, depth + 1)?];
                while *pos < chars.len() && chars[*pos] == '|' {
                    *pos += 1;
                    alts.push(parse_byte_seq(chars, pos, depth + 1)?);
                }
                if *pos >= chars.len() || chars[*pos] != ')' {
                    return Err("missing `)` in alternation".into());
                }
                *pos += 1;
                if alts.iter().any(|a| a.is_empty()) {
                    return Err("empty alternative in `( | )`".into());
                }
                out.push(ByteUnit::Alt(alts));
            }
            '[' => {
                *pos += 1;
                let start = *pos;
                while *pos < chars.len() && chars[*pos] != ']' {
                    *pos += 1;
                }
                if *pos >= chars.len() {
                    return Err("missing `]` in jump".into());
                }
                let spec: String = chars[start..*pos]
                    .iter()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                *pos += 1;
                let num = |t: &str| {
                    t.parse::<usize>()
                        .map_err(|_| format!("bad jump `[{spec}]`"))
                };
                let (min, max) = match spec.split_once('-') {
                    None => {
                        let n = num(&spec)?;
                        (n, n)
                    }
                    Some((a, b)) => {
                        let min = if a.is_empty() { 0 } else { num(a)? };
                        let max = if b.is_empty() { BYTE_JUMP_MAX } else { num(b)? };
                        (min, max)
                    }
                };
                if min > max {
                    return Err(format!("jump `[{spec}]`: minimum is larger than maximum"));
                }
                if min > BYTE_JUMP_MAX || max > BYTE_JUMP_MAX {
                    return Err(format!(
                        "jump `[{spec}]` is longer than {BYTE_JUMP_MAX} bytes"
                    ));
                }
                out.push(ByteUnit::Jump { min, max });
            }
            '~' => {
                *pos += 1;
                let tok = read_hex_pair(chars, pos)?;
                out.push(ByteUnit::NotByte(tok));
            }
            _ => {
                // A run of hex digits / `?` written with or without spaces.
                let tok = read_hex_pair(chars, pos)?;
                out.push(ByteUnit::Byte(tok));
            }
        }
    }
    Ok(out)
}

fn read_hex_pair(chars: &[char], pos: &mut usize) -> Result<ByteToken, String> {
    let a = chars
        .get(*pos)
        .copied()
        .ok_or("pattern ends in the middle of a byte")?;
    let b = chars
        .get(*pos + 1)
        .copied()
        .ok_or_else(|| format!("`{a}` is half a byte"))?;
    let (hi_val, hi_mask) = hex_nibble(a).ok_or_else(|| format!("`{a}` is not a hex digit"))?;
    let (lo_val, lo_mask) = hex_nibble(b).ok_or_else(|| format!("`{a}{b}` is not a hex byte"))?;
    *pos += 2;
    Ok(ByteToken {
        value: (hi_val << 4) | lo_val,
        mask: (hi_mask << 4) | lo_mask,
    })
}

/// Matches `units` at `pos`, then the continuation. Backtracks over jumps and
/// alternatives; `budget` bounds the work per candidate offset.
fn match_units(
    units: &[ByteUnit],
    cont: &dyn Fn(usize, &mut usize) -> bool,
    bytes: &[u8],
    pos: usize,
    budget: &mut usize,
) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget -= 1;
    let Some((unit, rest)) = units.split_first() else {
        return cont(pos, budget);
    };
    match unit {
        ByteUnit::Byte(t) => {
            pos < bytes.len()
                && (bytes[pos] & t.mask) == (t.value & t.mask)
                && match_units(rest, cont, bytes, pos + 1, budget)
        }
        ByteUnit::NotByte(t) => {
            pos < bytes.len()
                && (bytes[pos] & t.mask) != (t.value & t.mask)
                && match_units(rest, cont, bytes, pos + 1, budget)
        }
        ByteUnit::Jump { min, max } => {
            let mut k = *min;
            while k <= *max && pos + k <= bytes.len() {
                if match_units(rest, cont, bytes, pos + k, budget) {
                    return true;
                }
                k += 1;
            }
            false
        }
        ByteUnit::Alt(alts) => alts.iter().any(|alt| {
            let next = |p: usize, b: &mut usize| match_units(rest, cont, bytes, p, b);
            match_units(alt, &next, bytes, pos, budget)
        }),
    }
}

/// Fewest and most bytes a unit can take (`Jump` max already capped at
/// `BYTE_JUMP_MAX`, so the sums stay small).
fn unit_width(unit: &ByteUnit) -> (usize, usize) {
    match unit {
        ByteUnit::Byte(_) | ByteUnit::NotByte(_) => (1, 1),
        ByteUnit::Jump { min, max } => (*min, *max),
        ByteUnit::Alt(alts) => alts.iter().fold((usize::MAX, 0), |(lo, hi), alt| {
            let (a, b) = alt
                .iter()
                .map(unit_width)
                .fold((0usize, 0usize), |(x, y), (p, q)| {
                    (x.saturating_add(p), y.saturating_add(q))
                });
            (lo.min(a), hi.max(b))
        }),
    }
}

/// The longest run of fixed bytes at the top level of `units` (so every match
/// contains it), at least 2 bytes: (bytes, fewest and most bytes before it).
fn byte_program_anchor(units: &[ByteUnit]) -> Option<(Vec<u8>, usize, usize)> {
    let mut best: Option<(Vec<u8>, usize, usize)> = None;
    let (mut before_lo, mut before_hi) = (0usize, 0usize);
    let mut i = 0usize;
    while i < units.len() {
        let run: Vec<u8> = units[i..]
            .iter()
            .map_while(|u| match u {
                ByteUnit::Byte(t) if t.mask == 0xff => Some(t.value),
                _ => None,
            })
            .collect();
        if run.len() >= 2 && best.as_ref().is_none_or(|b| run.len() > b.0.len()) {
            best = Some((run.clone(), before_lo, before_hi));
        }
        let step = run.len().max(1);
        for u in &units[i..i + step] {
            let (lo, hi) = unit_width(u);
            before_lo = before_lo.saturating_add(lo);
            before_hi = before_hi.saturating_add(hi);
        }
        i += step;
    }
    best
}

fn find_byte_program(bytes: &[u8], units: &[ByteUnit]) -> Option<usize> {
    let try_at = |start: usize| {
        let mut budget = BYTE_MATCH_BUDGET;
        match_units(units, &|_, _| true, bytes, start, &mut budget)
    };
    // A pattern that is one alternation `( A | B )` has no fixed run outside it:
    // its earliest match is the earliest of its branches, each found through its
    // own anchor instead of trying every offset of the file.
    if let [ByteUnit::Alt(branches)] = units {
        return branches
            .iter()
            .filter_map(|b| find_byte_program(bytes, b))
            .min();
    }
    // The longest fixed run anywhere in the pattern narrows the candidate offsets
    // to the starts that put it where it occurs (a leading `( 0C | 13 )` no longer
    // means trying every offset of the file).
    let Some((anchor, before_lo, before_hi)) = byte_program_anchor(units) else {
        return (0..bytes.len()).find(|&start| try_at(start));
    };
    // Earliest match: hits come in order, and once a hit's lowest start is past the
    // best start found, no later hit can give an earlier one.
    // Starts below `untried` failed already (windows of nearby hits overlap).
    let mut best: Option<usize> = None;
    let mut untried = 0usize;
    let mut from = 0usize;
    while from < bytes.len() {
        let Some(rel) = memmem::find(&bytes[from..], &anchor) else {
            break;
        };
        let pos = from + rel;
        let lo = pos.saturating_sub(before_hi);
        if best.is_some_and(|b| lo >= b) {
            break;
        }
        if let Some(hi) = pos.checked_sub(before_lo) {
            let hi = best.map_or(hi, |b| hi.min(b.saturating_sub(1)));
            let lo = lo.max(untried);
            if lo <= hi {
                match (lo..=hi).find(|&s| try_at(s)) {
                    Some(start) => best = Some(start),
                    None => untried = hi + 1,
                }
            }
        }
        from = pos + 1;
    }
    best
}

impl CompiledBytePattern {
    fn from_tokens(tokens: Vec<ByteToken>) -> Self {
        let exact = tokens
            .iter()
            .all(|token| token.mask == 0xff)
            .then(|| tokens.iter().map(|token| token.value).collect());

        let mut best_start = 0usize;
        let mut best_len = 0usize;
        let mut idx = 0usize;
        while idx < tokens.len() {
            if tokens[idx].mask != 0xff {
                idx += 1;
                continue;
            }
            let start = idx;
            while idx < tokens.len() && tokens[idx].mask == 0xff {
                idx += 1;
            }
            let len = idx - start;
            if len > best_len {
                best_start = start;
                best_len = len;
            }
        }

        let anchor = (best_len > 0).then(|| {
            (
                best_start,
                tokens[best_start..best_start + best_len]
                    .iter()
                    .map(|token| token.value)
                    .collect(),
            )
        });

        Self {
            tokens,
            exact,
            anchor,
            program: None,
        }
    }
}

fn compile_byte_pattern(pattern: &str) -> Option<CompiledBytePattern> {
    byte_pattern_problem(pattern).is_none().then_some(())?;
    let text = pattern
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .trim();
    if text.contains(['(', '[', '~']) {
        let units = parse_byte_program(text).ok()?;
        return Some(CompiledBytePattern {
            tokens: Vec::new(),
            exact: None,
            anchor: None,
            program: Some(units),
        });
    }
    let tokens = normalize_hex_tokens(pattern);
    let mut out = Vec::new();
    for token in tokens {
        if token == "?" || token == "??" {
            out.push(ByteToken { value: 0, mask: 0 });
            continue;
        }
        if token.len() != 2 {
            return None;
        }
        let chars: Vec<char> = token.chars().collect();
        let (hi_val, hi_mask) = hex_nibble(chars[0])?;
        let (lo_val, lo_mask) = hex_nibble(chars[1])?;
        out.push(ByteToken {
            value: (hi_val << 4) | lo_val,
            mask: (hi_mask << 4) | lo_mask,
        });
    }

    (!out.is_empty()).then(|| CompiledBytePattern::from_tokens(out))
}

/// Why a byte pattern is invalid, or None when it compiles.
pub(crate) fn byte_pattern_problem(pattern: &str) -> Option<String> {
    let text = pattern
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .trim();
    if text.is_empty() {
        return Some("empty byte pattern".into());
    }
    if text.contains(['(', '[', '~']) {
        return parse_byte_program(text).err();
    }
    for tok in normalize_hex_tokens(pattern) {
        if tok == "?" || tok == "??" {
            continue;
        }
        let mut chars = tok.chars();
        let ok = tok.chars().count() == 2
            && chars.next().and_then(hex_nibble).is_some()
            && chars.next().and_then(hex_nibble).is_some();
        if !ok {
            return Some(format!("`{tok}` is not a hex byte"));
        }
    }
    None
}

fn normalize_hex_tokens(pattern: &str) -> Vec<String> {
    let text = pattern
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .trim();
    if !text
        .chars()
        .any(|c| c.is_whitespace() || c == '(' || c == '[')
    {
        let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        return compact
            .as_bytes()
            .chunks(2)
            .map(|chunk| String::from_utf8_lossy(chunk).to_string())
            .collect();
    }

    let mut out = Vec::new();
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        match chars[i] {
            '(' => {
                while i < chars.len() && chars[i] != ')' {
                    i += 1;
                }
                i += 1;
                out.push("??".to_string());
            }
            '[' => {
                i += 1;
                let mut spec = String::new();
                while i < chars.len() && chars[i] != ']' {
                    spec.push(chars[i]);
                    i += 1;
                }
                i += 1;
                let count = spec
                    .split('-')
                    .next()
                    .and_then(|n| n.trim().parse::<usize>().ok())
                    .unwrap_or(0)
                    .min(64);
                for _ in 0..count {
                    out.push("??".to_string());
                }
            }
            '|' => i += 1,
            _ => {
                let mut tok = String::new();
                while i < chars.len()
                    && !chars[i].is_whitespace()
                    && !matches!(chars[i], '(' | ')' | '[' | ']' | '|')
                {
                    tok.push(chars[i]);
                    i += 1;
                }
                if !tok.is_empty() {
                    out.push(tok);
                }
            }
        }
    }
    out
}

fn hex_nibble(c: char) -> Option<(u8, u8)> {
    if c == '?' {
        return Some((0, 0));
    }
    c.to_digit(16).map(|v| (v as u8, 0x0f))
}

pub(super) fn find_byte_pattern(bytes: &[u8], pattern: &CompiledBytePattern) -> Option<usize> {
    find_byte_pattern_in(bytes, pattern, 0, bytes.len())
}

/// Resolve a [`ByteScope`] against a file size into an absolute `[start, end)` window.
/// Negative offsets count backwards from the end of the file.
fn resolve_scope(len: usize, scope: Option<&ByteScope>) -> (usize, usize) {
    let Some(scope) = scope else {
        return (0, len);
    };
    let anchor = |offset: i64| -> usize {
        if offset < 0 {
            len.saturating_sub(offset.unsigned_abs() as usize)
        } else {
            (offset as usize).min(len)
        }
    };
    let start = scope.start.map(anchor).unwrap_or(0).min(len);
    let end = scope.end.map(anchor).unwrap_or(len).max(start).min(len);
    (start, end)
}

fn find_byte_pattern_in(
    bytes: &[u8],
    pattern: &CompiledBytePattern,
    start: usize,
    end: usize,
) -> Option<usize> {
    if start >= end {
        return None;
    }
    find_byte_pattern_unscoped(&bytes[start..end], pattern).map(|offset| offset + start)
}

fn find_byte_pattern_unscoped(bytes: &[u8], pattern: &CompiledBytePattern) -> Option<usize> {
    if let Some(units) = &pattern.program {
        return find_byte_program(bytes, units);
    }
    let tokens = pattern.tokens.as_slice();
    if tokens.is_empty() || tokens.len() > bytes.len() {
        return None;
    }

    if let Some(exact) = &pattern.exact {
        return memmem::find(bytes, exact);
    }

    // YARA-X-like atom path: search the longest exact run first, then verify
    // the full wildcard/nibble pattern only at candidate offsets.
    if let Some((anchor_index, anchor)) = &pattern.anchor {
        let mut search_from = 0usize;
        while search_from < bytes.len() {
            let rel = memmem::find(&bytes[search_from..], anchor)?;
            let anchor_pos = search_from + rel;
            if let Some(start) = anchor_pos.checked_sub(*anchor_index)
                && start + tokens.len() <= bytes.len()
                && byte_window_matches(&bytes[start..start + tokens.len()], tokens)
            {
                return Some(start);
            }
            search_from = anchor_pos + 1;
        }
        return None;
    }

    bytes
        .windows(tokens.len())
        .position(|window| byte_window_matches(window, tokens))
}

#[inline]
fn byte_window_matches(window: &[u8], pattern: &[ByteToken]) -> bool {
    window
        .iter()
        .zip(pattern.iter())
        .all(|(byte, token)| (*byte & token.mask) == (token.value & token.mask))
}

fn truncate_for_evidence(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let keep = max.saturating_sub(3);
    let mut out: String = text.chars().take(keep).collect();
    out.push_str("...");
    out
}

pub fn aggregate_verdict(report: &mut ScanReport) {
    report.score = report
        .findings
        .iter()
        .map(|f| f.score)
        .sum::<u32>()
        .min(100);
    report.confidence = report
        .findings
        .iter()
        .map(|f| f.confidence)
        .max()
        .unwrap_or(0);

    report.verdict = if report
        .findings
        .iter()
        .any(|f| f.verdict == Verdict::Trusted)
    {
        Verdict::Trusted
    } else if report
        .findings
        .iter()
        .any(|f| f.verdict == Verdict::Malware)
    {
        Verdict::Malware
    } else if report.findings.iter().any(|f| f.verdict == Verdict::Pua) {
        Verdict::Pua
    } else if report
        .findings
        .iter()
        .any(|f| f.verdict == Verdict::Suspicious)
    {
        Verdict::Suspicious
    } else {
        Verdict::Clean
    };

    let mut families = Vec::new();
    for family in report.findings.iter().filter_map(|f| f.family.as_ref()) {
        if !families
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(family))
        {
            families.push(family.clone());
        }
    }
    report.malware_families = families;
}

/// Resolve `%VAR%` environment-variable placeholders in a path template.
fn resolve_path_template(template: &str) -> String {
    let mut result = template.to_string();
    while let Some(start) = result.find('%') {
        let end = result[start + 1..].find('%').map(|p| start + 1 + p + 1);
        let Some(end) = end else { break };
        let var = &result[start + 1..end - 1];
        if let Ok(val) = std::env::var(var) {
            result.replace_range(start..end, &val);
        } else {
            break;
        }
    }
    result
}

/// Check whether `actual_path` matches the `required` path template.
/// Supports `%VAR%` placeholders. Comparison is case-insensitive on Windows.
fn path_matches_required(actual_path: &std::path::Path, required: &str) -> bool {
    let expanded = super::system_windows::expand_windows_vars(required);
    let resolved = resolve_path_template(&expanded);
    let resolved = resolved
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_string();
    let actual = actual_path
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_string();
    actual.eq_ignore_ascii_case(&resolved)
}

#[allow(dead_code)]
static _REGEX_COMPILE_GUARD: Lazy<Regex> = Lazy::new(|| Regex::new(".*").unwrap());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_tokens_match_the_plain_regex() {
        let texts = [
            "see https://Evil-Host.example.COM/a?b=c and www.foo.co.uk:8080/x",
            "kernel32.dll, ntdll.dll and a.b.c.d.e.f.museum; x_y-z.io.",
            "no dots here at all",
            "\u{212A}elvin.example.org caf\u{e9}.fr \u{17F}ub.example.net",
            "..leading..dots..example.com..",
            "a-.b.com -x.y.com x--y.xn--p1ai label_with_underscore.ru",
            "",
        ];
        for t in texts {
            let want: Vec<(usize, usize)> = DOMAIN_TOKEN_RE
                .find_iter(t)
                .map(|m| (m.start(), m.end()))
                .collect();
            let got: Vec<(usize, usize)> = domain_tokens(t).map(|m| (m.start(), m.end())).collect();
            assert_eq!(got, want, "{t:?}");
        }
    }

    /// Anchored search on the longest fixed run gives the same earliest offset as
    /// trying every start.
    #[test]
    fn byte_program_anchor_search_matches_every_start_search() {
        let every_start = |bytes: &[u8], units: &[ByteUnit]| {
            (0..bytes.len()).find(|&s| {
                let mut budget = BYTE_MATCH_BUDGET;
                match_units(units, &|_, _| true, bytes, s, &mut budget)
            })
        };
        let patterns = [
            "( 0C | 13 ) 0B 46 6F 72 74 65 63 74",
            "( 0C | 13 13 ) [0-3] AA BB CC",
            "AA [2-5] BB CC ( DD | EE EE ) FF",
            "~00 [1-2] AA BB",
            "( AA BB | CC ) [-] DD EE",
            "11 ( 22 | 33 ) 44 55 66 [0-2] 77",
        ];
        let mut seed = 0x1234_5678u32;
        let mut rnd = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        let alphabet = [
            0x00, 0x0B, 0x0C, 0x13, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0xAA, 0xBB, 0xCC,
            0xDD, 0xEE, 0xFF, 0x46, 0x6F, 0x72, 0x74, 0x65, 0x63,
        ];
        for p in patterns {
            let units = parse_byte_program(p).unwrap();
            assert!(byte_program_anchor(&units).is_some(), "{p}");
            for _ in 0..400 {
                let len = (rnd() % 64) as usize;
                let bytes: Vec<u8> = (0..len)
                    .map(|_| alphabet[(rnd() as usize) % alphabet.len()])
                    .collect();
                assert_eq!(
                    find_byte_program(&bytes, &units),
                    every_start(&bytes, &units),
                    "{p} on {bytes:02X?}"
                );
            }
        }
        let units = parse_byte_program("( 0C | 13 ) 0B 46 6F 72 74 65 63 74 20 4C 54 44").unwrap();
        let mut file = vec![0u8; 1 << 20];
        let at = file.len() - 20;
        file[at..at + 13].copy_from_slice(&[
            0x13, 0x0B, 0x46, 0x6F, 0x72, 0x74, 0x65, 0x63, 0x74, 0x20, 0x4C, 0x54, 0x44,
        ]);
        assert_eq!(find_byte_program(&file, &units), Some(at));
        assert_eq!(
            byte_program_anchor(&parse_byte_program("( AA | BB ) [1-2] ~CC").unwrap()),
            None
        );
    }

    #[test]
    fn pua_family_never_gives_malware() {
        let yaml = r#"
rules:
- id: T-PUA
  title: t
  severity: high
  verdict: malware
  score: 90
  family: PUA.Win32.Test
  logic: any
  conditions:
  - type: string_contains
    value: "x"
- id: T-MAL
  title: t
  severity: high
  verdict: malware
  score: 90
  family: Trojan.Win32.Test
  logic: any
  conditions:
  - type: string_contains
    value: "x"
"#;
        let set = RuleSet::from_yaml_str(yaml).unwrap();
        assert_eq!(set.rules[0].verdict, Verdict::Pua);
        assert_eq!(set.rules[0].score, PUA_MAX_SCORE);
        assert_eq!(set.rules[1].verdict, Verdict::Malware);
        assert_eq!(set.rules[1].score, 90);
    }

    /// `string_contains` over strings the caller supplies (not in the raw bytes), as
    /// multron does with decompiler-recovered strings: found through the index.
    #[test]
    fn string_contains_finds_supplied_strings() {
        let rs = RuleSet::from_yaml_str(
            r#"
rules:
  - id: S_ASCII
    title: ascii
    severity: medium
    verdict: pua
    conditions:
      - type: string_contains
        value: "Evil\\Key"
        nocase: true
  - id: S_EXACT
    title: exact
    severity: medium
    verdict: pua
    conditions:
      - type: string_contains
        value: "CaseSensitive"
  - id: S_WIDE_ONLY
    title: wide
    severity: medium
    verdict: pua
    conditions:
      - type: string_contains
        value: "widetext"
        ascii: false
        wide: true
"#,
        )
        .unwrap();
        let run = |strings: Vec<(&str, &str)>| {
            let mut report = ScanReport {
                strings: strings
                    .into_iter()
                    .enumerate()
                    .map(|(i, (v, enc))| crate::models::StringHit {
                        value: v.to_string(),
                        offset: i * 100,
                        encoding: enc.to_string(),
                    })
                    .collect(),
                ..ScanReport::default()
            };
            rs.evaluate_into(
                &mut report,
                b"nothing in the raw bytes",
                RuleEvalOptions {
                    profile_rules: false,
                    parallel_rules: false,
                    stop_on_detection: false,
                    min_string_len: 0,
                    decode_strings: false,
                },
            );
            let mut ids: Vec<String> = report.findings.iter().map(|f| f.rule_id.clone()).collect();
            ids.sort();
            ids
        };
        assert_eq!(
            run(vec![
                ("aaa", "ascii"),
                ("x EVIL\\key y", "ascii"),
                ("CaseSensitive!", "ascii")
            ]),
            vec!["S_ASCII", "S_EXACT"]
        );
        assert_eq!(
            run(vec![("casesensitive", "ascii")]),
            Vec::<String>::new(),
            "case-sensitive value must not match lower case"
        );
        // wide-only: only UTF-16LE strings count
        assert_eq!(run(vec![("widetext", "ascii")]), Vec::<String>::new());
        assert_eq!(run(vec![("my widetext", "utf16le")]), vec!["S_WIDE_ONLY"]);
        // no match across two strings
        assert_eq!(
            run(vec![("Evil", "ascii"), ("Key", "ascii")]),
            Vec::<String>::new()
        );
    }

    fn pat(pattern: &str) -> CompiledBytePattern {
        compile_byte_pattern(pattern).expect("pattern must compile")
    }

    fn scope(start: Option<i64>, end: Option<i64>) -> ByteScope {
        ByteScope { start, end }
    }

    #[test]
    fn scope_defaults_to_whole_file() {
        assert_eq!(resolve_scope(100, None), (0, 100));
    }

    #[test]
    fn scope_absolute_range() {
        assert_eq!(
            resolve_scope(100, Some(&scope(Some(10), Some(20)))),
            (10, 20)
        );
    }

    #[test]
    fn scope_negative_counts_from_end() {
        // last 16 bytes
        assert_eq!(resolve_scope(100, Some(&scope(Some(-16), None))), (84, 100));
        // everything but the last 16 bytes
        assert_eq!(resolve_scope(100, Some(&scope(None, Some(-16)))), (0, 84));
    }

    #[test]
    fn scope_clamps_and_repairs_inverted_ranges() {
        assert_eq!(
            resolve_scope(100, Some(&scope(Some(500), Some(900)))),
            (100, 100)
        );
        assert_eq!(resolve_scope(100, Some(&scope(Some(-500), None))), (0, 100));
        // end before start must not underflow the window
        assert_eq!(
            resolve_scope(100, Some(&scope(Some(80), Some(20)))),
            (80, 80)
        );
    }

    #[test]
    fn find_in_window_respects_scope() {
        let bytes = b"AAAA-PAYLOAD-BBBB";
        let needle = pat("50 41 59 4C 4F 41 44");
        // whole file: found
        assert!(find_byte_pattern(bytes, &needle).is_some());
        // window that excludes the hit: not found
        assert!(find_byte_pattern_in(bytes, &needle, 0, 5).is_none());
        // window that contains the hit: found, offset is absolute
        let at = find_byte_pattern_in(bytes, &needle, 5, 12).expect("hit inside window");
        assert_eq!(&bytes[at..at + 7], b"PAYLOAD");
    }

    #[test]
    fn find_in_window_preserves_wildcards() {
        let bytes = b"\x4D\x5A\x90\x00\xE8";
        let needle = pat("4D 5A ?? ?? E8");
        assert_eq!(find_byte_pattern_in(bytes, &needle, 0, 5), Some(0));
        assert_eq!(find_byte_pattern_in(bytes, &needle, 1, 5), None);
    }

    #[test]
    fn exclusion_vetoes_a_matched_pattern() {
        let bytes = b"good-payload-with-known-benign-marker";
        let needle = pat("70 61 79 6C 6F 61 64");
        assert!(find_byte_pattern(bytes, &needle).is_some());
        // no exclusions configured -> no veto
        assert!(find_excluded_byte(&[], bytes).is_none());
        // exclusion present but absent from the file -> no veto
        assert!(find_excluded_byte(&["DEADBEEF".to_string()], bytes).is_none());
        // exclusion present -> veto
        let veto = find_excluded_byte(&["6B 6E 6F 77 6E".to_string()], bytes);
        assert!(veto.is_some());
        assert_eq!(&bytes[veto.unwrap()..veto.unwrap() + 5], b"known");
    }

    #[test]
    fn yaml_scope_and_excludes_deserialize() {
        let yaml = r#"
name: scope-test
version: "1.0"
rules:
  - id: T_SCOPE_0001
    title: overlay payload in last 4 KiB, unless known benign blob present
    severity: high
    verdict: malware
    conditions:
      - type: byte_pattern
        pattern: "{ 50 41 59 4C 4F 41 44 }"
        scope:
          start: -4096
        excludes:
          - "6B 6E 6F 77 6E"
      - type: byte_set
        patterns:
          - "AA BB"
          - "CC DD"
        min: 2
        scope:
          start: 0
          end: 1024
        excludes:
          - "EE FF"
"#;
        let parsed: YamlRulesFile = yaml_serde::from_str(yaml).expect("yaml must parse");
        assert_eq!(parsed.rules.len(), 1);
        let rule = &parsed.rules[0];
        assert_eq!(rule.conditions.len(), 2);

        match &rule.conditions[0] {
            RuleCondition::BytePattern {
                pattern,
                scope,
                excludes,
            } => {
                assert_eq!(pattern, "{ 50 41 59 4C 4F 41 44 }");
                assert_eq!(scope.and_then(|s| s.start), Some(-4096));
                assert_eq!(scope.and_then(|s| s.end), None);
                assert_eq!(excludes, &vec!["6B 6E 6F 77 6E".to_string()]);
            }
            other => panic!("expected BytePattern, got {other:?}"),
        }

        match &rule.conditions[1] {
            RuleCondition::ByteSet {
                patterns,
                min,
                scope,
                excludes,
            } => {
                assert_eq!(patterns.len(), 2);
                assert_eq!(*min, Some(2));
                assert_eq!(scope.and_then(|s| s.start), Some(0));
                assert_eq!(scope.and_then(|s| s.end), Some(1024));
                assert_eq!(excludes, &vec!["EE FF".to_string()]);
            }
            other => panic!("expected ByteSet, got {other:?}"),
        }
    }

    #[test]
    fn yaml_without_scope_still_deserializes() {
        let yaml = r#"
name: back-compat
rules:
  - id: T_OLD_0001
    title: legacy rule, no scope and no excludes
    severity: low
    conditions:
      - type: byte_pattern
        pattern: "4D 5A"
"#;
        let parsed: YamlRulesFile =
            yaml_serde::from_str(yaml).expect("legacy yaml must still parse");
        match &parsed.rules[0].conditions[0] {
            RuleCondition::BytePattern {
                pattern,
                scope,
                excludes,
                ..
            } => {
                assert_eq!(pattern, "4D 5A");
                assert!(scope.is_none());
                assert!(excludes.is_empty());
            }
            other => panic!("expected BytePattern, got {other:?}"),
        }
    }

    #[test]
    fn parses_generated_malware_pilot_rules() {
        let path = std::path::Path::new(
            "../OpenMalwareScannerPortable/hydradragonsig_rules/malware_pilot_rules.yaml",
        );
        if path.exists() {
            let ruleset =
                RuleSet::from_yaml_file(path).expect("malware_pilot_rules.yaml must parse cleanly");
            assert!(
                !ruleset.rules.is_empty(),
                "Generated ruleset should not be empty"
            );
        }
    }

    fn hits(entries: &[(&str, &[usize])]) -> HashMap<String, AtomMatch> {
        entries
            .iter()
            .map(|(id, offsets)| {
                (
                    (*id).to_string(),
                    AtomMatch {
                        matched: true,
                        evidence: Vec::new(),
                        offsets: offsets.to_vec(),
                    },
                )
            })
            .collect()
    }

    fn eval_expr(expression: &str, atom_hits: &HashMap<String, AtomMatch>) -> bool {
        let report = ScanReport::default();
        evaluate_signature_expression(expression, atom_hits, &report, b"", &[])
    }

    fn eval_cond(cond: &RuleCondition, bytes: &[u8]) -> Option<String> {
        let report = ScanReport::default();
        let view = ScanView::new(&report);
        evaluate_condition(cond, &report, &view, bytes)
    }

    fn unpacker_rules() -> Vec<Rule> {
        let yaml = r#"
name: unpackers
rules:
  - id: T_UNP_0001
    title: packed with a known protector
    severity: medium
    conditions:
      - type: unpacker_any
        signatures:
          - name: UPack
            pattern: "60 E8 ?? ?? ?? ?? 5D"
          - name: ASPack
            pattern: "FF 25"
"#;
        let parsed: YamlRulesFile = yaml_serde::from_str(yaml).expect("unpacker yaml must parse");
        parsed.rules
    }
    #[test]
    fn relative_offset_alias_requires_exact_distance() {
        // $a at 0x100, $b at 0x124
        let atom_hits = hits(&[("a", &[0x100]), ("b", &[0x124])]);

        // $a at $b - 0x24 -> 0x100 == 0x124 - 0x24
        assert!(eval_expr("$a at $b - 0x24", &atom_hits));
        // $b at $a + 0x24 -> 0x124 == 0x100 + 0x24
        assert!(eval_expr("$b at $a + 0x24", &atom_hits));
        // decimal magnitude, same as the hex form
        assert!(eval_expr("$a at $b - 36", &atom_hits));
        // wrong distance in either direction
        assert!(!eval_expr("$a at $b + 0x24", &atom_hits));
        assert!(!eval_expr("$a at $b - 0x25", &atom_hits));
    }

    #[test]
    fn relative_offset_survives_repeated_occurrences() {
        // A pattern occurring many times must not lock onto the first hit only.
        let atom_hits = hits(&[("a", &[0x10, 0x100]), ("b", &[0x200, 0x124])]);

        assert!(eval_expr("$a at $b - 0x24", &atom_hits));
    }

    #[test]
    fn yara_style_anchor_offsets_match() {
        let atom_hits = hits(&[("a", &[0x128]), ("b", &[0x124])]);

        // @a[-4] == @b -> 0x124 == 0x124
        assert!(eval_expr("@a[-4] == @b", &atom_hits));
        // @a[4] == @b -> 0x12c != 0x124
        assert!(!eval_expr("@a[4] == @b", &atom_hits));
        assert!(eval_expr("@a < 0x200", &atom_hits));
        assert!(eval_expr("@a >= 0x128", &atom_hits));
        assert!(!eval_expr("@a > 0x128", &atom_hits));
    }

    #[test]
    fn relative_offset_is_false_when_an_atom_did_not_match() {
        let atom_hits = hits(&[("a", &[0x100])]);

        assert!(!eval_expr("$a at $b + 0x24", &atom_hits));
    }

    #[test]
    fn relative_offset_composes_with_boolean_operators() {
        let atom_hits = hits(&[("a", &[0x100]), ("b", &[0x124])]);

        assert!(eval_expr("$a and $a at $b - 0x24", &atom_hits));
        assert!(eval_expr(
            "($a at $b - 0x24) and ($b at $a + 0x24)",
            &atom_hits
        ));
        assert!(!eval_expr(
            "($a at $b - 0x24) and ($b at $a - 0x24)",
            &atom_hits
        ));
    }

    #[test]
    fn unpacker_any_reports_the_first_matching_packer() {
        let parsed = unpacker_rules();
        let RuleCondition::UnpackerAny { signatures } = &parsed[0].conditions[0] else {
            panic!("expected UnpackerAny, got {:?}", parsed[0].conditions[0]);
        };
        assert_eq!(signatures.len(), 2);
        assert_eq!(signatures[0].name, "UPack");

        let mut data = vec![0u8; 0x40];
        data.extend_from_slice(&[0x60, 0xE8, 0x11, 0x22, 0x33, 0x44, 0x5D]);
        data.resize(0x100, 0);

        let matched = eval_cond(&parsed[0].conditions[0], &data).expect("UPack pattern must match");
        assert!(
            matched.contains("UPack"),
            "evidence should name the packer: {matched}"
        );
    }

    #[test]
    fn unpacker_any_does_not_match_clean_bytes() {
        let parsed = unpacker_rules();

        assert!(eval_cond(&parsed[0].conditions[0], &[0u8; 0x100]).is_none());
    }

    #[test]
    fn unpacker_any_ignores_signatures_with_a_bad_pattern() {
        let parsed = unpacker_rules();

        let mut data = vec![0xFF, 0x25];
        data.resize(0x100, 0);

        assert!(
            eval_cond(&parsed[0].conditions[0], &data)
                .expect("second, valid signature must still match")
                .contains("ASPack")
        );
    }

    fn logo_png() -> Option<Vec<u8>> {
        std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../clamav/logo.png")).ok()
    }

    fn image_hash_rules(max_distance: Option<u32>) -> Vec<Rule> {
        let dist = match max_distance {
            Some(d) => format!("max_distance: {d}"),
            None => String::new(),
        };
        let yaml = format!(
            r#"
name: image-hashes
rules:
  - id: T_IMG_0001
    title: known artwork
    severity: low
    conditions:
      - type: image_fuzzy_hash_any
        hashes:
          - af2ad01ed42993c7
          - "fuzzy_img#0000000000000000"
        {dist}
"#
        );
        let parsed: YamlRulesFile =
            yaml_serde::from_str(&yaml).expect("image hash yaml must parse");
        parsed.rules
    }

    #[test]
    fn image_fuzzy_hash_matches_clamav_reference_image() {
        let Some(data) = logo_png() else { return };
        let parsed = image_hash_rules(None);

        let evidence =
            eval_cond(&parsed[0].conditions[0], &data).expect("logo.png must match its own pHash");

        assert!(
            evidence.contains("af2ad01ed42993c7"),
            "evidence must name the matched hash: {evidence}"
        );
        assert!(
            evidence.contains("within 0 bit"),
            "exact match must report a distance of 0: {evidence}"
        );
    }

    #[test]
    fn image_fuzzy_hash_rejects_non_images() {
        let parsed = image_hash_rules(Some(64));

        let mut pe = vec![0u8; 0x400];
        pe[0] = b'M';
        pe[1] = b'Z';
        assert!(eval_cond(&parsed[0].conditions[0], &pe).is_none());
    }

    #[test]
    fn image_fuzzy_hash_respects_max_distance() {
        let Some(data) = logo_png() else { return };
        // A hash 1 bit away from the real one: must be rejected at distance 0
        // and accepted once tolerance is raised.
        let one_bit_off = "af2ad01ed42993c6";
        let yaml = |d: &str| {
            format!(
                r#"
name: image-hashes
rules:
  - id: T_IMG_0002
    title: known artwork
    severity: low
    conditions:
      - type: image_fuzzy_hash_any
        hashes:
          - {one_bit_off}
        {d}
"#
            )
        };

        let exact: YamlRulesFile = yaml_serde::from_str(&yaml("max_distance: 0")).unwrap();
        assert!(eval_cond(&exact.rules[0].conditions[0], &data).is_none());

        let tolerant: YamlRulesFile = yaml_serde::from_str(&yaml("max_distance: 1")).unwrap();
        let evidence = eval_cond(&tolerant.rules[0].conditions[0], &data)
            .expect("a single differing bit must be tolerated at max_distance 1");
        assert!(evidence.contains("within 1 bit"), "{evidence}");
    }

    fn icon_rules(idb_line: &str) -> Vec<Rule> {
        let idb_block = if idb_line.is_empty() {
            String::new()
        } else {
            format!("          - \"{idb_line}\"\n")
        };
        let yaml = format!(
            r#"
name: pe-icon
rules:
  - id: T_ICON_0001
    title: icon fingerprint
    severity: low
    conditions:
      - type: pe_icon_any
        dhash: ["0000000000000000"]
        dhash_max_distance: 0
        idb:
{idb_block}"#
        );
        let parsed: YamlRulesFile = yaml_serde::from_str(&yaml).expect("pe_icon yaml must parse");
        parsed.rules
    }

    #[test]
    fn pe_icon_matches_via_idb_fingerprint() {
        let Ok(bytes) = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../clamav/unit_tests/input/pe_allmatch/test.exe"
        )) else {
            return;
        };
        let idb = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../clamav/unit_tests/input/pe_allmatch/weak-sigs/sig00.idb"
        ))
        .unwrap();
        let idb_line = idb.lines().next().unwrap().trim().to_string();
        let rules = icon_rules(&idb_line);

        let evidence = eval_cond(&rules[0].conditions[0], &bytes)
            .expect("test.exe must match its own .idb fingerprint");
        assert!(evidence.contains("IDB_16x16x32"), "{evidence}");
        assert!(evidence.contains("confidence"), "{evidence}");
    }

    #[test]
    fn pe_icon_does_not_match_without_the_right_group() {
        let Ok(bytes) = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../clamav/unit_tests/input/pe_allmatch/test.exe"
        )) else {
            return;
        };
        let idb_line = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../clamav/unit_tests/input/pe_allmatch/weak-sigs/sig00.idb"
        ))
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .trim()
        .to_string();

        // A fingerprint that is present, but the rule only accepts a group the
        // signature is not in.
        let yaml = format!(
            r#"
name: pe-icon
rules:
  - id: T_ICON_0002
    title: wrong group
    severity: low
    conditions:
      - type: pe_icon_any
        dhash: []
        idb:
          - \"{idb_line}\"
        idb_groups: [SOME_OTHER_GROUP]
"#
        );
        let parsed: YamlRulesFile = yaml_serde::from_str(&yaml).expect("must parse");
        assert!(eval_cond(&parsed.rules[0].conditions[0], &bytes).is_none());
    }

    #[test]
    fn pe_icon_ignores_a_non_pe() {
        let rules = icon_rules("nonsense");
        assert!(eval_cond(&rules[0].conditions[0], b"just some text").is_none());
    }
}
