//! Seed loading: turns the HydraDragonAntivirus blacklist / whitelist CSVs
//! into a deduplicated, priority-sortable list of IP seeds.
//!
//! Differences from the Python loader:
//!   * streaming line parse instead of `csv.reader` per row (the malware list
//!     is ~200 MB / 4.2 M rows)
//!   * references are interned, so 8 M seeds do not hold 8 M `String`s
//!   * a seed seen in several lists becomes ONE seed with the category bits
//!     merged, instead of several queue entries

use crate::iputil::{is_public_ip, parse_ip};
use crate::settings::{InputFile, Settings};
use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub mod cat {
    pub const UNKNOWN: u16 = 1 << 0;
    pub const WHITELIST: u16 = 1 << 1;
    pub const MALWARE: u16 = 1 << 2;
    pub const PHISHING: u16 = 1 << 3;
    pub const DDOS: u16 = 1 << 4;
    pub const SPAM: u16 = 1 << 5;
    pub const BRUTEFORCE: u16 = 1 << 6;
    pub const HEURISTIC: u16 = 1 << 7;
    pub const URLML: u16 = 1 << 8;
    pub const WEBHOOK: u16 = 1 << 9;
}

/// Map a settings.json category name to its bit.
pub fn cat_from_name(name: &str) -> u16 {
    match name.trim().to_ascii_lowercase().as_str() {
        "whitelist" => cat::WHITELIST,
        "malware" => cat::MALWARE,
        "phishing" => cat::PHISHING,
        "ddos" => cat::DDOS,
        "spam" => cat::SPAM,
        "bruteforce" | "brute_force" => cat::BRUTEFORCE,
        "heuristic" => cat::HEURISTIC,
        "urlml" | "url_ml" => cat::URLML,
        "webhook" | "webhooks" => cat::WEBHOOK,
        _ => cat::UNKNOWN,
    }
}

/// Ordered, stable category names for a bitmask (matches settings.json names).
pub fn cat_names(bits: u16) -> Vec<&'static str> {
    let mut out = Vec::new();
    for (bit, name) in [
        (cat::MALWARE, "Malware"),
        (cat::PHISHING, "Phishing"),
        (cat::DDOS, "DDoS"),
        (cat::SPAM, "Spam"),
        (cat::BRUTEFORCE, "BruteForce"),
        (cat::HEURISTIC, "Heuristic"),
        (cat::URLML, "UrlML"),
        (cat::WEBHOOK, "Webhook"),
        (cat::WHITELIST, "Whitelist"),
        (cat::UNKNOWN, "Unknown"),
    ] {
        if bits & bit != 0 {
            out.push(name);
        }
    }
    out
}

/// String interner for references (most rows say just "Unknown").
pub struct Interner {
    map: HashMap<String, u32>,
    items: Vec<String>,
}

impl Interner {
    pub fn new() -> Self {
        Interner {
            map: HashMap::new(),
            items: Vec::new(),
        }
    }
    pub fn intern(&mut self, s: &str) -> u32 {
        if let Some(id) = self.map.get(s) {
            return *id;
        }
        let id = self.items.len() as u32;
        self.items.push(s.to_string());
        self.map.insert(s.to_string(), id);
        id
    }
    pub fn get(&self, id: u32) -> &str {
        self.items
            .get(id as usize)
            .map(|s| s.as_str())
            .unwrap_or("")
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
}

/// Up to three interned reference ids, stored inline. The malware list has
/// millions of rows and nearly all of them carry exactly one reference, so a
/// `Vec<u32>` per seed would cost far more than the data it holds.
#[derive(Debug, Clone, Copy, Default)]
pub struct Refs {
    ids: [u32; 3],
    len: u8,
}

impl Refs {
    pub fn from_one(id: u32) -> Refs {
        Refs { ids: [id, 0, 0], len: 1 }
    }
    pub fn push(&mut self, id: u32) {
        if self.contains(id) || (self.len as usize) >= self.ids.len() {
            return;
        }
        self.ids[self.len as usize] = id;
        self.len += 1;
    }
    pub fn contains(&self, id: u32) -> bool {
        self.slice().contains(&id)
    }
    pub fn len(&self) -> usize {
        self.len as usize
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn slice(&self) -> &[u32] {
        &self.ids[..self.len as usize]
    }
}

#[derive(Debug, Clone)]
pub struct Seed {
    pub ip: IpAddr,
    pub cats: u16,
    pub refs: Refs,
}

impl Seed {
    pub fn new(ip: IpAddr, cats: u16, ref_id: u32) -> Seed {
        Seed {
            ip,
            cats,
            refs: Refs::from_one(ref_id),
        }
    }
}

/// The reference id for "HydraDragonAntivirusSearchEngine" - added to every
/// seed the first time it is seen, exactly like the Python loader.
pub const SELF_REF: &str = "HydraDragonAntivirusSearchEngine";

/// Resolve the list files of an `InputFiles` entry, including `name_1.csv`,
/// `name_2.csv` split parts (the Python `read_rows_from_files` behaviour).
pub fn resolve_list_files(dir: &Path, filename: &str) -> Vec<PathBuf> {
    let base = dir.join(filename);
    let stem = Path::new(filename)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(filename);
    let ext = Path::new(filename)
        .extension()
        .and_then(|s| s.to_str())
        .map(|e| format!(".{e}"))
        .unwrap_or_default();

    let mut parts: Vec<(u32, PathBuf)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if let Some(rest) = name.strip_prefix(stem) {
                if let Some(num) = rest.strip_prefix('_').and_then(|r| r.strip_suffix(&ext)) {
                    if let Ok(n) = num.parse::<u32>() {
                        parts.push((n, e.path()));
                    }
                }
            }
        }
    }
    parts.sort_by_key(|(n, _)| *n);
    let mut files: Vec<PathBuf> = parts.into_iter().map(|(_, p)| p).collect();
    if base.exists() {
        files.push(base);
    }
    files
}

/// Split a list line into (first_column, rest_of_line).
fn split_list_line(line: &str) -> (&str, &str) {
    match line.find(',') {
        Some(i) => {
            let rest = line[i + 1..].trim().trim_matches('"');
            (&line[..i], rest)
        }
        None => (line, ""),
    }
}

/// Load every seed of every input file (whitelist first, so the whitelist bit
/// always wins), dedupe by IP and merge the categories.
pub fn load_seeds(
    input_dir: &Path,
    input_files: &[InputFile],
    interner: &mut Interner,
    max_seeds: usize,
    skip_whitelisted: bool,
) -> (Vec<Seed>, SeedStats) {
    let self_ref = interner.intern(SELF_REF);
    let unknown_ref = interner.intern("Unknown");

    let mut map: HashMap<IpAddr, Seed> = HashMap::new();
    let mut stats = SeedStats::default();

    // Pass 1: whitelist entries, so they are marked before anything is queued.
    // With `skip_whitelisted` the whitelist is not turned into seeds at all:
    // the answer comes from the BinaryFuse32 `ip_whitelist.xf` instead, which
    // saves ~400k pointless probes.
    for entry in input_files {
        if skip_whitelisted {
            break;
        }
        if entry.category.eq_ignore_ascii_case("whitelist") {
            let n = ingest_list(
                input_dir,
                entry,
                cat::WHITELIST,
                &mut map,
                interner,
                self_ref,
                unknown_ref,
                &mut stats,
                max_seeds, // cap guard, only hit by huge inputs
            );
            stats.whitelist_seeds += n;
        }
    }

    // Pass 2: everything else.
    for entry in input_files {
        if entry.category.eq_ignore_ascii_case("whitelist") {
            continue;
        }
        ingest_list(
            input_dir,
            entry,
            cat_from_name(&entry.category),
            &mut map,
            interner,
            self_ref,
            unknown_ref,
            &mut stats,
            max_seeds,
        );
    }

    let mut seeds: Vec<Seed> = map.into_values().collect();
    // Whitelist entries can never be reported, so they are sorted last.
    seeds.sort_by_key(|s| {
        (
            if s.cats & cat::WHITELIST != 0 { 1u8 } else { 0u8 },
            -(s.refs.len() as i32),
        )
    });
    stats.unique_seeds = seeds.len();
    (seeds, stats)
}

#[allow(clippy::too_many_arguments)]
fn ingest_list(
    input_dir: &Path,
    entry: &InputFile,
    cat_bit: u16,
    map: &mut HashMap<IpAddr, Seed>,
    interner: &mut Interner,
    self_ref: u32,
    unknown_ref: u32,
    stats: &mut SeedStats,
    max_seeds: usize,
) -> usize {
    let bit = if cat_bit == 0 { cat::UNKNOWN } else { cat_bit };
    let files = resolve_list_files(input_dir, &entry.filename);
    if files.is_empty() {
        eprintln!(
            "[warn] input list not found: {}",
            input_dir.join(&entry.filename).display()
        );
        return 0;
    }
    let mut added_here = 0usize;
    for f in files {
        let file = match std::fs::File::open(&f) {
            Ok(fh) => fh,
            Err(e) => {
                eprintln!("[warn] cannot open {}: {e}", f.display());
                continue;
            }
        };
        let rdr = BufReader::with_capacity(1 << 20, file);
        for line in rdr.lines() {
            let line = match line {
                Ok(l) => l,
                Err(_) => break,
            };
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (first, rest) = split_list_line(line);
            if first.eq_ignore_ascii_case("entry") || first.eq_ignore_ascii_case("domain") {
                continue;
            }
            let ip = match parse_ip(first) {
                Some(ip) if is_public_ip(&ip) => ip,
                _ => {
                    stats.skipped_not_ip += 1;
                    continue;
                }
            };
            let ref_id = if rest.is_empty() {
                unknown_ref
            } else {
                interner.intern(rest)
            };
            match map.get_mut(&ip) {
                Some(seed) => {
                    seed.cats |= bit;
                    seed.refs.push(ref_id);
                    stats.duplicates += 1;
                }
                None => {
                    if max_seeds > 0 && map.len() >= max_seeds {
                        stats.capped = true;
                        continue;
                    }
                    let mut seed = Seed::new(ip, bit, ref_id);
                    if ref_id != self_ref {
                        seed.refs.push(self_ref);
                    }
                    map.insert(ip, seed);
                    added_here += 1;
                    stats.loaded += 1;
                }
            }
        }
    }
    added_here
}

#[derive(Debug, Default)]
pub struct SeedStats {
    pub loaded: usize,
    pub unique_seeds: usize,
    pub whitelist_seeds: usize,
    pub duplicates: usize,
    pub skipped_not_ip: usize,
    pub capped: bool,
}

/// Load the URLs of a URL list (`Links.txt`, `urlhaus.csv`, ...) - used by
/// `hdse classify` when a whole file has to be scored.
pub fn read_url_file(path: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(f) = std::fs::File::open(path) else {
        return out;
    };
    for line in BufReader::new(f).lines().map_while(Result::ok) {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let first = l.split(',').next().unwrap_or("").trim();
        if first.starts_with("http://") || first.starts_with("https://") {
            out.push(first.to_string());
        }
    }
    out
}

/// Path helper used by the CLI: input dir from the settings.
pub fn input_dir(settings: &Settings, settings_base: &Path) -> PathBuf {
    Settings::resolve(settings_base, &settings.InputDir)
}
