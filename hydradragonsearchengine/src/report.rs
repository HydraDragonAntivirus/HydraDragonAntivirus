//! Report buckets and CSV writing.
//!
//! Keeps the exact bucket names / column layout of the Python scanner, but
//! writes the CSVs once per flush instead of rewriting the whole file on every
//! single result (the Python code was O(n^2) on large scans).

use crate::seeds::{cat, cat_names, Interner};
use chrono::Utc;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Up,
    PotentiallyUp,
    PotentiallyDown,
    WinError,
}

impl Status {
    fn key(&self) -> &'static str {
        match self {
            Status::Up => "bulk",
            Status::PotentiallyUp => "potentially_up_bulk",
            Status::PotentiallyDown => "potentially_down_bulk",
            Status::WinError => "winerror_bulk",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub cats: u16,
    pub refs: Vec<u32>,
    pub comment: String,
    pub count: u32,
    pub processed: bool,
    pub status: Status,
    pub similarity: f64,
    pub url_ml_score: f32,
}

impl Entry {
    pub fn new() -> Entry {
        Entry {
            cats: 0,
            refs: Vec::new(),
            comment: String::new(),
            count: 0,
            processed: false,
            status: Status::Up,
            similarity: 0.0,
            url_ml_score: 0.0,
        }
    }
}

pub struct Reporter {
    dir: PathBuf,
    outputs: BTreeMap<String, String>,
    buckets: BTreeMap<String, BTreeMap<String, String>>,
    dirty: HashSet<String>,
    pub written_rows: usize,
}

impl Reporter {
    pub fn new(dir: &Path, outputs: &BTreeMap<String, String>) -> Reporter {
        let mut buckets = BTreeMap::new();
        for k in outputs.keys() {
            buckets.insert(k.clone(), BTreeMap::new());
        }
        std::fs::create_dir_all(dir).ok();
        Reporter {
            dir: dir.to_path_buf(),
            outputs: outputs.clone(),
            buckets,
            dirty: HashSet::new(),
            written_rows: 0,
        }
    }

    /// Place one IP into its bucket and queue that bucket for a flush.
    pub fn record(&mut self, ip: &str, entry: &Entry, interner: &Interner) {
        let cats = cat_names(entry.cats);
        let is_whitelist = entry.cats & cat::WHITELIST != 0;
        let is_duplicate = entry.count > 1 && !is_whitelist;

        let mut key = match entry.status {
            // Connection errors never land in a whitelist bucket.
            Status::WinError => "winerror_bulk".to_string(),
            _ => {
                if is_whitelist {
                    "whitelist".to_string()
                } else {
                    match entry.status {
                        Status::Up => "bulk".to_string(),
                        Status::PotentiallyUp => "potentially_up_bulk".to_string(),
                        Status::PotentiallyDown => "potentially_down_bulk".to_string(),
                        Status::WinError => unreachable!(),
                    }
                }
            }
        };
        if is_whitelist {
            key = match entry.status {
                Status::PotentiallyUp => "potentially_up_whitelist".to_string(),
                Status::PotentiallyDown => "potentially_down_whitelist".to_string(),
                Status::WinError => "winerror_bulk".to_string(),
                Status::Up => "whitelist".to_string(),
            };
        }
        if is_duplicate {
            key.push_str("_duplicate");
        }

        // A row that flips bucket (duplicate, whitelist, status change) is
        // removed from every other bucket first.
        for (k, b) in self.buckets.iter_mut() {
            if k != &key {
                if b.remove(ip).is_some() {
                    self.dirty.insert(k.clone());
                }
            }
        }

        let mut comment = entry.comment.trim().to_string();
        if is_duplicate {
            comment = comment.replace("Zeroday: Yes", "Zeroday: No");
        }
        let refs: Vec<&str> = entry
            .refs
            .iter()
            .map(|r| interner.get(*r))
            .filter(|s| !s.is_empty())
            .collect();
        let row = format!(
            "{ip},\"{cats}\",\"{refs}\",{date},\"{comment}\"",
            ip = ip,
            cats = cats.join(","),
            refs = refs.join("|"),
            date = Utc::now().to_rfc3339(),
            comment = comment.replace('"', "'"),
        );
        self.buckets
            .entry(key.clone())
            .or_default()
            .insert(ip.to_string(), row);
        self.dirty.insert(key);
    }

    /// Write every dirty bucket. Returns the number of rows written.
    pub fn flush(&mut self) -> usize {
        let keys: Vec<String> = self.dirty.drain().collect();
        let mut n = 0usize;
        for key in keys {
            let Some(file) = self.outputs.get(&key) else {
                continue;
            };
            let rows = match self.buckets.get(&key) {
                Some(b) => b,
                None => continue,
            };
            let path = self.dir.join(file);
            let tmp = path.with_extension("csv.tmp");
            let mut out = String::with_capacity(rows.len() * 128 + 64);
            out.push_str("IP,Categories,References,ReportDate,Comment\n");
            for row in rows.values() {
                out.push_str(row);
                out.push('\n');
            }
            if std::fs::write(&tmp, out.as_bytes()).is_ok() {
                if std::fs::rename(&tmp, &path).is_err() {
                    std::fs::write(&path, out.as_bytes()).ok();
                }
                n += rows.len();
            }
        }
        self.written_rows += n;
        n
    }

    pub fn bucket_counts(&self) -> Vec<(String, usize)> {
        self.buckets
            .iter()
            .filter(|(_, b)| !b.is_empty())
            .map(|(k, b)| (k.clone(), b.len()))
            .collect()
    }

    pub fn total_rows(&self) -> usize {
        self.buckets.values().map(|b| b.len()).sum()
    }
}
