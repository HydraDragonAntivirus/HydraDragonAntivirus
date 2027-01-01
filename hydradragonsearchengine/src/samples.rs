//! Malicious file collection in **abuse.ch URLhaus** format.
//!
//! Two things happen when the scanner finds a payload (an MZ/ELF answer from an
//! IP, or a URL the URL model flagged and that serves a binary/script):
//!
//!   * the bytes are written to `samples/<sha256>.<ext>`
//!   * a row is appended to the URLhaus-style CSVs:
//!       - `urlhaus_urls.csv`      -> id,dateadded,url,url_status,last_online,
//!                                    threat,tags,urlhaus_link,reporter
//!       - `urlhaus_payloads.csv`  -> firstseen,url,urlhaus_link,filename,
//!                                    filesize,filetype,md5_hash,sha256_hash,
//!                                    sha1_hash,source_ip,verdict

use chrono::Utc;
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const REPORTER: &str = "HydraDragonAntivirusSearchEngine";

const URLHAUS_URL_HEADER: &str =
    "id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter";
const URLHAUS_PAYLOAD_HEADER: &str =
    "firstseen,url,urlhaus_link,filename,filesize,filetype,md5_hash,sha256_hash,sha1_hash,source_ip,verdict";

/// What kind of payload a response body looks like (magic based).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadKind {
    Pe,
    Elf,
    Zip,
    Rar,
    SevenZip,
    Pdf,
    Ole,
    Script,
    Binary,
}

impl PayloadKind {
    pub fn extension(&self) -> &'static str {
        match self {
            PayloadKind::Pe => "exe",
            PayloadKind::Elf => "elf",
            PayloadKind::Zip => "zip",
            PayloadKind::Rar => "rar",
            PayloadKind::SevenZip => "7z",
            PayloadKind::Pdf => "pdf",
            PayloadKind::Ole => "doc",
            PayloadKind::Script => "js",
            PayloadKind::Binary => "bin",
        }
    }
    pub fn urlhaus_name(&self) -> &'static str {
        match self {
            PayloadKind::Pe => "exe",
            PayloadKind::Elf => "elf",
            PayloadKind::Zip => "zip",
            PayloadKind::Rar => "rar",
            PayloadKind::SevenZip => "7z",
            PayloadKind::Pdf => "pdf",
            PayloadKind::Ole => "doc",
            PayloadKind::Script => "js",
            PayloadKind::Binary => "bin",
        }
    }
}

/// Detect a payload from its first bytes (and the URL/file name as a fallback).
pub fn detect_kind(bytes: &[u8], url: &str) -> Option<PayloadKind> {
    if bytes.len() < 4 {
        return None;
    }
    if bytes.starts_with(b"MZ") {
        return Some(PayloadKind::Pe);
    }
    if bytes.starts_with(b"\x7fELF") {
        return Some(PayloadKind::Elf);
    }
    if bytes.starts_with(b"PK\x03\x04") {
        return Some(PayloadKind::Zip);
    }
    if bytes.starts_with(b"Rar!") {
        return Some(PayloadKind::Rar);
    }
    if bytes.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return Some(PayloadKind::SevenZip);
    }
    if bytes.starts_with(b"%PDF") {
        return Some(PayloadKind::Pdf);
    }
    if bytes.starts_with(b"\xd0\xcf\x11\xe0") {
        return Some(PayloadKind::Ole);
    }
    // script payloads: recognised by the URL ending
    let lower = url.to_ascii_lowercase();
    let tail = lower.split(['?', '#']).next().unwrap_or(&lower);
    for ext in [".js", ".jse", ".vbs", ".vbe", ".ps1", ".bat", ".cmd", ".hta", ".wsf", ".jar"] {
        if tail.ends_with(ext) {
            return Some(PayloadKind::Script);
        }
    }
    None
}

pub struct SampleMeta {
    pub url: String,
    pub source_ip: String,
    pub verdict: String,
    pub url_status: &'static str,
    pub tags: String,
    pub threat: &'static str,
    pub mime: String,
    pub file_name: String,
}

#[derive(Debug, Clone)]
pub struct SavedSample {
    pub sha256: String,
    pub md5: String,
    pub sha1: String,
    pub size: usize,
    pub path: String,
    pub kind: PayloadKind,
}

pub struct SampleStore {
    dir: PathBuf,
    seen: Mutex<HashSet<String>>,
    urls: Mutex<HashSet<String>>,
    max_bytes: usize,
    pub enabled: bool,
    pub saved: std::sync::atomic::AtomicUsize,
}

impl SampleStore {
    pub fn new(dir: &Path, enabled: bool, max_bytes: usize) -> SampleStore {
        std::fs::create_dir_all(dir).ok();
        // create the CSV headers if the files do not exist yet
        for (name, header) in [
            ("urlhaus_urls.csv", URLHAUS_URL_HEADER),
            ("urlhaus_payloads.csv", URLHAUS_PAYLOAD_HEADER),
        ] {
            let p = dir.join(name);
            if !p.exists() {
                let _ = std::fs::write(&p, format!("{header}\n"));
            }
        }
        SampleStore {
            dir: dir.to_path_buf(),
            seen: Mutex::new(HashSet::new()),
            urls: Mutex::new(HashSet::new()),
            max_bytes,
            enabled,
            saved: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn append(&self, file: &str, line: &str) {
        let path = self.dir.join(file);
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            let _ = f.write_all(line.as_bytes());
        }
    }

    /// Record a malicious URL in URLhaus URL-dump format (deduplicated).
    pub fn record_url(&self, url: &str, status: &'static str, threat: &'static str, tags: &str) {
        if !self.enabled {
            return;
        }
        let mut urls = self.urls.lock().unwrap();
        if !urls.insert(url.to_string()) {
            return;
        }
        let id = urls.len();
        let now = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
        // No public URLhaus entry exists for our findings, so the reference
        // column points at the local HydraDragon report instead.
        let link = format!("https://github.com/HydraDragonAntivirus/HydraDragonAntivirusSearchEngine#url-{id}");
        let line = format!(
            "{id},{now},\"{}\",{status},\"{}\",{threat},\"{}\",{link},{REPORTER}\n",
            url.replace('"', "'"),
            now,
            tags.replace('"', "'"),
        );
        drop(urls);
        self.append("urlhaus_urls.csv", &line);
    }

    /// Save a payload (hash-named, like URLhaus payload dumps) and write the
    /// payload metadata row.
    pub fn save(&self, bytes: &[u8], kind: PayloadKind, meta: &SampleMeta) -> Option<SavedSample> {
        if !self.enabled {
            return None;
        }
        if bytes.is_empty() || bytes.len() > self.max_bytes {
            return None;
        }
        let sha256 = hex(&Sha256::digest(bytes));
        let md5 = hex(&Md5::digest(bytes));
        let sha1 = hex(&Sha1::digest(bytes));

        let path = self.dir.join(format!("{sha256}.{}", kind.extension()));
        let fresh = {
            let mut seen = self.seen.lock().unwrap();
            seen.insert(sha256.clone())
        };
        if fresh {
            if std::fs::write(&path, bytes).is_err() {
                return None;
            }
            self.saved
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        if fresh {
            let now = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
            let link = format!("https://github.com/HydraDragonAntivirus/HydraDragonAntivirusSearchEngine#sha256-{sha256}");
            let file_name = if meta.file_name.is_empty() {
                format!("{sha256}.{}", kind.extension())
            } else {
                meta.file_name.clone()
            };
            let line = format!(
                "{now},\"{url}\",{link},{name},{size},{ftype},{md5},{sha256},{sha1},\"{src}\",\"{verdict}\"\n",
                url = meta.url.replace('"', "'"),
                name = file_name.replace('"', "'"),
                size = bytes.len(),
                ftype = kind.urlhaus_name(),
                src = meta.source_ip,
                verdict = meta.verdict.replace('"', "'"),
            );
            self.append("urlhaus_payloads.csv", &line);
        }
        Some(SavedSample {
            sha256,
            md5,
            sha1,
            size: bytes.len(),
            path: path.display().to_string(),
            kind,
        })
    }
}

/// First 12 hex chars of a digest, for compact log lines.
pub fn short_hash(h: &str) -> String {
    h.chars().take(12).collect()
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_payload_kinds() {
        assert_eq!(detect_kind(b"MZ\x90\x00", "http://x/a"), Some(PayloadKind::Pe));
        assert_eq!(detect_kind(b"\x7fELF....", "http://x/a"), Some(PayloadKind::Elf));
        assert_eq!(detect_kind(b"PK\x03\x04", "http://x/a"), Some(PayloadKind::Zip));
        assert_eq!(detect_kind(b"<html>", "http://x/run.js"), Some(PayloadKind::Script));
        assert_eq!(detect_kind(b"<html>", "http://x/"), None);
    }

    #[test]
    fn writes_urlhaus_rows() {
        let dir = std::env::temp_dir().join(format!("hdse_samples_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = SampleStore::new(&dir, true, 1 << 20);
        store.record_url("http://evil.top/payload.bin", "online", "malware_download", "elf,mirai");
        let meta = SampleMeta {
            url: "http://evil.top/payload.bin".into(),
            source_ip: "1.2.3.4".into(),
            verdict: "Malware".into(),
            url_status: "online",
            tags: "elf".into(),
            threat: "malware_download",
            mime: "application/octet-stream".into(),
            file_name: "payload.bin".into(),
        };
        let saved = store.save(b"MZ\x90\x00payload", PayloadKind::Pe, &meta).unwrap();
        assert_eq!(saved.sha256.len(), 64);
        assert!(std::path::Path::new(&saved.path).exists());
        let urls = std::fs::read_to_string(dir.join("urlhaus_urls.csv")).unwrap();
        assert!(urls.starts_with("id,dateadded,url,url_status"));
        assert!(urls.contains("http://evil.top/payload.bin"));
        let payloads = std::fs::read_to_string(dir.join("urlhaus_payloads.csv")).unwrap();
        assert!(payloads.contains(&saved.sha256));
        // second save of the same bytes must not duplicate the payload row
        assert!(store.save(b"MZ\x90\x00payload", PayloadKind::Pe, &meta).is_some());
        let payloads = std::fs::read_to_string(dir.join("urlhaus_payloads.csv")).unwrap();
        assert_eq!(payloads.lines().count(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
