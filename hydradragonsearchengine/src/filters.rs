//! BinaryFuse32 membership filters built from the HydraDragonAntivirus
//! blacklists / whitelists.
//!
//! Uses the shared `hydradragonxorfilter` container (tag 32 = BinaryFuse32,
//! ~4.3 bytes/key, one false match in ~4.3 billion lookups) so the `.xf` files
//! written here are byte-for-byte the same format the rest of HydraDragon
//! reads.

use hydradragonxorfilter::{build_bf32_from_keys, key, XorFilter};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

/// Read the first CSV column of a list file (skips an `entry`/`domain` header,
/// comments and blank lines). Lines without a comma are used whole.
pub fn read_list_column(path: &Path) -> std::io::Result<Vec<String>> {
    let f = std::fs::File::open(path)?;
    let rdr = BufReader::with_capacity(1 << 20, f);
    let mut out = Vec::new();
    for line in rdr.lines() {
        let line = line?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let first = line.split(',').next().unwrap_or("").trim();
        if first.is_empty()
            || first.eq_ignore_ascii_case("entry")
            || first.eq_ignore_ascii_case("domain")
        {
            continue;
        }
        out.push(first.to_string());
    }
    Ok(out)
}

/// Build a BinaryFuse32 `.xf` file from string keys. Returns the entry count.
#[allow(dead_code)]
pub fn build_xf_from_strings(path: &Path, items: &[String]) -> Result<usize, String> {
    let keys: Vec<u64> = items.iter().map(|s| key(s)).collect();
    build_xf_from_keys(path, keys)
}

/// Build a BinaryFuse32 `.xf` file from pre-hashed keys.
pub fn build_xf_from_keys(path: &Path, keys: Vec<u64>) -> Result<usize, String> {
    let n = keys.len();
    if n == 0 {
        return Err(format!("no items to build {}", path.display()));
    }
    let bytes = build_bf32_from_keys(keys)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(path, &bytes).map_err(|e| e.to_string())?;
    Ok(n)
}

/// Stream a list file straight into `u64` filter keys (no `String` per row:
/// the HydraDragon malware list has >4 M rows).
pub fn read_list_keys(path: &Path) -> std::io::Result<Vec<u64>> {
    let f = std::fs::File::open(path)?;
    let rdr = BufReader::with_capacity(1 << 20, f);
    let mut out = Vec::new();
    for line in rdr.lines() {
        let line = line?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let first = line.split(',').next().unwrap_or("").trim();
        if first.is_empty()
            || first.eq_ignore_ascii_case("entry")
            || first.eq_ignore_ascii_case("domain")
        {
            continue;
        }
        out.push(key(first));
    }
    Ok(out)
}

/// Load an `.xf` filter from disk (owned buffer).
pub fn load_xf(path: &Path) -> Option<XorFilter> {
    let bytes = std::fs::read(path).ok()?;
    XorFilter::from_owned(bytes)
}

/// All four filters the engine uses.
pub struct FilterSet {
    pub ip_blacklist: Option<XorFilter>,
    pub ip_whitelist: Option<XorFilter>,
    pub domain_blacklist: Option<XorFilter>,
    pub domain_whitelist: Option<XorFilter>,
    pub url_whitelist: Option<XorFilter>,
}

impl FilterSet {
    /// Load the filters from `filters_dir`, optionally building the missing
    /// ones from the lists in `input_dir`.
    pub fn load_or_build(
        filters_dir: &Path,
        input_dir: &Path,
        ip_blacklist_lists: &[PathBuf],
        ip_whitelist_lists: &[PathBuf],
        domain_blacklist_lists: &[PathBuf],
        domain_whitelist_lists: &[PathBuf],
        url_whitelist_xf: &Path,
        build: bool,
    ) -> Result<FilterSet, String> {
        let ip_bl = filters_dir.join("ip_blacklist.xf");
        let ip_wl = filters_dir.join("ip_whitelist.xf");
        let dom_bl = filters_dir.join("domain_blacklist.xf");
        let dom_wl = filters_dir.join("domain_whitelist.xf");

        if build {
            build_one(&ip_bl, ip_blacklist_lists, "ip_blacklist")?;
            build_one(&ip_wl, ip_whitelist_lists, "ip_whitelist")?;
            build_one(&dom_bl, domain_blacklist_lists, "domain_blacklist")?;
            build_one(&dom_wl, domain_whitelist_lists, "domain_whitelist")?;
        } else if !ip_bl.exists() || !ip_wl.exists() {
            // Filters are missing: build them once from the lists.
            if ip_blacklist_lists.iter().any(|p| p.exists()) {
                build_one(&ip_bl, ip_blacklist_lists, "ip_blacklist")?;
            }
            if ip_whitelist_lists.iter().any(|p| p.exists()) {
                build_one(&ip_wl, ip_whitelist_lists, "ip_whitelist")?;
            }
        }
        let _ = input_dir;

        Ok(FilterSet {
            ip_blacklist: load_xf(&ip_bl),
            ip_whitelist: load_xf(&ip_wl),
            domain_blacklist: load_xf(&dom_bl),
            domain_whitelist: load_xf(&dom_wl),
            url_whitelist: load_xf(url_whitelist_xf),
        })
    }

    pub fn ip_is_blacklisted(&self, ip: &str) -> bool {
        self.ip_blacklist.as_ref().is_some_and(|f| f.contains(ip))
    }
    pub fn ip_is_whitelisted(&self, ip: &str) -> bool {
        self.ip_whitelist.as_ref().is_some_and(|f| f.contains(ip))
    }
    pub fn domain_is_whitelisted(&self, d: &str) -> bool {
        self.domain_whitelist.as_ref().is_some_and(|f| f.contains(d))
    }
    pub fn domain_is_blacklisted(&self, d: &str) -> bool {
        self.domain_blacklist.as_ref().is_some_and(|f| f.contains(d))
    }
    pub fn url_is_whitelisted(&self, u: &str) -> bool {
        self.url_whitelist.as_ref().is_some_and(|f| f.contains(u))
    }
}

pub fn build_one(out: &Path, lists: &[PathBuf], label: &str) -> Result<(), String> {
    let mut keys: Vec<u64> = Vec::new();
    for l in lists {
        match read_list_keys(l) {
            Ok(mut v) => keys.append(&mut v),
            Err(e) => eprintln!("[warn] {label}: cannot read {}: {e}", l.display()),
        }
    }
    if keys.is_empty() {
        return Err(format!("{label}: no entries found in the source lists"));
    }
    let n = build_xf_from_keys(out, keys)?;
    println!("[filters] {label}: {n} entries -> {}", out.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bf32_roundtrip_through_a_file() {
        let dir = std::env::temp_dir().join(format!("hdse_filter_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.xf");
        let items: Vec<String> = (0..5000).map(|i| format!("10.{}.{}.{}", i / 65536, (i / 256) % 256, i % 256)).collect();
        let n = build_xf_from_strings(&path, &items).unwrap();
        assert_eq!(n, 5000);
        let f = load_xf(&path).unwrap();
        assert!(items.iter().all(|s| f.contains(s)), "every built key must hit");
        assert!(!f.contains("10.255.255.254"), "a key that was never built must miss");
        assert_eq!(f.fingerprint_bits(), 32, "blocklists use BinaryFuse32");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn list_column_skips_header() {
        let dir = std::env::temp_dir().join(format!("hdse_list_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("l.csv");
        std::fs::write(&p, "entry,reference
1.2.3.4,ref

# comment
5.6.7.8,other
").unwrap();
        let items = read_list_column(&p).unwrap();
        assert_eq!(items, vec!["1.2.3.4".to_string(), "5.6.7.8".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
