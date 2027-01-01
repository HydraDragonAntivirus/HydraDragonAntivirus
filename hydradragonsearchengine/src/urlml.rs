//! URL machine learning.
//!
//! A 1:1 Rust port of the HydraDragonAntivirus URL model:
//!   * the same 32 lexical / entropy / path / query features as
//!     `hydradragon_ml_models/train_url_lgbm.py::extract_url_features`
//!   * a LightGBM tree-ensemble evaluator that reads the exported compact
//!     forest (`url_trees_compact.json`, 300 trees, node = [is_leaf, value,
//!     feature, left, right]) and applies the logistic link function.
//!
//! The trained weights are NOT duplicated here; the CLI points at the model
//! that lives in `hydradragon_ml_models/`.

use serde_json::Value;
use std::path::Path;

pub const N_FEATURES: usize = 32;

pub const FEATURE_NAMES: [&str; N_FEATURES] = [
    "url_len",
    "domain_len",
    "path_len",
    "query_len",
    "path_depth",
    "subdomain_count",
    "query_param_count",
    "is_ip_host",
    "has_port",
    "is_https",
    "digit_count",
    "letter_count",
    "special_count",
    "digit_ratio",
    "letter_ratio",
    "special_ratio",
    "token_count",
    "max_token_len",
    "avg_token_len",
    "url_entropy",
    "host_entropy",
    "count_at",
    "count_question",
    "count_hyphen",
    "count_equal",
    "count_dot",
    "count_percent",
    "count_slash",
    "count_semicolon",
    "count_ampersand",
    "has_suspicious_tld",
    "has_hacked_keywords",
];

const SUSPICIOUS_TLDS: [&str; 20] = [
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click", "loan", "buzz", "rest", "fit",
    "casa", "surf", "icu", "bar", "live", "vip", "zip",
];

const HACK_KEYWORDS: [&str; 26] = [
    "login",
    "signin",
    "verify",
    "account",
    "banking",
    "secure",
    "update",
    "confirm",
    "wallet",
    "admin",
    "wp-content",
    "cmd",
    "shell",
    "exec",
    "eval",
    "select",
    "union",
    "insert",
    "drop",
    "etc/passwd",
    "windows/system32",
    "password",
    "credential",
    "invoice",
    "payment",
    "bitcoin",
];

#[inline]
fn ln1p(x: f32) -> f32 {
    if x <= 0.0 {
        0.0
    } else {
        (x as f64 + 1.0).ln() as f32
    }
}

fn shannon_entropy(s: &str) -> f32 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = std::collections::HashMap::<u8, u32>::new();
    for b in s.bytes() {
        *counts.entry(b).or_insert(0) += 1;
    }
    let total = s.len() as f64;
    let mut ent = 0.0f64;
    for c in counts.values() {
        let p = *c as f64 / total;
        ent -= p * p.log2();
    }
    ent as f32
}

fn looks_like_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.chars().all(|c| c.is_ascii_digit())
                && p.parse::<u16>().is_ok_and(|n| n <= 255)
        })
}

fn split_scheme_host_path(url: &str) -> (&str, &str, &str, &str) {
    // (netloc, host, path, query)
    let after = url
        .find("://")
        .map(|i| &url[i + 3..])
        .unwrap_or(url);
    let (netloc, rest) = match after.find(['/', '?', '#']) {
        Some(i) => (&after[..i], &after[i..]),
        None => (after, ""),
    };
    let host = if netloc.contains('@') {
        netloc.rsplit('@').next().unwrap_or(netloc)
    } else {
        netloc
    };
    let host = if host.starts_with('[') {
        host.split(']').next().unwrap_or(host).trim_start_matches('[')
    } else if host.contains(':') {
        host.split(':').next().unwrap_or(host)
    } else {
        host
    };
    let (path_q, frag) = match rest.find('#') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let _ = frag;
    let (path, query) = match path_q.find('?') {
        Some(i) => (&path_q[..i], &path_q[i + 1..]),
        None => (path_q, ""),
    };
    (netloc, host, path, query)
}

/// Extract the 32 model features from a raw URL, domain or IP.
pub fn extract_features(raw_url: &str) -> [f32; N_FEATURES] {
    let url_owned;
    let url = if raw_url.starts_with("http://") || raw_url.starts_with("https://") {
        raw_url
    } else {
        url_owned = format!("http://{raw_url}");
        &url_owned
    };

    let (netloc, host, path, query) = split_scheme_host_path(url);

    let url_len = raw_url.len() as f32;
    let domain_len = host.len() as f32;
    let path_len = path.len() as f32;
    let query_len = query.len() as f32;

    let path_depth = path.split('/').filter(|p| !p.is_empty()).count() as f32;
    let subdomain_count = host.split('.').count().saturating_sub(2) as f32;
    let query_param_count = if query.is_empty() {
        0.0
    } else {
        query
            .split('&')
            .filter(|p| p.split('=').next().is_some_and(|k| !k.is_empty()))
            .count() as f32
    };

    let is_ip = if looks_like_ipv4(host) { 1.0 } else { 0.0 };
    let has_port = if netloc.contains(':') { 1.0 } else { 0.0 };
    let is_https = if raw_url.to_ascii_lowercase().starts_with("https://") {
        1.0
    } else {
        0.0
    };

    let digits = raw_url.bytes().filter(|b| b.is_ascii_digit()).count() as f32;
    let letters = raw_url.bytes().filter(|b| b.is_ascii_alphabetic()).count() as f32;
    let specials = (url_len - digits - letters).max(0.0);

    let digit_ratio = digits / url_len.max(1.0);
    let letter_ratio = letters / url_len.max(1.0);
    let special_ratio = specials / url_len.max(1.0);

    let tokens: Vec<&str> = raw_url
        .split(|c| matches!(c, '/' | '.' | '_' | '?' | '=' | '&' | '-'))
        .filter(|t| !t.is_empty())
        .collect();
    let token_count = tokens.len() as f32;
    let (max_tok, avg_tok) = if tokens.is_empty() {
        (0.0, 0.0)
    } else {
        let lens: Vec<usize> = tokens.iter().map(|t| t.len()).collect();
        let max_tok = *lens.iter().max().unwrap() as f32;
        let avg_tok = lens.iter().sum::<usize>() as f32 / lens.len() as f32;
        (max_tok, avg_tok)
    };

    let url_entropy = shannon_entropy(raw_url);
    let host_entropy = shannon_entropy(host);

    let count = |needle: char| raw_url.matches(needle).count() as f32;

    let tld = host
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let susp_tld = if host.contains('.') && SUSPICIOUS_TLDS.contains(&tld.as_str()) {
        1.0
    } else {
        0.0
    };
    let lower = raw_url.to_ascii_lowercase();
    let hacked_kw = if HACK_KEYWORDS.iter().any(|k| lower.contains(k)) {
        1.0
    } else {
        0.0
    };

    [
        ln1p(url_len),
        ln1p(domain_len),
        ln1p(path_len),
        ln1p(query_len),
        path_depth,
        subdomain_count,
        query_param_count,
        is_ip,
        has_port,
        is_https,
        ln1p(digits),
        ln1p(letters),
        ln1p(specials),
        digit_ratio,
        letter_ratio,
        special_ratio,
        ln1p(token_count),
        ln1p(max_tok),
        avg_tok,
        url_entropy,
        host_entropy,
        count('@'),
        count('?'),
        ln1p(count('-')),
        ln1p(count('=')),
        ln1p(count('.')),
        ln1p(count('%')),
        ln1p(count('/')),
        count(';'),
        ln1p(count('&')),
        susp_tld,
        hacked_kw,
    ]
}

#[derive(Clone, Copy)]
struct Node {
    is_leaf: bool,
    value: f32,
    feature: u8,
    left: u16,
    right: u16,
}

/// A LightGBM forest loaded from the compact JSON export.
pub struct UrlModel {
    features_len: usize,
    trees: Vec<Vec<Node>>,
}

impl UrlModel {
    pub fn load(path: &Path) -> Result<UrlModel, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read URL model {}: {e}", path.display()))?;
        UrlModel::from_json_str(&raw)
    }

    pub fn from_json_str(raw: &str) -> Result<UrlModel, String> {
        let v: Value = serde_json::from_str(raw).map_err(|e| format!("bad URL model JSON: {e}"))?;
        let features_len = v["features_len"].as_u64().unwrap_or(N_FEATURES as u64) as usize;
        if features_len != N_FEATURES {
            return Err(format!(
                "URL model expects {features_len} features, this build extracts {N_FEATURES}"
            ));
        }
        let trees_val = v["trees"]
            .as_array()
            .ok_or_else(|| "URL model has no `trees` array".to_string())?;
        let mut trees = Vec::with_capacity(trees_val.len());
        for t in trees_val {
            let nodes_val = t.as_array().ok_or_else(|| "bad tree".to_string())?;
            let mut nodes = Vec::with_capacity(nodes_val.len());
            for n in nodes_val {
                let a = n.as_array().ok_or_else(|| "bad node".to_string())?;
                if a.len() < 5 {
                    return Err("bad node: expected 5 fields".to_string());
                }
                nodes.push(Node {
                    is_leaf: a[0].as_u64().unwrap_or(0) == 1,
                    value: a[1].as_f64().unwrap_or(0.0) as f32,
                    feature: a[2].as_u64().unwrap_or(0) as u8,
                    left: a[3].as_u64().unwrap_or(0) as u16,
                    right: a[4].as_u64().unwrap_or(0) as u16,
                });
            }
            trees.push(nodes);
        }
        if trees.is_empty() {
            return Err("URL model contains no trees".to_string());
        }
        Ok(UrlModel {
            features_len,
            trees,
        })
    }

    pub fn tree_count(&self) -> usize {
        self.trees.len()
    }

    pub fn features_len(&self) -> usize {
        self.features_len
    }

    /// Raw margin (sum of the leaf values).
    pub fn margin(&self, features: &[f32; N_FEATURES]) -> f32 {
        let mut sum = 0.0f32;
        for tree in &self.trees {
            let mut idx = 0usize;
            loop {
                let n = &tree[idx];
                if n.is_leaf {
                    sum += n.value;
                    break;
                }
                let f = features[n.feature as usize];
                idx = if f <= n.value {
                    n.left as usize
                } else {
                    n.right as usize
                };
                if idx >= tree.len() {
                    break;
                }
            }
        }
        sum
    }

    /// Malicious probability for a raw URL / domain / IP.
    pub fn probability(&self, url: &str) -> f32 {
        let f = extract_features(url);
        let m = self.margin(&f);
        1.0 / (1.0 + (-m).exp())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feature_vector_is_stable() {
        let f = extract_features("http://paypal-security-update-login.verify-account.xyz/signin");
        assert_eq!(f.len(), N_FEATURES);
        assert_eq!(f[30], 1.0); // suspicious tld .xyz
        assert_eq!(f[31], 1.0); // hack keyword
        assert_eq!(f[8], 0.0); // no port
        assert_eq!(f[9], 0.0); // not https
        let f2 = extract_features("8.8.8.8");
        assert_eq!(f2[7], 1.0); // is ip host
    }

    #[test]
    fn entropy_matches_python() {
        // shannon("ab") = 1 bit
        assert!((shannon_entropy("ab") - 1.0).abs() < 1e-6);
        assert!((shannon_entropy("aaaa") - 0.0).abs() < 1e-6);
    }
}
