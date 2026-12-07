//! Cloud One-Class Benign HIPS Unknown-Behavior anomaly scorer.
//! Loads `models/kc_hybrid_model.json` and scores incoming `LLE_*` telemetry events
//! for anomalous untrusted process behavior without shipping the model to endpoints.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;
use std::time::Instant;

use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct ModelEventThreshold {
    p995: f64,
    #[serde(default)]
    oov_p99: usize,
}

#[derive(Debug, Deserialize)]
struct ModelMeta {
    benign_threshold: f64,
    #[serde(default)]
    oov_threshold: usize,
}

#[derive(Debug, Deserialize)]
struct RawKcHipsModel {
    kind: String,
    vocab: Vec<String>,
    mu_benign: Vec<f64>,
    sd_benign: Vec<f64>,
    base_dist: f64,
    #[serde(default)]
    event_thresholds: HashMap<String, ModelEventThreshold>,
    meta: ModelMeta,
}

pub struct KcHipsModel {
    feat_to_idx: HashMap<String, usize>,
    mu: Vec<f64>,
    sd: Vec<f64>,
    base_weights: Vec<f64>,
    base_dist: f64,
    global_threshold: f64,
    global_oov_threshold: usize,
    event_thresholds: HashMap<String, ModelEventThreshold>,
}

#[derive(Debug, Clone)]
pub struct KcHipsAnomaly {
    pub z_dist: f64,
    pub threshold: f64,
    pub oov_count: usize,
    pub confidence: f32,
    pub reason: String,
}

impl KcHipsModel {
    pub fn from_json_str(text: &str) -> Result<Self, String> {
        let raw: RawKcHipsModel =
            serde_json::from_str(text).map_err(|e| format!("kc_hybrid_model JSON error: {e}"))?;
        if raw.kind != "benign_hips_anomaly" {
            return Err(format!("unsupported kc_hips model kind: {}", raw.kind));
        }
        let n = raw.vocab.len();
        if n == 0 || raw.mu_benign.len() != n || raw.sd_benign.len() != n {
            return Err(format!(
                "kc_hybrid_model length mismatch (vocab={n}, mu={}, sd={})",
                raw.mu_benign.len(),
                raw.sd_benign.len()
            ));
        }
        if !raw.base_dist.is_finite()
            || !raw.meta.benign_threshold.is_finite()
            || raw.meta.benign_threshold <= 0.0
        {
            return Err("kc_hybrid_model has invalid threshold or base_dist".to_string());
        }

        let mut feat_to_idx = HashMap::with_capacity(n);
        let mut base_weights = Vec::with_capacity(n);
        for (i, k) in raw.vocab.into_iter().enumerate() {
            let mu = raw.mu_benign[i];
            let sd = raw.sd_benign[i];
            if !mu.is_finite() || !sd.is_finite() || sd <= 0.0 {
                return Err(format!("kc_hybrid_model non-finite stats at feature {i}"));
            }
            feat_to_idx.insert(k, i);
            base_weights.push(mu.abs() / sd);
        }

        Ok(Self {
            feat_to_idx,
            mu: raw.mu_benign,
            sd: raw.sd_benign,
            base_weights,
            base_dist: raw.base_dist,
            global_threshold: raw.meta.benign_threshold,
            global_oov_threshold: raw.meta.oov_threshold,
            event_thresholds: raw.event_thresholds,
        })
    }
}

static MODEL: OnceLock<Option<KcHipsModel>> = OnceLock::new();

fn load_from_disk() -> Option<KcHipsModel> {
    let path = crate::config::app_dir()
        .join("models")
        .join("kc_hybrid_model.json");
    if !path.is_file() {
        return None;
    }
    let started = Instant::now();
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("[kc_hips] failed reading {}: {e}", path.display());
            return None;
        }
    };
    match KcHipsModel::from_json_str(&text) {
        Ok(m) => {
            eprintln!(
                "[kc_hips] loaded benign HIPS anomaly model from {} ({} features, {} event thresholds) in {} ms",
                path.display(),
                m.feat_to_idx.len(),
                m.event_thresholds.len(),
                started.elapsed().as_millis()
            );
            Some(m)
        }
        Err(e) => {
            eprintln!("[kc_hips] {}: {e}", path.display());
            None
        }
    }
}

/// Preloads the cloud HIPS anomaly model into memory.
pub fn preload() {
    let _ = MODEL.get_or_init(load_from_disk);
}

// ------------------------------------------------------------------ features
// Exact port of `OpenEDR/scripts/train_kc_hybrid.py::extract_features`
// and `OpenEDR/owlyshield_predict/src/killchain_upload.rs::event_features`.

const IDENTITY_KEYS: [&str; 6] = [
    "imagefile",
    "imagepath",
    "cmdline",
    "commandline",
    "exepath",
    "appname",
];
const EXCLUDE_SUB: [&str; 6] = [
    "verdict",
    "threat",
    "hash",
    "ticktime",
    "creationtime",
    "accesstime",
];
const EXCLUDE_SUB_LITERAL: &str = "$$";
const EXCLUDE_EQ: [&str; 5] = ["id", "pid", "gid", "sid", "time"];
const DATA_KEYS: [&str; 6] = ["data", "content", "blob", "script", "scripttext", "value"];
const MAX_FEATURES: usize = 2000;

fn key_excluded(kl: &str) -> bool {
    EXCLUDE_EQ.contains(&kl)
        || kl.ends_with("_id")
        || kl.ends_with(".id")
        || EXCLUDE_SUB.iter().any(|s| kl.contains(s))
        || kl.contains(EXCLUDE_SUB_LITERAL)
}

fn dirclass(p: &str) -> &'static str {
    let l = p.to_lowercase().replace('/', "\\");
    if l.is_empty() {
        return "none";
    }
    if l.contains("startup") {
        return "startup";
    }
    if l.contains("\\system32") || l.contains("\\syswow64") || l.starts_with("%systemroot%") {
        return "system32";
    }
    if l.contains("programdata") {
        return "programdata";
    }
    if l.contains("\\temp\\") || l.contains("\\tmp\\") {
        return "temp";
    }
    if l.contains("appdata") {
        return "appdata";
    }
    if l.starts_with("\\\\.\\pipe\\") {
        return "pipe";
    }
    if l.contains("harddisk") {
        return "device";
    }
    if l.contains("\\windows\\") {
        return "windows_other";
    }
    if l.contains("program files") {
        return "progfiles";
    }
    if l.contains("\\users\\") {
        return "user";
    }
    "other"
}

fn ext_of(p: &str) -> String {
    let l = p.to_lowercase();
    if let Some(pos) = l.rfind('.') {
        let tail = &l[pos + 1..];
        let n = tail.chars().count();
        if (1..=5).contains(&n) && tail.chars().all(|c| c.is_alphanumeric()) {
            return tail.to_string();
        }
    }
    "none".to_string()
}

fn is_pathy(s: &str) -> bool {
    (s.contains('\\') || s.contains('/') || s.starts_with('%')) && s.chars().count() > 3
}

fn logbucket(x: f64) -> String {
    if !x.is_finite() || x <= 0.0 {
        return "0".to_string();
    }
    ((x + 1.0).log10().floor() as i64).to_string()
}

fn trim_prefix(prefix: &str) -> &str {
    prefix.strip_suffix('.').unwrap_or(prefix)
}

type Features = BTreeMap<String, f32>;

fn flatten(prefix: &str, val: &serde_json::Value, f: &mut Features, depth: usize) {
    use serde_json::Value;
    if depth > 4 || f.len() > MAX_FEATURES {
        return;
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let kl = k.to_lowercase();
                if key_excluded(&kl) || kl.contains("kernelstack") {
                    continue;
                }
                if DATA_KEYS.contains(&kl.as_str()) {
                    f.insert(format!("{prefix}{kl}_present"), 1.0);
                    let length = match v {
                        Value::String(s) => s.chars().count(),
                        other => other.to_string().chars().count(),
                    };
                    f.insert(
                        format!("{prefix}{kl}_len~{}", logbucket(length as f64)),
                        1.0,
                    );
                    continue;
                }
                if IDENTITY_KEYS.iter().any(|idk| kl.contains(idk)) {
                    f.insert(format!("has_{prefix}{kl}"), 1.0);
                    continue;
                }
                flatten(&format!("{prefix}{kl}."), v, f, depth + 1);
            }
        }
        Value::Array(items) => {
            f.insert(
                format!(
                    "len_{}={}",
                    trim_prefix(prefix),
                    logbucket(items.len() as f64)
                ),
                1.0,
            );
            for item in items.iter().take(5) {
                flatten(prefix, item, f, depth + 1);
            }
        }
        Value::Bool(b) => {
            f.insert(format!("{}={}", trim_prefix(prefix), u8::from(*b)), 1.0);
        }
        Value::Number(n) => {
            f.insert(
                format!(
                    "{}~{}",
                    trim_prefix(prefix),
                    logbucket(n.as_f64().unwrap_or(0.0))
                ),
                1.0,
            );
        }
        Value::String(s) => {
            if s.is_empty() || s == "<undefined>" || s == "null" {
                return;
            }
            if is_pathy(s) {
                f.insert(format!("{prefix}dir={}", dirclass(s)), 1.0);
                f.insert(format!("{prefix}ext={}", ext_of(s)), 1.0);
                f.insert(
                    format!("{prefix}len~{}", logbucket(s.chars().count() as f64)),
                    1.0,
                );
            } else if s.chars().count() > 80 {
                f.insert(
                    format!("{prefix}longlen~{}", logbucket(s.chars().count() as f64)),
                    1.0,
                );
            } else {
                f.insert(format!("{}={}", trim_prefix(prefix), s.to_lowercase()), 1.0);
            }
        }
        Value::Null => {}
    }
}

fn kstack_features(raw: &serde_json::Value, f: &mut Features) {
    for key in [
        "kernelStackSymbols",
        "kernelstacksymbols",
        "kernelStack",
        "kernelstack",
    ] {
        let Some(s) = raw
            .get(key)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let mut mods = BTreeSet::new();
        let mut nframes = 0usize;
        for p in s.split([';', ',']) {
            let p = p.trim().to_lowercase();
            if p.is_empty() || p.chars().all(|c| c == '0') {
                continue;
            }
            nframes += 1;
            let first = p
                .split('+')
                .next()
                .unwrap_or("")
                .split('!')
                .next()
                .unwrap_or("");
            let first = first.replace('/', "\\");
            let base = first.rsplit('\\').next().unwrap_or("");
            if !base.is_empty() && base.chars().count() < 64 {
                mods.insert(base.to_string());
            }
        }
        for m in mods {
            f.insert(format!("kstack_mod={m}"), 1.0);
        }
        f.insert(format!("kstack_frames~{}", logbucket(nframes as f64)), 1.0);
        break;
    }
}

fn py_scalar(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Bool(b) => if *b { "True" } else { "False" }.to_string(),
        other => other.to_string(),
    }
}

fn event_features(event: &str, details: &str, raw: &serde_json::Value) -> Features {
    let mut f = Features::new();
    f.insert(format!("event={event}"), 1.0);
    const TAGS: [(&str, &str); 4] = [
        ("[File:", "File"),
        ("[Reg:", "Reg"),
        ("[API:", "API"),
        ("[Net:", "Net"),
    ];
    for (tag, name) in TAGS {
        if details.starts_with(&format!(" {tag}")) || details.starts_with(tag) {
            f.insert(format!("det={name}"), 1.0);
        }
    }
    let best = TAGS.iter().filter_map(|(tag, _)| details.find(tag)).min();
    if let Some(pos) = best {
        let after = &details[pos..];
        if let Some(colon) = after.find(':') {
            let val = after[colon + 1..].trim_start();
            if let Some(end) = val.find(']') {
                let val = &val[..end];
                if is_pathy(val) {
                    f.insert(format!("detdir={}", dirclass(val)), 1.0);
                    f.insert(format!("detext={}", ext_of(val)), 1.0);
                } else if let Some((m, func)) = val.split_once('!') {
                    f.insert(format!("detmod={}", m.to_lowercase()), 1.0);
                    f.insert(format!("detfn={}", func.to_lowercase()), 1.0);
                }
            }
        }
    }
    flatten("raw.", raw, &mut f, 0);
    kstack_features(raw, &mut f);
    f.insert("dt_prev~none".to_string(), 1.0);
    f.insert(
        "has_net".to_string(),
        if details.contains("[Net:") { 1.0 } else { 0.0 },
    );
    f.insert(
        "has_target".to_string(),
        if raw.get("target").is_some_and(|v| v.is_object()) {
            1.0
        } else {
            0.0
        },
    );
    f.insert(
        "has_thread".to_string(),
        if raw.get("thread").is_some_and(|v| v.is_object()) {
            1.0
        } else {
            0.0
        },
    );
    let has_stack = raw.get("kernelStackSymbols").is_some_and(|v| !v.is_null());
    f.insert("has_stack".to_string(), if has_stack { 1.0 } else { 0.0 });
    match raw.get("accessMask") {
        Some(acc) if !acc.is_null() => {
            f.insert(format!("access={}", py_scalar(acc)), 1.0);
        }
        _ => {
            f.insert("access=None".to_string(), 1.0);
        }
    }
    f
}

fn is_trusted_or_safe(raw: &serde_json::Value) -> bool {
    if raw.pointer("/process/isTrusted").and_then(|v| v.as_bool()) == Some(true) {
        return true;
    }
    let img_safe = raw
        .pointer("/process/imageFile/verdict")
        .and_then(|v| v.as_i64())
        == Some(1);
    let proc_safe = raw.pointer("/process/verdict").and_then(|v| v.as_i64()) == Some(1);
    img_safe || proc_safe
}

pub fn score_event_with_model(
    model: &KcHipsModel,
    pid: u32,
    event_type: &str,
    details: &str,
    raw: &serde_json::Value,
) -> Option<KcHipsAnomaly> {
    if pid <= 4 || !event_type.starts_with("LLE_") || is_trusted_or_safe(raw) {
        return None;
    }

    let feats = event_features(event_type, details, raw);
    let mut z_dist = model.base_dist;
    let mut oov_count = 0usize;
    for (k, v) in &feats {
        if *v == 0.0 {
            continue;
        }
        if let Some(&j) = model.feat_to_idx.get(k) {
            let diff = ((*v as f64) - model.mu[j]).abs() / model.sd[j] - model.base_weights[j];
            z_dist += diff;
        } else {
            oov_count += 1;
        }
    }
    let z_dist = z_dist.max(0.0);

    let (threshold, _oov_thr) = model
        .event_thresholds
        .get(event_type)
        .map(|e| (e.p995, e.oov_p99))
        .unwrap_or((model.global_threshold, model.global_oov_threshold));

    if z_dist <= threshold {
        return None;
    }

    let ratio = (z_dist / threshold - 1.0).clamp(0.0, 1.0);
    let confidence = (0.55 + 0.35 * ratio) as f32;
    let reason = format!(
        "Anomalous untrusted {event_type} behavior (Z={z_dist:.1} > threshold={threshold:.1}, OOV={oov_count})"
    );
    Some(KcHipsAnomaly {
        z_dist,
        threshold,
        oov_count,
        confidence,
        reason,
    })
}

/// Evaluates an incoming EDR event against the loaded cloud One-Class Benign HIPS model.
pub fn score_event(
    pid: u32,
    event_type: &str,
    details: &str,
    raw: &serde_json::Value,
) -> Option<KcHipsAnomaly> {
    let model = MODEL.get_or_init(load_from_disk).as_ref()?;
    score_event_with_model(model, pid, event_type, details, raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_model() -> KcHipsModel {
        let json = serde_json::json!({
            "kind": "benign_hips_anomaly",
            "vocab": [
                "event=LLE_FILE_CREATE",
                "det=File",
                "has_net",
                "has_target",
                "has_thread",
                "has_stack",
                "access=None",
                "dt_prev~none"
            ],
            "mu_benign": [0.95, 0.90, 0.0, 0.0, 0.0, 0.0, 0.95, 1.0],
            "sd_benign": [0.22, 0.30, 0.05, 0.05, 0.05, 0.05, 0.22, 0.05],
            "base_dist": 11.636364,
            "event_thresholds": {
                "LLE_FILE_CREATE": { "p995": 15.0, "oov_p99": 2, "count": 500 }
            },
            "meta": {
                "benign_threshold": 15.0,
                "oov_threshold": 2
            }
        });
        KcHipsModel::from_json_str(&json.to_string()).unwrap()
    }

    #[test]
    fn skips_system_trusted_and_non_lle_events() {
        let model = test_model();
        let raw_anomalous = serde_json::json!({
            "target": { "pid": 4 },
            "thread": { "id": 99 },
            "kernelStackSymbols": "unknown!0x1234",
            "process": { "isTrusted": true }
        });
        assert!(
            score_event_with_model(
                &model,
                4,
                "LLE_FILE_CREATE",
                "[Net: 1.2.3.4]",
                &serde_json::json!({})
            )
            .is_none()
        );
        assert!(
            score_event_with_model(
                &model,
                5500,
                "LLE_FILE_CREATE",
                "[Net: 1.2.3.4]",
                &raw_anomalous
            )
            .is_none()
        );
        assert!(
            score_event_with_model(
                &model,
                5500,
                "MLE_RANSOM_BEHAVIOR",
                "[Net: 1.2.3.4]",
                &serde_json::json!({})
            )
            .is_none()
        );
        let safe_verdict = serde_json::json!({
            "target": { "pid": 4 },
            "thread": { "id": 99 },
            "process": { "imageFile": { "verdict": 1 } }
        });
        assert!(
            score_event_with_model(
                &model,
                5500,
                "LLE_FILE_CREATE",
                "[Net: 1.2.3.4]",
                &safe_verdict
            )
            .is_none()
        );
    }

    #[test]
    fn normal_benign_event_passes_and_anomalous_event_triggers_hips() {
        let model = test_model();
        let normal = score_event_with_model(
            &model,
            6100,
            "LLE_FILE_CREATE",
            " [File: C:\\Windows\\System32\\ntdll.dll]",
            &serde_json::json!({ "process": { "imageFile": { "verdict": 3 } } }),
        );
        assert!(normal.is_none());

        let weird_raw = serde_json::json!({
            "target": { "pid": 700 },
            "thread": { "id": 12 },
            "kernelStackSymbols": "unknown!0xdeadbeef",
            "process": { "imageFile": { "verdict": 3 } }
        });
        let hit = score_event_with_model(
            &model,
            6100,
            "LLE_FILE_CREATE",
            " [Net: 203.0.113.10:4444]",
            &weird_raw,
        )
        .expect("anomalous untrusted behavior should cross threshold");
        assert!(hit.z_dist > 15.0);
        assert!(hit.confidence >= 0.55 && hit.confidence <= 0.90);
        assert!(hit.oov_count >= 1);
    }
}
