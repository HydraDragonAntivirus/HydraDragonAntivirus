//! Supervised similarity hashing (Kaspersky-style pre-detect stage).
//!
//! Unlike unsupervised LSH/TLSH, this learns one or more hash mappings `h(X)` from
//! labelled pairs `[X1, X2]` with a similarity label `Y`:
//!
//! * similar pairs (`Y = 1`) should hash identically (collide),
//! * dissimilar pairs (`Y = 0`) should get different hashes.
//!
//! Features come from `openedr_static::ml::similarity_features` (structure, content
//! statistics, strings/tokens, APIs/URLs), completely separate from the heavy PE
//! classifier vector. By default one mapping is trained per feature group, so one
//! hash focuses on PE structure while another focuses on strings or APIs/URLs.
//!
//! Per pair and mapping:
//!
//! ```text
//! p1_k = sigmoid(w_k . x1 + b_k),  p2_k = sigmoid(w_k . x2 + b_k)
//! q_k  = p1_k * p2_k + (1 - p1_k) * (1 - p2_k)   (bit agreement probability)
//! P    = prod_k q_k                               (full hash collision probability)
//! loss = -log(P)        if similar
//!        -log(1 - P)    if dissimilar
//! ```
//!
//! Inference is the deterministic sign of each projection (`score >= 0 -> bit 1`),
//! accumulated in `f64` in feature order, matching `train_similarity_hash.py` bit for
//! bit. The bucket index is an append-only JSONL file; queries first hash the file
//! cheaply and only fall through to the heavy engine when buckets are mixed/unknown.
//! Without a model everything here is a no-op on the scan path.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use openedr_static::ml::similarity_features::{
    SIMILARITY_FEATURE_COUNT, SimilarityFeatureGroup, extract_similarity_features,
    similarity_feature_names,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const SIMILARITY_MODEL_FORMAT: &str = "hydradragon-similarity-hash-v1";
pub const SIMILARITY_DIR_NAME: &str = "similarity_hash";
pub const SIMILARITY_MODEL_FILE: &str = "model.json";
pub const SIMILARITY_INDEX_FILE: &str = "index.jsonl";
pub const SIMILARITY_DB_FILE: &str = "index.db";
pub const DEFAULT_BITS: usize = 32;
pub const DEFAULT_EPOCHS: usize = 12;
pub const DEFAULT_LR: f64 = 0.02;
pub const DEFAULT_BATCH_SIZE: usize = 256;
pub const DEFAULT_MAX_PAIRS: usize = 100_000;
pub const DEFAULT_SEED: u64 = 0x4859_4452_4147_4f4e;

const EPS_Q: f64 = 1e-12;

// --------------------------------------------------------------------------- model

/// One supervised hash mapping: a feature subset and `bits` linear projections.
/// Bit `k` is `bias[k] + sum_j weights[k][j] * x_norm[j] >= 0`, packed as `1 << k`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HashMapping {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub feature_names: Vec<String>,
    pub bits: usize,
    pub weights: Vec<Vec<f64>>,
    pub bias: Vec<f64>,
}

/// Multi-mapping supervised similarity model (`similarity_hash/model.json`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SimilarityModel {
    pub format: String,
    /// SHA-256 fingerprint of the structural model fields (computed by `fingerprint`).
    #[serde(default)]
    pub model_id: String,
    pub feature_names: Vec<String>,
    pub feature_count: usize,
    pub mean: Vec<f64>,
    pub std: Vec<f64>,
    pub mappings: Vec<HashMapping>,
    #[serde(default)]
    pub metadata: serde_json::Value,
}

fn feed_str(h: &mut Sha256, s: &str) {
    h.update((s.len() as u64).to_le_bytes());
    h.update(s.as_bytes());
}

fn feed_usize(h: &mut Sha256, n: usize) {
    h.update((n as u64).to_le_bytes());
}

fn feed_f64(h: &mut Sha256, x: f64) {
    h.update(x.to_bits().to_le_bytes());
}

impl SimilarityModel {
    /// Fingerprint used to bind index entries to the exact mapping weights. The
    /// algorithm is mirrored by `model_fingerprint` in `train_similarity_hash.py`.
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        feed_usize(&mut h, 1); // version tag
        feed_str(&mut h, &self.format);
        feed_usize(&mut h, self.feature_count);
        for name in &self.feature_names {
            feed_str(&mut h, name);
        }
        feed_usize(&mut h, self.mean.len());
        for &x in &self.mean {
            feed_f64(&mut h, x);
        }
        feed_usize(&mut h, self.std.len());
        for &x in &self.std {
            feed_f64(&mut h, x);
        }
        feed_usize(&mut h, self.mappings.len());
        for m in &self.mappings {
            feed_str(&mut h, &m.name);
            feed_str(&mut h, &m.description);
            feed_usize(&mut h, m.bits);
            feed_usize(&mut h, m.feature_names.len());
            for name in &m.feature_names {
                feed_str(&mut h, name);
            }
            feed_usize(&mut h, m.weights.len());
            for row in &m.weights {
                feed_usize(&mut h, row.len());
                for &x in row {
                    feed_f64(&mut h, x);
                }
            }
            feed_usize(&mut h, m.bias.len());
            for &x in &m.bias {
                feed_f64(&mut h, x);
            }
        }
        hex::encode(h.finalize())
    }

    pub fn refresh_model_id(&mut self) {
        self.model_id = self.fingerprint();
    }

    /// Validate dimensions, feature names, bit counts and finite numbers.
    pub fn validate(&self) -> Result<(), String> {
        if self.format != SIMILARITY_MODEL_FORMAT {
            return Err(format!(
                "unsupported similarity model format {:?} (expected {SIMILARITY_MODEL_FORMAT})",
                self.format
            ));
        }
        let expected = similarity_feature_names();
        if self.feature_count != SIMILARITY_FEATURE_COUNT
            || self.feature_names.len() != SIMILARITY_FEATURE_COUNT
        {
            return Err(format!(
                "similarity model feature_count {} / names {} (expected {SIMILARITY_FEATURE_COUNT})",
                self.feature_count,
                self.feature_names.len()
            ));
        }
        for (i, (got, want)) in self.feature_names.iter().zip(expected.iter()).enumerate() {
            if got != want {
                return Err(format!(
                    "similarity model feature name mismatch at {i}: {got:?} (expected {want:?})"
                ));
            }
        }
        if self.mean.len() != SIMILARITY_FEATURE_COUNT || self.std.len() != SIMILARITY_FEATURE_COUNT
        {
            return Err(format!(
                "similarity model normalization lengths mean={} std={} (expected {SIMILARITY_FEATURE_COUNT})",
                self.mean.len(),
                self.std.len()
            ));
        }
        for i in 0..SIMILARITY_FEATURE_COUNT {
            if !self.mean[i].is_finite() {
                return Err(format!("non-finite mean at feature {i}"));
            }
            if !self.std[i].is_finite() || self.std[i] <= 0.0 {
                return Err(format!("invalid std at feature {i}: {}", self.std[i]));
            }
        }
        if self.mappings.is_empty() {
            return Err("similarity model has no hash mappings".into());
        }
        let mut names = HashSet::new();
        let mut top_names = HashSet::new();
        for n in &self.feature_names {
            top_names.insert(n.as_str());
        }
        for m in &self.mappings {
            if m.name.trim().is_empty() {
                return Err("similarity mapping with empty name".into());
            }
            if !names.insert(m.name.clone()) {
                return Err(format!("duplicate similarity mapping {:?}", m.name));
            }
            if m.bits == 0 || m.bits > 64 {
                return Err(format!(
                    "similarity mapping {:?}: bits {} outside 1..=64",
                    m.name, m.bits
                ));
            }
            if m.feature_names.is_empty() {
                return Err(format!("similarity mapping {:?} has no features", m.name));
            }
            let mut seen = HashSet::new();
            for f in &m.feature_names {
                if !top_names.contains(f.as_str()) {
                    return Err(format!(
                        "similarity mapping {:?}: unknown feature {f:?}",
                        m.name
                    ));
                }
                if !seen.insert(f.as_str()) {
                    return Err(format!(
                        "similarity mapping {:?}: duplicate feature {f:?}",
                        m.name
                    ));
                }
            }
            if m.weights.len() != m.bits {
                return Err(format!(
                    "similarity mapping {:?}: {} weight rows for {} bits",
                    m.name,
                    m.weights.len(),
                    m.bits
                ));
            }
            if m.bias.len() != m.bits {
                return Err(format!(
                    "similarity mapping {:?}: {} bias values for {} bits",
                    m.name,
                    m.bias.len(),
                    m.bits
                ));
            }
            for (k, row) in m.weights.iter().enumerate() {
                if row.len() != m.feature_names.len() {
                    return Err(format!(
                        "similarity mapping {:?} bit {k}: {} weights for {} features",
                        m.name,
                        row.len(),
                        m.feature_names.len()
                    ));
                }
                if row.iter().any(|x| !x.is_finite()) {
                    return Err(format!(
                        "similarity mapping {:?} bit {k}: non-finite weight",
                        m.name
                    ));
                }
            }
            if m.bias.iter().any(|x| !x.is_finite()) {
                return Err(format!("similarity mapping {:?}: non-finite bias", m.name));
            }
        }
        Ok(())
    }

    fn mapping_indices(&self, m: &HashMapping) -> Result<Vec<usize>, String> {
        let mut pos = HashMap::with_capacity(self.feature_names.len());
        for (i, n) in self.feature_names.iter().enumerate() {
            pos.insert(n.as_str(), i);
        }
        m.feature_names
            .iter()
            .map(|n| {
                pos.get(n.as_str())
                    .copied()
                    .ok_or_else(|| format!("unknown feature {n:?} in mapping {:?}", m.name))
            })
            .collect()
    }

    fn normalize_values(&self, features: &[f64]) -> Result<Vec<f64>, String> {
        if features.len() != self.feature_count
            || self.mean.len() != self.feature_count
            || self.std.len() != self.feature_count
        {
            return Err(format!(
                "feature vector length {} (expected {})",
                features.len(),
                self.feature_count
            ));
        }
        let mut norm = Vec::with_capacity(features.len());
        for i in 0..features.len() {
            let x = features[i];
            if !x.is_finite() {
                return Err(format!("non-finite feature value at index {i}"));
            }
            norm.push((x - self.mean[i]) / self.std[i]);
        }
        Ok(norm)
    }

    fn hash_normalized(&self, norm: &[f64]) -> Result<BTreeMap<String, u64>, String> {
        if norm.len() != self.feature_count {
            return Err(format!(
                "normalized feature length {} (expected {})",
                norm.len(),
                self.feature_count
            ));
        }
        let mut out = BTreeMap::new();
        for m in &self.mappings {
            let idx = self.mapping_indices(m)?;
            let mut hash = 0u64;
            for k in 0..m.bits {
                let row = &m.weights[k];
                let mut score = m.bias[k];
                for (j, &fi) in idx.iter().enumerate() {
                    score += row[j] * norm[fi];
                }
                if score >= 0.0 {
                    hash |= 1u64 << k;
                }
            }
            out.insert(m.name.clone(), hash);
        }
        Ok(out)
    }

    /// Hash a raw `f64` feature vector (already in extractor order) after normalization.
    pub fn hash_feature_values(&self, features: &[f64]) -> Result<BTreeMap<String, u64>, String> {
        let norm = self.normalize_values(features)?;
        self.hash_normalized(&norm)
    }

    /// Hash an extractor feature vector (`f32` from `extract_similarity_features`).
    pub fn hash_features(&self, features: &[f32]) -> Result<BTreeMap<String, u64>, String> {
        let values: Vec<f64> = features.iter().map(|&x| x as f64).collect();
        self.hash_feature_values(&values)
    }

    /// Extract lightweight features from raw bytes and hash them.
    pub fn hash_bytes(&self, data: &[u8]) -> Result<BTreeMap<String, u64>, String> {
        let features = extract_similarity_features(data);
        self.hash_features(&features)
    }
}

/// Read a model JSON file and validate it.
pub fn load_model_file(path: &Path) -> Result<SimilarityModel, String> {
    let data = fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut model: SimilarityModel = serde_json::from_slice(&data)
        .map_err(|e| format!("cannot parse {}: {e}", path.display()))?;
    model.validate()?;
    model.model_id = model.fingerprint();
    Ok(model)
}

/// Write a model JSON file atomically (pretty JSON, parent folders created).
pub fn save_model_file(path: &Path, model: &SimilarityModel) -> Result<(), String> {
    model.validate()?;
    let mut model = model.clone();
    model.model_id = model.fingerprint();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let data = serde_json::to_vec_pretty(&model)
        .map_err(|e| format!("cannot serialize similarity model: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, data).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("cannot replace {}: {e}", path.display()))?;
    Ok(())
}

// --------------------------------------------------------------------------- training

/// Binary label helper: true = malicious/similar malware class, false = clean.
pub fn verdict_label(verdict: &str) -> Option<bool> {
    match verdict.trim().to_ascii_lowercase().as_str() {
        "malicious" => Some(true),
        "clean" | "benign" => Some(false),
        _ => None,
    }
}

pub fn verdict_name(malicious: bool) -> &'static str {
    if malicious { "malicious" } else { "clean" }
}

/// One training pair referencing rows in the feature table passed to the trainer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeaturePair {
    pub a: usize,
    pub b: usize,
    pub similar: bool,
}

/// Specification of one hash mapping: feature subset and bit count.
#[derive(Debug, Clone)]
pub struct MappingSpec {
    pub name: String,
    pub description: String,
    pub feature_names: Vec<String>,
    pub bits: usize,
}

#[derive(Debug, Clone)]
pub struct SimilarityTrainConfig {
    pub mappings: Vec<MappingSpec>,
    pub epochs: usize,
    pub lr: f64,
    pub batch_size: usize,
    pub seed: u64,
}

impl Default for SimilarityTrainConfig {
    fn default() -> Self {
        Self {
            mappings: default_mapping_specs(DEFAULT_BITS),
            epochs: DEFAULT_EPOCHS,
            lr: DEFAULT_LR,
            batch_size: DEFAULT_BATCH_SIZE,
            seed: DEFAULT_SEED,
        }
    }
}

/// One mapping per feature group (structure, content, strings, api_url).
pub fn default_mapping_specs(bits: usize) -> Vec<MappingSpec> {
    let bits = bits.clamp(1, 64);
    let names = similarity_feature_names();
    SimilarityFeatureGroup::ALL
        .iter()
        .map(|&group| {
            let description = match group {
                SimilarityFeatureGroup::Structure => {
                    "PE headers, sections, imports, resources and overlay structure"
                }
                SimilarityFeatureGroup::Content => {
                    "byte statistics, entropy profile and byte-frequency bins"
                }
                SimilarityFeatureGroup::Strings => {
                    "ASCII/UTF-16 string statistics and hashed token bins"
                }
                SimilarityFeatureGroup::ApiUrl => {
                    "imported APIs (hashed function/DLL bins) and URLs in strings"
                }
            };
            MappingSpec {
                name: group.name().to_string(),
                description: description.to_string(),
                feature_names: group.range().map(|i| names[i].to_string()).collect(),
                bits,
            }
        })
        .collect()
}

/// Build mapping specs for selected group names (`structure`, `content`, `strings`,
/// `api_url`, or `all`). Unknown names are an error.
pub fn mapping_specs_for_groups(
    groups: &[String],
    bits: usize,
) -> Result<Vec<MappingSpec>, String> {
    let all = default_mapping_specs(bits);
    if groups.is_empty() || groups.iter().any(|g| g.trim().eq_ignore_ascii_case("all")) {
        return Ok(all);
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for g in groups {
        let wanted = g.trim().to_ascii_lowercase();
        let Some(spec) = all.iter().find(|s| s.name == wanted) else {
            return Err(format!(
                "unknown similarity feature group {g:?} (expected structure, content, strings, api_url)"
            ));
        };
        if seen.insert(spec.name.clone()) {
            out.push(spec.clone());
        }
    }
    Ok(out)
}

/// Deterministic PRNG (SplitMix64) for initialization, shuffling and pair sampling.
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn next_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) / ((1u64 << 53) as f64)
    }
    fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = (self.next_u64() % (i as u64 + 1)) as usize;
            v.swap(i, j);
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MappingTrainingSummary {
    pub name: String,
    pub bits: usize,
    pub feature_count: usize,
    pub initial_loss: f64,
    pub final_loss: f64,
}

#[derive(Debug, Clone)]
pub struct SimilarityTrainingResult {
    pub model: SimilarityModel,
    pub pairs: usize,
    pub epochs: usize,
    pub initial_loss: f64,
    pub final_loss: f64,
    pub mappings: Vec<MappingTrainingSummary>,
}

fn compute_normalization(features: &[Vec<f32>]) -> Result<(Vec<f64>, Vec<f64>), String> {
    if features.is_empty() {
        return Err("no feature vectors for similarity normalization".into());
    }
    let d = SIMILARITY_FEATURE_COUNT;
    let n = features.len() as f64;
    let mut mean = vec![0.0f64; d];
    for row in features {
        if row.len() != d {
            return Err(format!(
                "feature vector length {} (expected {d})",
                row.len()
            ));
        }
        for i in 0..d {
            let x = row[i] as f64;
            if !x.is_finite() {
                return Err(format!("non-finite feature value at index {i}"));
            }
            mean[i] += x;
        }
    }
    for m in &mut mean {
        *m /= n;
    }
    let mut var = vec![0.0f64; d];
    for row in features {
        for i in 0..d {
            let diff = row[i] as f64 - mean[i];
            var[i] += diff * diff;
        }
    }
    let mut std = vec![1.0f64; d];
    for i in 0..d {
        let s = (var[i] / n).sqrt();
        std[i] = if s.is_finite() && s >= 1e-6 { s } else { 1.0 };
    }
    Ok((mean, std))
}

#[inline]
fn sigmoid(z: f64) -> f64 {
    if z >= 0.0 {
        1.0 / (1.0 + (-z).exp())
    } else {
        let e = z.exp();
        e / (1.0 + e)
    }
}

#[inline]
fn log1mexp(a: f64) -> f64 {
    // log(1 - exp(a)) for a <= 0, stable near both ends.
    if a < -std::f64::consts::LN_2 {
        (1.0 - a.exp()).ln()
    } else {
        (-a.exp_m1()).ln()
    }
}

fn fnv1a(s: &str) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in s.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    h
}

fn mapping_pair_loss(
    mapping: &HashMapping,
    idx: &[usize],
    norm: &[Vec<f64>],
    pairs: &[FeaturePair],
) -> f64 {
    if pairs.is_empty() {
        return 0.0;
    }
    let mut total = 0.0f64;
    let mut used = 0usize;
    for p in pairs {
        if p.a == p.b || p.a >= norm.len() || p.b >= norm.len() {
            continue;
        }
        let x1 = &norm[p.a];
        let x2 = &norm[p.b];
        let mut logp = 0.0f64;
        for k in 0..mapping.bits {
            let row = &mapping.weights[k];
            let mut z1 = mapping.bias[k];
            let mut z2 = mapping.bias[k];
            for (j, &fi) in idx.iter().enumerate() {
                let w = row[j];
                z1 += w * x1[fi];
                z2 += w * x2[fi];
            }
            let p1 = sigmoid(z1);
            let p2 = sigmoid(z2);
            let q = (p1 * p2 + (1.0 - p1) * (1.0 - p2)).clamp(EPS_Q, 1.0 - EPS_Q);
            logp += q.ln();
        }
        let loss = if p.similar { -logp } else { -log1mexp(logp) };
        if loss.is_finite() {
            total += loss;
            used += 1;
        }
    }
    if used > 0 { total / used as f64 } else { 0.0 }
}

fn train_one_mapping(
    mapping: &mut HashMapping,
    idx: &[usize],
    norm: &[Vec<f64>],
    pairs: &[FeaturePair],
    cfg: &SimilarityTrainConfig,
    seed: u64,
) -> Result<(f64, f64), String> {
    let bits = mapping.bits;
    let d = mapping.feature_names.len();
    let mut rng = SplitMix64::new(cfg.seed ^ seed);
    mapping.weights = vec![vec![0.0; d]; bits];
    mapping.bias = vec![0.0; bits];
    for k in 0..bits {
        mapping.bias[k] = (rng.next_f64() - 0.5) * 0.2;
        for j in 0..d {
            mapping.weights[k][j] = (rng.next_f64() - 0.5) * 0.2;
        }
    }
    let initial_loss = mapping_pair_loss(mapping, idx, norm, pairs);

    let mut mw = vec![vec![0.0f64; d]; bits];
    let mut vw = vec![vec![0.0f64; d]; bits];
    let mut mb = vec![0.0f64; bits];
    let mut vb = vec![0.0f64; bits];
    let beta1 = 0.9f64;
    let beta2 = 0.999f64;
    let adam_eps = 1e-8f64;
    let mut step = 0u64;

    let mut order: Vec<usize> = (0..pairs.len()).collect();
    let batch_size = cfg.batch_size.max(1);

    for _epoch in 0..cfg.epochs {
        rng.shuffle(&mut order);
        for batch in order.chunks(batch_size) {
            let mut gw = vec![vec![0.0f64; d]; bits];
            let mut gb = vec![0.0f64; bits];
            let mut processed = 0usize;

            for &pi in batch {
                let p = pairs[pi];
                if p.a == p.b || p.a >= norm.len() || p.b >= norm.len() {
                    continue;
                }
                let x1 = &norm[p.a];
                let x2 = &norm[p.b];
                let mut p1v = Vec::with_capacity(bits);
                let mut p2v = Vec::with_capacity(bits);
                let mut qv = Vec::with_capacity(bits);
                let mut logp = 0.0f64;
                for k in 0..bits {
                    let row = &mapping.weights[k];
                    let mut z1 = mapping.bias[k];
                    let mut z2 = mapping.bias[k];
                    for (j, &fi) in idx.iter().enumerate() {
                        let w = row[j];
                        z1 += w * x1[fi];
                        z2 += w * x2[fi];
                    }
                    let p1 = sigmoid(z1);
                    let p2 = sigmoid(z2);
                    let q = (p1 * p2 + (1.0 - p1) * (1.0 - p2)).clamp(EPS_Q, 1.0 - EPS_Q);
                    p1v.push(p1);
                    p2v.push(p2);
                    qv.push(q);
                    logp += q.ln();
                }
                let log1mp = if p.similar { 0.0 } else { log1mexp(logp) };
                for k in 0..bits {
                    let p1 = p1v[k];
                    let p2 = p2v[k];
                    let q = qv[k];
                    let factor = if p.similar {
                        -1.0 / q
                    } else {
                        (logp - log1mp - q.ln()).exp()
                    };
                    if !factor.is_finite() {
                        continue;
                    }
                    let dz1 = factor * (2.0 * p2 - 1.0) * p1 * (1.0 - p1);
                    let dz2 = factor * (2.0 * p1 - 1.0) * p2 * (1.0 - p2);
                    gb[k] += dz1 + dz2;
                    let row_g = &mut gw[k];
                    for (j, &fi) in idx.iter().enumerate() {
                        row_g[j] += dz1 * x1[fi] + dz2 * x2[fi];
                    }
                }
                processed += 1;
            }
            if processed == 0 {
                continue;
            }
            step += 1;
            let inv = 1.0 / processed as f64;
            let b1_corr = 1.0 - beta1.powi(step as i32);
            let b2_corr = 1.0 - beta2.powi(step as i32);
            for k in 0..bits {
                let g_b = (gb[k] * inv).clamp(-100.0, 100.0);
                mb[k] = beta1 * mb[k] + (1.0 - beta1) * g_b;
                vb[k] = beta2 * vb[k] + (1.0 - beta2) * g_b * g_b;
                let mhat = mb[k] / b1_corr;
                let vhat = vb[k] / b2_corr;
                mapping.bias[k] -= cfg.lr * mhat / (vhat.sqrt() + adam_eps);
                for j in 0..d {
                    let g = (gw[k][j] * inv).clamp(-100.0, 100.0);
                    mw[k][j] = beta1 * mw[k][j] + (1.0 - beta1) * g;
                    vw[k][j] = beta2 * vw[k][j] + (1.0 - beta2) * g * g;
                    let mhat = mw[k][j] / b1_corr;
                    let vhat = vw[k][j] / b2_corr;
                    mapping.weights[k][j] -= cfg.lr * mhat / (vhat.sqrt() + adam_eps);
                }
            }
        }
    }

    let final_loss = mapping_pair_loss(mapping, idx, norm, pairs);
    Ok((initial_loss, final_loss))
}

/// Train a multi-mapping model from a feature table and labelled pairs. Features in
/// `features` are also the normalization set; pair indices must refer to it.
pub fn train_similarity_model(
    features: &[Vec<f32>],
    pairs: &[FeaturePair],
    cfg: &SimilarityTrainConfig,
) -> Result<SimilarityTrainingResult, String> {
    if features.is_empty() {
        return Err("no training samples".into());
    }
    if pairs.is_empty() {
        return Err("no training pairs (need at least one similar or dissimilar pair)".into());
    }
    if cfg.epochs == 0 {
        return Err("epochs must be >= 1".into());
    }
    if !cfg.lr.is_finite() || cfg.lr <= 0.0 || cfg.lr > 10.0 {
        return Err(format!("invalid learning rate {}", cfg.lr));
    }
    if cfg.mappings.is_empty() {
        return Err("no similarity hash mappings configured".into());
    }
    for p in pairs {
        if p.a >= features.len() || p.b >= features.len() {
            return Err(format!(
                "training pair indices ({}, {}) outside {} samples",
                p.a,
                p.b,
                features.len()
            ));
        }
    }
    let (mean, std) = compute_normalization(features)?;
    let mut norm = Vec::with_capacity(features.len());
    for row in features {
        let mut n = Vec::with_capacity(SIMILARITY_FEATURE_COUNT);
        for i in 0..SIMILARITY_FEATURE_COUNT {
            n.push((row[i] as f64 - mean[i]) / std[i]);
        }
        norm.push(n);
    }

    let names = similarity_feature_names();
    let mut mappings = Vec::with_capacity(cfg.mappings.len());
    let mut summaries = Vec::with_capacity(cfg.mappings.len());
    for spec in &cfg.mappings {
        if spec.name.trim().is_empty() {
            return Err("similarity mapping with empty name".into());
        }
        if spec.bits == 0 || spec.bits > 64 {
            return Err(format!(
                "similarity mapping {:?}: bits {} outside 1..=64",
                spec.name, spec.bits
            ));
        }
        if spec.feature_names.is_empty() {
            return Err(format!(
                "similarity mapping {:?} has no features",
                spec.name
            ));
        }
        let mut idx = Vec::with_capacity(spec.feature_names.len());
        let mut seen = HashSet::new();
        for f in &spec.feature_names {
            let Some(i) = names.iter().position(|n| *n == f.as_str()) else {
                return Err(format!(
                    "similarity mapping {:?}: unknown feature {f:?}",
                    spec.name
                ));
            };
            if !seen.insert(i) {
                return Err(format!(
                    "similarity mapping {:?}: duplicate feature {f:?}",
                    spec.name
                ));
            }
            idx.push(i);
        }
        let mut mapping = HashMapping {
            name: spec.name.clone(),
            description: spec.description.clone(),
            feature_names: spec.feature_names.clone(),
            bits: spec.bits,
            weights: Vec::new(),
            bias: Vec::new(),
        };
        let (initial_loss, final_loss) =
            train_one_mapping(&mut mapping, &idx, &norm, pairs, cfg, fnv1a(&spec.name))?;
        summaries.push(MappingTrainingSummary {
            name: mapping.name.clone(),
            bits: mapping.bits,
            feature_count: mapping.feature_names.len(),
            initial_loss,
            final_loss,
        });
        mappings.push(mapping);
    }

    let mut model = SimilarityModel {
        format: SIMILARITY_MODEL_FORMAT.to_string(),
        model_id: String::new(),
        feature_names: names.iter().map(|s| s.to_string()).collect(),
        feature_count: SIMILARITY_FEATURE_COUNT,
        mean,
        std,
        mappings,
        metadata: serde_json::json!({
            "trainer": "rust",
            "pairs": pairs.len(),
            "epochs": cfg.epochs,
            "lr": cfg.lr,
            "batch_size": cfg.batch_size,
            "seed": cfg.seed,
        }),
    };
    model.validate()?;
    model.refresh_model_id();
    let initial_loss =
        summaries.iter().map(|s| s.initial_loss).sum::<f64>() / summaries.len().max(1) as f64;
    let final_loss =
        summaries.iter().map(|s| s.final_loss).sum::<f64>() / summaries.len().max(1) as f64;
    Ok(SimilarityTrainingResult {
        model,
        pairs: pairs.len(),
        epochs: cfg.epochs,
        initial_loss,
        final_loss,
        mappings: summaries,
    })
}

/// Generate balanced similar/dissimilar pairs from binary labels (`None` skipped).
pub fn pairs_from_labels(labels: &[Option<bool>], max_pairs: usize, seed: u64) -> Vec<FeaturePair> {
    if max_pairs == 0 || labels.len() < 2 {
        return Vec::new();
    }
    let positives: Vec<usize> = labels
        .iter()
        .enumerate()
        .filter_map(|(i, l)| (*l == Some(true)).then_some(i))
        .collect();
    let negatives: Vec<usize> = labels
        .iter()
        .enumerate()
        .filter_map(|(i, l)| (*l == Some(false)).then_some(i))
        .collect();
    let same_candidates: usize = positives
        .len()
        .saturating_mul(positives.len().saturating_sub(1))
        / 2
        + negatives
            .len()
            .saturating_mul(negatives.len().saturating_sub(1))
            / 2;
    let diff_candidates = positives.len().saturating_mul(negatives.len());
    let total_candidates = same_candidates.saturating_add(diff_candidates);
    let target = max_pairs.min(total_candidates);
    if target == 0 {
        return Vec::new();
    }
    let mut need_similar = target / 2;
    let mut need_dissimilar = target - need_similar;
    if same_candidates == 0 {
        need_dissimilar += need_similar;
        need_similar = 0;
    }
    if diff_candidates == 0 {
        need_similar += need_dissimilar;
        need_dissimilar = 0;
    }

    let mut rng = SplitMix64::new(seed ^ fnv1a("training-pairs"));
    let mut seen: HashSet<(usize, usize)> = HashSet::new();
    let mut out = Vec::with_capacity(target);
    let max_attempts = target.saturating_mul(80).saturating_add(1000);
    for _ in 0..max_attempts {
        if need_similar == 0 && need_dissimilar == 0 {
            break;
        }
        let do_similar = if need_similar == 0 {
            false
        } else if need_dissimilar == 0 {
            true
        } else {
            (rng.next_u64() & 1) == 0
        };
        let (a, b, similar) = if do_similar {
            let group = if !positives.is_empty() && negatives.is_empty() {
                &positives
            } else if positives.is_empty() {
                &negatives
            } else if (rng.next_u64() & 1) == 0 {
                &positives
            } else {
                &negatives
            };
            if group.len() < 2 {
                // No same-label pair possible in this group.
                continue;
            }
            let i = (rng.next_u64() % group.len() as u64) as usize;
            let mut j = (rng.next_u64() % group.len() as u64) as usize;
            if i == j {
                j = (j + 1) % group.len();
            }
            let (a, b) = (group[i], group[j]);
            (a.min(b), a.max(b), true)
        } else {
            if positives.is_empty() || negatives.is_empty() {
                continue;
            }
            let a = positives[(rng.next_u64() % positives.len() as u64) as usize];
            let b = negatives[(rng.next_u64() % negatives.len() as u64) as usize];
            (a.min(b), a.max(b), false)
        };
        if !seen.insert((a, b)) {
            continue;
        }
        out.push(FeaturePair { a, b, similar });
        if similar {
            need_similar = need_similar.saturating_sub(1);
        } else {
            need_dissimilar = need_dissimilar.saturating_sub(1);
        }
    }
    out
}

// --------------------------------------------------------------------------- store

/// Response detail limit when a caller does not ask for a specific one.
pub const SIMILARITY_LOOKUP_LIMIT: usize = 50;
/// Minimum number of labelled samples in a bucket before its pure label may answer
/// the stage-1 pre-detect. Buckets with fewer samples are uncertain and fall through
/// to the full engine, like a hard region.
pub const SIMILARITY_MIN_BUCKET_SUPPORT: usize = 3;
/// Multi-mapping models require at least this many mappings to agree on a pure label
/// before an early verdict is returned (a single-mapping model falls back to 1).
pub const SIMILARITY_MIN_AGREEING_MAPPINGS: usize = 2;
/// Threat name used when a pure malicious bucket has no named sample.
pub const DEFAULT_SIMILARITY_THREAT: &str = "Malware.Similarity.gen";
/// `ResultMessage::source` of an early verdict from this stage.
pub const SIMILARITY_SOURCE: &str = "similarity_hash";

/// One labelled sample in `similarity_hash/index.jsonl`. The hashes are those of
/// `model_id`; an entry of another model is stale and never used (the buckets would
/// compare hashes of different mappings).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SimilarityIndexEntry {
    #[serde(default)]
    pub model_id: String,
    pub sha256: String,
    /// "malicious" or "clean".
    pub verdict: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threat_name: Option<String>,
    /// Mapping name -> packed hash.
    #[serde(default)]
    pub hashes: BTreeMap<String, u64>,
    #[serde(default)]
    pub size: u64,
}

/// Bucket lookup answer: the hashes of the query, the labelled samples sharing a
/// bucket, and the two-stage decision.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SimilarityLookupResult {
    pub model_id: String,
    pub hashes: BTreeMap<String, u64>,
    pub matches: Vec<SimilarityMatch>,
    /// "malicious" | "clean" | "hard" | "unmatched"
    pub decision: String,
    /// Pure malicious / pure clean buckets with at least
    /// `SIMILARITY_MIN_BUCKET_SUPPORT` labelled samples (one per matching mapping).
    pub malicious_buckets: usize,
    pub clean_buckets: usize,
    /// Buckets holding both labels (always a hard region).
    pub mixed_buckets: usize,
    /// Pure buckets below `SIMILARITY_MIN_BUCKET_SUPPORT`; uncertain buckets make the
    /// query fall through to the engine instead of answering early.
    #[serde(default)]
    pub low_support_buckets: usize,
}

impl SimilarityLookupResult {
    /// The early verdict of the pre-detect stage, or None when the heavy engine has
    /// to decide (hard region / no match).
    pub fn early_hit(&self) -> Option<SimilarityEarlyHit> {
        if self.decision != "malicious" && self.decision != "clean" {
            return None;
        }
        let malicious = self.decision == "malicious";
        let mut threat_counts: BTreeMap<&str, usize> = BTreeMap::new();
        let mut mappings: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        for m in &self.matches {
            for mapping in &m.mappings {
                mappings.insert(mapping.as_str());
            }
            if malicious && m.verdict == "malicious" {
                if let Some(t) = m.threat_name.as_deref().filter(|t| !t.is_empty()) {
                    *threat_counts.entry(t).or_default() += 1;
                }
            }
        }
        let threat_name = if malicious {
            threat_counts
                .iter()
                .max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0)))
                .map(|(t, _)| (*t).to_string())
                .or_else(|| Some(DEFAULT_SIMILARITY_THREAT.to_string()))
        } else {
            None
        };
        let mappings: Vec<String> = mappings.iter().map(|m| (*m).to_string()).collect();
        let detail = format!(
            "Supervised similarity hash: {} labelled {} match(es) in supported pure buckets ({})",
            self.matches.len(),
            if malicious { "malicious" } else { "clean" },
            if mappings.is_empty() {
                "no mapping".to_string()
            } else {
                format!("mappings: {}", mappings.join(", "))
            }
        );
        Some(SimilarityEarlyHit {
            verdict: self.decision.clone(),
            threat_name,
            detail,
            source: SIMILARITY_SOURCE.to_string(),
            score: if malicious { 100.0 } else { 0.0 },
            matched: self.matches.len(),
            mappings,
        })
    }
}

/// One labelled neighbour sharing a bucket with the query.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SimilarityMatch {
    pub sha256: String,
    pub verdict: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threat_name: Option<String>,
    pub size: u64,
    /// The mappings whose bucket this sample shares with the query.
    pub mappings: Vec<String>,
}

/// What the scan path needs to answer without the engine.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SimilarityEarlyHit {
    pub verdict: String,
    pub threat_name: Option<String>,
    pub detail: String,
    pub source: String,
    pub score: f64,
    pub matched: usize,
    pub mappings: Vec<String>,
}

/// Store counters for the dashboard.
#[derive(Debug, Clone, Serialize)]
pub struct SimilarityStoreStats {
    pub dir: String,
    pub has_model: bool,
    pub model_id: String,
    pub mappings: Vec<String>,
    pub bits: BTreeMap<String, usize>,
    pub entries: usize,
    pub malicious_entries: usize,
    pub clean_entries: usize,
    pub buckets: usize,
    pub index_lines: usize,
    pub rejected_lines: usize,
    pub stale_lines: usize,
}

#[derive(Default)]
struct StoreState {
    /// SHA-256 (upper case) -> latest entry.
    entries: HashMap<String, SimilarityIndexEntry>,
    /// (mapping, hash) -> SHA-256s in that bucket.
    buckets: HashMap<(String, u64), HashSet<String>>,
    index_lines: usize,
    rejected_lines: usize,
    stale_lines: usize,
}

impl StoreState {
    fn remove_from_buckets(&mut self, entry: &SimilarityIndexEntry) {
        for (mapping, hash) in &entry.hashes {
            let key = (mapping.clone(), *hash);
            if let Some(set) = self.buckets.get_mut(&key) {
                set.remove(&entry.sha256);
                if set.is_empty() {
                    self.buckets.remove(&key);
                }
            }
        }
    }

    fn insert_entry(&mut self, entry: SimilarityIndexEntry) {
        if let Some(old) = self.entries.remove(&entry.sha256) {
            self.remove_from_buckets(&old);
        }
        for (mapping, hash) in &entry.hashes {
            self.buckets
                .entry((mapping.clone(), *hash))
                .or_default()
                .insert(entry.sha256.clone());
        }
        self.entries.insert(entry.sha256.clone(), entry);
    }
}

/// Supervised similarity model + SQLite bucket index (`similarity_hash/index.db`
/// next to the server executable, with one-time auto-import from legacy `index.jsonl`).
/// Without a model every method is a no-op / unmatched: the scan path is exactly what
/// it was before the model was trained.
pub struct SimilarityStore {
    dir: PathBuf,
    model: RwLock<Option<Arc<SimilarityModel>>>,
    state: RwLock<StoreState>,
    /// True while the background load of `index.db` is still running (the dashboard
    /// can show "loading" instead of an empty index).
    loading: std::sync::atomic::AtomicBool,
    /// Persistent SQLite writer connection (opened on `reload()`).
    db: Mutex<Option<Connection>>,
    /// Serializes SQLite writes and the matching in-memory update.
    write_lock: Mutex<()>,
}

fn normalize_sha(sha: &str) -> Option<String> {
    let s = sha.trim();
    (s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())).then(|| s.to_ascii_uppercase())
}

fn model_id_of(model: &SimilarityModel) -> String {
    if model.model_id.is_empty() {
        model.fingerprint()
    } else {
        model.model_id.clone()
    }
}

impl SimilarityStore {
    /// Loads `dir/model.json` (when present) and loads `dir/index.db` (auto-importing
    /// legacy `dir/index.jsonl` once if present).
    pub fn load(dir: PathBuf) -> Arc<Self> {
        let store = Arc::new(Self {
            dir,
            model: RwLock::new(None),
            state: RwLock::new(StoreState::default()),
            loading: std::sync::atomic::AtomicBool::new(false),
            db: Mutex::new(None),
            write_lock: Mutex::new(()),
        });
        store.reload();
        store
    }

    /// The deployed location: `similarity_hash/` next to the server executable.
    ///
    /// The store starts empty and loads `index.db` on a background thread: nothing on
    /// the server's startup path (scanning, dashboard, health) needs it before the
    /// first request. `has_model()` / `stats()` simply read the empty state until the
    /// load finishes; `reload()` (or `install_model`) is the synchronous path when a
    /// caller needs the data right now.
    pub fn new_unloaded() -> Arc<Self> {
        Arc::new(Self {
            dir: crate::config::app_dir().join(SIMILARITY_DIR_NAME),
            model: RwLock::new(None),
            state: RwLock::new(StoreState::default()),
            loading: std::sync::atomic::AtomicBool::new(true),
            db: Mutex::new(None),
            write_lock: Mutex::new(()),
        })
    }

    pub fn load_default() -> Arc<Self> {
        let store = Self::new_unloaded();
        let bg = Arc::clone(&store);
        let _ = std::thread::Builder::new()
            .name("similarity-hash-load".into())
            .spawn(move || bg.reload());
        store
    }

    /// True while the background index replay is still running.
    pub fn is_loading(&self) -> bool {
        self.loading.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn has_model(&self) -> bool {
        self.model.read().unwrap().is_some()
    }

    pub fn model(&self) -> Option<Arc<SimilarityModel>> {
        self.model.read().unwrap().clone()
    }

    /// (Re)reads the model and replays the index. Entries of another model are stale:
    /// they stay in the file (append-only) but never enter the buckets.
    pub fn reload(&self) {
        let model_path = self.dir.join(SIMILARITY_MODEL_FILE);
        let model = if model_path.is_file() {
            match load_model_file(&model_path) {
                Ok(m) => Some(Arc::new(m)),
                Err(e) => {
                    eprintln!("[similarity] model ignored: {e}");
                    None
                }
            }
        } else {
            None
        };
        let mut state = StoreState::default();
        let mut opened_db = None;
        if let Some(m) = model.as_ref() {
            match open_sim_db(&self.dir) {
                Ok(conn) => {
                    migrate_jsonl_to_db(&conn, &self.dir);
                    crate::kv_db::prewarm_sqlite_file(&self.dir.join(SIMILARITY_DB_FILE));
                    if let Err(e) = load_state_from_db(&conn, m, &mut state) {
                        eprintln!(
                            "[similarity] cannot load {}: {e}",
                            self.dir.join(SIMILARITY_DB_FILE).display()
                        );
                    }
                    opened_db = Some(conn);
                }
                Err(e) => eprintln!("[similarity] cannot open SQLite index: {e}"),
            }
        }
        let entries = state.entries.len();
        let buckets = state.buckets.len();
        *self.db.lock().unwrap() = opened_db;
        *self.model.write().unwrap() = model.clone();
        *self.state.write().unwrap() = state;
        self.loading
            .store(false, std::sync::atomic::Ordering::Relaxed);
        if let Some(m) = model {
            eprintln!(
                "[similarity] model {} with {} mapping(s), {entries} labelled sample(s) in {buckets} bucket(s)",
                m.model_id,
                m.mappings.len()
            );
        }
    }

    /// Validates, saves and activates a trained model, then replays the index with it.
    pub fn install_model(&self, model: &SimilarityModel) -> Result<(), String> {
        model.validate()?;
        let mut model = model.clone();
        model.model_id = model.fingerprint();
        save_model_file(&self.dir.join(SIMILARITY_MODEL_FILE), &model)?;
        self.reload();
        Ok(())
    }

    pub fn stats(&self) -> SimilarityStoreStats {
        let state = self.state.read().unwrap();
        let model = self.model();
        let mut malicious_entries = 0usize;
        let mut clean_entries = 0usize;
        for e in state.entries.values() {
            match e.verdict.as_str() {
                "malicious" => malicious_entries += 1,
                "clean" => clean_entries += 1,
                _ => {}
            }
        }
        let mut mappings = Vec::new();
        let mut bits = BTreeMap::new();
        if let Some(m) = model.as_ref() {
            for mapping in &m.mappings {
                mappings.push(mapping.name.clone());
                bits.insert(mapping.name.clone(), mapping.bits);
            }
        }
        SimilarityStoreStats {
            dir: self.dir.display().to_string(),
            has_model: model.is_some(),
            model_id: model
                .as_ref()
                .map(|m| m.model_id.clone())
                .unwrap_or_default(),
            mappings,
            bits,
            entries: state.entries.len(),
            malicious_entries,
            clean_entries,
            buckets: state.buckets.len(),
            index_lines: state.index_lines,
            rejected_lines: state.rejected_lines,
            stale_lines: state.stale_lines,
        }
    }

    pub fn entry(&self, sha: &str) -> Option<SimilarityIndexEntry> {
        let sha = normalize_sha(sha)?;
        self.state.read().unwrap().entries.get(&sha).cloned()
    }

    /// Extracts the lightweight features and records the final binary verdict. No-op
    /// without a model; non-binary verdicts (unknown, suspicious, possible_clean) are
    /// not indexed.
    pub fn record_bytes(
        &self,
        data: &[u8],
        sha: &str,
        verdict: &str,
        threat_name: Option<&str>,
    ) -> Result<Option<SimilarityIndexEntry>, String> {
        if !self.has_model() {
            return Ok(None);
        }
        let Some(label) = verdict_label(verdict) else {
            return Ok(None);
        };
        let features = extract_similarity_features(data);
        self.record_with(
            sha,
            verdict_name(label),
            threat_name,
            data.len() as u64,
            |model| model.hash_features(&features),
        )
    }

    /// Same as `record_bytes` for an already extracted `f32` vector.
    pub fn record_features(
        &self,
        features: &[f32],
        size: u64,
        sha: &str,
        verdict: &str,
        threat_name: Option<&str>,
    ) -> Result<Option<SimilarityIndexEntry>, String> {
        if !self.has_model() {
            return Ok(None);
        }
        let Some(label) = verdict_label(verdict) else {
            return Ok(None);
        };
        self.record_with(sha, verdict_name(label), threat_name, size, |model| {
            model.hash_features(features)
        })
    }

    fn record_with<F>(
        &self,
        sha: &str,
        verdict: &str,
        threat_name: Option<&str>,
        size: u64,
        hashes_for: F,
    ) -> Result<Option<SimilarityIndexEntry>, String>
    where
        F: FnOnce(&SimilarityModel) -> Result<BTreeMap<String, u64>, String>,
    {
        let Some(sha) = normalize_sha(sha) else {
            return Err(format!("invalid sha256 {sha:?}"));
        };
        let _guard = self.write_lock.lock().unwrap();
        let Some(model) = self.model() else {
            return Ok(None);
        };
        let hashes = hashes_for(&model)?;
        let entry = SimilarityIndexEntry {
            model_id: model_id_of(&model),
            sha256: sha.clone(),
            verdict: verdict.to_string(),
            threat_name: threat_name
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            hashes,
            size,
        };
        {
            let state = self.state.read().unwrap();
            if state.entries.get(&sha) == Some(&entry) {
                return Ok(state.entries.get(&sha).cloned());
            }
        }
        {
            let mut db_guard = self.db.lock().unwrap();
            if db_guard.is_none() {
                *db_guard = Some(open_sim_db(&self.dir)?);
            }
            if let Some(conn) = db_guard.as_ref() {
                upsert_sim_entry(conn, &entry)?;
            }
        }
        let mut state = self.state.write().unwrap();
        state.index_lines += 1;
        state.insert_entry(entry.clone());
        Ok(Some(entry))
    }

    /// Bucket lookup for already computed hashes (Python parity tests, dashboard).
    /// `exclude_sha` keeps the query file itself out of its own buckets.
    pub fn lookup_hashes(
        &self,
        hashes: &BTreeMap<String, u64>,
        exclude_sha: Option<&str>,
        limit: usize,
    ) -> SimilarityLookupResult {
        let model = self.model();
        let model_id = model
            .as_ref()
            .map(|m| m.model_id.clone())
            .unwrap_or_default();
        let exclude = exclude_sha.and_then(normalize_sha);
        let limit = if limit == 0 {
            SIMILARITY_LOOKUP_LIMIT
        } else {
            limit
        };
        let state = self.state.read().unwrap();
        let known_mappings: HashSet<&str> = model
            .as_ref()
            .map(|m| m.mappings.iter().map(|x| x.name.as_str()).collect())
            .unwrap_or_default();
        let mut candidate_mappings: BTreeMap<String, std::collections::BTreeSet<String>> =
            BTreeMap::new();
        let (mut malicious_buckets, mut clean_buckets, mut mixed_buckets, mut low_support_buckets) =
            (0usize, 0usize, 0usize, 0usize);
        for (mapping, hash) in hashes {
            if !known_mappings.is_empty() && !known_mappings.contains(mapping.as_str()) {
                continue;
            }
            let Some(set) = state.buckets.get(&(mapping.clone(), *hash)) else {
                continue;
            };
            let (mut malicious, mut clean) = (0usize, 0usize);
            for sha in set {
                let Some(e) = state.entries.get(sha) else {
                    continue;
                };
                // Bucket purity and support always see every labelled sample (the
                // query's own label too: a mixed bucket stays mixed on a rescan); the
                // query itself is only left out of the returned neighbour list.
                match e.verdict.as_str() {
                    "malicious" => malicious += 1,
                    "clean" => clean += 1,
                    _ => continue,
                }
                if exclude.as_deref() != Some(sha.as_str()) {
                    candidate_mappings
                        .entry(sha.clone())
                        .or_default()
                        .insert(mapping.clone());
                }
            }
            let support = malicious + clean;
            if malicious > 0 && clean > 0 {
                mixed_buckets += 1;
            } else if support == 0 {
                continue;
            } else if support < SIMILARITY_MIN_BUCKET_SUPPORT {
                low_support_buckets += 1;
            } else if malicious > 0 {
                malicious_buckets += 1;
            } else {
                clean_buckets += 1;
            }
        }
        let mut matches = Vec::with_capacity(candidate_mappings.len().min(limit));
        for (sha, mappings) in &candidate_mappings {
            if matches.len() >= limit {
                break;
            }
            let Some(e) = state.entries.get(sha) else {
                continue;
            };
            matches.push(SimilarityMatch {
                sha256: e.sha256.clone(),
                verdict: e.verdict.clone(),
                threat_name: e.threat_name.clone(),
                size: e.size,
                mappings: mappings.iter().cloned().collect(),
            });
        }
        // Early decisions need both a supported pure bucket and enough agreeing
        // mappings. Any mixed, disagreeing, under-supported (or missing) bucket is a
        // risky region and falls through to the engine. Single-mapping models still
        // work with one mapping, but only after the bucket reaches minimum support.
        let mapping_count = model.as_ref().map(|m| m.mappings.len()).unwrap_or(0);
        let required_mappings = if mapping_count <= 1 {
            1
        } else {
            SIMILARITY_MIN_AGREEING_MAPPINGS.min(mapping_count)
        };
        let decision = if mixed_buckets > 0
            || low_support_buckets > 0
            || (malicious_buckets > 0 && clean_buckets > 0)
        {
            "hard"
        } else if malicious_buckets >= required_mappings {
            "malicious"
        } else if clean_buckets >= required_mappings {
            "clean"
        } else if malicious_buckets > 0 || clean_buckets > 0 {
            // Pure supported bucket(s), but not enough mappings agree yet.
            "hard"
        } else {
            "unmatched"
        };
        SimilarityLookupResult {
            model_id,
            hashes: hashes.clone(),
            matches,
            decision: decision.to_string(),
            malicious_buckets,
            clean_buckets,
            mixed_buckets,
            low_support_buckets,
        }
    }

    /// Extracts the features, hashes them and looks up the buckets. None without a
    /// model (nothing to do at scan time).
    pub fn lookup_bytes(
        &self,
        data: &[u8],
        exclude_sha: Option<&str>,
        limit: usize,
    ) -> Option<SimilarityLookupResult> {
        let model = self.model()?;
        let hashes = model.hash_bytes(data).ok()?;
        Some(self.lookup_hashes(&hashes, exclude_sha, limit))
    }

    /// Dashboard lookup with an explicit feature vector.
    pub fn lookup_feature_values(
        &self,
        features: &[f64],
        exclude_sha: Option<&str>,
        limit: usize,
    ) -> Result<SimilarityLookupResult, String> {
        let Some(model) = self.model() else {
            return Err("no similarity model loaded".into());
        };
        let hashes = model.hash_feature_values(features)?;
        Ok(self.lookup_hashes(&hashes, exclude_sha, limit))
    }

    /// Two-stage pre-detect: Some(hit) only for a supported pure malicious/clean bucket
    /// with enough agreeing mappings. Mixed, low-support, disagreeing or unknown files
    /// fall through to the existing scan engine.
    pub fn pre_detect(&self, data: &[u8], sha: &str) -> Option<SimilarityEarlyHit> {
        if !self.has_model() {
            return None;
        }
        self.lookup_bytes(data, Some(sha), SIMILARITY_LOOKUP_LIMIT)?
            .early_hit()
    }
}

enum Replayed {
    Insert(SimilarityIndexEntry),
    Stale,
    Invalid,
}

/// A replayed line is accepted only when it belongs to the current model and carries
/// exactly the mappings of that model. The latest accepted line for a SHA wins.
fn replay_entry(model: &SimilarityModel, mut entry: SimilarityIndexEntry) -> Replayed {
    let Some(sha) = normalize_sha(&entry.sha256) else {
        return Replayed::Invalid;
    };
    let Some(label) = verdict_label(&entry.verdict) else {
        return Replayed::Invalid;
    };
    if entry.model_id != model.model_id {
        return Replayed::Stale;
    }
    if entry.hashes.len() != model.mappings.len() {
        return Replayed::Invalid;
    }
    for mapping in &model.mappings {
        if !entry.hashes.contains_key(&mapping.name) {
            return Replayed::Invalid;
        }
    }
    entry.sha256 = sha;
    entry.verdict = verdict_name(label).to_string();
    entry.threat_name = entry
        .threat_name
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());
    Replayed::Insert(entry)
}

fn open_sim_db(dir: &Path) -> Result<Connection, String> {
    fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let path = dir.join(SIMILARITY_DB_FILE);
    let conn =
        Connection::open(&path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let _ = conn.busy_timeout(Duration::from_secs(30));
    let _ = conn.pragma_update(None, "cache_size", -16384i64);
    let _ = conn.pragma_update(None, "temp_store", "MEMORY");
    let _ = conn.pragma_update(None, "mmap_size", 64i64 * 1024 * 1024);
    let mode: String = conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap_or_default();
    if !mode.eq_ignore_ascii_case("wal") {
        let _ = conn.pragma_update(None, "journal_mode", "WAL");
    }
    let _ = conn.pragma_update(None, "synchronous", "NORMAL");
    let _ = conn.pragma_update(
        None,
        "journal_size_limit",
        crate::insight_db::WAL_SIZE_LIMIT,
    );
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS entries (
             sha         TEXT PRIMARY KEY,
             model_id    TEXT NOT NULL,
             verdict     TEXT NOT NULL,
             threat_name TEXT,
             size        INTEGER NOT NULL
         ) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS hashes (
             sha     TEXT NOT NULL,
             mapping TEXT NOT NULL,
             hash    INTEGER NOT NULL,
             PRIMARY KEY (sha, mapping)
         ) WITHOUT ROWID;
         CREATE INDEX IF NOT EXISTS hashes_bucket ON hashes(mapping, hash);
         CREATE TABLE IF NOT EXISTS meta (
             key   TEXT PRIMARY KEY,
             value TEXT NOT NULL
         );",
    )
    .map_err(|e| format!("cannot initialize {}: {e}", path.display()))?;
    Ok(conn)
}

fn upsert_sim_entry(conn: &Connection, entry: &SimilarityIndexEntry) -> Result<(), String> {
    let tx = conn
        .unchecked_transaction()
        .map_err(|e| format!("cannot start similarity tx: {e}"))?;
    write_sim_entry_tx(&tx, entry)?;
    tx.commit()
        .map_err(|e| format!("cannot commit similarity tx: {e}"))
}

fn write_sim_entry_tx(tx: &Connection, entry: &SimilarityIndexEntry) -> Result<(), String> {
    tx.prepare_cached(
        "INSERT INTO entries (sha, model_id, verdict, threat_name, size)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(sha) DO UPDATE SET
             model_id = excluded.model_id,
             verdict = excluded.verdict,
             threat_name = excluded.threat_name,
             size = excluded.size",
    )
    .and_then(|mut st| {
        st.execute(params![
            entry.sha256,
            entry.model_id,
            entry.verdict,
            entry.threat_name,
            entry.size as i64
        ])
    })
    .map_err(|e| format!("cannot upsert similarity entry: {e}"))?;
    tx.prepare_cached("DELETE FROM hashes WHERE sha = ?1")
        .and_then(|mut st| st.execute(params![entry.sha256]))
        .map_err(|e| format!("cannot clear similarity hashes: {e}"))?;
    let mut ins_hash = tx
        .prepare_cached("INSERT INTO hashes (sha, mapping, hash) VALUES (?1, ?2, ?3)")
        .map_err(|e| format!("cannot prepare similarity hash insert: {e}"))?;
    for (mapping, hash) in &entry.hashes {
        ins_hash
            .execute(params![entry.sha256, mapping, *hash as i64])
            .map_err(|e| format!("cannot insert similarity hash: {e}"))?;
    }
    Ok(())
}

fn migrate_jsonl_to_db(conn: &Connection, dir: &Path) {
    let already: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'migrated_jsonl'",
            [],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();
    if already.as_deref() == Some("1") {
        return;
    }
    let index_path = dir.join(SIMILARITY_INDEX_FILE);
    if !index_path.is_file() {
        return;
    }
    let Ok(f) = fs::File::open(&index_path) else {
        return;
    };
    let reader = BufReader::with_capacity(1 << 20, f);
    let mut total = 0usize;
    let mut rejected = 0usize;
    let mut batch: Vec<SimilarityIndexEntry> = Vec::with_capacity(5000);
    let flush = |batch: &mut Vec<SimilarityIndexEntry>| -> Result<(), String> {
        if batch.is_empty() {
            return Ok(());
        }
        let tx = conn
            .unchecked_transaction()
            .map_err(|e| format!("cannot start similarity migration tx: {e}"))?;
        for e in batch.drain(..) {
            write_sim_entry_tx(&tx, &e)?;
        }
        tx.commit()
            .map_err(|e| format!("cannot commit similarity migration tx: {e}"))
    };
    for line in reader.lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(mut entry) = serde_json::from_str::<SimilarityIndexEntry>(&line) else {
            rejected += 1;
            continue;
        };
        let Some(sha) = normalize_sha(&entry.sha256) else {
            rejected += 1;
            continue;
        };
        entry.sha256 = sha;
        batch.push(entry);
        total += 1;
        if batch.len() >= 5000 {
            if let Err(e) = flush(&mut batch) {
                eprintln!("[similarity] migration batch failed: {e}");
                return;
            }
        }
    }
    if let Err(e) = flush(&mut batch) {
        eprintln!("[similarity] migration final batch failed: {e}");
        return;
    }
    let _ = conn.execute(
        "INSERT INTO meta (key, value) VALUES ('migrated_jsonl', '1')
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [],
    );
    let _ = conn.execute(
        "INSERT INTO meta (key, value) VALUES ('rejected_lines', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [rejected.to_string()],
    );
    eprintln!(
        "[similarity] migrated {total} record(s) from {} into {} ({rejected} rejected)",
        index_path.display(),
        dir.join(SIMILARITY_DB_FILE).display()
    );
}

fn load_state_from_db(
    conn: &Connection,
    model: &SimilarityModel,
    state: &mut StoreState,
) -> Result<(), String> {
    let rejected: usize = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'rejected_lines'",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .ok()
        .flatten()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    state.rejected_lines = rejected;

    let mut entries_map: HashMap<String, SimilarityIndexEntry> = HashMap::new();
    {
        let mut st = conn
            .prepare("SELECT sha, model_id, verdict, threat_name, size FROM entries")
            .map_err(|e| format!("cannot query similarity entries: {e}"))?;
        let mut rows = st
            .query([])
            .map_err(|e| format!("cannot read similarity entries: {e}"))?;
        while let Some(r) = rows
            .next()
            .map_err(|e| format!("cannot step similarity entries: {e}"))?
        {
            let sha: String = r.get(0).map_err(|e| e.to_string())?;
            let model_id: String = r.get(1).map_err(|e| e.to_string())?;
            let verdict: String = r.get(2).map_err(|e| e.to_string())?;
            let threat_name: Option<String> = r.get(3).map_err(|e| e.to_string())?;
            let size: i64 = r.get(4).map_err(|e| e.to_string())?;
            entries_map.insert(
                sha.clone(),
                SimilarityIndexEntry {
                    model_id,
                    sha256: sha,
                    verdict,
                    threat_name,
                    hashes: BTreeMap::new(),
                    size: size.max(0) as u64,
                },
            );
        }
    }
    {
        let mut st = conn
            .prepare("SELECT sha, mapping, hash FROM hashes")
            .map_err(|e| format!("cannot query similarity hashes: {e}"))?;
        let mut rows = st
            .query([])
            .map_err(|e| format!("cannot read similarity hashes: {e}"))?;
        while let Some(r) = rows
            .next()
            .map_err(|e| format!("cannot step similarity hashes: {e}"))?
        {
            let sha: String = r.get(0).map_err(|e| e.to_string())?;
            let mapping: String = r.get(1).map_err(|e| e.to_string())?;
            let hash: i64 = r.get(2).map_err(|e| e.to_string())?;
            if let Some(entry) = entries_map.get_mut(&sha) {
                entry.hashes.insert(mapping, hash as u64);
            }
        }
    }
    for (_, entry) in entries_map {
        state.index_lines += 1;
        match replay_entry(model, entry) {
            Replayed::Insert(entry) => state.insert_entry(entry),
            Replayed::Stale => state.stale_lines += 1,
            Replayed::Invalid => state.rejected_lines += 1,
        }
    }
    Ok(())
}

// --------------------------------------------------------------------------- API types

/// One labelled pair of the dashboard trainer (`sha1`/`sha2` refer to `samples` or
/// completed reviews).
#[derive(Debug, Clone, Deserialize)]
pub struct SimTrainPair {
    /// SHA-256 of the first sample.
    pub sha1: String,
    /// SHA-256 of the second sample.
    pub sha2: String,
    /// true: the pair should hash identically; false: it should hash differently.
    #[serde(default)]
    pub similar: bool,
}

/// One labelled sample with its lightweight 152-dimensional feature vector.
#[derive(Debug, Clone, Deserialize)]
pub struct SimTrainSample {
    /// SHA-256 of the sample (64 hex characters).
    pub sha256: String,
    /// `malicious` or `clean`.
    pub verdict: String,
    /// Optional threat name stored in the bucket index.
    #[serde(default)]
    pub threat_name: Option<String>,
    /// File size in bytes.
    #[serde(default)]
    pub size: u64,
    /// 152 similarity feature values in extractor order.
    pub features: Vec<f64>,
}

/// Body of `POST /api/similarity/train`. Without `pairs`, balanced same-label /
/// cross-label pairs are generated from the samples (`max_pairs`). `use_reviews`
/// (default true) adds the completed human verdicts whose kept file can be read.
#[derive(Debug, Clone, Deserialize)]
pub struct SimTrainReq {
    /// Explicit labelled pairs; empty = generate them from the sample labels.
    #[serde(default)]
    pub pairs: Vec<SimTrainPair>,
    /// Labelled samples with feature vectors.
    #[serde(default)]
    pub samples: Vec<SimTrainSample>,
    /// Feature groups to train one mapping each for (empty or `all` = all four).
    #[serde(default)]
    pub feature_groups: Vec<String>,
    /// Bits per hash mapping (1..64, default 32).
    #[serde(default)]
    pub bits: Option<usize>,
    /// Training epochs per mapping (default 12).
    #[serde(default)]
    pub epochs: Option<usize>,
    /// Adam learning rate (default 0.02).
    #[serde(default)]
    pub lr: Option<f64>,
    /// Pairs per Adam batch (default 256).
    #[serde(default)]
    pub batch_size: Option<usize>,
    /// Max auto-generated pairs from labels (default 100000).
    #[serde(default)]
    pub max_pairs: Option<usize>,
    /// PRNG seed for pair sampling, initialization and shuffling.
    #[serde(default)]
    pub seed: Option<u64>,
    /// Include completed human reviews of kept files (default true).
    #[serde(default)]
    pub use_reviews: Option<bool>,
    /// Record the training samples in the bucket index after installing the model.
    #[serde(default)]
    pub seed_index: Option<bool>,
    /// Install the model into `similarity_hash/model.json` and memory (default true).
    #[serde(default)]
    pub save: Option<bool>,
}

/// Body of `POST /api/similarity/lookup`. Give exactly one of `hashes`, `features` or
/// `sha256` (the hashes of an already indexed sample).
#[derive(Debug, Clone, Deserialize)]
pub struct SimLookupReq {
    /// Hash an indexed sample by its SHA-256 (also excludes it from matches).
    #[serde(default)]
    pub sha256: Option<String>,
    /// 152 similarity feature values to normalize and hash.
    #[serde(default)]
    pub features: Option<Vec<f64>>,
    /// Already computed mapping name -> packed hash.
    #[serde(default)]
    pub hashes: Option<BTreeMap<String, u64>>,
    /// Maximum number of matching samples to return.
    #[serde(default)]
    pub limit: Option<usize>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "hydradragon_sim_test_{}_{}_{}",
                std::process::id(),
                label,
                id
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn all_feature_names() -> Vec<String> {
        similarity_feature_names()
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    fn feature_index(name: &str) -> usize {
        similarity_feature_names()
            .iter()
            .position(|n| *n == name)
            .unwrap_or_else(|| panic!("unknown feature {name}"))
    }

    fn sha(n: u64) -> String {
        let mut bytes = [0u8; 32];
        bytes[24..].copy_from_slice(&n.to_be_bytes());
        hex::encode_upper(bytes)
    }

    /// Standardized model (mean 0, std 1) with one mapping whose bit `k` projects the
    /// `k`-th listed feature with weight 1 (extra bits have weight 0 and bit 1 at 0).
    fn identity_model(name: &str, mapping_features: &[&str], bits: usize) -> SimilarityModel {
        let d = mapping_features.len();
        let mut weights = vec![vec![0.0; d]; bits];
        for (k, row) in weights.iter_mut().enumerate().take(d) {
            row[k] = 1.0;
        }
        let mut model = SimilarityModel {
            format: SIMILARITY_MODEL_FORMAT.to_string(),
            model_id: String::new(),
            feature_names: all_feature_names(),
            feature_count: SIMILARITY_FEATURE_COUNT,
            mean: vec![0.0; SIMILARITY_FEATURE_COUNT],
            std: vec![1.0; SIMILARITY_FEATURE_COUNT],
            mappings: vec![HashMapping {
                name: name.to_string(),
                description: String::new(),
                feature_names: mapping_features.iter().map(|s| s.to_string()).collect(),
                bits,
                weights,
                bias: vec![0.0; bits],
            }],
            metadata: serde_json::Value::Null,
        };
        model.validate().unwrap();
        model.refresh_model_id();
        model
    }

    fn size_bucket_model(bias: f64) -> SimilarityModel {
        let mut model = identity_model("size", &["content_size"], 1);
        model.mappings[0].bias[0] = bias;
        model.refresh_model_id();
        model
    }

    fn features_with(overrides: &[(&str, f32)]) -> Vec<f32> {
        let mut v = vec![0.0f32; SIMILARITY_FEATURE_COUNT];
        for (name, value) in overrides {
            v[feature_index(name)] = *value;
        }
        v
    }

    fn features64_with(overrides: &[(&str, f64)]) -> Vec<f64> {
        let mut v = vec![0.0f64; SIMILARITY_FEATURE_COUNT];
        for (name, value) in overrides {
            v[feature_index(name)] = *value;
        }
        v
    }

    #[test]
    fn mapping_specs_cover_the_four_feature_groups() {
        let specs = default_mapping_specs(32);
        assert_eq!(specs.len(), 4);
        assert_eq!(
            specs.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            vec!["structure", "content", "strings", "api_url"]
        );
        assert_eq!(specs[0].feature_names.len(), 28);
        assert_eq!(specs[1].feature_names.len(), 20);
        assert_eq!(specs[2].feature_names.len(), 33);
        assert_eq!(specs[3].feature_names.len(), 71);
        for s in &specs {
            assert_eq!(s.bits, 32);
            for name in &s.feature_names {
                assert!(feature_index(name) < SIMILARITY_FEATURE_COUNT);
            }
        }
        let only = mapping_specs_for_groups(&["api_url".into(), "strings".into()], 128).unwrap();
        assert_eq!(only.len(), 2);
        assert_eq!(only[0].name, "api_url");
        assert_eq!(only[0].bits, 64);
        assert_eq!(only[1].name, "strings");
        assert!(mapping_specs_for_groups(&["nope".into()], 32).is_err());
        assert_eq!(
            mapping_specs_for_groups(&["all".into()], 16).unwrap().len(),
            4
        );
    }

    #[test]
    fn hash_packs_bits_from_sign_of_linear_projection() {
        let model = identity_model("structure", &["pe_is_pe", "pe_is_64bit", "pe_is_dll"], 4);
        let f = features64_with(&[("pe_is_pe", 2.0), ("pe_is_64bit", -1.0), ("pe_is_dll", 3.0)]);
        // bits 0 and 2 set (positive), bit 1 clear (negative), bit 3 set (0 >= 0).
        let hashes = model.hash_feature_values(&f).unwrap();
        assert_eq!(hashes.get("structure").copied(), Some(0b1101));
        // Boundaries are inclusive: an all-zero vector sets every bit (scores 0).
        let zero = vec![0.0f64; SIMILARITY_FEATURE_COUNT];
        assert_eq!(
            model.hash_feature_values(&zero).unwrap()["structure"],
            0b1111
        );
        // f32 extractor vectors are widened to f64 before normalization/projection.
        let f32v: Vec<f32> = f.iter().map(|&x| x as f32).collect();
        assert_eq!(model.hash_features(&f32v).unwrap(), hashes);
        // Hash of raw bytes goes through the same extractor pipeline.
        let bytes_hashes = model.hash_bytes(b"not a pe").unwrap();
        assert!(bytes_hashes.contains_key("structure"));
        assert!(model.hash_feature_values(&f[..10]).is_err());
        let mut nan = f.clone();
        nan[7] = f64::NAN;
        assert!(model.hash_feature_values(&nan).is_err());
    }

    #[test]
    fn normalization_is_f64_in_feature_order() {
        let mut model = identity_model("structure", &["pe_is_pe", "pe_is_64bit"], 2);
        model.mean[0] = 1.0;
        model.std[0] = 2.0;
        model.mean[1] = 2.0;
        model.std[1] = 0.5;
        model.refresh_model_id();
        let at_mean = features64_with(&[("pe_is_pe", 1.0), ("pe_is_64bit", 2.0)]);
        assert_eq!(
            model.hash_feature_values(&at_mean).unwrap()["structure"],
            0b11
        );
        let below = features64_with(&[("pe_is_pe", 0.999), ("pe_is_64bit", 1.999)]);
        assert_eq!(model.hash_feature_values(&below).unwrap()["structure"], 0);
        let mixed = features64_with(&[("pe_is_pe", 0.999), ("pe_is_64bit", 2.001)]);
        assert_eq!(
            model.hash_feature_values(&mixed).unwrap()["structure"],
            0b10
        );
    }

    /// Mirrors `_parity_model()` / `run_self_test()` in
    /// `hydradragon_ml_models/train_similarity_hash.py`: both sides must produce the
    /// same fingerprint and the same packed hashes for the same input features.
    #[test]
    fn python_parity_model_fingerprint_and_hashes() {
        let mut mean = vec![0.0f64; SIMILARITY_FEATURE_COUNT];
        let mut std = vec![1.0f64; SIMILARITY_FEATURE_COUNT];
        mean[0] = 0.25;
        std[0] = 0.5;
        mean[28] = 1.0;
        std[28] = 2.0;
        let model = SimilarityModel {
            format: SIMILARITY_MODEL_FORMAT.to_string(),
            model_id: String::new(),
            feature_names: all_feature_names(),
            feature_count: SIMILARITY_FEATURE_COUNT,
            mean,
            std,
            mappings: vec![
                HashMapping {
                    name: "structure".into(),
                    description: String::new(),
                    feature_names: vec![
                        "pe_is_pe".into(),
                        "pe_is_64bit".into(),
                        "pe_is_dll".into(),
                    ],
                    bits: 4,
                    weights: vec![
                        vec![1.0, 0.0, 0.0],
                        vec![0.0, 1.0, 0.0],
                        vec![0.5, 0.5, 0.0],
                        vec![0.0, 0.0, 1.0],
                    ],
                    bias: vec![0.0, -0.5, 0.0, 0.3],
                },
                HashMapping {
                    name: "content".into(),
                    description: String::new(),
                    feature_names: vec!["content_size".into(), "content_entropy".into()],
                    bits: 3,
                    weights: vec![vec![1.0, 0.0], vec![0.0, 1.0], vec![1.0, 1.0]],
                    bias: vec![0.0, 0.0, -1.0],
                },
            ],
            metadata: serde_json::json!({"trainer": "parity-self-test"}),
        };
        model.validate().unwrap();
        assert_eq!(
            model.fingerprint(),
            "ad919501a749054a0ab39ce08e9c7994ddbf47803d58c184bb927df7b3fd1fab"
        );
        // Zero description strings, feature subset order, row-major weights and
        // f64 normalization all enter the fingerprint: changing any breaks parity.
        let f = features64_with(&[
            ("pe_is_pe", 0.25),
            ("pe_is_64bit", 0.25),
            ("pe_is_dll", -0.4),
            ("content_size", 1.0),
            ("content_entropy", 0.5),
        ]);
        let hashes = model.hash_feature_values(&f).unwrap();
        assert_eq!(hashes.get("structure").copied(), Some(0b0101));
        assert_eq!(hashes.get("content").copied(), Some(0b011));
    }

    #[test]
    fn validate_rejects_malformed_models() {
        let good = identity_model("structure", &["pe_is_pe"], 2);
        good.validate().unwrap();
        let cases: Vec<(&str, SimilarityModel)> = vec![
            ("format", {
                let mut m = good.clone();
                m.format = "other".into();
                m
            }),
            ("feature_count", {
                let mut m = good.clone();
                m.feature_count -= 1;
                m
            }),
            ("feature_names", {
                let mut m = good.clone();
                m.feature_names[0] = "wrong".into();
                m
            }),
            ("mean_len", {
                let mut m = good.clone();
                m.mean.pop();
                m
            }),
            ("std_zero", {
                let mut m = good.clone();
                m.std[3] = 0.0;
                m
            }),
            ("std_negative", {
                let mut m = good.clone();
                m.std[3] = -1.0;
                m
            }),
            ("no_mappings", {
                let mut m = good.clone();
                m.mappings.clear();
                m
            }),
            ("empty_name", {
                let mut m = good.clone();
                m.mappings[0].name = " ".into();
                m
            }),
            ("duplicate_mapping", {
                let mut m = good.clone();
                m.mappings.push(m.mappings[0].clone());
                m
            }),
            ("bits_zero", {
                let mut m = good.clone();
                m.mappings[0].bits = 0;
                m
            }),
            ("bits_too_many", {
                let mut m = good.clone();
                m.mappings[0].bits = 65;
                m
            }),
            ("unknown_feature", {
                let mut m = good.clone();
                m.mappings[0].feature_names = vec!["nope".into()];
                m
            }),
            ("duplicate_feature", {
                let mut m = good.clone();
                m.mappings[0].feature_names = vec!["pe_is_pe".into(), "pe_is_pe".into()];
                m.mappings[0].weights = vec![vec![0.0, 0.0]; 2];
                m
            }),
            ("weights_rows", {
                let mut m = good.clone();
                m.mappings[0].weights.pop();
                m
            }),
            ("weight_cols", {
                let mut m = good.clone();
                m.mappings[0].weights[0].push(1.0);
                m
            }),
            ("bias_len", {
                let mut m = good.clone();
                m.mappings[0].bias.pop();
                m
            }),
            ("non_finite_weight", {
                let mut m = good.clone();
                m.mappings[0].weights[0][0] = f64::INFINITY;
                m
            }),
            ("non_finite_bias", {
                let mut m = good.clone();
                m.mappings[0].bias[0] = f64::NAN;
                m
            }),
        ];
        for (label, m) in cases {
            assert!(m.validate().is_err(), "{label} should be rejected");
        }
    }

    #[test]
    fn model_save_load_round_trip_and_fingerprint() {
        let dir = TempDir::new("model");
        let mut model = identity_model("structure", &["pe_is_pe", "pe_is_64bit"], 2);
        model.mean[0] = 1.25;
        model.std[0] = 0.5;
        model.refresh_model_id();
        let fp = model.fingerprint();
        assert_eq!(model.model_id, fp);
        let path = dir.path().join(SIMILARITY_MODEL_FILE);
        save_model_file(&path, &model).unwrap();
        let loaded = load_model_file(&path).unwrap();
        assert_eq!(loaded, model);
        assert_eq!(loaded.model_id, fp);

        // A stale or tampered model_id is recomputed from the mapping weights.
        let mut json: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        json["model_id"] = serde_json::json!("0".repeat(64));
        fs::write(&path, serde_json::to_vec_pretty(&json).unwrap()).unwrap();
        let reloaded = load_model_file(&path).unwrap();
        assert_eq!(reloaded.model_id, fp);

        // Changing a weight changes the fingerprint.
        let mut changed = loaded.clone();
        changed.mappings[0].weights[0][0] += 0.25;
        assert_ne!(changed.fingerprint(), fp);
    }

    #[test]
    fn pairs_from_labels_balances_same_and_cross_label() {
        let mut labels = vec![Some(true); 8];
        labels.extend(vec![Some(false); 8]);
        labels.push(None);
        let pairs = pairs_from_labels(&labels, 100, 7);
        assert_eq!(pairs.len(), 100);
        let sim = pairs.iter().filter(|p| p.similar).count();
        let dis = pairs.len() - sim;
        assert_eq!(sim, 50);
        assert_eq!(dis, 50);
        let mut seen = HashSet::new();
        for p in &pairs {
            assert!(p.a < p.b);
            assert!(seen.insert((p.a, p.b)));
            assert_ne!(labels[p.a], None);
            assert_ne!(labels[p.b], None);
            if p.similar {
                assert_eq!(labels[p.a], labels[p.b]);
            } else {
                assert_ne!(labels[p.a], labels[p.b]);
            }
        }
        assert!(pairs_from_labels(&labels, 0, 7).is_empty());
        assert!(pairs_from_labels(&[Some(true)], 10, 7).is_empty());
    }

    #[test]
    fn trainer_learns_similar_and_dissimilar_pairs() {
        let mut rng = SplitMix64::new(0x5eed);
        let d_features = 8usize;
        let features_names: Vec<String> = similarity_feature_names()[0..d_features]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let mut features: Vec<Vec<f32>> = Vec::new();
        let mut labels: Vec<Option<bool>> = Vec::new();
        for _ in 0..16 {
            for &malicious in &[true, false] {
                let mut row = vec![0.0f32; SIMILARITY_FEATURE_COUNT];
                let base = if malicious { 1.0 } else { -1.0 };
                for j in 0..4 {
                    let noise = (rng.next_f64() - 0.5) * 0.6;
                    row[j] = (base + noise) as f32;
                }
                for j in 4..8 {
                    row[j] = ((rng.next_f64() - 0.5) * 0.3) as f32;
                }
                features.push(row);
                labels.push(Some(malicious));
            }
        }
        let pairs = pairs_from_labels(&labels, 256, 99);
        let cfg = SimilarityTrainConfig {
            mappings: vec![MappingSpec {
                name: "structure".into(),
                description: String::new(),
                feature_names: features_names,
                bits: 4,
            }],
            epochs: 30,
            lr: 0.05,
            batch_size: 16,
            seed: 1234,
        };
        let trained = train_similarity_model(&features, &pairs, &cfg).unwrap();
        assert!(
            trained.final_loss < trained.initial_loss * 0.5,
            "loss {} -> {}",
            trained.initial_loss,
            trained.final_loss
        );
        let mut sim_ok = 0usize;
        let mut sim_total = 0usize;
        let mut dis_ok = 0usize;
        let mut dis_total = 0usize;
        for p in &pairs {
            let ha = trained.model.hash_features(&features[p.a]).unwrap();
            let hb = trained.model.hash_features(&features[p.b]).unwrap();
            let equal = ha == hb;
            if p.similar {
                sim_total += 1;
                if equal {
                    sim_ok += 1;
                }
            } else {
                dis_total += 1;
                if !equal {
                    dis_ok += 1;
                }
            }
        }
        assert!(
            sim_ok * 10 >= sim_total * 8,
            "similar pairs collide {sim_ok}/{sim_total}"
        );
        assert!(
            dis_ok * 10 >= dis_total * 8,
            "dissimilar pairs separate {dis_ok}/{dis_total}"
        );
        // Validation against a malformed input.
        let mut bad_cfg = cfg.clone();
        bad_cfg.epochs = 0;
        assert!(train_similarity_model(&features, &pairs, &bad_cfg).is_err());
        assert!(train_similarity_model(&features, &[], &cfg).is_err());
    }

    #[test]
    fn store_purity_latest_wins_and_decisions() {
        let dir = TempDir::new("store");
        let store = SimilarityStore::load(dir.path().to_path_buf());
        assert!(!store.has_model());
        assert!(
            store
                .record_features(
                    &features_with(&[("content_size", 1.0)]),
                    1,
                    &sha(1),
                    "clean",
                    None
                )
                .unwrap()
                .is_none()
        );
        assert!(store.pre_detect(b"abc", &sha(1)).is_none());

        let model = size_bucket_model(-3.0);
        store.install_model(&model).unwrap();
        assert!(store.has_model());

        let q_low = features64_with(&[("content_size", 1.3)]);
        let q_high = features64_with(&[("content_size", 4.1)]);
        assert_eq!(
            store
                .lookup_feature_values(&q_low, None, 10)
                .unwrap()
                .decision,
            "unmatched"
        );

        // hash 0 (below the threshold): pure clean, but one/two samples are below the
        // minimum bucket support -> uncertain region, falls through to the engine.
        let clean1 = features_with(&[("content_size", 1.0)]);
        let clean2 = features_with(&[("content_size", 1.2)]);
        let clean3 = features_with(&[("content_size", 1.4)]);
        store
            .record_features(&clean1, 10, &sha(10), "clean", None)
            .unwrap();
        // The query itself counts as the bucket's only labelled member (1 < 3), so it
        // is low support and the neighbour list is empty.
        let self_only = store
            .lookup_feature_values(&q_low, Some(&sha(10)), 10)
            .unwrap();
        assert_eq!(self_only.decision, "hard");
        assert_eq!(self_only.clean_buckets, 0);
        assert_eq!(self_only.low_support_buckets, 1);
        assert!(self_only.matches.is_empty());
        assert!(self_only.early_hit().is_none());
        store
            .record_features(&clean2, 12, &sha(12), "clean", None)
            .unwrap();
        let r = store.lookup_feature_values(&q_low, None, 10).unwrap();
        assert_eq!(r.decision, "hard");
        assert_eq!(r.clean_buckets, 0);
        assert_eq!(r.low_support_buckets, 1);
        assert_eq!(r.matches.len(), 2);
        assert!(r.early_hit().is_none());
        store
            .record_features(&clean3, 14, &sha(14), "clean", None)
            .unwrap();
        let r = store.lookup_feature_values(&q_low, None, 10).unwrap();
        assert_eq!(r.decision, "clean");
        assert_eq!(r.matches.len(), 3);
        assert_eq!(r.clean_buckets, 1);
        assert_eq!(r.low_support_buckets, 0);
        let early = r.early_hit().unwrap();
        assert_eq!(early.verdict, "clean");
        assert_eq!(early.threat_name, None);
        assert_eq!(early.source, "similarity_hash");

        // hash 1 (above the threshold): pure malicious, again needing 3 samples before
        // the bucket is trusted for an early verdict.
        let mal1 = features_with(&[("content_size", 4.0)]);
        let mal2 = features_with(&[("content_size", 4.2)]);
        let mal3 = features_with(&[("content_size", 4.3)]);
        store
            .record_features(&mal1, 30, &sha(30), "malicious", Some("Trojan.Sim.Test"))
            .unwrap();
        store
            .record_features(&mal2, 31, &sha(31), "malicious", Some("Trojan.Sim.Test"))
            .unwrap();
        let r = store.lookup_feature_values(&q_high, None, 10).unwrap();
        assert_eq!(r.decision, "hard");
        assert_eq!(r.low_support_buckets, 1);
        assert_eq!(r.malicious_buckets, 0);
        assert!(r.early_hit().is_none());
        store
            .record_features(&mal3, 32, &sha(32), "malicious", Some("Trojan.Sim.Test"))
            .unwrap();
        let r = store.lookup_feature_values(&q_high, None, 10).unwrap();
        assert_eq!(r.decision, "malicious");
        assert_eq!(r.malicious_buckets, 1);
        assert_eq!(r.low_support_buckets, 0);
        assert_eq!(r.matches.len(), 3);
        let early = r.early_hit().unwrap();
        assert_eq!(early.verdict, "malicious");
        assert_eq!(early.threat_name.as_deref(), Some("Trojan.Sim.Test"));
        assert_eq!(early.score, 100.0);
        // Excluding the query SHA keeps the bucket purity and support (self label
        // counts) but leaves only the other neighbours in the list.
        let r = store
            .lookup_feature_values(&q_high, Some(&sha(30)), 10)
            .unwrap();
        assert_eq!(r.decision, "malicious");
        assert_eq!(r.matches.len(), 2);
        assert_eq!(r.matches[0].sha256, sha(31));
        assert_eq!(r.matches[1].sha256, sha(32));
        // Unknown SHA exclusion does not change anything.
        let r = store
            .lookup_feature_values(&q_high, Some(&sha(999)), 1)
            .unwrap();
        assert_eq!(r.matches.len(), 1);

        // A malicious sample in the clean bucket makes it mixed -> hard region.
        let mal_mixed = features_with(&[("content_size", 1.5)]);
        store
            .record_features(&mal_mixed, 13, &sha(13), "malicious", None)
            .unwrap();
        let r = store.lookup_feature_values(&q_low, None, 10).unwrap();
        assert_eq!(r.decision, "hard");
        assert!(r.early_hit().is_none());
        assert_eq!(r.mixed_buckets, 1);
        assert_eq!(r.matches.len(), 4);

        // Latest verdict wins for a SHA: relabel the malicious samples as clean; the
        // bucket stays mixed (hard) until all three agree on clean.
        store
            .record_features(&mal1, 30, &sha(30), "clean", None)
            .unwrap();
        let r = store.lookup_feature_values(&q_high, None, 10).unwrap();
        assert_eq!(r.decision, "hard");
        assert_eq!(r.mixed_buckets, 1);
        assert_eq!(store.entry(&sha(30)).unwrap().verdict, "clean");
        store
            .record_features(&mal2, 31, &sha(31), "clean", None)
            .unwrap();
        let r = store.lookup_feature_values(&q_high, None, 10).unwrap();
        assert_eq!(r.decision, "hard");
        assert_eq!(r.mixed_buckets, 1);
        store
            .record_features(&mal3, 32, &sha(32), "clean", None)
            .unwrap();
        let r = store.lookup_feature_values(&q_high, None, 10).unwrap();
        assert_eq!(r.decision, "clean");
        assert_eq!(r.matches.len(), 3);
        assert_eq!(r.clean_buckets, 1);

        let stats = store.stats();
        assert_eq!(stats.entries, 7);
        assert_eq!(stats.malicious_entries, 1);
        assert_eq!(stats.clean_entries, 6);
        assert_eq!(stats.index_lines, 10); // 7 distinct entries + 3 relabels
        assert_eq!(stats.stale_lines, 0);

        // Reload from SQLite: deduplicated to latest entry per SHA, same buckets.
        let reloaded = SimilarityStore::load(dir.path().to_path_buf());
        let st = reloaded.stats();
        assert_eq!(st.entries, 7);
        assert_eq!(st.index_lines, 7);
        assert_eq!(st.rejected_lines, 0);
        assert_eq!(st.stale_lines, 0);
        assert_eq!(reloaded.entry(&sha(30)).unwrap().verdict, "clean");
        assert_eq!(
            reloaded
                .lookup_feature_values(&q_high, None, 10)
                .unwrap()
                .decision,
            "clean"
        );

        // A new model invalidates every older index entry (different model_id).
        let new_model = size_bucket_model(-2.0);
        assert_ne!(new_model.model_id, model.model_id);
        reloaded.install_model(&new_model).unwrap();
        let st = reloaded.stats();
        assert_eq!(st.entries, 0);
        assert_eq!(st.stale_lines, 7);
        assert_eq!(
            reloaded
                .lookup_feature_values(&q_high, None, 10)
                .unwrap()
                .decision,
            "unmatched"
        );
    }

    #[test]
    fn record_bytes_and_pre_detect_use_extractor_features() {
        let dir = TempDir::new("bytes");
        let store = SimilarityStore::load(dir.path().to_path_buf());
        store.install_model(&size_bucket_model(-3.0)).unwrap();

        let short = b"0123456789"; // len 10: ln(11) ~ 2.398 < 3 -> hash 0
        let long = vec![b'A'; 30]; // len 30: ln(31) ~ 3.434 >= 3 -> hash 1
        let e_short = store
            .record_bytes(short, &sha(10), "clean", None)
            .unwrap()
            .unwrap();
        assert_eq!(e_short.hashes["size"], 0);
        let e_long = store
            .record_bytes(&long, &sha(30), "malicious", Some("Trojan.Sim.Test"))
            .unwrap()
            .unwrap();
        assert_eq!(e_long.hashes["size"], 1);

        // Two clean samples are still below the minimum support (3): pre-detect falls
        // through instead of answering early from a thin bucket.
        store
            .record_bytes(b"abcdefghijk", &sha(13), "clean", None)
            .unwrap()
            .unwrap();
        assert!(store.pre_detect(b"abcdefghijkl", &sha(12)).is_none());
        store
            .record_bytes(b"abcdefghijklm", &sha(14), "clean", None)
            .unwrap()
            .unwrap();
        store
            .record_bytes(b"abcdefghijkn", &sha(15), "clean", None)
            .unwrap()
            .unwrap();
        let clean_hit = store.pre_detect(b"abcdefghijkl", &sha(12)).unwrap();
        assert_eq!(clean_hit.verdict, "clean");
        assert_eq!(clean_hit.matched, 4);

        // Same for the malicious bucket: 3 labelled samples are needed (the long
        // sample above is already the first one).
        store
            .record_bytes(
                &vec![b'B'; 32],
                &sha(31),
                "malicious",
                Some("Trojan.Sim.Test"),
            )
            .unwrap()
            .unwrap();
        assert!(store.pre_detect(&vec![b'B'; 40], &sha(40)).is_none());
        store
            .record_bytes(
                &vec![b'B'; 34],
                &sha(32),
                "malicious",
                Some("Trojan.Sim.Test"),
            )
            .unwrap()
            .unwrap();
        store
            .record_bytes(
                &vec![b'B'; 36],
                &sha(33),
                "malicious",
                Some("Trojan.Sim.Test"),
            )
            .unwrap()
            .unwrap();
        let mal_hit = store.pre_detect(&vec![b'B'; 40], &sha(40)).unwrap();
        assert_eq!(mal_hit.verdict, "malicious");
        assert_eq!(mal_hit.threat_name.as_deref(), Some("Trojan.Sim.Test"));
        assert_eq!(mal_hit.matched, 4);

        // Non-binary verdicts are not indexed.
        assert!(
            store
                .record_bytes(b"zzz", &sha(11), "suspicious", None)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .record_bytes(b"zzz", &sha(12), "possible_clean", None)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .record_bytes(b"zzz", "not-a-sha", "clean", None)
                .is_err()
        );

        // A clean sample in the malicious bucket makes it mixed -> hard region.
        store
            .record_bytes(&vec![b'C'; 35], &sha(35), "clean", None)
            .unwrap();
        assert!(store.pre_detect(&vec![b'D'; 50], &sha(50)).is_none());

        // Re-recording an identical entry does not append a line.
        let lines = store.stats().index_lines;
        store.record_bytes(short, &sha(10), "clean", None).unwrap();
        assert_eq!(store.stats().index_lines, lines);

        // Index survives a reload.
        let reloaded = SimilarityStore::load(dir.path().to_path_buf());
        assert_eq!(reloaded.entry(&sha(10)).unwrap().hashes["size"], 0);
        assert_eq!(reloaded.entry(&sha(30)).unwrap().verdict, "malicious");
        assert_eq!(reloaded.stats().entries, 9);
        let clean_hit = reloaded.pre_detect(b"abcdefghijkl", &sha(42)).unwrap();
        assert_eq!(clean_hit.verdict, "clean");
        assert_eq!(clean_hit.matched, 4);
        // The high bucket is still mixed after the reload, so a long file falls through.
        assert!(reloaded.pre_detect(&vec![b'B'; 40], &sha(41)).is_none());
    }

    fn consensus_model() -> SimilarityModel {
        let mut model = size_bucket_model(-3.0);
        model.mappings.push(HashMapping {
            name: "strings".into(),
            description: String::new(),
            feature_names: vec!["strings_ascii_count".into(), "strings_utf16_count".into()],
            bits: 2,
            weights: vec![vec![1.0, 0.0], vec![0.0, 1.0]],
            bias: vec![-3.0, -3.0],
        });
        model.validate().unwrap();
        model.refresh_model_id();
        model
    }

    #[test]
    fn store_requires_min_support_and_multi_mapping_consensus() {
        let dir = TempDir::new("consensus");
        let store = SimilarityStore::load(dir.path().to_path_buf());
        store.install_model(&consensus_model()).unwrap();

        let q_clean = features64_with(&[
            ("content_size", 1.0),
            ("strings_ascii_count", 1.0),
            ("strings_utf16_count", 1.0),
        ]);
        let q_mal = features64_with(&[
            ("content_size", 4.0),
            ("strings_ascii_count", 4.0),
            ("strings_utf16_count", 1.0),
        ]);

        // Both mappings hit pure clean buckets, but 2 samples are below min support.
        let clean = features_with(&[
            ("content_size", 1.0),
            ("strings_ascii_count", 1.0),
            ("strings_utf16_count", 1.0),
        ]);
        store
            .record_features(&clean, 10, &sha(100), "clean", None)
            .unwrap();
        store
            .record_features(&clean, 11, &sha(101), "clean", None)
            .unwrap();
        let r = store.lookup_feature_values(&q_clean, None, 10).unwrap();
        assert_eq!(r.decision, "hard");
        assert_eq!(r.clean_buckets, 0);
        assert_eq!(r.low_support_buckets, 2);
        assert_eq!(r.matches.len(), 2);
        assert!(r.early_hit().is_none());
        store
            .record_features(&clean, 12, &sha(102), "clean", None)
            .unwrap();
        let r = store.lookup_feature_values(&q_clean, None, 10).unwrap();
        assert_eq!(r.decision, "clean");
        assert_eq!(r.clean_buckets, 2);
        assert_eq!(r.low_support_buckets, 0);
        let early = r.early_hit().unwrap();
        assert_eq!(early.verdict, "clean");
        assert_eq!(early.mappings, vec!["size", "strings"]);

        // Malicious samples hash to bit 1 of both mappings.
        let mal = features_with(&[
            ("content_size", 4.0),
            ("strings_ascii_count", 4.0),
            ("strings_utf16_count", 1.0),
        ]);
        for (i, s) in [(200u64, 20u64), (201, 21), (202, 22)] {
            store
                .record_features(&mal, s, &sha(i), "malicious", Some("Trojan.Consensus"))
                .unwrap();
        }
        // Both mappings agree on malicious -> early verdict.
        let r = store.lookup_feature_values(&q_mal, None, 10).unwrap();
        assert_eq!(r.decision, "malicious");
        assert_eq!(r.malicious_buckets, 2);
        assert_eq!(r.low_support_buckets, 0);
        assert_eq!(r.matches.len(), 3);
        let early = r.early_hit().unwrap();
        assert_eq!(early.verdict, "malicious");
        assert_eq!(early.threat_name.as_deref(), Some("Trojan.Consensus"));
        assert_eq!(early.mappings, vec!["size", "strings"]);

        // Only one mapping hits a supported pure bucket (the strings hash is unmatched):
        // a single mapping is not enough for a multi-mapping model.
        let q_one_hit = features64_with(&[
            ("content_size", 4.0),
            ("strings_ascii_count", 4.0),
            ("strings_utf16_count", 4.0),
        ]);
        let r = store.lookup_feature_values(&q_one_hit, None, 10).unwrap();
        assert_eq!(r.decision, "hard");
        assert_eq!(r.malicious_buckets, 1);
        assert_eq!(r.clean_buckets, 0);
        assert_eq!(r.low_support_buckets, 0);
        assert_eq!(r.matches.len(), 3);
        assert!(
            r.matches
                .iter()
                .all(|m| m.mappings == vec!["size".to_string()])
        );
        assert!(r.early_hit().is_none());

        // The two mappings disagree (clean vs malicious) -> hard region.
        let q_disagree = features64_with(&[
            ("content_size", 1.0),
            ("strings_ascii_count", 4.0),
            ("strings_utf16_count", 1.0),
        ]);
        let r = store.lookup_feature_values(&q_disagree, None, 10).unwrap();
        assert_eq!(r.decision, "hard");
        assert_eq!(r.clean_buckets, 1);
        assert_eq!(r.malicious_buckets, 1);
        assert_eq!(r.mixed_buckets, 0);
        assert!(r.early_hit().is_none());

        // An under-supported pure bucket in another mapping blocks an otherwise valid
        // consensus vote (risky/uncertain region falls through). The clean sample lands
        // in the already-supported clean size bucket, but opens a 1-sample strings
        // bucket (hash 3) that q_one_hit also hashes to.
        let risky = features_with(&[
            ("content_size", 1.0),
            ("strings_ascii_count", 4.0),
            ("strings_utf16_count", 4.0),
        ]);
        store
            .record_features(&risky, 30, &sha(300), "clean", None)
            .unwrap();
        let r = store.lookup_feature_values(&q_one_hit, None, 10).unwrap();
        assert_eq!(r.decision, "hard");
        assert_eq!(r.malicious_buckets, 1);
        assert_eq!(r.clean_buckets, 0);
        assert_eq!(r.low_support_buckets, 1);
        assert!(r.early_hit().is_none());
    }
}
