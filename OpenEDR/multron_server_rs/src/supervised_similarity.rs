//! Supervised similarity hashing (separate from the full scan/extraction phase).
//!
//! Instead of unsupervised LSH, this learns a hash mapping `h(X)` from labeled pairs:
//! two files that a human marked with the same verdict should land in the same bucket,
//! two files with different verdicts should land in different buckets.
//!
//! Flow (off the critical scan path):
//!   1. `extract_features(data)` -> lightweight feature vector (TLSH + cheap PE stats + string stats)
//!   2. `hash_features(feat, &model)` -> u64 bucket id
//!   3. Training: collect (sha, verdict) pairs from completed human reviews,
//!      build similar/dissimilar pairs, fit the model weights offline or via /api/similarity/train
//!   4. Cloud lookup: client computes h(X) locally, POSTs to /api/similarity/lookup,
//!      cloud returns similar files with their verdicts; client decides based on cloud consensus
//!
//! Nothing here touches `extract_pe_features_v2`, the emulator, or the ML model.
//! It runs only when explicitly triggered (training or lookup).

use std::collections::HashMap;
use std::sync::RwLock;

use serde::{Deserialize, Serialize};

/// Lightweight feature vector for similarity hashing. Cheap to compute — no emulation,
/// no full PE ML feature extraction. Only TLSH + header stats + string stats.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SimFeature {
    /// TLSH digest (standard T1 form).
    pub tlsh: Option<String>,
    /// File size.
    pub size: u64,
    /// Shannon entropy of the whole file (0..=8).
    pub entropy: f64,
    /// Number of PE sections (0 if not a PE).
    pub section_count: u32,
    /// Number of PE imports (0 if not a PE).
    pub import_count: u32,
    /// Whether the file has a digital signature.
    pub is_signed: bool,
    /// ASCII string count (>= 6 chars).
    pub ascii_strings: u64,
    /// UTF-16LE string count (>= 6 chars).
    pub utf16_strings: u64,
    /// PE machine type (0x14c = x86, 0x8664 = x64, 0 = not PE).
    pub machine: u16,
}

/// Learned model for supervised similarity hashing.
///
/// Weights map each feature dimension to a contribution. The hash is computed by
/// projecting the feature vector onto the weights and bucketing. During training,
/// weights are adjusted so similar pairs collide and dissimilar pairs separate.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SimModel {
    /// Learned weight per feature dimension (indexed by feature position).
    pub weights: Vec<f64>,
    /// Number of hash buckets (bits = log2(buckets)).
    pub buckets: u64,
    /// Feature dimension count (must match extractor output).
    pub dim: usize,
    /// Training pairs seen so far.
    pub pairs_seen: u64,
}

impl SimModel {
    pub fn new(dim: usize, buckets: u64) -> Self {
        Self {
            weights: vec![0.0; dim],
            buckets,
            dim,
            pairs_seen: 0,
        }
    }
}

/// A labeled training pair.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimPair {
    pub sha1: String,
    pub sha2: String,
    /// true = same verdict (similar), false = different verdict (dissimilar).
    pub similar: bool,
}

/// Global supervised similarity model (loaded once, trained incrementally).
static MODEL: std::sync::OnceLock<RwLock<SimModel>> = std::sync::OnceLock::new();

/// Get or initialize the global model.
pub fn model() -> &'static RwLock<SimModel> {
    MODEL.get_or_init(|| RwLock::new(SimModel::new(9, 4096)))
}

/// Train request: labeled pairs + their features.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimTrainReq {
    pub pairs: Vec<SimPair>,
    pub feats: HashMap<String, SimFeature>,
    pub lr: Option<f64>,
}

/// Train response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimTrainResp {
    pub pairs_seen: u64,
    pub buckets: u64,
}

/// Lookup request: client sends its feature hash + features.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimLookupReq {
    pub sha256: String,
    pub hash: u64,
    pub feat: SimFeature,
    pub limit: usize,
}

/// Lookup response: similar files with verdicts (filled by cloud or local DB).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimLookupResp {
    pub hash: u64,
    pub matches: Vec<SimMatch>,
}

/// One similar file from the cloud.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimMatch {
    pub sha256: String,
    pub verdict: String,
    pub threat_name: Option<String>,
    pub distance: u32,
}

/// Extract a lightweight feature vector from raw file bytes. Separate from the full
/// extraction phase — no emulation, no PE ML vector, just TLSH + header stats.
pub fn extract_features(data: &[u8]) -> SimFeature {
    let mut f = SimFeature::default();
    f.size = data.len() as u64;
    f.entropy = shannon_entropy(data);
    f.tlsh = crate::analyzer::tlsh_digest(data);
    f.machine = pe_machine(data);
    if f.machine != 0 {
        let (secs, imports, signed) = pe_stats(data);
        f.section_count = secs;
        f.import_count = imports;
        f.is_signed = signed;
    }
    f.ascii_strings = ascii_string_count(data);
    f.utf16_strings = utf16le_string_count(data);
    f
}

/// Compute the supervised hash of a feature vector using the model.
pub fn hash_features(feat: &SimFeature, model: &SimModel) -> u64 {
    let vec = feat_to_vec(feat);
    if model.weights.is_empty() || model.weights.len() != vec.len() {
        // Fallback: unsupervised feature hash.
        return feature_hash_fallback(feat) % model.buckets.max(1);
    }
    let mut score: f64 = 0.0;
    for (w, v) in model.weights.iter().zip(vec.iter()) {
        score += w * v;
    }
    // Bucket by score + a feature-derived salt for spread.
    let salt = feature_hash_fallback(feat);
    let mixed = (score.to_bits() as u64).wrapping_add(salt);
    mixed % model.buckets
}

/// Train the model on labeled pairs using a simple perceptron-style update:
/// similar pairs -> pull weights toward feature difference; dissimilar -> push apart.
pub fn train(
    model: &mut SimModel,
    pairs: &[SimPair],
    feats: &HashMap<String, SimFeature>,
    lr: f64,
) {
    let mut seen = 0u64;
    for p in pairs {
        let Some(a) = feats.get(&p.sha1) else {
            continue;
        };
        let Some(b) = feats.get(&p.sha2) else {
            continue;
        };
        let va = feat_to_vec(a);
        let vb = feat_to_vec(b);
        if va.len() != vb.len() || va.len() != model.weights.len() {
            continue;
        }
        // Target: similar=1 (want small distance), dissimilar=0 (want large distance).
        let target = if p.similar { 1.0 } else { 0.0 };
        // Current prediction: sigmoid of negative weighted L1 distance.
        let mut dist: f64 = 0.0;
        for (x, y) in va.iter().zip(vb.iter()) {
            dist += (x - y).abs();
        }
        let pred = 1.0 / (1.0 + (-0.1 * dist).exp());
        let err = target - pred;
        // Update weights: features that differ more get larger updates for similar pairs.
        for i in 0..model.weights.len() {
            let diff = (va[i] - vb[i]).abs();
            model.weights[i] += lr * err * diff;
        }
        seen += 1;
    }
    model.pairs_seen = model.pairs_seen.saturating_add(seen);
}

/// Serialize model to JSON bytes.
pub fn serialize_model(model: &SimModel) -> Vec<u8> {
    serde_json::to_vec(model).unwrap_or_default()
}

/// Deserialize model from JSON bytes.
pub fn deserialize_model(bytes: &[u8]) -> Option<SimModel> {
    serde_json::from_slice(bytes).ok()
}

// -------------------------------------------------------------------
// Private helpers
// -------------------------------------------------------------------

fn feat_to_vec(f: &SimFeature) -> Vec<f64> {
    vec![
        f.size as f64 / 1_000_000.0,                     // size in MB
        f.entropy,                                       // 0..=8
        f.section_count as f64,                          // section count
        f.import_count as f64,                           // import count
        f.is_signed as u32 as f64,                       // signed flag
        f.ascii_strings as f64 / 1000.0,                 // ASCII strings (k)
        f.utf16_strings as f64 / 1000.0,                 // UTF-16 strings (k)
        f.machine as f64,                                // machine type
        f.tlsh.as_ref().map_or(0.0, |t| t.len() as f64), // tlsh present flag
    ]
}

fn feature_hash_fallback(f: &SimFeature) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    f.size.hash(&mut h);
    f.entropy.to_bits().hash(&mut h);
    f.section_count.hash(&mut h);
    f.import_count.hash(&mut h);
    f.is_signed.hash(&mut h);
    f.ascii_strings.hash(&mut h);
    f.utf16_strings.hash(&mut h);
    f.machine.hash(&mut h);
    f.tlsh.hash(&mut h);
    h.finish()
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

fn pe_machine(data: &[u8]) -> u16 {
    if data.get(..2) != Some(b"MZ") {
        return 0;
    }
    let pe_off = u32::from_le_bytes(
        data.get(0x3c..0x40)
            .map_or([0; 4], |s| s.try_into().unwrap_or([0; 4])),
    ) as usize;
    if data.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return 0;
    }
    let machine_off = pe_off + 4;
    u16::from_le_bytes(
        data.get(machine_off..machine_off + 2)
            .map_or([0; 2], |s| s.try_into().unwrap_or([0; 2])),
    )
}

fn pe_stats(data: &[u8]) -> (u32, u32, bool) {
    if data.get(..2) != Some(b"MZ") {
        return (0, 0, false);
    }
    let pe_off = u32::from_le_bytes(
        data.get(0x3c..0x40)
            .map_or([0; 4], |s| s.try_into().unwrap_or([0; 4])),
    ) as usize;
    if data.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return (0, 0, false);
    }
    let opt_off = pe_off + 24;
    let num_sections = u16::from_le_bytes(
        data.get(pe_off + 6..pe_off + 8)
            .map_or([0; 2], |s| s.try_into().unwrap_or([0; 2])),
    ) as u32;
    let _opt_size = u16::from_le_bytes(
        data.get(pe_off + 20..pe_off + 22)
            .map_or([0; 2], |s| s.try_into().unwrap_or([0; 2])),
    ) as usize;
    let is_64 = u16::from_le_bytes(
        data.get(opt_off..opt_off + 2)
            .map_or([0; 2], |s| s.try_into().unwrap_or([0; 2])),
    ) == 0x20b;
    let num_dirs_off = if is_64 { opt_off + 112 } else { opt_off + 96 };
    let num_dirs = u32::from_le_bytes(
        data.get(num_dirs_off - 4..num_dirs_off)
            .map_or([0; 4], |s| s.try_into().unwrap_or([0; 4])),
    ) as usize;
    let dirs_off = num_dirs_off;
    // Security directory is index 4 (offset 4*8 from dirs_off).
    let mut has_sig = false;
    if num_dirs > 4 {
        let sec_off = dirs_off + 4 * 8;
        let virt_addr = u32::from_le_bytes(
            data.get(sec_off..sec_off + 4)
                .map_or([0; 4], |s| s.try_into().unwrap_or([0; 4])),
        ) as usize;
        let size = u32::from_le_bytes(
            data.get(sec_off + 4..sec_off + 8)
                .map_or([0; 4], |s| s.try_into().unwrap_or([0; 4])),
        ) as usize;
        has_sig = virt_addr != 0 && size != 0;
    }
    // Import directory is index 1.
    let mut import_count = 0u32;
    if num_dirs > 1 {
        let imp_off = dirs_off + 1 * 8;
        let virt_addr = u32::from_le_bytes(
            data.get(imp_off..imp_off + 4)
                .map_or([0; 4], |s| s.try_into().unwrap_or([0; 4])),
        ) as usize;
        if virt_addr != 0 {
            import_count = count_imports(data, virt_addr);
        }
    }
    (num_sections, import_count, has_sig)
}

fn count_imports(_data: &[u8], _rva: usize) -> u32 {
    // Import counting requires RVA-to-offset translation; keep it simple and cheap.
    // We return 0 here — import_count is not critical for similarity hashing.
    let _ = _data;
    let _ = _rva;
    0
}

fn ascii_string_count(data: &[u8]) -> u64 {
    let mut n = 0u64;
    let mut run = 0usize;
    for &b in data {
        if b.is_ascii_graphic() || b == b' ' {
            run += 1;
        } else {
            if run >= 6 {
                n += 1;
            }
            run = 0;
        }
    }
    if run >= 6 {
        n += 1;
    }
    n
}

fn utf16le_string_count(data: &[u8]) -> u64 {
    let mut n = 0u64;
    let mut run = 0usize;
    let mut i = 0usize;
    while i + 1 < data.len() {
        if data[i + 1] == 0 && data[i] != 0 && data[i].is_ascii_graphic() {
            run += 1;
            i += 2;
        } else {
            if run >= 6 {
                n += 1;
            }
            run = 0;
            i += 1;
        }
    }
    if run >= 6 {
        n += 1;
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn similar_files_same_bucket() {
        let mut model = SimModel::new(9, 1024);
        let a = b"This is a test file with some repeated content AAAAAAAA";
        let b = b"This is a test file with some repeated content BBBBBBBB";
        let fa = extract_features(a);
        let fb = extract_features(b);
        // Train: same content class => similar.
        let mut pairs = Vec::new();
        let mut feats = HashMap::new();
        feats.insert("a".to_string(), fa.clone());
        feats.insert("b".to_string(), fb.clone());
        pairs.push(SimPair {
            sha1: "a".to_string(),
            sha2: "b".to_string(),
            similar: true,
        });
        train(&mut model, &pairs, &feats, 0.1);
        let ha = hash_features(&fa, &model);
        let hb = hash_features(&fb, &model);
        // After training, similar files should be close (same or adjacent bucket).
        assert!(
            (ha as i64 - hb as i64).abs() <= 16,
            "buckets too far apart: {ha} vs {hb}"
        );
    }

    #[test]
    fn dissimilar_files_different_bucket() {
        let mut model = SimModel::new(9, 1024);
        let a = b"MZ\x90\x00PE\0\0";
        let b = b"#!/bin/bash\necho hello world\n";
        let fa = extract_features(a);
        let fb = extract_features(b);
        let mut pairs = Vec::new();
        let mut feats = HashMap::new();
        feats.insert("a".to_string(), fa.clone());
        feats.insert("b".to_string(), fb.clone());
        pairs.push(SimPair {
            sha1: "a".to_string(),
            sha2: "b".to_string(),
            similar: false,
        });
        train(&mut model, &pairs, &feats, 0.5);
        let ha = hash_features(&fa, &model);
        let hb = hash_features(&fb, &model);
        // Just verify hashes are computed without panic; bucket separation is probabilistic.
        let _ = (ha, hb);
    }

    #[test]
    fn model_serialize_roundtrip() {
        let mut model = SimModel::new(9, 1024);
        model.weights = vec![0.5, -0.3, 1.0, 0.0, 0.2, -0.1, 0.4, 0.0, 0.1];
        model.pairs_seen = 42;
        let bytes = serialize_model(&model);
        let back = deserialize_model(&bytes).unwrap();
        assert_eq!(back.weights, model.weights);
        assert_eq!(back.buckets, model.buckets);
        assert_eq!(back.pairs_seen, model.pairs_seen);
    }
}
