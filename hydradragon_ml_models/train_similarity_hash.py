#!/usr/bin/env python3
"""Supervised similarity hashing trainer (Kaspersky-style pre-detect stage).

Trains one or more hash mappings h(X) from labelled pairs [X1, X2] with a similarity
label Y:

    similar pair (Y = 1)     -> the two files should hash identically (same bucket)
    dissimilar pair (Y = 0)  -> the two files should hash differently

Features are the lightweight 152-dimensional vector of
`openedr_static ml/similarity_features.rs`, extracted with
`pe_feature_dump --similarity` (no emulation, no unpacking, no heavy PE vector).
The deployed model is `similarity_hash/model.json` loaded by `multron_server_rs`,
which hashes files with the exact same math and uses the labelled buckets as the
stage-1 pre-detect (pure malicious / pure clean buckets answer early; mixed and
unmatched files fall through to the full scan engine).

Per pair and mapping:
    p1_k = sigmoid(w_k . x1 + b_k),  p2_k = sigmoid(w_k . x2 + b_k)
    q_k  = p1_k * p2_k + (1 - p1_k) * (1 - p2_k)     (bit agreement probability)
    P    = prod_k q_k                                 (full hash collision probability)
    loss = -log(P)       if similar
           -log(1 - P)   if dissimilar
Optimized with Adam. Inference is the deterministic sign of every linear projection
(score >= 0 -> bit 1), accumulated in f64 in feature order, matching
`OpenEDR/multron_server_rs/src/supervised_similarity.rs` bit for bit.

By default pairs are built from the labels: same label = similar, cross label =
dissimilar (balanced, deterministic). An explicit JSONL pair file can be supplied.
"""

import argparse
import csv
import gc
import glob
import hashlib
import json
import math
import os
import shutil
import struct
import subprocess
import sys

import joblib
import numpy as np

import dataset_paths

SIMILARITY_MODEL_FORMAT = "hydradragon-similarity-hash-v1"
SIMILARITY_DIR_NAME = "similarity_hash"
SIMILARITY_MODEL_FILE = "model.json"
SIMILARITY_INDEX_FILE = "index.jsonl"
SIMILARITY_FEATURE_COUNT = 152
DEFAULT_BITS = 32
DEFAULT_EPOCHS = 12
DEFAULT_LR = 0.02
DEFAULT_BATCH_SIZE = 256
DEFAULT_MAX_PAIRS = 100_000
DEFAULT_SEED = 0x4859_4452_4147_4F4E  # "HYDRAGON"
EPS_Q = 1e-12
MASK64 = (1 << 64) - 1

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PE_DUMP_EXE = os.path.join(BASE_DIR, "pe_feature_dump", "target", "release", "pe_feature_dump.exe")
UNICORN_DIR = os.path.normpath(os.path.join(BASE_DIR, "..", "OpenMalwareScannerPortable"))

# Kept in the same order as SIMILARITY_FEATURE_NAMES in ml/similarity_features.rs.
SIMILARITY_FEATURE_NAMES = [
    # ---- structure (0..28)
    "pe_is_pe", "pe_is_64bit", "pe_is_dll", "pe_is_dotnet", "pe_has_signature",
    "pe_subsystem", "pe_dll_characteristics", "pe_section_count",
    "pe_sections_exec", "pe_sections_write", "pe_sections_exec_write",
    "pe_sections_named_standard", "pe_section_entropy_mean",
    "pe_section_entropy_max", "pe_section_entropy_min",
    "pe_sections_high_entropy", "pe_overlay_ratio", "pe_overlay_size",
    "pe_import_dll_count", "pe_import_func_count", "pe_import_ordinal_count",
    "pe_export_count", "pe_resource_present", "pe_resource_size",
    "pe_debug_count", "pe_tls_present", "pe_reloc_table_size", "pe_clr_size",
    # ---- content (28..48)
    "content_size", "content_entropy", "content_printable_ratio",
    "content_zero_ratio", "content_high_ratio", "content_letter_ratio",
    "content_digit_ratio", "content_space_ratio", "content_distinct_bytes",
    "content_chunk_entropy_mean", "content_chunk_entropy_std",
    "content_chunk_entropy_max", "content_byte_bin_0", "content_byte_bin_1",
    "content_byte_bin_2", "content_byte_bin_3", "content_byte_bin_4",
    "content_byte_bin_5", "content_byte_bin_6", "content_byte_bin_7",
    # ---- strings (48..81)
    "strings_ascii_count", "strings_utf16_count", "strings_ascii_chars",
    "strings_utf16_chars", "strings_ascii_mean_len", "strings_utf16_mean_len",
    "strings_ascii_ratio", "strings_registry_count", "strings_path_count",
    "strings_ascii_token_bin_0", "strings_ascii_token_bin_1",
    "strings_ascii_token_bin_2", "strings_ascii_token_bin_3",
    "strings_ascii_token_bin_4", "strings_ascii_token_bin_5",
    "strings_ascii_token_bin_6", "strings_ascii_token_bin_7",
    "strings_ascii_token_bin_8", "strings_ascii_token_bin_9",
    "strings_ascii_token_bin_10", "strings_ascii_token_bin_11",
    "strings_ascii_token_bin_12", "strings_ascii_token_bin_13",
    "strings_ascii_token_bin_14", "strings_ascii_token_bin_15",
    "strings_utf16_token_bin_0", "strings_utf16_token_bin_1",
    "strings_utf16_token_bin_2", "strings_utf16_token_bin_3",
    "strings_utf16_token_bin_4", "strings_utf16_token_bin_5",
    "strings_utf16_token_bin_6", "strings_utf16_token_bin_7",
    # ---- api / url (81..152)
    "api_import_dll_unique", "api_import_func_unique", "api_import_func_ratio",
    "api_import_func_bin_0", "api_import_func_bin_1", "api_import_func_bin_2",
    "api_import_func_bin_3", "api_import_func_bin_4", "api_import_func_bin_5",
    "api_import_func_bin_6", "api_import_func_bin_7", "api_import_func_bin_8",
    "api_import_func_bin_9", "api_import_func_bin_10", "api_import_func_bin_11",
    "api_import_func_bin_12", "api_import_func_bin_13", "api_import_func_bin_14",
    "api_import_func_bin_15", "api_import_func_bin_16", "api_import_func_bin_17",
    "api_import_func_bin_18", "api_import_func_bin_19", "api_import_func_bin_20",
    "api_import_func_bin_21", "api_import_func_bin_22", "api_import_func_bin_23",
    "api_import_func_bin_24", "api_import_func_bin_25", "api_import_func_bin_26",
    "api_import_func_bin_27", "api_import_func_bin_28", "api_import_func_bin_29",
    "api_import_func_bin_30", "api_import_func_bin_31",
    "api_import_dll_bin_0", "api_import_dll_bin_1", "api_import_dll_bin_2",
    "api_import_dll_bin_3", "api_import_dll_bin_4", "api_import_dll_bin_5",
    "api_import_dll_bin_6", "api_import_dll_bin_7",
    "url_count", "url_https_ratio", "url_ip_host_count", "url_unique_host_count",
    "url_host_bin_0", "url_host_bin_1", "url_host_bin_2", "url_host_bin_3",
    "url_host_bin_4", "url_host_bin_5", "url_host_bin_6", "url_host_bin_7",
    "url_host_bin_8", "url_host_bin_9", "url_host_bin_10", "url_host_bin_11",
    "url_host_bin_12", "url_host_bin_13", "url_host_bin_14", "url_host_bin_15",
    "url_path_bin_0", "url_path_bin_1", "url_path_bin_2", "url_path_bin_3",
    "url_path_bin_4", "url_path_bin_5", "url_path_bin_6", "url_path_bin_7",
]

# (name, start, end, description) — same groups as SimilarityFeatureGroup in Rust.
FEATURE_GROUPS = [
    ("structure", 0, 28, "PE headers, sections, imports, resources and overlay structure"),
    ("content", 28, 48, "byte statistics, entropy profile and byte-frequency bins"),
    ("strings", 48, 81, "ASCII/UTF-16 string statistics and hashed token bins"),
    ("api_url", 81, 152, "imported APIs (hashed function/DLL bins) and URLs in strings"),
]
FEATURE_GROUP_BY_NAME = {name: (lo, hi, desc) for name, lo, hi, desc in FEATURE_GROUPS}

if len(SIMILARITY_FEATURE_NAMES) != SIMILARITY_FEATURE_COUNT:
    raise RuntimeError("SIMILARITY_FEATURE_NAMES length mismatch")

# Python parity fingerprint expected from the fixed self-test model below. Pinned in
# both this file and the Rust test `python_parity_model_fingerprint_and_hashes`.
PARITY_MODEL_ID = "ad919501a749054a0ab39ce08e9c7994ddbf47803d58c184bb927df7b3fd1fab"
PARITY_FEATURES_OVERRIDES = {
    0: 0.25, 1: 0.25, 2: -0.4, 28: 1.0, 29: 0.5,
}
PARITY_EXPECTED_HASHES = {"structure": 0b0101, "content": 0b011}


# --------------------------------------------------------------------------- reference math

def fnv1a(s: str) -> int:
    """FNV-1a 64 bit over UTF-8 bytes (matches fnv1a in supervised_similarity.rs)."""
    h = 0xCBF29CE484222325
    for b in s.encode("utf-8"):
        h ^= b
        h = (h * 0x100000001B3) & MASK64
    return h


class SplitMix64:
    """SplitMix64 PRNG mirrored from supervised_similarity.rs."""

    def __init__(self, seed: int):
        self.state = int(seed) & MASK64

    def next_u64(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & MASK64
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
        return (z ^ (z >> 31)) & MASK64

    def next_f64(self) -> float:
        return (self.next_u64() >> 11) / float(1 << 53)

    def shuffle(self, v: list) -> None:
        for i in range(len(v) - 1, 0, -1):
            j = self.next_u64() % (i + 1)
            v[i], v[j] = v[j], v[i]


def _fp_u64(n: int) -> bytes:
    return struct.pack("<Q", int(n))


def _fp_str(s: str) -> bytes:
    b = str(s).encode("utf-8")
    return _fp_u64(len(b)) + b


def _fp_f64(x: float) -> bytes:
    return struct.pack("<d", float(x))


def model_fingerprint(model: dict) -> str:
    """SHA-256 fingerprint of the model fields, bit-for-bit matching Rust's
    `SimilarityModel::fingerprint` (metadata and model_id are not included)."""
    h = hashlib.sha256()
    h.update(_fp_u64(1))  # version tag
    h.update(_fp_str(model["format"]))
    h.update(_fp_u64(model["feature_count"]))
    for name in model["feature_names"]:
        h.update(_fp_str(name))
    h.update(_fp_u64(len(model["mean"])))
    for x in model["mean"]:
        h.update(_fp_f64(x))
    h.update(_fp_u64(len(model["std"])))
    for x in model["std"]:
        h.update(_fp_f64(x))
    h.update(_fp_u64(len(model["mappings"])))
    for m in model["mappings"]:
        h.update(_fp_str(m["name"]))
        h.update(_fp_str(m.get("description", "")))
        h.update(_fp_u64(m["bits"]))
        h.update(_fp_u64(len(m["feature_names"])))
        for name in m["feature_names"]:
            h.update(_fp_str(name))
        h.update(_fp_u64(len(m["weights"])))
        for row in m["weights"]:
            h.update(_fp_u64(len(row)))
            for x in row:
                h.update(_fp_f64(x))
        h.update(_fp_u64(len(m["bias"])))
        for x in m["bias"]:
            h.update(_fp_f64(x))
    return h.hexdigest()


def hash_feature_values(model: dict, features) -> dict:
    """Reference inference hashing: normalize each feature as (x - mean) / std in
    f64, accumulate every projection in feature order and set bit k when score >= 0.
    Matches `SimilarityModel::hash_feature_values` in Rust exactly.

    Returns {mapping_name: packed u64 hash}."""
    d = int(model["feature_count"])
    if d != SIMILARITY_FEATURE_COUNT or len(features) != d:
        raise ValueError(f"feature vector length {len(features)} (expected {d})")
    mean = model["mean"]
    std = model["std"]
    norm = []
    for i in range(d):
        x = float(features[i])
        if not math.isfinite(x):
            raise ValueError(f"non-finite feature value at index {i}")
        norm.append((x - float(mean[i])) / float(std[i]))
    positions = {name: i for i, name in enumerate(model["feature_names"])}
    out = {}
    for m in model["mappings"]:
        idx = [positions[name] for name in m["feature_names"]]
        weights = m["weights"]
        bias = m["bias"]
        bits = int(m["bits"])
        value = 0
        for k in range(bits):
            score = float(bias[k])
            row = weights[k]
            for j, fi in enumerate(idx):
                score += float(row[j]) * norm[fi]
            if score >= 0.0:
                value |= 1 << k
        out[m["name"]] = value
    return out


def hash_features(model: dict, features) -> dict:
    return hash_feature_values(model, features)


def validate_model(model: dict) -> None:
    if model.get("format") != SIMILARITY_MODEL_FORMAT:
        raise ValueError(f"unsupported similarity model format {model.get('format')!r}")
    names = list(model.get("feature_names", []))
    if model.get("feature_count") != SIMILARITY_FEATURE_COUNT or names != SIMILARITY_FEATURE_NAMES:
        raise ValueError("similarity model feature names/count do not match the extractor")
    mean = model.get("mean")
    std = model.get("std")
    if not isinstance(mean, list) or len(mean) != SIMILARITY_FEATURE_COUNT \
            or not isinstance(std, list) or len(std) != SIMILARITY_FEATURE_COUNT:
        raise ValueError("similarity model normalization lengths are invalid")
    for i in range(SIMILARITY_FEATURE_COUNT):
        if not math.isfinite(float(mean[i])):
            raise ValueError(f"non-finite mean at feature {i}")
        if not math.isfinite(float(std[i])) or float(std[i]) <= 0.0:
            raise ValueError(f"invalid std at feature {i}: {std[i]}")
    mappings = model.get("mappings")
    if not isinstance(mappings, list) or not mappings:
        raise ValueError("similarity model has no hash mappings")
    seen_names = set()
    top_names = set(names)
    for m in mappings:
        name = str(m.get("name", ""))
        if not name.strip():
            raise ValueError("similarity mapping with empty name")
        if name in seen_names:
            raise ValueError(f"duplicate similarity mapping {name!r}")
        seen_names.add(name)
        bits = m.get("bits")
        if not isinstance(bits, int) or bits < 1 or bits > 64:
            raise ValueError(f"similarity mapping {name!r}: bits {bits} outside 1..=64")
        m_names = list(m.get("feature_names", []))
        if not m_names:
            raise ValueError(f"similarity mapping {name!r} has no features")
        if len(set(m_names)) != len(m_names):
            raise ValueError(f"similarity mapping {name!r}: duplicate feature name")
        for f in m_names:
            if f not in top_names:
                raise ValueError(f"similarity mapping {name!r}: unknown feature {f!r}")
        weights = m.get("weights")
        bias = m.get("bias")
        if not isinstance(weights, list) or len(weights) != bits:
            raise ValueError(f"similarity mapping {name!r}: weight rows do not match bits")
        if not isinstance(bias, list) or len(bias) != bits:
            raise ValueError(f"similarity mapping {name!r}: bias length does not match bits")
        for k, row in enumerate(weights):
            if not isinstance(row, list) or len(row) != len(m_names):
                raise ValueError(f"similarity mapping {name!r} bit {k}: weight columns mismatch")
            for x in row:
                if not math.isfinite(float(x)):
                    raise ValueError(f"similarity mapping {name!r} bit {k}: non-finite weight")
        for x in bias:
            if not math.isfinite(float(x)):
                raise ValueError(f"similarity mapping {name!r}: non-finite bias")


# --------------------------------------------------------------------------- pairs

def pairs_from_labels(labels, max_pairs: int, seed: int):
    """Balanced similar/dissimilar pairs from binary labels (None skipped).
    Returns [(a, b, similar)] with a < b, matching Rust `pairs_from_labels`."""
    if max_pairs <= 0 or len(labels) < 2:
        return []
    positives = [i for i, l in enumerate(labels) if l is True]
    negatives = [i for i, l in enumerate(labels) if l is False]
    same_candidates = len(positives) * (len(positives) - 1) // 2 \
        + len(negatives) * (len(negatives) - 1) // 2
    diff_candidates = len(positives) * len(negatives)
    total_candidates = same_candidates + diff_candidates
    target = min(max_pairs, total_candidates)
    if target == 0:
        return []
    need_similar = target // 2
    need_dissimilar = target - need_similar
    if same_candidates == 0:
        need_dissimilar += need_similar
        need_similar = 0
    if diff_candidates == 0:
        need_similar += need_dissimilar
        need_dissimilar = 0

    rng = SplitMix64(seed ^ fnv1a("training-pairs"))
    seen = set()
    out = []
    max_attempts = target * 80 + 1000
    for _ in range(max_attempts):
        if need_similar == 0 and need_dissimilar == 0:
            break
        if need_similar == 0:
            do_similar = False
        elif need_dissimilar == 0:
            do_similar = True
        else:
            do_similar = (rng.next_u64() & 1) == 0
        if do_similar:
            if positives and not negatives:
                group = positives
            elif not positives:
                group = negatives
            elif (rng.next_u64() & 1) == 0:
                group = positives
            else:
                group = negatives
            if len(group) < 2:
                continue
            i = rng.next_u64() % len(group)
            j = rng.next_u64() % len(group)
            if i == j:
                j = (j + 1) % len(group)
            a, b = group[i], group[j]
            if a > b:
                a, b = b, a
            similar = True
        else:
            if not positives or not negatives:
                continue
            a = positives[rng.next_u64() % len(positives)]
            b = negatives[rng.next_u64() % len(negatives)]
            if a > b:
                a, b = b, a
            similar = False
        if (a, b) in seen:
            continue
        seen.add((a, b))
        out.append((a, b, similar))
        if similar:
            need_similar = max(0, need_similar - 1)
        else:
            need_dissimilar = max(0, need_dissimilar - 1)
    return out


# --------------------------------------------------------------------------- training

def default_mapping_specs(bits: int):
    bits = max(1, min(64, int(bits)))
    specs = []
    for name, lo, hi, description in FEATURE_GROUPS:
        specs.append({
            "name": name,
            "description": description,
            "feature_names": list(SIMILARITY_FEATURE_NAMES[lo:hi]),
            "bits": bits,
        })
    return specs


def mapping_specs_for_groups(groups, bits: int):
    all_specs = default_mapping_specs(bits)
    if not groups or any(str(g).strip().lower() == "all" for g in groups):
        return all_specs
    out = []
    seen = set()
    for g in groups:
        wanted = str(g).strip().lower()
        spec = next((s for s in all_specs if s["name"] == wanted), None)
        if spec is None:
            raise ValueError(
                f"unknown similarity feature group {g!r} "
                "(expected structure, content, strings, api_url)"
            )
        if wanted not in seen:
            seen.add(wanted)
            out.append(spec)
    return out


def _sigmoid(z):
    z = np.asarray(z, dtype=np.float64)
    out = np.empty_like(z)
    pos = z >= 0.0
    out[pos] = 1.0 / (1.0 + np.exp(-z[pos]))
    ez = np.exp(z[~pos])
    out[~pos] = ez / (1.0 + ez)
    return out


def _log1mexp(a):
    """log(1 - exp(a)) for a <= 0, stable near both ends (Rust log1mexp)."""
    a = np.asarray(a, dtype=np.float64)
    out = np.empty_like(a)
    lo = a < -math.log(2.0)
    out[lo] = np.log(1.0 - np.exp(a[lo]))
    out[~lo] = np.log(-np.expm1(a[~lo]))
    return out


def compute_normalization(X):
    """Feature mean/std in f64, accumulated row by row in the same order as Rust's
    compute_normalization. Constant features get std 1.0."""
    X = np.asarray(X, dtype=np.float64)
    if X.ndim != 2 or X.shape[0] == 0 or X.shape[1] != SIMILARITY_FEATURE_COUNT:
        raise ValueError(f"feature matrix must be (n, {SIMILARITY_FEATURE_COUNT})")
    if not np.isfinite(X).all():
        raise ValueError("non-finite feature value in training data")
    n = float(X.shape[0])
    mean = np.zeros(SIMILARITY_FEATURE_COUNT, dtype=np.float64)
    for row in X:
        np.add(mean, row, out=mean)
    mean /= n
    var = np.zeros(SIMILARITY_FEATURE_COUNT, dtype=np.float64)
    for row in X:
        diff = row - mean
        np.add(var, diff * diff, out=var)
    std = np.sqrt(var / n)
    std = np.where(np.isfinite(std) & (std >= 1e-6), std, 1.0)
    return mean, std


def _mapping_pair_loss(W, b, Xp, a, b_idx, sim):
    if len(a) == 0:
        return 0.0
    x1 = Xp[a]
    x2 = Xp[b_idx]
    z1 = x1 @ W.T + b
    z2 = x2 @ W.T + b
    p1 = _sigmoid(z1)
    p2 = _sigmoid(z2)
    q = np.clip(p1 * p2 + (1.0 - p1) * (1.0 - p2), EPS_Q, 1.0 - EPS_Q)
    logp = np.log(q).sum(axis=1)
    losses = np.empty(len(logp), dtype=np.float64)
    losses[sim] = -logp[sim]
    if (~sim).any():
        losses[~sim] = -_log1mexp(logp[~sim])
    total = 0.0
    used = 0
    for v in losses:
        if math.isfinite(float(v)):
            total += float(v)
            used += 1
    return total / used if used else 0.0


def train_one_mapping(spec: dict, norm: np.ndarray, feature_pos: dict,
                      pairs, epochs: int, lr: float, batch_size: int, seed: int):
    name = spec["name"]
    bits = int(spec["bits"])
    idx = [feature_pos[f] for f in spec["feature_names"]]
    d = len(idx)
    rng = SplitMix64(int(seed) ^ fnv1a(name))
    W = np.zeros((bits, d), dtype=np.float64)
    b = np.zeros(bits, dtype=np.float64)
    for k in range(bits):
        b[k] = (rng.next_f64() - 0.5) * 0.2
        for j in range(d):
            W[k, j] = (rng.next_f64() - 0.5) * 0.2

    a = np.array([p[0] for p in pairs], dtype=np.int64)
    b_idx = np.array([p[1] for p in pairs], dtype=np.int64)
    sim = np.array([bool(p[2]) for p in pairs], dtype=bool)
    valid = a != b_idx
    a, b_idx, sim = a[valid], b_idx[valid], sim[valid]
    Xp = np.ascontiguousarray(norm[:, idx])
    initial_loss = _mapping_pair_loss(W, b, Xp, a, b_idx, sim)

    mW = np.zeros_like(W)
    vW = np.zeros_like(W)
    mb = np.zeros_like(b)
    vb = np.zeros_like(b)
    beta1, beta2, adam_eps = 0.9, 0.999, 1e-8
    step = 0
    order = list(range(len(a)))
    bs = max(1, int(batch_size))
    for _epoch in range(epochs):
        rng.shuffle(order)
        for start in range(0, len(order), bs):
            batch = order[start:start + bs]
            if not batch:
                continue
            ba = a[batch]
            bb = b_idx[batch]
            bsim = sim[batch]
            processed = len(batch)
            x1 = Xp[ba]
            x2 = Xp[bb]
            z1 = x1 @ W.T + b
            z2 = x2 @ W.T + b
            p1 = _sigmoid(z1)
            p2 = _sigmoid(z2)
            q = np.clip(p1 * p2 + (1.0 - p1) * (1.0 - p2), EPS_Q, 1.0 - EPS_Q)
            logq = np.log(q)
            logp = logq.sum(axis=1)
            factor = np.empty_like(q)
            if bsim.any():
                factor[bsim] = -1.0 / q[bsim]
            if (~bsim).any():
                lp = logp[~bsim]
                log1mp = _log1mexp(lp)
                factor[~bsim] = np.exp(lp[:, None] - log1mp[:, None] - logq[~bsim])
            factor = np.where(np.isfinite(factor), factor, 0.0)
            dz1 = factor * (2.0 * p2 - 1.0) * p1 * (1.0 - p1)
            dz2 = factor * (2.0 * p1 - 1.0) * p2 * (1.0 - p2)
            gb = (dz1 + dz2).sum(axis=0) / processed
            gW = (dz1.T @ x1 + dz2.T @ x2) / processed
            gb = np.clip(gb, -100.0, 100.0)
            gW = np.clip(gW, -100.0, 100.0)
            step += 1
            b1_corr = 1.0 - beta1 ** step
            b2_corr = 1.0 - beta2 ** step
            mb = beta1 * mb + (1.0 - beta1) * gb
            vb = beta2 * vb + (1.0 - beta2) * gb * gb
            b -= lr * (mb / b1_corr) / (np.sqrt(vb / b2_corr) + adam_eps)
            mW = beta1 * mW + (1.0 - beta1) * gW
            vW = beta2 * vW + (1.0 - beta2) * gW * gW
            W -= lr * (mW / b1_corr) / (np.sqrt(vW / b2_corr) + adam_eps)

    final_loss = _mapping_pair_loss(W, b, Xp, a, b_idx, sim)
    mapping = {
        "name": name,
        "description": spec["description"],
        "feature_names": list(spec["feature_names"]),
        "bits": bits,
        "weights": W.tolist(),
        "bias": b.tolist(),
    }
    summary = {
        "name": name,
        "bits": bits,
        "feature_count": d,
        "initial_loss": float(initial_loss),
        "final_loss": float(final_loss),
    }
    return mapping, summary


def train_similarity_model(X, pairs, specs, epochs: int, lr: float, batch_size: int,
                           seed: int, metadata: dict = None):
    """Train every mapping on the same labelled pairs. `X` is the (n, 152) feature
    table (f32 values widened to f64), pairs index rows of `X`."""
    X = np.asarray(X, dtype=np.float64)
    if X.ndim != 2 or X.shape[0] == 0 or X.shape[1] != SIMILARITY_FEATURE_COUNT:
        raise ValueError("invalid training feature matrix")
    if not pairs:
        raise ValueError("no training pairs")
    if epochs < 1:
        raise ValueError("epochs must be >= 1")
    if not math.isfinite(lr) or lr <= 0.0 or lr > 10.0:
        raise ValueError(f"invalid learning rate {lr}")
    if not specs:
        raise ValueError("no similarity hash mappings configured")
    n = X.shape[0]
    for a, b, _ in pairs:
        if a < 0 or b < 0 or a >= n or b >= n:
            raise ValueError(f"training pair indices ({a}, {b}) outside {n} samples")
    mean, std = compute_normalization(X)
    norm = (X - mean) / std
    feature_pos = {name: i for i, name in enumerate(SIMILARITY_FEATURE_NAMES)}
    mappings = []
    summaries = []
    seen = set()
    for spec in specs:
        if not spec["name"].strip():
            raise ValueError("similarity mapping with empty name")
        if spec["name"] in seen:
            raise ValueError(f"duplicate similarity mapping {spec['name']!r}")
        seen.add(spec["name"])
        if not (1 <= spec["bits"] <= 64):
            raise ValueError(f"similarity mapping {spec['name']!r}: bits outside 1..=64")
        if not spec["feature_names"]:
            raise ValueError(f"similarity mapping {spec['name']!r} has no features")
        mapping, summary = train_one_mapping(
            spec, norm, feature_pos, pairs, epochs, lr, batch_size, seed
        )
        mappings.append(mapping)
        summaries.append(summary)
    model = {
        "format": SIMILARITY_MODEL_FORMAT,
        "model_id": "",
        "feature_names": list(SIMILARITY_FEATURE_NAMES),
        "feature_count": SIMILARITY_FEATURE_COUNT,
        "mean": mean.tolist(),
        "std": std.tolist(),
        "mappings": mappings,
        "metadata": metadata if metadata is not None else {
            "trainer": "python",
            "pairs": len(pairs),
            "epochs": epochs,
            "lr": lr,
            "batch_size": batch_size,
            "seed": int(seed),
        },
    }
    validate_model(model)
    model["model_id"] = model_fingerprint(model)
    return model, summaries


# --------------------------------------------------------------------------- evaluation

def pair_accuracy(hashes, pairs, mapping_names):
    """Collision accuracy on labelled pairs: similar -> equal hashes, dissimilar ->
    different hashes. `hashes` is a list of {mapping: u64} indexed by pair rows."""
    if not pairs:
        return None
    stats = {m: {"sim_ok": 0, "sim_total": 0, "dis_ok": 0, "dis_total": 0}
             for m in list(mapping_names) + ["combined"]}
    for a, b, similar in pairs:
        for m in mapping_names:
            equal = hashes[a][m] == hashes[b][m]
            s = stats[m]
            if similar:
                s["sim_total"] += 1
                s["sim_ok"] += int(equal)
            else:
                s["dis_total"] += 1
                s["dis_ok"] += int(not equal)
        equal_all = all(hashes[a][m] == hashes[b][m] for m in mapping_names)
        s = stats["combined"]
        if similar:
            s["sim_total"] += 1
            s["sim_ok"] += int(equal_all)
        else:
            s["dis_total"] += 1
            s["dis_ok"] += int(not equal_all)
    for s in stats.values():
        total = s["sim_total"] + s["dis_total"]
        s["accuracy"] = (s["sim_ok"] + s["dis_ok"]) / total if total else 0.0
        s["similar_rate"] = s["sim_ok"] / s["sim_total"] if s["sim_total"] else 0.0
        s["dissimilar_rate"] = s["dis_ok"] / s["dis_total"] if s["dis_total"] else 0.0
        s["total"] = total
    return stats


def bucket_purity(hashes, labels, mapping_names):
    """Group samples by hash and measure how many buckets are label-pure (the
    two-stage pre-detect answers from pure buckets and falls through on mixed)."""
    results = {}

    def purity(keys):
        buckets = {}
        for key, label in zip(keys, labels):
            counts = buckets.setdefault(key, [0, 0])
            counts[0 if label else 1] += 1
        pure_mal = pure_clean = mixed = 0
        mal_samples = clean_samples = mixed_samples = 0
        for mal, clean in buckets.values():
            if mal and clean:
                mixed += 1
                mixed_samples += mal + clean
            elif mal:
                pure_mal += 1
                mal_samples += mal
            else:
                pure_clean += 1
                clean_samples += clean
        total = len(buckets)
        return {
            "buckets": total,
            "pure_malicious_buckets": pure_mal,
            "pure_clean_buckets": pure_clean,
            "mixed_buckets": mixed,
            "pure_bucket_ratio": (total - mixed) / total if total else 0.0,
            "early_malicious_samples": mal_samples,
            "early_clean_samples": clean_samples,
            "mixed_samples": mixed_samples,
        }

    for m in mapping_names:
        results[m] = purity([h[m] for h in hashes])
    results["combined"] = purity([tuple(h[m] for m in mapping_names) for h in hashes])
    return results


# --------------------------------------------------------------------------- feature extraction

def _dump_similarity(files, chunk_dir):
    """pe_feature_dump --similarity over `files`: (rows, names, paths).
    `rows` are lists of floats (f32 values printed as exact f64), `paths[i]` is the
    file of row i (first CSV column is the 0-based line in the list)."""
    if not os.path.isfile(PE_DUMP_EXE):
        sys.exit(f"{PE_DUMP_EXE} not found: build it with `cargo build --release` in pe_feature_dump")
    ok = []
    for f in files:
        try:
            f.encode("utf-8")
            ok.append(f)
        except UnicodeEncodeError:
            pass  # a UTF-8 list cannot hold the name (lone UTF-16 surrogate)
    if not ok:
        return [], None, []
    lst = os.path.join(chunk_dir, "_sim_batch.lst")
    out = os.path.join(chunk_dir, "_sim_batch.csv")
    with open(lst, "w", encoding="utf-8") as fh:
        fh.write("\n".join(ok) + "\n")
    env = dict(os.environ, PATH=UNICORN_DIR + os.pathsep + os.environ.get("PATH", ""),
               UC_IGNORE_REG_BREAK="1")
    proc = subprocess.run(
        [PE_DUMP_EXE, "--similarity", "@" + lst, out],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    try:
        if proc.returncode != 0:
            err = (proc.stderr or b"").decode("utf-8", errors="replace")
            raise RuntimeError(
                f"pe_feature_dump --similarity failed ({proc.returncode}): {err[-2000:]}"
            )
        with open(out, newline="", encoding="utf-8") as fh:
            rd = csv.reader(fh)
            header = next(rd, None)
            if not header:
                raise RuntimeError("pe_feature_dump --similarity wrote an empty CSV")
            names = header[1:]
            if names != SIMILARITY_FEATURE_NAMES:
                raise RuntimeError(
                    "pe_feature_dump --similarity feature names do not match "
                    "train_similarity_hash.py (rebuild the dumper and update both lists)"
                )
            rows, paths = [], []
            for r in rd:
                if len(r) != SIMILARITY_FEATURE_COUNT + 1:
                    raise RuntimeError(
                        f"pe_feature_dump --similarity row has {len(r) - 1} values "
                        f"(expected {SIMILARITY_FEATURE_COUNT})"
                    )
                rows.append([float(v) for v in r[1:]])
                paths.append(ok[int(r[0])])
        return rows, names, paths
    finally:
        for p in (lst, out):
            try:
                os.remove(p)
            except OSError:
                pass


def collect_features_similarity(file_batch, chunk_dir):
    """Similarity vectors of one batch with pe_feature_dump (the engine's extractor)."""
    return _dump_similarity(file_batch, chunk_dir)


def extract_chunks_to_disk(file_list, label_name, label_val, chunk_dir, chunk_size):
    os.makedirs(chunk_dir, exist_ok=True)
    total_files = len(file_list)
    print(f"[*] Extracting {label_name} similarity features ({total_files} files) into "
          f"chunks of {chunk_size} in {chunk_dir}...", flush=True)
    manifest = dataset_paths.ChunkManifest(chunk_dir)
    prefix = f"chunk_sim_{label_name.lower()}_"
    names = []
    total_valid = 0
    chunk_idx = 0
    tool = []
    if os.path.isfile(PE_DUMP_EXE):
        st = os.stat(PE_DUMP_EXE)
        tool = [f"pe_feature_dump similarity size={st.st_size} mtime={int(st.st_mtime)} "
                f"features={SIMILARITY_FEATURE_COUNT}"]
    for i in range(0, total_files, chunk_size):
        chunk_files = file_list[i:i + chunk_size]
        chunk_path = os.path.join(chunk_dir, f"{prefix}{chunk_idx:04d}.joblib")
        names.append(os.path.basename(chunk_path))
        if manifest.is_current(chunk_path, chunk_files + tool):
            print(f"  [>] Chunk {chunk_idx:04d} already exists on disk for the same files, skipping.",
                  flush=True)
            chunk_idx += 1
            continue
        rows, names_hdr, paths = collect_features_similarity(chunk_files, chunk_dir)
        if rows:
            X_chunk = np.asarray(rows, dtype=np.float32)
            sizes = []
            for p in paths:
                try:
                    sizes.append(os.path.getsize(p))
                except OSError:
                    sizes.append(0)
            data = {
                "X": X_chunk,
                "y": np.full(len(rows), label_val, dtype=np.int32),
                "names": names_hdr,
                "paths": paths,
                "sizes": sizes,
            }
            joblib.dump(data, chunk_path, compress=3)
            manifest.record(chunk_path, chunk_files + tool)
            total_valid += len(rows)
            print(f"  [+] Saved {chunk_path}: {len(rows)} samples (Processed "
                  f"{min(i + chunk_size, total_files)}/{total_files})", flush=True)
        else:
            print(f"  [-] Chunk {chunk_idx:04d} had 0 samples.", flush=True)
            names.pop()
        del rows
        gc.collect()
        chunk_idx += 1
    manifest.keep_only(prefix, names)
    print(f"[+] Total {label_name} similarity samples extracted: {total_valid}", flush=True)
    return total_valid


def load_similarity_chunks(chunk_dir):
    chunk_files = dataset_paths.ChunkManifest(chunk_dir).chunk_files(
        chunk_dir, "chunk_sim_", glob.glob(os.path.join(chunk_dir, "chunk_sim_*.joblib"))
    )
    if not chunk_files:
        raise RuntimeError(f"No similarity chunk files found in {chunk_dir}")
    print(f"[*] Found {len(chunk_files)} similarity chunk file(s) in {chunk_dir}.", flush=True)
    Xs, ys, paths, sizes = [], [], [], []
    names = None
    for cf in chunk_files:
        data = joblib.load(cf)
        if len(data["y"]) == 0:
            continue
        chunk_names = data.get("names")
        if chunk_names is not None:
            if list(chunk_names) != SIMILARITY_FEATURE_NAMES:
                raise RuntimeError(
                    f"{cf}: feature names do not match the current extractor (rebuild {chunk_dir})"
                )
            names = list(chunk_names)
        X = np.asarray(data["X"], dtype=np.float32)
        if X.ndim != 2 or X.shape[1] != SIMILARITY_FEATURE_COUNT:
            raise RuntimeError(f"{cf}: feature matrix shape {X.shape} is not (*, "
                               f"{SIMILARITY_FEATURE_COUNT})")
        Xs.append(X)
        ys.append(np.asarray(data["y"], dtype=np.int32))
        chunk_paths = data.get("paths")
        if chunk_paths is None or len(chunk_paths) != len(X):
            chunk_paths = [""] * len(X)
        paths.extend(chunk_paths)
        chunk_sizes = data.get("sizes")
        if chunk_sizes is None or len(chunk_sizes) != len(X):
            chunk_sizes = [0] * len(X)
        sizes.extend(int(s) for s in chunk_sizes)
    if not Xs:
        raise RuntimeError(f"No samples in similarity chunks in {chunk_dir}")
    X = np.vstack(Xs).astype(np.float32)
    y = np.concatenate(ys)
    print(f"[+] Dataset: {len(X)} samples ({int((y == 1).sum())} malicious, "
          f"{int((y == 0).sum())} benign)", flush=True)
    return X, y, paths, sizes


# --------------------------------------------------------------------------- explicit pairs

def _norm_path(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest().upper()


def load_pairs_file(path: str, paths):
    """Reads explicit labelled pairs from JSONL:
      {"path1": "...", "path2": "...", "similar": true}
    or {"sha1": "...", "sha2": "...", "similar": false}.
    Endpoints must be among the extracted dataset samples."""
    if not os.path.isfile(path):
        sys.exit(f"--pairs-file: {path} not found")
    by_path = {}
    for i, p in enumerate(paths):
        if p:
            by_path.setdefault(_norm_path(p), i)
    sha_map = None
    sha_by_row = None

    def resolve(rec, path_key, sha_key):
        nonlocal sha_map, sha_by_row
        if rec.get(path_key):
            idx = by_path.get(_norm_path(str(rec[path_key])))
            if idx is None:
                raise ValueError(f"pair {path_key} {rec[path_key]!r} is not in the extracted dataset")
            return idx
        if rec.get(sha_key):
            if sha_map is None:
                sha_map = {}
                sha_by_row = [None] * len(paths)
                for i, p in enumerate(paths):
                    if p and os.path.isfile(p):
                        try:
                            h = _sha256_file(p)
                        except OSError:
                            continue
                        sha_by_row[i] = h
                        sha_map.setdefault(h, i)
            want = str(rec[sha_key]).strip().upper()
            if want not in sha_map:
                raise ValueError(f"pair {sha_key} {rec[sha_key]!r} is not in the extracted dataset")
            return sha_map[want]
        raise ValueError(f"pair record needs {path_key} or {sha_key}")

    pairs = []
    with open(path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                rec = json.loads(line)
            except ValueError as e:
                sys.exit(f"--pairs-file {path}:{lineno}: invalid JSON ({e})")
            try:
                a = resolve(rec, "path1", "sha1")
                b = resolve(rec, "path2", "sha2")
            except ValueError as e:
                sys.exit(f"--pairs-file {path}:{lineno}: {e}")
            if a == b:
                sys.exit(f"--pairs-file {path}:{lineno}: pair references the same sample twice")
            raw_sim = rec.get("similar")
            if isinstance(raw_sim, bool):
                similar = raw_sim
            elif isinstance(raw_sim, (int, float)) and raw_sim in (0, 1):
                similar = bool(raw_sim)
            elif isinstance(raw_sim, str):
                s = raw_sim.strip().lower()
                if s in ("similar", "same", "1", "true", "yes"):
                    similar = True
                elif s in ("dissimilar", "different", "0", "false", "no"):
                    similar = False
                else:
                    sys.exit(f"--pairs-file {path}:{lineno}: invalid similar label {raw_sim!r}")
            else:
                sys.exit(f"--pairs-file {path}:{lineno}: missing similar label")
            pairs.append((a, b, similar))
    if not pairs:
        sys.exit(f"--pairs-file: {path} has no pairs")
    sim = sum(1 for p in pairs if p[2])
    print(f"[+] Explicit pairs: {len(pairs)} from {path} ({sim} similar, {len(pairs) - sim} dissimilar)",
          flush=True)
    return pairs


# --------------------------------------------------------------------------- split / index / sync

def stratified_split(labels, val_fraction: float, seed: int):
    """Deterministic stratified row split; both classes keep at least one train row."""
    n = len(labels)
    if val_fraction <= 0.0 or n < 2:
        return list(range(n)), []
    mal = [i for i, l in enumerate(labels) if l]
    ben = [i for i, l in enumerate(labels) if not l]
    rng = SplitMix64(int(seed) ^ fnv1a("validation-split"))
    rng.shuffle(mal)
    rng.shuffle(ben)
    n_mal_val = int(round(len(mal) * val_fraction))
    n_ben_val = int(round(len(ben) * val_fraction))
    if mal and n_mal_val == 0 and len(mal) >= 2:
        n_mal_val = 1
    if ben and n_ben_val == 0 and len(ben) >= 2:
        n_ben_val = 1
    n_mal_val = min(n_mal_val, max(len(mal) - 1, 0))
    n_ben_val = min(n_ben_val, max(len(ben) - 1, 0))
    val = sorted(mal[:n_mal_val] + ben[:n_ben_val])
    val_set = set(val)
    train = [i for i in range(n) if i not in val_set]
    return train, val


def save_model(model: dict, path: str):
    validate_model(model)
    model = dict(model)
    model["model_id"] = model_fingerprint(model)
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(model, fh, indent=2)
        fh.write("\n")
    os.replace(tmp, path)
    return model["model_id"]


def build_index_entries(model: dict, X, y, paths, sizes):
    """Hashes every labelled sample with the Python reference hasher (exact parity
    with the server) and returns index entries (latest entry per SHA wins)."""
    entries = {}
    model_id = model["model_id"] or model_fingerprint(model)
    for i in range(len(y)):
        path = paths[i] if i < len(paths) else ""
        if not path or not os.path.isfile(path):
            continue
        try:
            sha = _sha256_file(path)
            size = os.path.getsize(path)
        except OSError:
            continue
        hashes = hash_feature_values(model, X[i])
        verdict = "malicious" if int(y[i]) == 1 else "clean"
        entries[sha] = {
            "model_id": model_id,
            "sha256": sha,
            "verdict": verdict,
            "hashes": hashes,
            "size": int(size),
        }
    return list(entries.values())


def write_index(path: str, entries):
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        for e in entries:
            fh.write(json.dumps(e, separators=(",", ":")) + "\n")
    os.replace(tmp, path)


def sync_targets(args):
    repo_root = os.path.normpath(os.path.join(BASE_DIR, ".."))
    targets = []
    for d in getattr(args, "sync_dir", None) or []:
        if d:
            targets.append(d)
    portable = os.path.join(repo_root, "OpenMalwareScannerPortable")
    if os.path.isdir(portable):
        dest = os.path.join(portable, SIMILARITY_DIR_NAME)
        if dest not in targets:
            targets.insert(0, dest)
    # Server build output directories read `<exe dir>/similarity_hash/` too.
    for profile in ("release", "debug"):
        out_dir = os.path.join(repo_root, "OpenEDR", "multron_server_rs", "target", profile)
        if os.path.isfile(os.path.join(out_dir, "multron_server.exe")):
            dest = os.path.join(out_dir, SIMILARITY_DIR_NAME)
            if dest not in targets:
                targets.append(dest)
    return targets


def sync_model_file(src: str, args):
    if args.no_sync:
        print(f"[*] --no-sync: {src} not copied into the server model folders")
        return []
    targets = sync_targets(args)
    if not targets:
        print("[!] No server model folder found (pass --sync-dir DIR or --no-sync)")
        return []
    done = []
    for d in targets:
        os.makedirs(d, exist_ok=True)
        dest = os.path.join(d, SIMILARITY_MODEL_FILE)
        shutil.copy2(src, dest)
        print(f"[+] Synced similarity model: {dest}")
        done.append(d)
    return done


def sync_index_entries(entries, targets):
    if not targets:
        return
    lines = [json.dumps(e, separators=(",", ":")) for e in entries]
    for d in targets:
        os.makedirs(d, exist_ok=True)
        dest = os.path.join(d, SIMILARITY_INDEX_FILE)
        existing = set()
        if os.path.isfile(dest):
            try:
                with open(dest, encoding="utf-8", errors="replace") as fh:
                    existing = {line.strip() for line in fh if line.strip()}
            except OSError:
                existing = set()
        new_lines = []
        for line in lines:
            if line not in existing:
                existing.add(line)
                new_lines.append(line)
        if new_lines:
            with open(dest, "a", encoding="utf-8") as fh:
                for line in new_lines:
                    fh.write(line + "\n")
                fh.flush()
        print(f"[+] Synced {len(new_lines)} similarity index entries to {dest}"
              + ("" if new_lines else " (already present)"))


# --------------------------------------------------------------------------- reporting

def print_training_report(summaries, pair_metrics, bucket_metrics, held_out: bool):
    print("\n" + "=" * 30 + " TRAINING SUMMARY " + "=" * 30)
    for s in summaries:
        print(f"  {s['name']:<10} {s['feature_count']:>3} features, {s['bits']:>2} bits: "
              f"loss {s['initial_loss']:.4f} -> {s['final_loss']:.4f}")
    if pair_metrics:
        scope = "held-out validation" if held_out else "supplied training"
        print(f"\nPair collision accuracy ({scope} pairs):")
        for name in [s["name"] for s in summaries] + ["combined"]:
            m = pair_metrics[name]
            print(f"  {name:<10} acc={m['accuracy'] * 100:6.2f}%  "
                  f"similar collide={m['similar_rate'] * 100:6.2f}% "
                  f"({m['sim_ok']}/{m['sim_total']})  "
                  f"dissimilar separate={m['dissimilar_rate'] * 100:6.2f}% "
                  f"({m['dis_ok']}/{m['dis_total']})")
    if bucket_metrics:
        scope = "held-out validation" if held_out else "supplied"
        print(f"\nBucket purity ({scope} samples; pure buckets answer early, mixed fall through):")
        for name in [s["name"] for s in summaries] + ["combined"]:
            b = bucket_metrics[name]
            print(f"  {name:<10} buckets={b['buckets']:>5}  pure={b['pure_bucket_ratio'] * 100:6.2f}%  "
                  f"pure_mal={b['pure_malicious_buckets']} pure_clean={b['pure_clean_buckets']} "
                  f"mixed={b['mixed_buckets']}  early_mal_samples={b['early_malicious_samples']} "
                  f"early_clean_samples={b['early_clean_samples']}")
    print("=" * 79)


# --------------------------------------------------------------------------- self-test

def _parity_model():
    mean = [0.0] * SIMILARITY_FEATURE_COUNT
    std = [1.0] * SIMILARITY_FEATURE_COUNT
    mean[0] = 0.25
    std[0] = 0.5
    mean[28] = 1.0
    std[28] = 2.0
    model = {
        "format": SIMILARITY_MODEL_FORMAT,
        "model_id": "",
        "feature_names": list(SIMILARITY_FEATURE_NAMES),
        "feature_count": SIMILARITY_FEATURE_COUNT,
        "mean": mean,
        "std": std,
        "mappings": [
            {
                "name": "structure",
                "description": "",
                "feature_names": ["pe_is_pe", "pe_is_64bit", "pe_is_dll"],
                "bits": 4,
                "weights": [
                    [1.0, 0.0, 0.0],
                    [0.0, 1.0, 0.0],
                    [0.5, 0.5, 0.0],
                    [0.0, 0.0, 1.0],
                ],
                "bias": [0.0, -0.5, 0.0, 0.3],
            },
            {
                "name": "content",
                "description": "",
                "feature_names": ["content_size", "content_entropy"],
                "bits": 3,
                "weights": [
                    [1.0, 0.0],
                    [0.0, 1.0],
                    [1.0, 1.0],
                ],
                "bias": [0.0, 0.0, -1.0],
            },
        ],
        "metadata": {"trainer": "parity-self-test"},
    }
    validate_model(model)
    model["model_id"] = model_fingerprint(model)
    return model


def run_self_test():
    # 1. Reference inference + fingerprint parity with Rust's unit test.
    model = _parity_model()
    fp = model_fingerprint(model)
    assert fp == PARITY_MODEL_ID, (
        f"parity model fingerprint mismatch: {fp} != {PARITY_MODEL_ID}"
    )
    x = [0.0] * SIMILARITY_FEATURE_COUNT
    for i, v in PARITY_FEATURES_OVERRIDES.items():
        x[i] = v
    hashes = hash_feature_values(model, x)
    assert hashes == PARITY_EXPECTED_HASHES, f"parity hashes mismatch: {hashes}"
    # f32 extractor values are widened to f64 before normalization/projection.
    x32 = [float(np.float32(v)) for v in x]
    assert hash_feature_values(model, x32)["structure"] & 1 == 1
    assert model["model_id"] == fp

    # 2. Pair generation balances similar and dissimilar and dedupes pairs.
    labels = [True] * 10 + [False] * 10
    pairs = pairs_from_labels(labels, 80, 7)
    assert len(pairs) == 80
    assert sum(1 for p in pairs if p[2]) == 40
    assert len({(a, b) for a, b, _ in pairs}) == len(pairs)
    for a, b, similar in pairs:
        assert a < b
        assert (labels[a] == labels[b]) == similar

    # 3. Mini training run: same-label pairs collide, cross-label separate.
    rng = SplitMix64(1234)
    rows = []
    ylabels = []
    for _ in range(8):
        for malicious in (True, False):
            row = [0.0] * SIMILARITY_FEATURE_COUNT
            base = 1.0 if malicious else -1.0
            for j in range(0, 8):
                row[j] = np.float32(base + (rng.next_f64() - 0.5) * 0.6)
            rows.append(row)
            ylabels.append(malicious)
    X = np.asarray(rows, dtype=np.float32)
    pairs = pairs_from_labels(ylabels, 200, 99)
    spec = default_mapping_specs(4)[0]
    model, summaries = train_similarity_model(
        X, pairs, [spec], epochs=25, lr=0.05, batch_size=16, seed=1234
    )
    s = summaries[0]
    assert s["final_loss"] < s["initial_loss"] * 0.5, s
    hashes = [hash_feature_values(model, row) for row in X]
    sim_ok = sim_total = dis_ok = dis_total = 0
    for a, b, similar in pairs:
        equal = hashes[a] == hashes[b]
        if similar:
            sim_total += 1
            sim_ok += int(equal)
        else:
            dis_total += 1
            dis_ok += int(not equal)
    assert sim_total and dis_total
    assert sim_ok * 10 >= sim_total * 8, (sim_ok, sim_total)
    assert dis_ok * 10 >= dis_total * 8, (dis_ok, dis_total)
    print(f"[+] Self-test passed: parity model_id={fp}, hashes={hashes and PARITY_EXPECTED_HASHES}, "
          f"mini-train loss {s['initial_loss']:.4f}->{s['final_loss']:.4f} "
          f"similar {sim_ok}/{sim_total} dissimilar {dis_ok}/{dis_total}")


# --------------------------------------------------------------------------- CLI

def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Train the supervised similarity hash model (multi-mapping, labelled pairs)"
    )
    dataset_paths.add_args(parser, "windows")
    parser.add_argument("--max-samples-per-class", type=int, default=0,
                        help="Max files to use per class (0 = unlimited)")
    parser.add_argument("--chunk-dir", default="cache_chunks_similarity",
                        help="Directory for lightweight feature chunks")
    parser.add_argument("--chunk-size", type=int, default=5000,
                        help="Number of files per extraction chunk")
    parser.add_argument("--extract-only", action="store_true",
                        help="Only extract feature chunks; do not train")
    parser.add_argument("--train-only", action="store_true",
                        help="Train from existing chunks; do not run pe_feature_dump")
    parser.add_argument("--pairs-file", default=None,
                        help="Optional JSONL of explicit labelled pairs "
                             "({path1,path2,similar} or {sha1,sha2,similar}) among the dataset")
    parser.add_argument("--groups", nargs="+", default=None,
                        help="Feature groups to train one mapping each for: structure, content, "
                             "strings, api_url, or all (default all)")
    parser.add_argument("--bits", type=int, default=DEFAULT_BITS,
                        help="Bits per hash mapping (1..64, default 32)")
    parser.add_argument("--epochs", type=int, default=DEFAULT_EPOCHS,
                        help="Training epochs per mapping (default 12)")
    parser.add_argument("--lr", type=float, default=DEFAULT_LR,
                        help="Adam learning rate (default 0.02)")
    parser.add_argument("--batch-size", type=int, default=DEFAULT_BATCH_SIZE,
                        help="Pairs per Adam batch (default 256)")
    parser.add_argument("--max-pairs", type=int, default=DEFAULT_MAX_PAIRS,
                        help="Max auto-generated pairs from labels (default 100000)")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED,
                        help="PRNG seed for pairs, split, initialization and shuffling")
    parser.add_argument("--val-fraction", type=float, default=0.2,
                        help="Held-out validation fraction for pair/bucket metrics "
                             "(0 disables, default 0.2)")
    parser.add_argument("--eval-pairs", type=int, default=2000,
                        help="Max validation pairs for the accuracy report (default 2000)")
    parser.add_argument("--eval-samples", type=int, default=5000,
                        help="Max validation samples hashed for the reports (default 5000)")
    parser.add_argument("--output-model", default=os.path.join(SIMILARITY_DIR_NAME, SIMILARITY_MODEL_FILE),
                        help="Output model JSON path (default similarity_hash/model.json)")
    parser.add_argument("--build-index", action="store_true",
                        help="Also export index.jsonl next to the model with the labelled samples")
    parser.add_argument("--sync-index", action="store_true",
                        help="Append exported index entries to the server folder (implies --build-index)")
    parser.add_argument("--no-sync", action="store_true",
                        help="Do not copy model.json / index.jsonl into the server model folders")
    parser.add_argument("--sync-dir", action="append", default=[],
                        help="Extra folder to copy model.json into (can be repeated)")
    parser.add_argument("--self-test", action="store_true",
                        help="Run reference hashing/training self-test and exit")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    if args.self_test:
        run_self_test()
        return
    if not (1 <= args.bits <= 64):
        sys.exit("--bits must be between 1 and 64")
    if args.epochs < 1:
        sys.exit("--epochs must be >= 1")
    if not math.isfinite(args.lr) or args.lr <= 0.0 or args.lr > 10.0:
        sys.exit("--lr must be in (0, 10]")
    if args.batch_size < 1:
        sys.exit("--batch-size must be >= 1")
    if args.max_pairs < 1:
        sys.exit("--max-pairs must be >= 1")
    if not (0.0 <= args.val_fraction < 1.0):
        sys.exit("--val-fraction must be in [0, 1)")
    if args.chunk_size < 1:
        sys.exit("--chunk-size must be >= 1")
    groups = []
    for g in args.groups or []:
        groups.extend(x.strip() for x in str(g).split(",") if x.strip())
    try:
        specs = mapping_specs_for_groups(groups, args.bits)
    except ValueError as e:
        sys.exit(str(e))

    print("=" * 65)
    print(" HydraDragon Antivirus - Supervised Similarity Hash Trainer ")
    print("=" * 65)
    if not args.train_only:
        print("[*] Discovering dataset files...", flush=True)
        mal_files, ben_files = dataset_paths.collect(
            args, "windows", max_per_class=args.max_samples_per_class
        )
        print(f"[+] Discovered {len(mal_files)} malicious and {len(ben_files)} benign files.",
              flush=True)
        if not mal_files or not ben_files:
            sys.exit("Need both malicious and benign samples to train similarity hashes")
        extract_chunks_to_disk(mal_files, "MALICIOUS", 1, args.chunk_dir, args.chunk_size)
        extract_chunks_to_disk(ben_files, "BENIGN", 0, args.chunk_dir, args.chunk_size)
    if args.extract_only:
        print("[+] Feature extraction finished (--extract-only).")
        return

    X, y, paths, sizes = load_similarity_chunks(args.chunk_dir)
    labels = [int(v) == 1 for v in y]
    n_mal = sum(1 for l in labels if l)
    n_ben = len(labels) - n_mal
    if n_mal == 0 or n_ben == 0:
        sys.exit(f"Need both malicious and benign samples (got {n_mal} malicious, {n_ben} benign)")

    held_out = False
    explicit_pairs = None
    if args.pairs_file:
        try:
            explicit_pairs = load_pairs_file(args.pairs_file, paths)
        except ValueError as e:
            sys.exit(str(e))
        train_idx = list(range(len(X)))
        val_idx = []
        pairs = explicit_pairs
        train_X = X.astype(np.float64)
    else:
        train_idx, val_idx = stratified_split(labels, args.val_fraction, args.seed)
        train_labels = [labels[i] for i in train_idx]
        if not any(train_labels) or all(train_labels):
            sys.exit("Training split must contain both malicious and benign samples")
        pairs = pairs_from_labels(train_labels, args.max_pairs, args.seed)
        if not pairs:
            sys.exit("Could not build any training pair from the labels")
        train_X = X[train_idx].astype(np.float64)
        held_out = bool(val_idx)

    print(f"[*] Training samples: {len(train_X)} | Training pairs: {len(pairs)} "
          f"({sum(1 for p in pairs if p[2])} similar, {sum(1 for p in pairs if not p[2])} dissimilar)",
          flush=True)
    print(f"[*] Mappings: {', '.join(s['name'] for s in specs)} ({args.bits} bits each)", flush=True)
    try:
        model, summaries = train_similarity_model(
            train_X, pairs, specs, args.epochs, args.lr, args.batch_size, args.seed,
            metadata={
                "trainer": "python",
                "pairs": len(pairs),
                "epochs": args.epochs,
                "lr": args.lr,
                "batch_size": args.batch_size,
                "seed": int(args.seed),
            },
        )
    except ValueError as e:
        sys.exit(f"training failed: {e}")

    mapping_names = [m["name"] for m in model["mappings"]]
    pair_metrics = None
    bucket_metrics = None
    if explicit_pairs is not None:
        sel = list(explicit_pairs)
        SplitMix64(int(args.seed) ^ fnv1a("eval-pairs")).shuffle(sel)
        sel = sel[:max(1, args.eval_pairs)]
        endpoints = sorted({i for a, b, _ in sel for i in (a, b)})
        local = {row: j for j, row in enumerate(endpoints)}
        eval_X = X[endpoints]
        eval_labels = [labels[i] for i in endpoints]
        eval_hashes = [hash_feature_values(model, eval_X[k]) for k in range(len(endpoints))]
        local_pairs = [(local[a], local[b], s) for a, b, s in sel]
        pair_metrics = pair_accuracy(eval_hashes, local_pairs, mapping_names)
        bucket_metrics = bucket_purity(eval_hashes, eval_labels, mapping_names)
    elif val_idx:
        rng = SplitMix64(int(args.seed) ^ fnv1a("eval-samples"))
        shuffled = list(val_idx)
        rng.shuffle(shuffled)
        eval_rows = sorted(shuffled[:max(1, args.eval_samples)])
        eval_labels = [labels[i] for i in eval_rows]
        eval_X = X[eval_rows]
        eval_hashes = [hash_feature_values(model, eval_X[k]) for k in range(len(eval_rows))]
        eval_pairs = pairs_from_labels(
            eval_labels, max(1, args.eval_pairs), int(args.seed) ^ fnv1a("eval-pairs")
        )
        pair_metrics = pair_accuracy(eval_hashes, eval_pairs, mapping_names)
        bucket_metrics = bucket_purity(eval_hashes, eval_labels, mapping_names)

    print_training_report(summaries, pair_metrics, bucket_metrics, held_out)

    model_id = save_model(model, args.output_model)
    model["model_id"] = model_id
    print(f"[+] Saved similarity model: {args.output_model} (model_id {model_id})")

    entries = None
    if args.build_index or args.sync_index:
        print("[*] Building bucket index with the reference hasher...", flush=True)
        entries = build_index_entries(model, X, y, paths, sizes)
        index_path = os.path.join(os.path.dirname(os.path.abspath(args.output_model)),
                                  SIMILARITY_INDEX_FILE)
        write_index(index_path, entries)
        mal = sum(1 for e in entries if e["verdict"] == "malicious")
        print(f"[+] Wrote similarity index: {index_path} ({len(entries)} entries, "
              f"{mal} malicious, {len(entries) - mal} clean)")

    targets = sync_model_file(args.output_model, args)
    if args.no_sync:
        if entries is not None:
            print(f"[*] --no-sync: {SIMILARITY_INDEX_FILE} not copied into the server folders")
        return
    if args.sync_index and entries is not None:
        sync_index_entries(entries, targets)


if __name__ == "__main__":
    main()
