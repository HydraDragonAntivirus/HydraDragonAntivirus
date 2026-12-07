import argparse, hashlib, json, math, os
from collections import Counter, defaultdict
import numpy as np

DEFAULT_DATASET_PATH = r"C:\viruskov_archive\killchain_events.jsonl"
DEFAULT_OUTPUT_PATH = r"C:\Users\semae\OneDrive\Belgeler\GitHub\HydraDragonAntivirus\OpenMalwareScannerPortable\models\kc_hybrid_model.json"

SYSTEM_EXES = {
    "explorer.exe", "svchost.exe", "taskmgr.exe", "consent.exe", "msmpeng.exe",
    "sihost.exe", "searchprotocolhost.exe", "vmtoolsd.exe", "gamebarftserver.exe",
    "dllhost.exe", "runtimebroker.exe", "conhost.exe", "cmd.exe", "powershell.exe",
    "edrsvc.exe", "edrgui.exe",
}

IDENTITY_KEYS = {"imagefile", "imagepath", "cmdline", "commandline", "exepath", "appname"}
EXCLUDE_SUB = {"verdict", "threat", "hash", "ticktime", "creationtime", "accesstime", "$$"}
EXCLUDE_EQ = {"id", "pid", "gid", "sid", "time"}
EXCLUDE_END = ("_id", ".id")
DATA_KEYS = {"data", "content", "blob", "script", "scripttext", "value"}

def key_excluded(kl: str) -> bool:
    if kl in EXCLUDE_EQ: return True
    if kl.endswith(EXCLUDE_END): return True
    return any(s in kl for s in EXCLUDE_SUB)

def dirclass(p: str) -> str:
    l = p.lower().replace("/", "\\")
    if not l: return "none"
    if "startup" in l: return "startup"
    if "\\system32" in l or "\\syswow64" in l or l.startswith("%systemroot%"): return "system32"
    if "programdata" in l: return "programdata"
    if "\\temp\\" in l or "\\tmp\\" in l: return "temp"
    if "appdata" in l: return "appdata"
    if l.startswith("\\\\.\\pipe\\"): return "pipe"
    if "harddisk" in l: return "device"
    if "\\windows\\" in l or l.startswith("%systemroot%"): return "windows_other"
    if "program files" in l: return "progfiles"
    if "\\users\\" in l: return "user"
    return "other"

def ext_of(p: str) -> str:
    l = p.lower()
    pos = l.rfind(".")
    if pos != -1:
        tail = l[pos + 1 :]
        if 1 <= len(tail) <= 5 and tail.isalnum():
            return tail
    return "none"

def is_pathy(s: str) -> bool:
    return ("\\" in s or "/" in s or s.startswith("%")) and len(s) > 3

def logbucket(x: float) -> str:
    if not math.isfinite(x) or x <= 0.0: return "0"
    return str(int(math.floor(math.log10(x + 1.0))))

def trim_prefix(prefix: str) -> str:
    return prefix[:-1] if prefix.endswith(".") else prefix

def flatten(prefix: str, val, f: dict, depth: int = 0):
    if depth > 4 or len(f) > 2000: return
    if isinstance(val, dict):
        for k, v in val.items():
            kl = k.lower()
            if key_excluded(kl): continue
            if "kernelstack" in kl: continue
            if kl in DATA_KEYS:
                f[f"{prefix}{kl}_present"] = 1.0
                length = len(v) if isinstance(v, str) else len(str(v))
                f[f"{prefix}{kl}_len~{logbucket(length)}"] = 1.0
                continue
            if any(idk in kl for idk in IDENTITY_KEYS):
                f[f"has_{prefix}{kl}"] = 1.0
                continue
            flatten(f"{prefix}{kl}.", v, f, depth + 1)
    elif isinstance(val, list):
        f[f"len_{trim_prefix(prefix)}={logbucket(len(val))}"] = 1.0
        for item in val[:5]:
            flatten(prefix, item, f, depth + 1)
    elif isinstance(val, bool):
        f[f"{trim_prefix(prefix)}={1 if val else 0}"] = 1.0
    elif isinstance(val, (int, float)):
        f[f"{trim_prefix(prefix)}~{logbucket(float(val))}"] = 1.0
    elif isinstance(val, str):
        if not val or val in ("<undefined>", "null"): return
        if is_pathy(val):
            f[f"{prefix}dir={dirclass(val)}"] = 1.0
            f[f"{prefix}ext={ext_of(val)}"] = 1.0
            f[f"{prefix}len~{logbucket(len(val))}"] = 1.0
        elif len(val) > 80:
            f[f"{prefix}longlen~{logbucket(len(val))}"] = 1.0
        else:
            f[f"{trim_prefix(prefix)}={val.lower()}"] = 1.0

def kstack_features(raw: dict, f: dict):
    for key in ("kernelStackSymbols", "kernelstacksymbols", "kernelStack", "kernelstack"):
        s = raw.get(key)
        if not s or not isinstance(s, str): continue
        mods = set()
        nframes = 0
        delims = [";", ","]
        tokens = [s]
        for d in delims:
            new_tokens = []
            for t in tokens: new_tokens.extend(t.split(d))
            tokens = new_tokens
        for p in tokens:
            p = p.strip().lower()
            if not p or all(c == "0" for c in p): continue
            nframes += 1
            first = p.split("+")[0].split("!")[0]
            base = os.path.basename(first.replace("/", "\\"))
            if base and len(base) < 64: mods.add(base)
        for m in sorted(mods):
            f[f"kstack_mod={m}"] = 1.0
        f[f"kstack_frames~{logbucket(nframes)}"] = 1.0
        break

def extract_features(event: str, details: str, raw: dict, dt_prev=None) -> dict:
    f = {f"event={event}": 1.0}
    for tag, name in [("[File:", "File"), ("[Reg:", "Reg"), ("[API:", "API"), ("[Net:", "Net")]:
        if details.startswith(f" {tag}") or details.startswith(tag):
            f[f"det={name}"] = 1.0
    best = None
    for tag in ("[File:", "[Reg:", "[API:", "[Net:"):
        pos = details.find(tag)
        if pos != -1:
            if best is None or pos < best[0]: best = (pos, tag)
    if best is not None:
        after = details[best[0] :]
        colon = after.find(":")
        if colon != -1:
            val = after[colon + 1 :].lstrip()
            end = val.find("]")
            if end != -1:
                val = val[:end]
                if is_pathy(val):
                    f[f"detdir={dirclass(val)}"] = 1.0
                    f[f"detext={ext_of(val)}"] = 1.0
                elif "!" in val:
                    parts = val.split("!", 1)
                    f[f"detmod={parts[0].lower()}"] = 1.0
                    f[f"detfn={parts[1].lower()}"] = 1.0
    flatten("raw.", raw, f, 0)
    kstack_features(raw, f)
    if dt_prev is not None and dt_prev >= 0:
        f[f"dt_prev~{logbucket(dt_prev)}"] = 1.0
    else:
        f["dt_prev~none"] = 1.0
    f["has_net"] = 1.0 if "[Net:" in details else 0.0
    f["has_target"] = 1.0 if isinstance(raw.get("target"), dict) else 0.0
    f["has_thread"] = 1.0 if isinstance(raw.get("thread"), dict) else 0.0
    f["has_stack"] = 1.0 if raw.get("kernelStackSymbols") is not None else 0.0
    acc = raw.get("accessMask")
    if acc is not None: f[f"access={acc}"] = 1.0
    else: f["access=None"] = 1.0
    return f

def normalize_win_path(p: str) -> str:
    s = (p or "").strip().lower().replace("/", "\\")
    for var, target in (
        ("%systemdrive%", "c:"),
        ("%systemroot%", "c:\\windows"),
        ("%programfiles%", "c:\\program files"),
    ):
        if s.startswith(var):
            s = target + s[len(var):]
    return s

def is_sha256_exe(basename: str) -> bool:
    if len(basename) != 68 or not basename.endswith(".exe"):
        return False
    stem = basename[:-4]
    return all(c in "0123456789abcdef" for c in stem)

def collect_malicious_targets(dataset_path: str):
    """Pass 1: collect confirmed malicious exe paths & 64-hex exe basenames without dense loading."""
    mal_paths = set()
    mal_sha256_exes = set()
    total_lines = 0
    bad_lines = 0
    scan_rows = 0

    with open(dataset_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            total_lines += 1
            try:
                d = json.loads(line)
            except Exception:
                bad_lines += 1
                continue
            event = str(d.get("event") or "")
            raw = d.get("raw")
            if not isinstance(raw, dict):
                raw = {}

            if event == "SCAN_RESULT":
                scan_rows += 1
                if (
                    raw.get("scanResult") == "Malicious"
                    or raw.get("viruskov") == "Malicious"
                    or raw.get("comodoFls") == "Malicious"
                ):
                    fobj = raw.get("file") if isinstance(raw.get("file"), dict) else {}
                    fp = normalize_win_path(str(fobj.get("path") or d.get("exe") or ""))
                    if fp and not fp.endswith(".yarac") and "\\dumps\\" not in fp:
                        bn = os.path.basename(fp)
                        if bn not in SYSTEM_EXES:
                            mal_paths.add(fp)
                            if is_sha256_exe(bn):
                                mal_sha256_exes.add(bn)
                continue

            # Confirmed detections on behavioral events ONLY (flsVerdict==2 MALWARE; 3 is UNKNOWN).
            fv = raw.get("flsVerdict")
            has_threat = bool(raw.get("threatName")) or (fv in (2, "2"))
            if has_threat:
                exe = normalize_win_path(str(d.get("exe") or ""))
                bn = os.path.basename(exe)
                if exe and bn not in SYSTEM_EXES:
                    mal_paths.add(exe)
                    if is_sha256_exe(bn):
                        mal_sha256_exes.add(bn)

    return mal_paths, mal_sha256_exes, total_lines, bad_lines, scan_rows

def row_is_val_split(d: dict, idx: int) -> bool:
    key = str(d.get("key") or f"{d.get('exe', '')}|{d.get('event', '')}|{idx}")
    digest = hashlib.md5(key.encode("utf-8", errors="ignore")).hexdigest()[:8]
    return (int(digest, 16) % 5) == 0

def iter_behavioral_rows(dataset_path: str, mal_paths: set, mal_sha256_exes: set):
    with open(dataset_path, "r", encoding="utf-8", errors="replace") as f:
        for idx, line in enumerate(f):
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
            except Exception:
                continue
            event = str(d.get("event") or "")
            if event == "SCAN_RESULT":
                continue
            exe_raw = str(d.get("exe") or "")
            exe_norm = normalize_win_path(exe_raw)
            bn = os.path.basename(exe_norm)
            raw = d.get("raw")
            if not isinstance(raw, dict):
                raw = {}
            details = str(d.get("details") or "")
            is_mal = (exe_norm in mal_paths) or (bn in mal_sha256_exes)
            yield idx, d, event, details, raw, is_mal

def accumulate_benign_stats(dataset_path: str, mal_paths: set, mal_sha256_exes: set, split_filter: str):
    """Stream benign feature stats (`df`, `sum_x`, `sum_x2`) without dense matrices."""
    df = Counter()
    sum_x = defaultdict(float)
    sum_x2 = defaultdict(float)
    n_benign = 0
    n_mal_holdout = 0

    for idx, d, event, details, raw, is_mal in iter_behavioral_rows(dataset_path, mal_paths, mal_sha256_exes):
        if is_mal:
            n_mal_holdout += 1
            continue
        in_val = row_is_val_split(d, idx)
        if split_filter == "train" and in_val:
            continue
        feats = extract_features(event, details, raw)
        n_benign += 1
        for k, v in feats.items():
            if v == 0.0:
                continue
            df[k] += 1
            sum_x[k] += v
            sum_x2[k] += v * v

    return n_benign, n_mal_holdout, df, sum_x, sum_x2

def build_sparse_centroid(n_benign: int, df: Counter, sum_x: dict, sum_x2: dict, min_df: int, max_vocab: int):
    EPS = 1e-4
    candidates = [(c, k) for k, c in df.items() if c >= min_df]
    if len(candidates) > max_vocab:
        candidates.sort(key=lambda x: (-x[0], x[1]))
        candidates = candidates[:max_vocab]
    vocab = sorted(k for _, k in candidates)
    feat_to_idx = {k: i for i, k in enumerate(vocab)}
    n_features = len(vocab)

    mu = np.zeros(n_features, dtype=np.float64)
    sd = np.full(n_features, EPS, dtype=np.float64)
    for j, k in enumerate(vocab):
        m = sum_x[k] / n_benign
        var = max(0.0, sum_x2[k] / n_benign - m * m)
        mu[j] = m
        sd[j] = math.sqrt(var) + EPS

    base_weights = np.abs(mu) / sd
    base_dist = float(np.sum(base_weights))
    return vocab, feat_to_idx, mu, sd, base_weights, base_dist

def score_sparse(feats: dict, feat_to_idx: dict, mu: np.ndarray, sd: np.ndarray, base_weights: np.ndarray, base_dist: float):
    z_dist = base_dist
    oov_count = 0
    for k, v in feats.items():
        if v == 0.0:
            continue
        j = feat_to_idx.get(k)
        if j is None:
            oov_count += 1
        else:
            z_dist += abs(v - mu[j]) / sd[j] - base_weights[j]
    return float(max(0.0, z_dist)), oov_count

def summarize_percentiles(scores: list):
    arr = np.asarray(scores, dtype=np.float64)
    return {
        "mean": round(float(np.mean(arr)), 4),
        "p95": round(float(np.percentile(arr, 95.0)), 4),
        "p99": round(float(np.percentile(arr, 99.0)), 4),
        "p995": round(float(np.percentile(arr, 99.5)), 4),
        "p999": round(float(np.percentile(arr, 99.9)), 4),
    }

def evaluate_split(dataset_path: str, mal_paths: set, mal_sha256_exes: set, feat_to_idx: dict, mu: np.ndarray, sd: np.ndarray, base_weights: np.ndarray, base_dist: float, only_val: bool):
    benign_scores = []
    benign_oov = []
    benign_by_event = defaultdict(list)
    benign_oov_by_event = defaultdict(list)
    mal_scores = []
    mal_oov = []
    mal_events = []

    for idx, d, event, details, raw, is_mal in iter_behavioral_rows(dataset_path, mal_paths, mal_sha256_exes):
        if is_mal:
            feats = extract_features(event, details, raw)
            z, oov = score_sparse(feats, feat_to_idx, mu, sd, base_weights, base_dist)
            mal_scores.append(z)
            mal_oov.append(oov)
            mal_events.append(event)
            continue
        if only_val and not row_is_val_split(d, idx):
            continue
        feats = extract_features(event, details, raw)
        z, oov = score_sparse(feats, feat_to_idx, mu, sd, base_weights, base_dist)
        benign_scores.append(z)
        benign_oov.append(oov)
        benign_by_event[event].append(z)
        benign_oov_by_event[event].append(oov)

    return benign_scores, benign_oov, benign_by_event, benign_oov_by_event, mal_scores, mal_oov, mal_events

def main():
    parser = argparse.ArgumentParser(description="Train One-Class Benign HIPS Unknown-Behavior model from killchain JSONL")
    parser.add_argument("dataset", nargs="?", default=DEFAULT_DATASET_PATH, help="Input killchain JSONL file")
    parser.add_argument("output", nargs="?", default=DEFAULT_OUTPUT_PATH, help="Output model JSON path")
    parser.add_argument("--min-df", type=int, default=5, help="Minimum benign document frequency for vocab")
    parser.add_argument("--max-vocab", type=int, default=8192, help="Maximum vocabulary size")
    parser.add_argument("--hips-percentile", type=float, default=99.5, help="Primary global/per-event HIPS percentile")
    args = parser.parse_args()

    print(f"[*] Pass 1: scanning confirmed malicious exclusions in {args.dataset}")
    mal_paths, mal_sha256_exes, total_lines, bad_lines, scan_rows = collect_malicious_targets(args.dataset)
    print(
        f"    total={total_lines:,}, bad_json={bad_lines:,}, SCAN_RESULT_skipped={scan_rows:,}, "
        f"confirmed_mal_paths={len(mal_paths)}, sha256_exes={len(mal_sha256_exes)}"
    )

    # Honest validation split (80% benign train -> evaluate unseen 20% benign + confirmed malicious holdout)
    print("[*] Pass 2 (80/20 split): streaming sparse benign train statistics...")
    tr_n, mal_n, tr_df, tr_sx, tr_sx2 = accumulate_benign_stats(args.dataset, mal_paths, mal_sha256_exes, "train")
    _, tr_f2i, tr_mu, tr_sd, tr_bw, tr_base = build_sparse_centroid(tr_n, tr_df, tr_sx, tr_sx2, args.min_df, args.max_vocab)
    print(f"    train_benign={tr_n:,}, malware_holdout={mal_n:,}, vocab={len(tr_f2i):,}, base_dist={tr_base:.2f}")

    val_b, val_b_oov, val_ev_b, _, val_m, val_m_oov, val_m_ev = evaluate_split(
        args.dataset, mal_paths, mal_sha256_exes, tr_f2i, tr_mu, tr_sd, tr_bw, tr_base, only_val=True
    )
    if len(val_b) < 100:
        raise RuntimeError(f"Too few unseen benign validation events: {len(val_b)}")

    val_stats = summarize_percentiles(val_b)
    val_oov_p99 = int(math.ceil(float(np.percentile(val_b_oov, 99.0))))
    tr_ev_thresh = {
        ev: float(np.percentile(scores, args.hips_percentile))
        for ev, scores in val_ev_b.items()
        if len(scores) >= 20
    }
    print(f"[*] Unseen benign validation ({len(val_b):,} events): {val_stats}, oov_p99={val_oov_p99}")

    p95, p99, p995, p999 = val_stats["p95"], val_stats["p99"], val_stats["p995"], val_stats["p999"]
    primary_key = f"p{str(args.hips_percentile).replace('.0', '').replace('.', '')}"
    primary_thresh = float(np.percentile(val_b, args.hips_percentile))

    for label, thr in [("p95", p95), ("p99", p99), ("p99.5", p995), ("p99.9", p999)]:
        b_rate = sum(1 for x in val_b if x > thr) / len(val_b)
        m_rate = (sum(1 for x in val_m if x > thr) / len(val_m)) if val_m else 0.0
        print(f"    Global [{label} > {thr:.2f}] -> Benign HIPS rate: {b_rate:.2%} | Malware holdout flag rate: {m_rate:.2%}")

    ev_b_flags = sum(
        1 for ev, scores in val_ev_b.items()
        for x in scores if x > tr_ev_thresh.get(ev, primary_thresh)
    )
    ev_m_flags = sum(
        1 for ev, x in zip(val_m_ev, val_m)
        if x > tr_ev_thresh.get(ev, primary_thresh)
    )
    val_benign_ev_rate = ev_b_flags / len(val_b)
    val_mal_ev_rate = (ev_m_flags / len(val_m)) if val_m else 0.0
    print(
        f"    Per-event [p{args.hips_percentile:g}] -> Benign HIPS rate: {val_benign_ev_rate:.2%} "
        f"| Malware holdout flag rate: {val_mal_ev_rate:.2%} ({ev_m_flags}/{len(val_m)})"
    )

    # Final model fit on 100% of benign behavioral rows (thresholds keep unseen-val calibration ratio)
    print("[*] Pass 3 (final 100% benign): accumulating full benign centroid & per-event thresholds...")
    full_n, _, full_df, full_sx, full_sx2 = accumulate_benign_stats(args.dataset, mal_paths, mal_sha256_exes, "all")
    vocab, feat_to_idx, mu, sd, base_weights, base_dist = build_sparse_centroid(
        full_n, full_df, full_sx, full_sx2, args.min_df, args.max_vocab
    )
    full_b, full_oov, full_ev_b, full_ev_oov, _, _, _ = evaluate_split(
        args.dataset, mal_paths, mal_sha256_exes, feat_to_idx, mu, sd, base_weights, base_dist, only_val=False
    )
    full_stats = summarize_percentiles(full_b)
    oov_threshold = int(math.ceil(float(np.percentile(full_oov, 99.0))))
    event_thresholds = {}
    for ev, scores in sorted(full_ev_b.items()):
        if len(scores) < 20:
            continue
        ev_stats = summarize_percentiles(scores)
        ev_stats["oov_p99"] = int(math.ceil(float(np.percentile(full_ev_oov[ev], 99.0))))
        ev_stats["count"] = len(scores)
        event_thresholds[ev] = ev_stats

    model_data = {
        "kind": "benign_hips_anomaly",
        "n_features": len(vocab),
        "vocab": vocab,
        "mu_benign": [round(float(x), 6) for x in mu],
        "sd_benign": [round(float(x), 6) for x in sd],
        "base_dist": round(base_dist, 6),
        "event_thresholds": event_thresholds,
        "meta": {
            "source_file": args.dataset,
            "min_df": args.min_df,
            "max_vocab": args.max_vocab,
            "hips_percentile": args.hips_percentile,
            "primary_threshold_key": primary_key,
            "benign_threshold": full_stats.get(primary_key, full_stats["p995"]),
            "benign_p95": full_stats["p95"],
            "benign_p99": full_stats["p99"],
            "benign_p995": full_stats["p995"],
            "benign_p999": full_stats["p999"],
            "oov_threshold": oov_threshold,
            "training_samples": total_lines,
            "scan_result_skipped": scan_rows,
            "benign_count": full_n,
            "malware_holdout_count": mal_n,
            "val_benign_count": len(val_b),
            "val_benign_hips_rate_global": round(sum(1 for x in val_b if x > primary_thresh) / len(val_b), 6),
            "val_benign_hips_rate_per_event": round(val_benign_ev_rate, 6),
            "val_malware_hips_rate_global": round((sum(1 for x in val_m if x > primary_thresh) / len(val_m)) if val_m else 0.0, 6),
            "val_malware_hips_rate_per_event": round(val_mal_ev_rate, 6),
        },
    }
    os.makedirs(os.path.dirname(args.output), exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(model_data, f, separators=(",", ":"))
    size_mb = os.path.getsize(args.output) / (1024 * 1024)
    print(f"[+] Saved One-Class Benign HIPS model to: {args.output} ({size_mb:.2f} MB, vocab={len(vocab):,}, events={len(event_thresholds)})")

if __name__ == "__main__":
    main()

if __name__ == "__main__": main()
