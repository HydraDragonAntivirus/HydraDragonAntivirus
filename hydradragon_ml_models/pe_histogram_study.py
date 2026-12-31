"""Paired PE histogram study. Rust writes PEH1 batches; Python only reads vectors.

Run from hydradragon_ml_models: python -u pe_histogram_study.py
Optional --external points to a fresh, independently labelled path manifest
(same chunk format with paths and y). Only the selected model is evaluated there.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

import joblib
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import brier_score_loss, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold

import train_pe_lgbm as pe

RECORD = np.dtype([('index', '<u4'), ('features', '<f4', (697,))])
GROUPS = {'base': slice(0, 185), 'byte': slice(185, 441), 'entropy': slice(441, 697)}
PROFILES = {'base': ['base'], 'byte': ['base', 'byte'], 'entropy': ['base', 'entropy'],
            'both': list(GROUPS)}


def read_batch(path, count):
    if (path.stat().st_size - 4) % RECORD.itemsize:
        raise ValueError(f'Truncated Rust batch: {path}')
    with path.open('rb') as f:
        if f.read(4) != b'PEH1':
            raise ValueError('Build pe_feature_dump --release with --study support')
        rows = np.fromfile(f, dtype=RECORD)
    ids = rows['index']
    if len(np.unique(ids)) != len(ids) or np.any(ids >= count):
        raise ValueError(f'Bad file indices in {path}')
    return rows


def extract(source, dest):
    dest.mkdir(parents=True, exist_ok=True)
    manifest = json.loads((source / 'chunk_manifest.json').read_text())
    tool = Path(pe.PE_DUMP_EXE)
    build = hashlib.sha256(tool.read_bytes()).digest()
    env = dict(os.environ, PATH=pe.EMU_DIR + os.pathsep + os.environ['PATH'])
    batches = []
    for name in sorted(manifest):
        if not name.startswith('chunk_pe_') or Path(name).name != name:
            continue
        data = joblib.load(source / name)
        paths, y = data['paths'], np.asarray(data['y'])
        if len(paths) != len(y) or not np.isin(y, [0, 1]).all():
            raise ValueError(f'Invalid labels or missing paths: {name}')
        listing = ('\n'.join(paths) + '\n').encode('utf8')
        key = hashlib.sha256(build + listing + str(manifest[name]).encode()).hexdigest()
        batch = dest / (key + '.bin')
        if not batch.exists():
            with tempfile.TemporaryDirectory(dir=dest) as tmp:
                lst, out = Path(tmp) / 'files.lst', Path(tmp) / 'data.bin'
                lst.write_bytes(listing)
                subprocess.run([str(tool), '--study', '@' + str(lst), str(out)], env=env, check=True)
                read_batch(out, len(y))
                out.replace(batch)
        rows = read_batch(batch, len(y))
        print(name, len(rows), '/', len(paths), flush=True)
        batches.append((batch, y))
    if not batches:
        raise ValueError('No PE batches')
    return batches


def load(batches):
    # Deduplicate on the shared representation; discard conflicting labels.
    seen, conflicts = {}, set()
    for path, labels in batches:
        for row in read_batch(path, len(labels)):
            key = hashlib.sha256(row['features'][:185].tobytes()).digest()
            label = int(labels[row['index']])
            if seen.setdefault(key, label) != label:
                conflicts.add(key)
    keys = set(seen) - conflicts
    x = np.empty((len(keys), 697), np.float32)
    y = np.empty(len(keys), np.int32)
    i = 0
    for path, labels in batches:
        for row in read_batch(path, len(labels)):
            key = hashlib.sha256(row['features'][:185].tobytes()).digest()
            if key in seen and key not in conflicts:
                x[i], y[i] = row['features'], seen.pop(key)
                i += 1
    if i != len(x) or not np.isfinite(x).all() or len(np.unique(y)) != 2:
        raise ValueError('Invalid features or missing class')
    print('Dedup:', np.bincount(y), 'conflicts:', len(conflicts))
    return x, y, keys


def metrics(y, raw, calibrated, threshold):
    from scipy.special import expit
    benign, mal = raw[y == 0], raw[y == 1]
    report = dict(pauc=float(roc_auc_score(y, raw, max_fpr=.001)),
                  brier=float(brier_score_loss(y, expit(raw))),
                  calibrated_brier=float(brier_score_loss(y, calibrated)),
                  threshold=float(threshold), fp=int((expit(benign) >= threshold).sum()),
                  benign=len(benign), malicious=len(mal),
                  recall=float((expit(mal) >= threshold).mean()),
                  margin_p10=float(np.percentile(mal, 10) - benign.max()))
    for fpr in (0, 1e-5, 1e-4, .001, .005, .01):
        cut = pe.required_threshold(benign, fpr)
        report[f'recall@{fpr}'] = float((mal >= cut).mean())
    return report


def fit(x, y, train, val, calibration, profile):
    cols = np.concatenate([np.arange(697)[GROUPS[g]] for g in PROFILES[profile]])
    def features(rows):
        return x[np.ix_(rows, cols)]
    clf, threshold = pe.fit_model(features(train), y[train], np.ones(len(train)),
                                  features(val), y[val], .001)
    booster = clf.booster_
    raw = booster.predict(features(calibration), raw_score=True)
    sigmoid = LogisticRegression().fit(raw[:, None], y[calibration])
    return booster, sigmoid, threshold, cols


def evaluate(model, x, y, rows, profile, permutation=False):
    booster, sigmoid, threshold, cols = model
    features = x[np.ix_(rows, cols)]
    raw = booster.predict(features, raw_score=True)
    result = metrics(y[rows], raw, sigmoid.predict_proba(raw[:, None])[:, 1], threshold)
    if permutation:
        rng = np.random.default_rng(42)
        for group in PROFILES[profile]:
            mask = np.isin(cols, np.arange(697)[GROUPS[group]])
            original = features[:, mask].copy()
            changes = []
            for _ in range(3):
                features[:, mask] = original[rng.permutation(len(rows))]
                score = booster.predict(features, raw_score=True)
                changes.append(result['pauc'] - roc_auc_score(y[rows], score, max_fpr=.001))
            features[:, mask] = original
            result['permutation_drop_' + group] = float(np.mean(changes))
    return result


def study(x, y, dest, clusters):
    (tr, va, holdout), groups = pe.group_split_masks(x[:, :185], y, clusters)
    dev = np.flatnonzero(tr | va)
    # Outer validation folds are never passed to early stopping or Platt scaling.
    cv = StratifiedGroupKFold(5, shuffle=True, random_state=42)
    folds = [dev[test] for _, test in cv.split(dev, y[dev], groups[dev])]
    partitions = folds + [np.flatnonzero(holdout)]
    if sum(len(np.unique(groups[r])) for r in partitions) != len(np.unique(groups)):
        raise ValueError('Cluster overlap')
    np.savez_compressed(dest / 'splits.npz', groups=groups, labels=y, holdout=holdout,
                        **{f'fold{i}': f for i, f in enumerate(folds)})
    results = {k: [] for k in PROFILES}
    for i, test in enumerate(folds):
        pool = np.concatenate([f for j, f in enumerate(folds) if j != i])
        train, val, cal = (pool[m] for m in pe.assign_clusters(groups[pool], y[pool]))
        for profile in PROFILES:
            model = fit(x, y, train, val, cal, profile)
            row = evaluate(model, x, y, test, profile, permutation=True)
            results[profile].append(row)
            print('Fold', i, profile, row, flush=True)
            (dest / 'cv.json').write_text(json.dumps(results, indent=2))
            del model
    summary = {k: {metric: [float(np.mean(v)), float(np.std(v, ddof=1))]
                   for metric in rows[0] for v in [[r[metric] for r in rows]]}
               for k, rows in results.items()}
    selected = max(summary, key=lambda k: summary[k]['pauc'][0])
    train, val, cal = (dev[m] for m in pe.assign_clusters(groups[dev], y[dev]))
    report = dict(selected=selected, cv_mean_sd=summary, internal_holdout={})
    for profile in dict.fromkeys(['base', selected]):
        model = fit(x, y, train, val, cal, profile)
        report['internal_holdout'][profile] = evaluate(model, x, y, partitions[-1], profile)
    booster, sigmoid, threshold, cols = model
    booster.save_model(str(dest / 'candidate.txt'))
    report['candidate'] = dict(columns=cols.tolist(), threshold=threshold,
                               slope=float(sigmoid.coef_[0, 0]), intercept=float(sigmoid.intercept_[0]))
    return model, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=Path('cache_chunks_pe_v2'))
    parser.add_argument('--output', type=Path, default=Path('pe_histogram_run'))
    parser.add_argument('--external', type=Path)
    parser.add_argument('--extract-only', action='store_true')
    args = parser.parse_args()
    batches = extract(args.source, args.output / 'rust')
    if args.extract_only:
        return
    x, y, keys = load(batches)
    model, report = study(x, y, args.output, 4000)
    del x, y
    if args.external:
        x, y, external = load(extract(args.external, args.output / 'external'))
        if external & keys:
            raise ValueError('External samples overlap development set')
        report['external'] = evaluate(model, x, y, np.arange(len(y)), report['selected'])
    (args.output / 'report.json').write_text(json.dumps(report, indent=2))
    print(report['selected'], report['internal_holdout'])


if __name__ == '__main__':
    main()
