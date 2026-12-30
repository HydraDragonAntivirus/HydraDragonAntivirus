# PE model training

`train_pe_lgbm.py --features v2` produces the one PE model the scanner uses: a tree
ensemble over the full v2 feature vector (163 features, `openedr_static`
`ml/pe_combined.rs`). The vector describes the file as it is (shell), what is inside it
(the image after emulation, the payload it unpacks to, or the PE an archive / installer
holds), where that inner part came from, and the string counts of both together. The
model sees `inner_source` and `inner_is_pe` as features, so it learns on its own how
much to trust the shell or the content; there is no separate inner / shell model.

## Extraction output directories

| Directory | State |
|---|---|
| `cache_chunks_pe_v2` | **current** PE v2 chunks (`pe_feature_dump`) |
| `cache_chunks_apk_OLD` | stale (2026-10-16), reference only |
| `cache_chunks_js_OLD` | stale + empty, reference only |
| `cache_chunks_master_OLD` | stale + empty, reference only |

`_OLD` means the directory is no longer written or read by the trainers: keep it only
for reference, never train on it. The live output carries no tag.

## The output is Rust, not Python

Feature extraction — everything written into the chunk directories (`cache_chunks_pe_v2`,
`cache_chunks_*_OLD`, ...) and every `.xf` / string-filter file — is produced by the Rust
tools (`pe_feature_dump`, `apk_feature_dump`, `js_feature_dump`, `xorfilter_writer`).
Python is **not** used on that output path any more. It stays on the machine-learning
input side (loading the chunks, training, exporting the model) and on small tasks
(`dataset_paths.py`, `find_pe_label_noise.py`, the threshold JSON files).

## Prerequisites

- Install packages from `requirements.txt` in the Python environment used for training.
- Build `pe_feature_dump` in release mode and make sure `OpenMalwareScannerPortable`
  (which contains `hydradragonemu (in-process)`) is available at the configured path. The trainer adds
  that folder to `PATH` when it invokes the dumper.
- Configure the malicious and benign PE dataset folders using `dataset_paths.py`
  options or `dataset_paths.json`.

From the repository root, build the feature dumper:

```powershell
cd hydradragon_ml_models/pe_feature_dump
cargo build --release
cd ..
```

## Train

Run from `hydradragon_ml_models`:

```powershell
python train_pe_lgbm.py --features v2
```

This extracts v2 features into `cache_chunks_pe_v2` with `pe_feature_dump` (the
engine's own extractor, so training and scanning see the same numbers), trains on
every sample, and writes `pe_trees.bin`, `pe_model.onnx` and `pe_trees_threshold.json`.
The tree bundle is copied to the `openedr_static` and portable scanner model folders
(`--no-sync` skips that). The scanner loads `models/pe_trees.bin`; without it, PEs get
no ML score.

To reuse already extracted chunks and skip feature extraction:

```powershell
python train_pe_lgbm.py --features v2 --train-only
```

Use `--chunk-dir PATH` if the cached chunks are elsewhere. To only create or refresh
the chunks:

```powershell
python train_pe_lgbm.py --features v2 --extract-only
```

A new `pe_feature_dump` build makes the next run rebuild the chunks.

## Honest split and the recall@FPR table

The default split is a random row split. Malware families and repeated builds put
near-identical samples on both sides, so the recall it prints is optimistic.

```powershell
python train_pe_lgbm.py --features v2 --train-only --group-split cluster
```

`cluster` groups near-duplicate feature vectors with MiniBatchKMeans (`--group-clusters`,
default 4000) and keeps a whole cluster on one side, inside each class. That number is the
real generalisation estimate. Keep `random` only when comparing against older runs.

Every run also prints a `recall@FPR` table (FPR 0, 1e-5, 1e-4, 1e-3, 5e-3, 1e-2, 5e-2):
the threshold for each row is placed so that exactly that share of the test benign is
flagged. Read the model there, not at one threshold: 99 % recall only means something next
to the FPR it costs (FPR 0.1 % on 215 844 benign is 215 false positives). A justified
threshold that sits at the 0.9999 cap while recall collapses is the sign that the benign
scores are piled at 1.0 and the model does not actually separate the classes.

## Threshold

The report shows recall and false-positive rate on a held-out test set at 0.50, 0.90
and the threshold calibrated for `--target-fpr` (default 0.1 %). The scanner's default
cutoff is `0.95`; change it in the dashboard (ML thresholds, PE) or with
`POST /api/ml-thresholds {"pe": 0.90}`. Validate on held-out samples before deploying.

The threshold printed in `pe_trees_threshold.json` is only a record of what the run
calibrated; the scanner does not read it. Until it is set in the dashboard or by env,
the engine uses `PE_TREE_THRESHOLD` (`0.95`). Overrides: dashboard (persisted to the
config as `ml_pe_threshold`), or `PE_THRESHOLD` / `PE_ML_THRESHOLD` / `ML_THRESHOLD`.
The accepted range is `0.50 - 0.9999`.

### Zero false positives

A "0 FP" cutoff is a recall trade-off, and it is only guaranteed for the samples that
were measured. Three ways to reach it:

- **Without retraining:** set the PE threshold above the highest benign score observed.
  The `collected false positives in test: ... (max score X)` line reports the maximum
  only over the collected `--fp-dirs` files, not over every test benign, so it is a
  lower bound, not the value to use. Measure the benign maximum first, then set the
  cutoff just above it (dashboard / env / `ml_pe_threshold`). This drops recall (at 0.95
  the run above had 99.56 %). A benign score at or above `0.9999` cannot be excluded,
  because the accepted range stops there.
- **Retrain for a zero target:** `--target-fpr 0` sets the cutoff to the highest
  validation benign score + 1e-6. That guarantees zero flagged benign on the validation
  split only; a test benign can still score higher. `train_js_lgbm.py` closes that gap by
  also raising the cutoff above the highest held-out *test* benign (the test split then no
  longer checks the threshold independently); `train_pe_lgbm.py` does not do this yet, so
  either add the same step or measure the test benign maximum and raise the cutoff.
- **Attack the false positives at the source:** add real-world false positives to a
  `--fp-dirs` folder (default `ml_fp_benign`) and retrain. `--fp-weight` reweights those
  rows but was measured not to move the held-out collected FPs, so treat it as optional.
  Use `find_pe_label_noise.py` to find mislabeled samples and pass its output to
  `--exclude-rows`.

Zero false positives on a finite test set is not a guarantee in production; re-evaluate
on fresh benign samples after every dataset or model change.

`python train_pe_lgbm.py` without `--features v2` still trains the old 65-feature v1
model; the scanner does not use it.

See `dataset_paths.py --help` and `python train_pe_lgbm.py --help` for dataset and
training options.

# Supervised similarity hashing (pre-detect)

`train_similarity_hash.py` trains the lightweight Kaspersky-style similarity hash used
before the full scan/extraction phase. It does not use the 163-feature PE vector:
features come from `openedr_static` `ml/similarity_features.rs` (152 features in four
groups: `structure`, `content`, `strings`, `api_url`), extracted with
`pe_feature_dump --similarity`. One linear hash mapping per group learns from labelled
pairs `[X1, X2]` with similarity label `Y`: similar pairs should hash identically
(same bucket), dissimilar pairs should hash differently.

Run from `hydradragon_ml_models`:

```powershell
python train_similarity_hash.py
```

By default it collects the Windows dataset via `dataset_paths.py`, builds balanced
similar (same label) and dissimilar (cross label) pairs, trains the four mappings (32
bits each, 12 epochs, Adam lr 0.02, batch 256, seed `0x4859445241474F4E`), evaluates
collision accuracy and bucket purity on a held-out validation split, and writes
`similarity_hash/model.json`. The model is copied to
`OpenMalwareScannerPortable/similarity_hash/` and to existing server build output folders
(`OpenEDR/multron_server_rs/target/{release,debug}/similarity_hash/` when
`multron_server.exe` is there), because the server reads `<exe dir>/similarity_hash/`,
not `models/`; use `--no-sync` to skip or `--sync-dir DIR` to add folders.
Lightweight feature chunks are cached in `cache_chunks_similarity`
using `dataset_paths.ChunkManifest`; `--train-only` reuses them and `--extract-only`
stops after extraction.

Train only some groups (`--groups structure content ...`) or change `--bits`,
`--epochs`, `--lr`, `--batch-size`, `--max-pairs` and `--seed`. For explicit labelled
pairs pass `--pairs-file pairs.jsonl`, where each line is
`{"path1": "...", "path2": "...", "similar": true}` (or `sha1` / `sha2`) and both
endpoints are samples in the extracted dataset. `--build-index` exports
`index.jsonl` entries for the labelled dataset; `--sync-index` also appends them to the
server folder.

At scan time the server's stage-1 pre-detect hashes the file with the active model and
looks up its buckets from `similarity_hash/index.jsonl` (append-only, latest entry per
SHA wins, entries from an older `model_id` are ignored): a pure malicious or clean
bucket answers early (`source: "similarity_hash"`), while mixed, disagreeing or
unmatched files fall through to the full scan engine. Final scan verdicts are recorded
back into the index. Without a model the whole stage is a no-op. Inference and the
model fingerprint (`model_id`) must match the Rust server exactly;
`python train_similarity_hash.py --self-test` and the Rust unit test
`python_parity_model_fingerprint_and_hashes` check the shared reference math.

Dashboard endpoints: `GET /api/similarity/status`, `POST /api/similarity/lookup`
(`hashes`, `features` or indexed `sha256`) and `POST /api/similarity/train` (trains
from completed human reviews and kept files, then installs the model and seeds the
index).
