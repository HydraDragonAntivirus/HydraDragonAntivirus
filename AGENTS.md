# AGENTS.md

Repository notes and mandatory operational rules for AI agents and contributors.

## Cloud Database & ML Dataset Synchronization

- **ML Dataset changes → Cloud database:** Whenever the machine learning dataset changes — **including NSRL hashes and non-NSRL (other) hashes** — the cloud database must be updated directly to stay in sync.
- **Verdict changes & new files → Cloud database:** Whenever a file's **verdict changes**, or even earlier whenever a **new file is added**, the cloud database must be updated directly (do not leave stale state waiting for a manual full rebuild).

## ML feature output is Rust-only — no Python

- **Extraction output comes from Rust:** the feature chunk directories (`cache_chunks_pe_v2`, the `cache_chunks_*_OLD` archives, ...) and the `.xf` / string-filter files are written by the Rust tools
  (`pe_feature_dump`, `apk_feature_dump`, `js_feature_dump`, `xorfilter_writer`). Do **not**
  add or re-implement any of that output in Python.
- **Where Python still lives:** the machine-learning input side (loading chunks, training,
  exporting the model) and small helper tasks (`dataset_paths.py`, `find_pe_label_noise.py`,
  threshold JSON files).

## TODO

- **Separate NSRL vs. non-NSRL hashes:** Since the NSRL whitelist files are already available locally as files, explicitly separate **NSRL hashes** and **non-NSRL hashes** into distinct sets/handling rather than mixing them together.
