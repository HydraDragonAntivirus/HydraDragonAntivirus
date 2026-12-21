# AGENTS.md

Repository notes and mandatory operational rules for AI agents and contributors.

## Cloud Database & ML Dataset Synchronization

- **ML Dataset changes → Cloud database:** Whenever the machine learning dataset changes — **including NSRL hashes and non-NSRL (other) hashes** — the cloud database must be updated directly to stay in sync.
- **Verdict changes & new files → Cloud database:** Whenever a file's **verdict changes**, or even earlier whenever a **new file is added**, the cloud database must be updated directly (do not leave stale state waiting for a manual full rebuild).

## TODO

- **Separate NSRL vs. non-NSRL hashes:** Since the NSRL whitelist files are already available locally as files, explicitly separate **NSRL hashes** and **non-NSRL hashes** into distinct sets/handling rather than mixing them together.
