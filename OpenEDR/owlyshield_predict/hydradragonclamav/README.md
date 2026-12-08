# hydradragonclamav

Pure-Rust loader and scanner for HydraDragon's ClamAV non-hash signatures.

This project is intentionally not a libclamav wrapper. It focuses on the portable
database formats that match file bodies:

- Loads `.ndb` / `.ndu` extended body signatures.
- Loads `.ldb` / `.ldu` logical signatures.
- Recursively scans child objects from supported archives/compression formats
  through `hydradragonextractor`: `.zip`, `.tar`, `.gz`, `.xz`, `.lzma`, and
  `.7z`.
- Scans normalized ASCII text and simple HTML views for target types 7 and 3.
- Loads `.cdb` container metadata signatures and matches the fields HydraDragon
  can observe from `hydradragonextractor` (container type/size, member real
  size, member position). Fields that need archive-member metadata we don't
  expose (filename regex, encryption, compressed size, CRC) are parsed but cause
  the signature to be skipped when constrained, so they never false-positive.
- Loads `.ftm` file-type magic (magictype `0` absolute and `1` body-pattern) and
  uses it to type files; in `--strict-targets` mode the detected `CL_TYPE_*`
  refines target filtering instead of the built-in heuristics.
- Skips hash databases (`.hdb`, `.hsb`, `.hdu`, `.hsu`, `.mdb`, `.msb`, `.mdu`,
  `.msu`) because HydraDragon uses xor filters for hashes.
- Classifies non-body formats such as `.idb`, `.pdb`, `.wdb`, bytecode (`.cbc`),
  allow/ignore lists, and config databases as unsupported metadata for now.

Supported body features include exact hex bytes, nibble wildcards, `??`, `*`,
`{n}`, `{-n}`, `{n-}`, `{n-m}`, `[x-y]`, `(B)`, `(L)`, `(W)`, alternates, negated
fixed-width alternates, logical `&` / `|`, grouped expressions, count comparisons,
and logical subsignature modifiers `i`, `w`, `a`, and `f`.

Logical signatures also support **PCRE subsignatures** (`Trigger/regex/flags`,
backed by the linear-time `regex` engine — patterns needing backreferences or
lookaround are flagged unsupported) and **byte-compare subsignatures**
(`trigger(offset#byte_options#comparisons)`, reading hex/decimal/auto ASCII or
little/big-endian binary integers relative to the trigger match).

Offset support covers `*`, absolute offsets, `EOF-n`, `EP+/-n`, `Sx+/-n`, `SEx`,
and `SL+/-n` with a compact PE parser for entry point and section mapping.

## Usage

Load the portable database and print coverage:

```powershell
cargo run --manifest-path hydradragonclamav/Cargo.toml -- --database HydraDragonAVPortable/database
```

Scan a file or directory:

```powershell
cargo run --manifest-path hydradragonclamav/Cargo.toml -- --database HydraDragonAVPortable/database --scan path\to\sample.bin
```

Useful scan controls:

```powershell
cargo run --manifest-path hydradragonclamav/Cargo.toml -- --scan sample.zip --max-recursion 12 --max-child-size 256M
cargo run --manifest-path hydradragonclamav/Cargo.toml -- --scan sample.html --no-archives
cargo run --manifest-path hydradragonclamav/Cargo.toml -- --scan sample.bin --no-normalize
```

Use `--strict-targets` to apply basic target filtering for PE, HTML, and ASCII
text signatures. By default target filtering is permissive to avoid missing
matches while HydraDragon-specific file typing is still separate.

## Load-time RAM

The prefilter builds a [daachorse](https://crates.io/crates/daachorse)
double-array Aho-Corasick automaton over the signature atoms. Building that trie
over hundreds of thousands of atoms spikes a large one-time transient
(~500 MB on the full database) that drives the load-time RAM *peak*. It is built
purely in memory (no on-disk cache — serializing it only shaved that one
transient, while the launch peak is dominated by the other engines loading) and
`trim_working_set` returns the build scratch to the OS afterwards. The host
(`hydradragonav`) loads its engines **sequentially**, ClamAV first, so these
build transients don't overlap into one giant peak.

This is still not complete ClamAV parity. Phishing URL databases (`.pdb`/`.wdb`),
icon signatures (`.idb`), exact JavaScript normalization, VBA/OLE/PDF object
extraction, and fuzzy-image subsignatures remain separate follow-up pieces.
ClamAV **bytecode** (`.cbc`) is intentionally out of scope: it is compiled
programs run by ClamAV's own bytecode virtual machine, not a pattern format, so
it would require porting that whole interpreter — those records stay unsupported.

## Argon & Boyer–Moore Acceleration (PR #1 Port)

**Reference:** [wmetcalf/clamav#1 — Add opt-in Argon and Boyer–Moore acceleration to ClamAV](https://github.com/wmetcalf/clamav/pull/1) (head commit `0476b61030b62021f49302c5e45c642deeef85c0`, base `cad7b18a3e6505195fe08db1412449a18fc9f012`).

`hydradragonclamav` ports the PR #1 optimizations into pure Rust (no external C/Vectorscan/Argon-Matrix FFI dependencies, keeping Windows/Android/Linux builds self-contained). `argon_matcher` is **enabled by default** (`--no-argon-matcher` to disable), while `optimize_boyer_moore` is **disabled by default (opt-in via `--optimize-boyer-moore`)** because benchmarking on `OpenMalwareScannerPortable/database` showed `argon` alone (`1.23×`) outperforms `argon+bm` (`1.13×`) on the official ClamAV signature set (mirroring PR #1's own official-DB observation):

| Feature | CLI Flags | Upstream PR #1 Source | Pure-Rust Module |
|---|---|---|---|
| Argon acceleration (AC 4-byte literal guards, portable byte regex, split PCRE atom + `RegexSet` miss gates, early TDB/container gate, phase-2 short-circuit) | `--argon-matcher` (default: on), `--no-argon-matcher` | `libclamav/matcher-ac.c`, `libclamav/argon_matcher.c`, `libclamav/argon_pcre_vectorscan.c`, `libclamav/matcher-pcre.c` | [`src/ac_guard.rs`](src/ac_guard.rs), [`src/argon_pcre.rs`](src/argon_pcre.rs) |
| Boyer–Moore optimizations (3-byte exact seed bitmap windowing, 4-pass 8-bit LSD radix sort for large offset/candidate tables) | `--optimize-boyer-moore` (default: off; opt-in), `--no-optimize-boyer-moore` | `libclamav/matcher-bm.c` | [`src/bm_opt.rs`](src/bm_opt.rs) |

### Benchmark (`OpenMalwareScannerPortable/database`, 98 files / ~112.2 MB)

Run across 17 mixed real + synthetic files (`7.99 MiB`, 5 iterations per mode in isolated subprocesses):

```powershell
cargo run --release --manifest-path OpenEDR/owlyshield_predict/hydradragonclamav/Cargo.toml --example bench_argon_bm -- --database OpenMalwareScannerPortable/database --iters 5
```

| Mode | Load+Compile (ms) | Peak RSS (MiB) | Steady RSS (MiB) | Median Scan (ms) | Throughput (MiB/s) | Speedup |
|---|---:|---:|---:|---:|---:|---:|
| `stock` (`off`/`off`) | 54,142 | 2,177.8 | 1,569.8 | 686.75 | 11.6 | 1.00× |
| `argon` (`on`/`off`) | 48,657 | 2,195.2 | 1,571.8 | 559.37 | 14.3 | 1.23× |
| `bm` (`off`/`on`) | 46,704 | 2,195.9 | 1,572.7 | 664.23 | 12.0 | 1.03× |
| `argon+bm` (`on`/`on`) | 50,381 | 2,197.1 | 1,578.6 | 608.20 | 13.1 | 1.13× |

- **Guard / gate coverage:** 953 AC 4-byte guard groups (`3,396 KiB`), 2 exact 3-byte seed bitmaps, and `pcre_gate` covering 847 logical PCREs (`95` portable byte-regex, `645` atom-gated, `45` `RegexSet`-gated, `88` alias-deduplicated).
- **Parity:** `PASS` (0 ordered alert differences across all 4 modes).
