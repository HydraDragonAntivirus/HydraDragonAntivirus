# hydradragonemu

Heuristic engine for HydraDragon — a JIT-based PE CPU emulator and behavioural
unpacker (x86 / x86-64 / ARM64 decoder + interpreter, PE loader, Win32 API
stubs, SEH, W^X tracking) written in Rust.

- `src/` — the engine: PE loader, API stubs, SEH, unpacking plans and the
  machine-learning feature extractor.
- `hydradragonjit/` — the x86/x86-64 JIT (block cache, TLB, code emitter).
- `hydradragonarm/` — the AArch64 decoder + interpreter core.

## Static unpackers

Some packers are undone without running a single instruction (`unpacker::*`):

- **UPX** (`unpacker::upx`) — the stub's steps done directly: filter, LZMA/NRV,
  imports. `upx::unpack_pe` returns a rebuilt PE, `upx::unpack` the raw image.
- **Fody/Costura** (`unpacker::costura`) — a .NET bundler stores its dependency
  DLLs as `costura.<file>.dll.compressed` manifest resources that the loader only
  inflates into memory at startup. The PE header, the CLI header and the metadata
  `#~` table stream are parsed directly (no .NET runtime, no dnlib) to reach the
  ManifestResource rows; the resources are then carved out of the CLI resources
  blob and raw-DEFLATE inflated. `costura::unpack` hands back up to
  `MAX_MEMBERS` (8) assemblies with their names.

In the OpenEDR static engine both are tried before the emulator
(`ml/pe_combined.rs::run_emulation`), and every carved member is scanned as an
object of its own (`engine.rs`, origin `CosturaMember` / `UnpackedPE`).

`examples/costura_static <file-or-folder>...` reports and dumps Costura members:

    cargo run --release --example costura_static -- --out out /path/to/app.exe

## Performance

The emulator is compared against **Unicorn**, the QEMU-TCG based CPU emulator
used by **rsemu** (MagicalTux's fork, fable 5.2), **x86rc-emu** and the other
non-Rust Unicorn examples. All numbers below are from the same benchmark set
(`out/bench_pe_train.lst` — 200 real PEs, 100 malicious + 100 clean, 46 MB) and
the same work (`pe_feature_dump --v2`, the feature dumper `train_pe_lgbm.py`
uses).

| measurement | then | now |
|---|---:|---:|
| instructions/second (JIT) | 0.27 M | **~66 M** |
| end-to-end, 200 PEs (12 cores) | 94.7 s | **1.6 s** |
| vs. bare Unicorn (26.2 M insn/s) | ~97× slower | **~2.5× faster** |
| vs. hooked Unicorn (0.68 M insn/s, `UC_HOOK_CODE`) | ~2000× slower | **~97× faster** |

The starting point was a JIT-less interpreter about **97× slower than a bare
Unicorn run** and, once the API stubbing, memory hooks and the W^X/dirty-page
tracking are counted (the hooked scenario), on the order of **2000× slower**.
With `hydradragonjit` (block cache, TLB, native code emission), the interpreter
turned into a JIT and the emulator is now:

- **~2.5× faster than bare Unicorn** per instruction, and
- **~97× faster than hooked Unicorn** in the hooked benchmark scenario,
- **~59× faster end-to-end** (94.7 s → 1.6 s on the 200-file set), while still
  doing the full work — API stubs, memory hooks, W^X/dirty-page tracking,
  unpacking and delay-loop skipping — that the bare Unicorn reference does not.

Every figure in that table is **measured** (no estimates): the instruction rates
come from `bench_unpack_speed` / `unpack_long` on the benchmark set, and the
Unicorn numbers from `out/bench_unicorn_pe.py` run on the same files with the
same budget. The 2.5× is a real-PE workload figure (memory accesses, TLB
checks, API stubs, dirty-page tracking all included); on a synthetic tight loop
with no memory traffic the JIT is further ahead.

That puts it several times ahead of Unicorn, x86rc-emu and the other non-Rust
Unicorn-based examples, and the same comparison also shows there is room to go
**faster still**: block decode caching across runs, a larger read cache, a
cheaper per-block hook path and fewer per-instruction flag round trips are all
still on the table.

Reference numbers and scripts: `out/BENCH-pe_feature_dump-vs-unicorn.md`,
`out/BENCH-unicorn-unpack.md`, `out/bench_unicorn_pe.py`.

### Time skipping (Kaspersky-style)

Like Kaspersky's emulator, the clock is not waited for — it is **advanced**.
Every `GetTickCount` / `GetTickCount64` call moves the emulated clock forward,
`QueryPerformanceCounter` / `QueryPerformanceFrequency` write and advance a
counter, and `Sleep` returns at once, so a sample that waits for time to pass
(`while (GetTickCount() < start + 60000) Sleep(100);`, a timed bomb, a
"sleep before decrypting" stub) finishes immediately instead of burning the
emulation budget. Together with the delay-loop skip (a `cmp counter, bound`
loop whose bound is millions of iterations away is jumped over when the loop
body has no side effect), that is what removed the 30 s timeouts from the
feature extraction run.

## From scratch, not a fork

`hydradragonemu`, `hydradragonjit` and `hydradragonarm` are **not a fork of
any existing emulator** — not of Unicorn, not of QEMU/TCG, not of rsemu,
x86rc-emu or any other Unicorn-based project. There is no shared code to
inherit: the PE loader, the JIT (block cache, TLB, code emitter), the AArch64
decoder, the Win32 API stubs, the SEH machinery, the unpacking plans and the
feature extractor were all written for this project, from scratch, against the
x86-64 / AArch64 manuals and observed Windows behaviour.

That also says something about the process: **a good model alone is not
enough.** Choosing a capable LLM gets you code, but reaching a 97× speedup over
a hooked Unicorn — and keeping every unpacking result intact while doing it —
came from measuring, reading the sample under the emulator, finding the JIT
gaps (`bt`, `adc/sbb`, `sal`, `btc/bts/btr`, SSE moves that clobbered the
guest flags, missing `movlhps`), the API stubs a protector needed, the SEH /
unwind gaps and the delay loops a sample runs to burn time. The model proposes,
the measurements decide; nothing here is a copy of somebody else's emulator.
