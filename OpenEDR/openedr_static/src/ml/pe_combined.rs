//! PE ML feature vector v2: the file as it is (shell), what is inside it (inner), and
//! both together (combined).
//!
//! The v1 vector only describes the shell. A packed or wrapped program then looks like
//! every other packer: few imports, no IAT directory, one high-entropy section. The
//! model cannot see whether the payload is a clean tool or malware, so it learns the
//! compiler instead of the behaviour. v2 adds what is inside, kept apart from the shell
//! (a modified NSIS stub or a packer stub can be the malicious part):
//!
//! * shell  - `PeFeatureVector` of the file, plus ASCII / UTF-16LE string counts;
//! * inner  - the same for the content: the members `hydradragonextractor` pulls out of
//!   an archive or installer (NSIS, SFX, ...), else the image `hydradragonemu`
//!   unpacks from a packed PE; zeros when there is none;
//! * meta   - where the inner part came from (or that unpacking was tried and gave
//!   nothing usable) and how much of it there is;
//! * combined - string counts over shell and inner together (the real totals), and
//!   their ASCII / Unicode ratio.
//!
//! The trainer (`hydradragon_ml_models/pe_feature_dump`) and the engine call the same
//! `extract_pe_features_v2`, so training and scanning see the same numbers. Emulation is
//! bounded by an instruction count, not by time, so a file gives the same vector on
//! every machine.

use super::features::PeFeatureVector;
use super::pe_features::{
    PeInfectorMetrics, PeMimicryMetrics, extract_pe_features, extract_pe_infector,
    extract_pe_mimicry,
};

/// Strings shorter than this are not counted (`pe_strings::MIN_LEN`).
const MIN_STRING: usize = crate::pe_strings::MIN_LEN;
/// Instructions the emulator may run on one file (deterministic bound): 100M. The
/// 20 s wall clock below is the real limit; the JIT made instructions ~4x cheaper.
pub const UNPACK_MAX_INSTRUCTIONS: usize = 100_000_000;
/// Hard wall-clock stop (microseconds): 20 s, no extension.
const UNPACK_TIMEOUT_US: u64 = 20_000_000;

/// A PE is emulated only when one of these says it looks suspicious (see `emulation_reason`).
/// Section entropy (bits per byte) at or above which a section counts as packed / encrypted.
const EMU_ENTROPY_MIN: f64 = 6.5;
/// Sections with less raw data than this are not judged by entropy (too noisy).
const EMU_ENTROPY_MIN_RAW: usize = 512;
/// Bytes read from the entry point and decoded to look at the mov / add density.
const EMU_CODE_WINDOW: usize = 4096;
/// Decoded instructions needed in that window before the density means anything.
const EMU_MOVADD_MIN_INSNS: usize = 64;
/// Share of `mov` + `add` among the decoded instructions at or above which the entry
/// code is junk-like. Compiled code is mostly mov already: calibrate on clean files.
const EMU_MOVADD_RATIO: f64 = 0.50;
/// Bytes scanned at the start (and at the end, for an overlay) for script keywords.
const EMU_SCRIPT_SCAN_BYTES: usize = 4 * 1024 * 1024;
/// A run of base64 characters this long counts as an encoded blob.
const EMU_B64_RUN: usize = 256;

/// Inner bytes looked at (all extracted members together).
pub(crate) const INNER_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Where the inner part came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InnerSource {
    None = 0,
    Unpacked = 1,
    Extracted = 2,
    /// The emulator failed the run (fault, or an API it could not return from) before
    /// the program ran code it had written: packed or not is unknown.
    UnpackFailed = 3,
    /// Not packed: the run ended cleanly and never ran code it had written, so the
    /// program is its own content. Its memory image after the run is the inner part,
    /// dumped the same way as an unpacked image, so the PE model sees unpacked
    /// and not packed programs alike (not "dump = packed").
    Image = 4,
}

impl InnerSource {
    /// The inner part is the program's code as it runs (unpacked, not packed, or the
    /// program an installer / archive holds): its features describe the content.
    pub fn is_content(v: f32) -> bool {
        v == InnerSource::Unpacked as u8 as f32
            || v == InnerSource::Image as u8 as f32
            || v == InnerSource::Extracted as u8 as f32
    }
}

/// Printable ASCII runs and UTF-16LE runs of at least `MIN_STRING` characters.
#[derive(Debug, Clone, Copy, Default)]
pub struct StringCounts {
    pub ascii: u64,
    pub utf16: u64,
}

impl StringCounts {
    pub fn of(data: &[u8]) -> Self {
        StringCounts {
            ascii: ascii_runs(data),
            utf16: utf16le_runs(data),
        }
    }

    fn add(self, o: StringCounts) -> Self {
        StringCounts {
            ascii: self.ascii + o.ascii,
            utf16: self.utf16 + o.utf16,
        }
    }

    /// `ln(1 + ascii)`, `ln(1 + utf16)`, ASCII share of all strings (0 without strings).
    fn features(self) -> [f32; 3] {
        let total = self.ascii + self.utf16;
        let ratio = if total == 0 {
            0.0
        } else {
            self.ascii as f32 / total as f32
        };
        [
            (self.ascii as f32).ln_1p(),
            (self.utf16 as f32).ln_1p(),
            ratio,
        ]
    }
}

fn is_print(b: u8) -> bool {
    crate::pe_strings::is_print(b)
}

fn ascii_runs(data: &[u8]) -> u64 {
    let (mut n, mut run) = (0u64, 0usize);
    for &b in data {
        if is_print(b) {
            run += 1;
        } else {
            n += (run >= MIN_STRING) as u64;
            run = 0;
        }
    }
    n + (run >= MIN_STRING) as u64
}

fn utf16le_runs(data: &[u8]) -> u64 {
    // Same rule as `pe_strings::extract_utf16le`: a printable byte followed by 0x00.
    let (mut n, mut run, mut i) = (0u64, 0usize, 0usize);
    while i + 1 < data.len() {
        if data[i + 1] == 0 && data[i] != 0 && is_print(data[i]) {
            run += 1;
            i += 2;
        } else {
            n += (run >= MIN_STRING) as u64;
            run = 0;
            i += 1;
        }
    }
    n + (run >= MIN_STRING) as u64
}

/// The inner part of a PE and what is known about it.
#[derive(Debug, Clone)]
pub struct Inner {
    pub source: InnerSource,
    /// Extracted members (0 when unpacked or none).
    pub members: usize,
    /// The PE the inner features describe, as a memory image after emulation: of the
    /// largest extracted PE member, or of the file itself (unpacked or not packed).
    pub pe: Option<Vec<u8>>,
    /// hydradragonemu emulation behavior trace for the inner PE, when emulated.
    pub trace: Option<hydradragonsig::models::BehaviorTrace>,
    /// Strings of every extracted member (or of the unpacked image).
    pub strings: StringCounts,
    /// Inner bytes looked at.
    pub bytes: usize,
}

impl Inner {
    fn none() -> Self {
        Inner {
            source: InnerSource::None,
            members: 0,
            pe: None,
            trace: None,
            strings: StringCounts::default(),
            bytes: 0,
        }
    }
}

/// The PE has code: an entry point, or at least one executable section. A PE with
/// neither (`.mui` and other resource-only DLLs) does nothing; the PE model is neither
/// trained on it nor asked about it (`extract_pe_features_v2` gives `None`), as it would
/// only learn "no code = clean". A DLL without DllMain that runs from its exports has
/// executable sections and stays in. Signatures, YARA and ClamAV still scan it all.
pub fn has_code(data: &[u8]) -> bool {
    const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
    let Ok(pe) = pefile_rs::PE::parse(data) else {
        return false;
    };
    pe.optional_header.address_of_entry_point != 0
        || pe
            .sections
            .iter()
            .any(|s| s.characteristics & IMAGE_SCN_MEM_EXECUTE != 0)
}

/// A PE is emulated only when it looks suspicious (`emulation_reason`); a PE that
/// looks ordinary is not run, so it costs nothing and its inner part is `none`.
pub fn should_unpack(data: &[u8]) -> bool {
    emulation_reason(data).is_some()
}

struct Sec {
    name: [u8; 8],
    vsize: usize,
    va: usize,
    raw_size: usize,
    raw: usize,
    chars: u32,
}

/// Entry point RVA and the section table, read from the headers by hand.
fn pe_sections(data: &[u8]) -> Option<(usize, bool, Vec<Sec>)> {
    let rd16 = |o: usize| {
        data.get(o..o + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
    };
    let rd32 = |o: usize| {
        data.get(o..o + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };
    if data.get(..2)? != b"MZ" {
        return None;
    }
    let pe = rd32(0x3c)?;
    if data.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let count = rd16(pe + 6)?;
    let opt = pe + 24;
    let table = opt + rd16(pe + 20)?;
    let ep = rd32(opt + 16)?;
    let is_64 = rd16(opt)? == 0x20b;
    let mut secs = Vec::with_capacity(count.min(96));
    for i in 0..count.min(96) {
        let s = table + i * 40;
        let mut name = [0u8; 8];
        name.copy_from_slice(data.get(s..s + 8)?);
        secs.push(Sec {
            name,
            vsize: rd32(s + 8)?,
            va: rd32(s + 12)?,
            raw_size: rd32(s + 16)?,
            raw: rd32(s + 20)?,
            chars: rd32(s + 36)? as u32,
        });
    }
    Some((ep, is_64, secs))
}

fn shannon(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let mut h = [0usize; 256];
    for &x in b {
        h[x as usize] += 1;
    }
    let n = b.len() as f64;
    h.iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// Share of `mov` and `add` among the instructions `iced-x86` decodes from `code`, or
/// `None` when there are too few to say. Zero padding (`add [rax], al` from `00 00`) is
/// not counted, and decoding stops at an undecodable byte run.
fn mov_add_ratio(code: &[u8], is_64: bool) -> Option<f64> {
    use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic};
    let mut dec = Decoder::new(if is_64 { 64 } else { 32 }, code, DecoderOptions::NONE);
    let mut ins = Instruction::default();
    let (mut total, mut hits, mut invalid) = (0usize, 0usize, 0usize);
    while dec.can_decode() {
        let pos = dec.position();
        dec.decode_out(&mut ins);
        if ins.is_invalid() {
            invalid += 1;
            if invalid > 8 {
                break;
            }
            continue;
        }
        if ins.len() == 2 && code[pos] == 0 && code[pos + 1] == 0 {
            continue;
        }
        total += 1;
        hits += matches!(ins.mnemonic(), Mnemonic::Mov | Mnemonic::Add) as usize;
    }
    (total >= EMU_MOVADD_MIN_INSNS).then(|| hits as f64 / total as f64)
}

/// Whether any of `needles` (lowercase ASCII) is in `lower` (already lowercased), as
/// ASCII or as UTF-16LE. Returns how many different needles were found.
fn count_keywords(lower: &[u8], needles: &[&[u8]]) -> usize {
    use memchr::memmem;
    needles
        .iter()
        .filter(|k| {
            let wide: Vec<u8> = k.iter().flat_map(|&c| [c, 0]).collect();
            memmem::find(lower, k).is_some() || memmem::find(lower, &wide).is_some()
        })
        .count()
}

fn has_long_base64_run(hay: &[u8]) -> bool {
    let mut run = 0usize;
    for &b in hay {
        if b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=' {
            run += 1;
            if run >= EMU_B64_RUN {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// Script content that looks encrypted or obfuscated: two or more different
/// decode / eval / shell keywords, or one of them next to a long base64 blob.
fn has_obfuscated_script(data: &[u8]) -> bool {
    const KEYWORDS: [&[u8]; 14] = [
        b"eval(",
        b"fromcharcode",
        b"charcodeat",
        b"unescape(",
        b"atob(",
        b"frombase64string",
        b"-encodedcommand",
        b"invoke-expression",
        b"iex(",
        b"[convert]::",
        b"wscript.shell",
        b"powershell",
        b"mshta",
        b"execute(",
    ];
    let n = EMU_SCRIPT_SCAN_BYTES;
    let head = &data[..data.len().min(n)];
    let tail = if data.len() > 2 * n {
        &data[data.len() - n..]
    } else {
        &[][..]
    };
    // One lowercase copy per region (a few MB), then memchr's searcher per keyword.
    let (head_l, tail_l) = (head.to_ascii_lowercase(), tail.to_ascii_lowercase());
    let hits = KEYWORDS
        .iter()
        .filter(|k| count_keywords(&head_l, &[k]) + count_keywords(&tail_l, &[k]) > 0)
        .count();
    hits >= 2 || (hits >= 1 && (has_long_base64_run(head) || has_long_base64_run(tail)))
}

/// Why this PE is worth emulating, or `None` to leave it alone. Cheap checks first:
///  1. the entry point is outside every section, in a section that is not executable,
///     writable and executable, the last section, or one with an unusual name;
///  2. a section with entropy >= `EMU_ENTROPY_MIN` (resources are skipped: compressed
///     resources are normal);
///  3. too many mov / add instructions (decoded with iced-x86) at the entry point;
///  4. encrypted or obfuscated script content in the file.
pub fn emulation_reason(data: &[u8]) -> Option<&'static str> {
    const EXEC: u32 = 0x2000_0000;
    const WRITE: u32 = 0x8000_0000;
    // Entry point 0: a resource-only DLL (`.mui` and the like). There is no code.
    if data.len() < 0x1000
        || !pefile_rs::PE::parse(data)
            .is_ok_and(|pe| pe.optional_header.address_of_entry_point != 0)
    {
        return None;
    }
    // Headers the hand parser cannot read: cannot judge, so keep the old behaviour.
    let Some((ep, is_64, secs)) = pe_sections(data) else {
        return Some("unreadable section table");
    };
    let ep_sec = secs
        .iter()
        .position(|s| ep >= s.va && ep < s.va + s.vsize.max(s.raw_size));
    match ep_sec {
        None => return Some("entry point outside sections"),
        Some(i) => {
            let s = &secs[i];
            if s.chars & EXEC == 0 {
                return Some("entry point in non-executable section");
            }
            if s.chars & WRITE != 0 {
                return Some("entry point in writable+executable section");
            }
            if secs.len() > 1 && i == secs.len() - 1 {
                return Some("entry point in last section");
            }
            let name = String::from_utf8_lossy(&s.name)
                .trim_end_matches('\0')
                .to_ascii_lowercase();
            if !matches!(
                name.as_str(),
                ".text" | "text" | "code" | ".code" | ".itext" | ".textbss"
            ) {
                return Some("entry point in unusual section");
            }
        }
    }
    for s in &secs {
        let name = String::from_utf8_lossy(&s.name)
            .trim_end_matches('\0')
            .to_ascii_lowercase();
        if name == ".rsrc" || s.raw_size < EMU_ENTROPY_MIN_RAW {
            continue;
        }
        if let Some(raw) = data.get(s.raw..s.raw.saturating_add(s.raw_size).min(data.len())) {
            if shannon(raw) >= EMU_ENTROPY_MIN {
                return Some("high-entropy section");
            }
        }
    }
    if let Some(s) = ep_sec.map(|i| &secs[i]) {
        let start = s.raw.saturating_add(ep - s.va);
        let end = start
            .saturating_add(EMU_CODE_WINDOW)
            .min(s.raw.saturating_add(s.raw_size))
            .min(data.len());
        if let Some(code) = data.get(start..end) {
            if mov_add_ratio(code, is_64).is_some_and(|r| r >= EMU_MOVADD_RATIO) {
                return Some("mov/add heavy entry code");
            }
        }
    }
    if has_obfuscated_script(data) {
        return Some("obfuscated script content");
    }
    None
}

/// What is inside `data`: extracted members of an archive / installer first, else the
/// unpacked image of a packed PE.
pub fn inner_of(data: &[u8]) -> Inner {
    inner_of_with_features(data).0
}

fn inner_of_with_features(data: &[u8]) -> (Inner, Option<PeFeatureVector>) {
    if hydradragonextractor::detect_format(data).is_some() {
        // Extracted once per file: this file's members are kept for the engine's archive
        // step (`take_extraction`) and for the next `inner_of` of the same file.
        let cached = LAST_EXTRACTION.with(|c| {
            c.borrow()
                .as_ref()
                .filter(|(d, _)| d.as_slice() == data)
                .map(|(_, entries)| inner_of_members(entries))
        });
        if let Some(inner) = cached {
            return (inner, None);
        }
        let extracted = crate::memtrack::measure(
            "scan:archive_extract",
            crate::memtrack::Kind::Scan,
            data.len(),
            || hydradragonextractor::extract_archive_from_bytes(data, false),
        );
        if let Ok(entries) = extracted {
            if !entries.is_empty() {
                let inner = inner_of_members(&entries);
                LAST_EXTRACTION.with(|c| *c.borrow_mut() = Some((data.to_vec(), entries)));
                return (inner, None);
            }
        }
    }
    if should_unpack(data) {
        // Unpacked (ran code it had written), not packed (ran cleanly without: its own
        // image) or failed (the emulator stopped it first: unknown).
        let Some(emu) = emulate(data) else {
            return (Inner::none(), None);
        };
        let Some(image) = emu.dump.clone() else {
            let inner = if emu.failed {
                Inner {
                    source: InnerSource::UnpackFailed,
                    ..Inner::none()
                }
            } else {
                Inner::none()
            };
            return (inner, None);
        };
        let d = &image[..image.len().min(INNER_MAX_BYTES)];
        let pe_feats = {
            let _t = crate::memtrack::stage("ml:pe_header_features");
            extract_pe_features(&image)
        };
        return (
            Inner {
                source: if emu.unpacked {
                    InnerSource::Unpacked
                } else {
                    InnerSource::Image
                },
                members: 0,
                strings: StringCounts::of(d),
                bytes: d.len(),
                pe: pe_feats.is_some().then_some(image),
                trace: Some(emu.trace.clone()),
            },
            pe_feats,
        );
    }
    (Inner::none(), None)
}

/// The inner part of an archive / installer from its extracted members.
fn inner_of_members(entries: &[hydradragonextractor::ExtractedEntry]) -> Inner {
    let mut inner = Inner {
        source: InnerSource::Extracted,
        members: entries.len(),
        ..Inner::none()
    };
    let mut best: Option<&[u8]> = None;
    for e in entries {
        if inner.bytes >= INNER_MAX_BYTES {
            break;
        }
        let d = &e.data[..e.data.len().min(INNER_MAX_BYTES - inner.bytes)];
        inner.bytes += d.len();
        inner.strings = inner.strings.add(StringCounts::of(d));
        if e.data.starts_with(b"MZ")
            && best.is_none_or(|b| e.data.len() > b.len())
            && extract_pe_features(&e.data).is_some()
        {
            best = Some(&e.data);
        }
    }
    // The largest PE member is the program the installer / archive holds:
    // content, like an unpacked payload. Taken as its memory image after
    // emulation, the same way as every other content image, so the content
    // model never sees "raw file vs dump" as a difference between sources.
    if let Some(emu) = best.filter(|b| should_unpack(b)).and_then(emulate) {
        inner.pe = emu.dump.clone();
        inner.trace = Some(emu.trace.clone());
    }
    inner
}

thread_local! {
    /// The members `inner_of` extracted from the last archive / installer on this
    /// thread, with the file. The PE features and the engine's archive step look at the
    /// same file one after the other: a file with thousands of members was decompressed
    /// twice. Taken by `take_extraction`, dropped by `forget_extraction`.
    static LAST_EXTRACTION: std::cell::RefCell<Option<(Vec<u8>, Vec<hydradragonextractor::ExtractedEntry>)>> = const { std::cell::RefCell::new(None) };
}

/// The members of `data` when `inner_of` already extracted them on this thread (and
/// drops them from the cache), else `None`.
pub fn take_extraction(data: &[u8]) -> Option<Vec<hydradragonextractor::ExtractedEntry>> {
    LAST_EXTRACTION.with(|c| {
        let mut c = c.borrow_mut();
        if c.as_ref().is_some_and(|(d, _)| d.as_slice() == data) {
            c.take().map(|(_, entries)| entries)
        } else {
            None
        }
    })
}

/// Drops the cached extraction (the engine calls it when a file or object is done, so a
/// thread never keeps an archive's members after its scan).
pub fn forget_extraction() {
    LAST_EXTRACTION.with(|c| *c.borrow_mut() = None);
}

/// The image `hydradragonemu` dumps after emulating from the entry point (`dump`). The stub
/// runs through every stage: API calls are answered by the trace-mode stubs instead of
/// ending the run (a packer allocates memory before it unpacks), there is no stop on
/// the first write-execute or at the packer configs' end address, so the run ends at
/// the instruction budget, an exit or a fault. Only when the program unpacked itself: it
/// executed code from a page of its image that it had written in this run (the
/// definition of a packer or crypter stub). A program that only writes data never does,
/// and a stub that crashes before reaching its payload has not run it either.
///
/// One emulation of a PE: that image (`dump`), the API calls it made and whether the
/// emulator failed the run.
#[derive(Debug)]
pub struct Emulation {
    /// The memory image after the run: unpacked, or the program itself when it is not
    /// packed. `None` when the emulator failed the run.
    pub dump: Option<Vec<u8>>,
    /// The program ran code it had written (`dump` is an unpacked payload).
    pub unpacked: bool,
    pub trace: hydradragonsig::models::BehaviorTrace,
    /// The emulator failed the run (fault, or an API it could not return from) before
    /// the program unpacked anything: packed or not is unknown.
    pub failed: bool,
}

thread_local! {
    /// The last emulation on this thread with its input: the ML features and the
    /// engine's unpack step look at the same file one after the other, so it is
    /// emulated once, not twice.
    /// Every caller that emulates without the unpack step right after must call
    /// `forget_emulation`: the entry holds a copy of the file, its dump and trace, and
    /// a thread that keeps one per worker held gigabytes.
    static LAST_EMULATION: std::cell::RefCell<Option<(Vec<u8>, std::rc::Rc<Emulation>)>> = const { std::cell::RefCell::new(None) };
}

/// Emulates `data` from its entry point once per file (see `LAST_EMULATION`). `None`
/// when it is not a PE the emulator can load.
pub fn emulate(data: &[u8]) -> Option<std::rc::Rc<Emulation>> {
    if let Some(hit) = LAST_EMULATION.with(|c| {
        c.borrow()
            .as_ref()
            .filter(|(d, _)| d.as_slice() == data)
            .map(|(_, e)| e.clone())
    }) {
        return Some(hit);
    }
    let e = std::rc::Rc::new(crate::memtrack::measure(
        "scan:emulation",
        crate::memtrack::Kind::Scan,
        data.len(),
        || run_emulation(data),
    )?);
    LAST_EMULATION.with(|c| *c.borrow_mut() = Some((data.to_vec(), e.clone())));
    Some(e)
}

/// Drops the cached emulation (the engine calls it when a file is done).
pub fn forget_emulation() {
    LAST_EMULATION.with(|c| *c.borrow_mut() = None);
}

fn run_emulation(data: &[u8]) -> Option<Emulation> {
    use hydradragonemu::unpacker::engine::{Sample, UnpackerEngine, entrypoint};
    use hydradragonemu::unpacker::plan::{Budget, UnpackRules};
    if !should_unpack(data) {
        return None;
    }
    // The recipe of the unpacker signature that recognises the file; a failed step
    // means the recipe does not fit this file: the generic run below.
    let budget = Budget {
        max_instructions: UNPACK_MAX_INSTRUCTIONS,
        timeout_us: UNPACK_TIMEOUT_US,
    };
    if let Some(run) = UnpackRules::active().unpack(data, budget) {
        if let Some(payload) = run.main_payload() {
            return Some(Emulation {
                dump: Some(payload.to_vec()),
                unpacked: true,
                trace: run.trace.clone(),
                failed: false,
            });
        }
        // A recipe that only extracts values (`iocs`: a config's C2, install path): its
        // trace carries them (`extracted`, `network_targets`); the file is not packed.
        if matches!(
            run.outcome,
            hydradragonemu::unpacker::plan::Outcome::Unpacked(_)
        ) {
            return Some(Emulation {
                dump: None,
                unpacked: false,
                trace: run.trace,
                failed: false,
            });
        }
    }
    // UPX: unpacked statically, the steps of its stub done directly (milliseconds; the
    // emulator needs seconds and often runs out of budget on a big LZMA payload). It
    // checks the UPX checksums, so a fake or damaged header falls through to the
    // generic run below, as does a variant it does not know. No API trace: the stub
    // only loads the imports.
    let upx = crate::memtrack::measure(
        "scan:upx_static",
        crate::memtrack::Kind::Scan,
        data.len(),
        || hydradragonemu::unpacker::upx::unpack_pe(data),
    );
    if let Ok(dump) = upx {
        return Some(Emulation {
            dump: Some(dump),
            unpacked: true,
            trace: Default::default(),
            failed: false,
        });
    }
    let sample = Sample::from_bytes(data).ok()?;
    let ep = entrypoint(&sample.opt_header);
    let mut eng = UnpackerEngine::new(sample, "memory")
        .with_trace_mode(true)
        .with_jit(true);
    eng.init_uc().ok()?;
    eng.set_controls(false, false);
    eng.set_end_addr(u64::MAX);
    let _ = eng.emu_from(ep, UNPACK_TIMEOUT_US, UNPACK_MAX_INSTRUCTIONS);
    let trace = eng.behavior_trace().clone();
    // Code ran from memory it wrote: in the image, or in VirtualAlloc'd memory.
    let unpacked = eng.wx_hit.is_some();
    let failed = !unpacked && (!eng.end.is_clean() || eng.stopped_by_limit);
    // A PE the stub mapped into allocated memory and ran is the payload itself.
    let alloc_pe = eng.alloc_payload().and_then(|p| p.pe);
    let dump = if failed {
        None
    } else {
        alloc_pe.or_else(|| dump_image(&mut eng, ep))
    };
    Some(Emulation {
        dump,
        unpacked,
        trace,
        failed,
    })
}

/// The image after the run, when the program ran code it had written.
fn dump_image(
    eng: &mut hydradragonemu::unpacker::engine::UnpackerEngine,
    ep: u64,
) -> Option<Vec<u8>> {
    // The dump's entry point is the instruction pointer at the end of the run. A run that
    // ended by jumping to 0 (a stubbed API returned a null pointer) would write 0 minus
    // the image base there; keep the file's own entry point instead.
    let (base, size) = (eng.sample.base_addr, eng.sample.virtualmemorysize);
    let is_64 = eng.sample.opt_header.magic == 0x20b;
    if let Some(uc) = eng.emu_mut() {
        use hydradragonemu::emu::RegisterX86;
        let pc = if is_64 {
            RegisterX86::RIP
        } else {
            RegisterX86::EIP
        };
        let ip = uc.reg_read(pc as i32).unwrap_or(0);
        if ip < base || ip >= base + size {
            let _ = uc.reg_write(pc as i32, ep);
        }
    }
    let dumped = eng.dump_bytes().ok()?;
    (!dumped.is_empty()).then_some(dumped)
}

/// What kind of .NET image a PE is, from its CLR header (data directory 14) and the
/// metadata it points to: 0 = not .NET, or a CLR header whose metadata is not there
/// (no `BSJB` root: not a real managed image); 1 = IL only (`COMIMAGE_FLAGS_ILONLY`);
/// 2 = mixed mode (C++/CLI: managed metadata plus native code).
pub fn dotnet_kind(data: &[u8]) -> u8 {
    let rd16 = |o: usize| {
        data.get(o..o + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
    };
    let rd32 = |o: usize| {
        data.get(o..o + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };
    let kind = || -> Option<u8> {
        if data.get(..2)? != b"MZ" {
            return None;
        }
        let pe = rd32(0x3c)?;
        if data.get(pe..pe + 4)? != b"PE\0\0" {
            return None;
        }
        let sections = rd16(pe + 6)?;
        let opt = pe + 24;
        let opt_size = rd16(pe + 20)?;
        let dirs = match rd16(opt)? {
            0x10b => opt + 96,
            0x20b => opt + 112,
            _ => return None,
        };
        let count = rd32(dirs - 4)?;
        if count <= 14 {
            return None;
        }
        let (clr_rva, clr_size) = (rd32(dirs + 14 * 8)?, rd32(dirs + 14 * 8 + 4)?);
        if clr_rva == 0 || clr_size < 0x48 {
            return None;
        }
        let table = opt + opt_size;
        let to_off = |rva: usize| -> Option<usize> {
            (0..sections).find_map(|i| {
                let s = table + i * 40;
                let (vsize, va, raw_size, raw) =
                    (rd32(s + 8)?, rd32(s + 12)?, rd32(s + 16)?, rd32(s + 20)?);
                (rva >= va && rva < va + vsize.max(raw_size)).then(|| raw + (rva - va))
            })
        };
        let cor = to_off(clr_rva)?;
        let (md_rva, flags) = (rd32(cor + 8)?, rd32(cor + 16)?);
        let md = to_off(md_rva)?;
        if data.get(md..md + 4)? != b"BSJB" {
            return None;
        }
        Some(if flags & 0x1 != 0 { 1 } else { 2 })
    };
    kind().unwrap_or(0)
}

// ---------------------------------------------------------------- overlay payload

/// What the overlay (the bytes after the last section) holds: a payload appended to a
/// small stub (a shellcode injector, a crypter) is an encrypted or compressed blob that
/// is not a PE. Some of these are also in the shell block (`overlay_exists`,
/// `overlay_size`); these describe the content itself, so a large overlay is only
/// suspicious when it is also incompressible and not a stored program.
#[derive(Debug, Clone, Copy, Default)]
pub struct PeOverlayMetrics {
    /// Shannon entropy of the overlay (bits per byte).
    pub entropy: f32,
    /// Share of zero bytes in the overlay.
    pub zero_share: f32,
    /// Overlay bytes per file byte.
    pub file_ratio: f32,
    /// ln(1 + overlay / image bytes): how many times bigger than the program it is.
    pub image_ratio: f32,
    /// A PE (MZ ... PE\0\0) starts inside the overlay (a prepender's host).
    pub is_pe: f32,
    /// gzip / zlib / xz / 7z / zip magic in the first overlay bytes.
    pub compressed_magic: f32,
    /// Share of common code / prologue bytes in the first overlay bytes.
    pub code_share: f32,
    /// entropy x ln(1 + size): the two together decide, not either alone.
    pub entropy_size: f32,
}

impl PeOverlayMetrics {
    pub const NAMES: [&'static str; 8] = [
        "shell_ov_entropy",
        "shell_ov_zero_share",
        "shell_ov_file_ratio",
        "shell_ov_image_ratio_log",
        "shell_ov_is_pe",
        "shell_ov_compressed_magic",
        "shell_ov_code_share",
        "shell_ov_entropy_size",
    ];
    pub const LEN: usize = 8;

    pub fn to_array(&self) -> [f32; Self::LEN] {
        [
            self.entropy,
            self.zero_share,
            self.file_ratio,
            self.image_ratio,
            self.is_pe,
            self.compressed_magic,
            self.code_share,
            self.entropy_size,
        ]
    }

    pub fn of(data: &[u8]) -> Self {
        let Some((_, _, secs)) = pe_sections(data) else {
            return Self::default();
        };
        let end = secs
            .iter()
            .map(|s| s.raw.saturating_add(s.raw_size))
            .max()
            .unwrap_or(0)
            .min(data.len());
        let ov = &data[end..];
        if ov.len() < 32 {
            return Self::default();
        }
        let entropy = shannon(ov);
        let zero_share = ov.iter().filter(|&&b| b == 0).count() as f32 / ov.len() as f32;
        let head = &ov[..ov.len().min(4096)];
        let code_share = head
            .iter()
            .filter(|&&b| matches!(b, 0xE8 | 0xE9 | 0xFF | 0x48 | 0x4C | 0x50..=0x5F))
            .count() as f32
            / head.len().max(1) as f32;
        const MAGICS: [&[u8]; 5] = [
            b"\x1f\x8b",
            b"\x78\x9c",
            b"\xfd7zXZ",
            b"7z\xbc\xaf'",
            b"PK\x03\x04",
        ];
        let compressed_magic = MAGICS
            .iter()
            .any(|m| memchr::memmem::find(head, m).is_some()) as u8
            as f32;
        let is_pe = ov
            .windows(2)
            .position(|w| w == b"MZ")
            .is_some_and(|i| ov.get(i + 0x3c..i + 0x40) == Some(&b"PE\0\0"[..]))
            as u8 as f32;
        Self {
            entropy: entropy as f32,
            zero_share,
            file_ratio: ov.len() as f32 / data.len().max(1) as f32,
            image_ratio: (ov.len() as f32 / end.max(1) as f32).ln_1p(),
            is_pe,
            compressed_magic,
            code_share,
            entropy_size: (entropy * (ov.len() as f64 + 1.0).ln()) as f32,
        }
    }
}

// ---------------------------------------------------------------- import table

/// APIs that allocate / protect / write memory or start a thread on it: what a
/// shellcode injector needs, whether it imports them or resolves them at run time.
const EXEC_APIS: [&str; 16] = [
    "VirtualAlloc",
    "VirtualAllocEx",
    "VirtualAlloc2",
    "VirtualProtect",
    "VirtualProtectEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "CreateRemoteThreadEx",
    "NtAllocateVirtualMemory",
    "NtProtectVirtualMemory",
    "NtWriteVirtualMemory",
    "NtCreateThreadEx",
    "NtUnmapViewOfSection",
    "RtlCreateUserThread",
    "QueueUserAPC",
    "SetThreadContext",
];
/// Loader APIs: an import table that has these but no `EXEC_APIS` resolves its work
/// at run time.
const RESOLVE_APIS: [&str; 5] = [
    "GetProcAddress",
    "LoadLibraryA",
    "LoadLibraryW",
    "LoadLibraryExA",
    "LoadLibraryExW",
];
const PROCESS_APIS: [&str; 5] = [
    "OpenProcess",
    "CreateToolhelp32Snapshot",
    "Process32FirstW",
    "Process32NextW",
    "EnumProcesses",
];
const NET_APIS: [&str; 6] = [
    "WSAStartup",
    "InternetOpenA",
    "InternetOpenW",
    "HttpSendRequestW",
    "WinHttpSendRequest",
    "URLDownloadToFileW",
];
const CRYPTO_APIS: [&str; 5] = [
    "CryptEncrypt",
    "CryptDecrypt",
    "CryptGenKey",
    "BCryptEncrypt",
    "BCryptDecrypt",
];
/// APIs whose name in the data without an import entry means the program resolves it.
const SELF_APIS: [&str; 3] = ["CreateFileW", "ReadFile", "GetModuleFileNameW"];

/// The import table and what it hides: DLL and function counts, whether the injection
/// APIs are imported, and how many of them are only in the data (resolved at run time
/// through `GetProcAddress`, the classic injector / crypter stub).
#[derive(Debug, Clone, Copy, Default)]
pub struct PeImportMetrics {
    pub dlls_log: f32,
    pub funcs_log: f32,
    pub funcs_per_dll: f32,
    /// An `EXEC_APIS` entry is in the import table.
    pub exec_api_imported: f32,
    /// Loader imports without a single injection API (dynamic resolution stub).
    pub resolve_stub: f32,
    /// Known API names found in the data that are not imported (ln 1+n).
    pub dynamic_names_log: f32,
    /// How many of the five API classes the import table touches.
    pub api_class_count: f32,
    /// A self-read API (`CreateFileW`, `ReadFile`, `GetModuleFileNameW`) is imported.
    pub self_read_api: f32,
}

impl PeImportMetrics {
    pub const NAMES: [&'static str; 8] = [
        "shell_imp_dlls_log",
        "shell_imp_funcs_log",
        "shell_imp_funcs_per_dll",
        "shell_imp_exec_api_imported",
        "shell_imp_resolve_stub",
        "shell_imp_dynamic_names_log",
        "shell_imp_api_class_count",
        "shell_imp_self_read_api",
    ];
    pub const LEN: usize = 8;

    pub fn to_array(&self) -> [f32; Self::LEN] {
        [
            self.dlls_log,
            self.funcs_log,
            self.funcs_per_dll,
            self.exec_api_imported,
            self.resolve_stub,
            self.dynamic_names_log,
            self.api_class_count,
            self.self_read_api,
        ]
    }

    pub fn of(data: &[u8]) -> Self {
        let Ok(pe) = pefile_rs::PE::parse(data) else {
            return Self::default();
        };
        let imported: Vec<&str> = pe
            .imports
            .iter()
            .flat_map(|d| d.entries.iter())
            .filter_map(|e| e.name.as_deref())
            .collect();
        let dlls = pe.imports.len();
        let funcs = imported.len();
        let has = |list: &[&str]| {
            imported
                .iter()
                .any(|n| list.iter().any(|a| a.eq_ignore_ascii_case(n)))
        };
        let exec = has(&EXEC_APIS);
        let resolve = has(&RESOLVE_APIS);
        let not_imported = |names: &[&str]| -> usize {
            names
                .iter()
                .filter(|n| !imported.iter().any(|i| i.eq_ignore_ascii_case(n)))
                .filter(|n| memchr::memmem::find(data, n.as_bytes()).is_some())
                .count()
        };
        let dynamic =
            not_imported(&EXEC_APIS) + not_imported(&CRYPTO_APIS) + not_imported(&NET_APIS);
        let classes = [
            &EXEC_APIS[..],
            &RESOLVE_APIS[..],
            &PROCESS_APIS[..],
            &NET_APIS[..],
            &CRYPTO_APIS[..],
        ]
        .iter()
        .filter(|l| has(l))
        .count();
        Self {
            dlls_log: (dlls as f32).ln_1p(),
            funcs_log: (funcs as f32).ln_1p(),
            funcs_per_dll: if dlls == 0 {
                0.0
            } else {
                funcs as f32 / dlls as f32
            },
            exec_api_imported: exec as u8 as f32,
            resolve_stub: (resolve && !exec) as u8 as f32,
            dynamic_names_log: (dynamic as f32).ln_1p(),
            api_class_count: classes as f32,
            self_read_api: has(&SELF_APIS) as u8 as f32,
        }
    }
}

// ---------------------------------------------------------------- emulation behaviour

/// What the run did (hydradragonemu trace): the calls a packer / injector stub makes
/// before it hands control to its payload. Zeros when the file was not emulated.
#[derive(Debug, Clone, Copy, Default)]
pub struct PeEmuMetrics {
    pub calls_log: f32,
    pub distinct_apis_log: f32,
    pub alloc_log: f32,
    pub protect_log: f32,
    pub thread_log: f32,
    pub file_read_log: f32,
    pub network_log: f32,
    pub failed: f32,
}

impl PeEmuMetrics {
    pub const NAMES: [&'static str; 8] = [
        "shell_emu_calls_log",
        "shell_emu_distinct_apis_log",
        "shell_emu_alloc_log",
        "shell_emu_protect_log",
        "shell_emu_thread_log",
        "shell_emu_file_read_log",
        "shell_emu_network_log",
        "shell_emu_failed",
    ];
    pub const LEN: usize = 8;

    pub fn to_array(&self) -> [f32; Self::LEN] {
        [
            self.calls_log,
            self.distinct_apis_log,
            self.alloc_log,
            self.protect_log,
            self.thread_log,
            self.file_read_log,
            self.network_log,
            self.failed,
        ]
    }

    pub fn of(trace: Option<&hydradragonsig::models::BehaviorTrace>, failed: bool) -> Self {
        let Some(t) = trace else {
            return Self {
                failed: failed as u8 as f32,
                ..Self::default()
            };
        };
        let count = |names: &[&str]| -> usize {
            t.calls
                .iter()
                .filter(|c| names.iter().any(|n| c.api.eq_ignore_ascii_case(n)))
                .count()
        };
        let mut apis: Vec<&str> = t.calls.iter().map(|c| c.api.as_str()).collect();
        apis.sort_unstable();
        apis.dedup();
        let alloc = count(&[
            "VirtualAlloc",
            "VirtualAllocEx",
            "NtAllocateVirtualMemory",
            "HeapAlloc",
            "LocalAlloc",
            "GlobalAlloc",
        ]);
        let protect = count(&[
            "VirtualProtect",
            "VirtualProtectEx",
            "NtProtectVirtualMemory",
        ]);
        let thread = count(&[
            "CreateThread",
            "CreateRemoteThread",
            "CreateRemoteThreadEx",
            "RtlCreateUserThread",
            "NtCreateThreadEx",
            "QueueUserAPC",
        ]);
        Self {
            calls_log: (t.calls.len() as f32).ln_1p(),
            distinct_apis_log: (apis.len() as f32).ln_1p(),
            alloc_log: (alloc as f32).ln_1p(),
            protect_log: (protect as f32).ln_1p(),
            thread_log: (thread as f32).ln_1p(),
            file_read_log: (t.files_read.len() as f32).ln_1p(),
            network_log: (t.network_targets.len() as f32).ln_1p(),
            failed: failed as u8 as f32,
        }
    }
}

/// Shell 65 + shell strings 3 + inner 65 + inner strings 3 + meta 4 + combined strings 3
/// + shell / inner `dotnet_kind` + shell / inner `PeMimicryMetrics`
/// + shell `PeInfectorMetrics` (9: file-infector traces, so a virus-infected copy and
///   its clean original no longer share one vector)
/// + shell `pe_signature` (1: intact signature whose digest no longer matches the file,
///   i.e. changed after signing)
/// + shell `PeOverlayMetrics` (8: what the overlay holds, not only its size)
/// + shell `PeImportMetrics` (8: import table shape, dynamic API resolution)
/// + shell `PeEmuMetrics` (8: what the emulated stub called)
/// (each block appended last, so earlier positions never move: a model trained before
/// a block was added reads it as unused columns).
/// `unknown_str_ratio`, `ben_str_hits`, and `mal_ben_str_ratio` were removed first
/// (corpus-leakage features), and later all 18 remaining String ML and URL ML features
/// (inner/shell `mal_str_hits`, `mal_str_density`, `decompiler_strings`,
/// `hydradragonemu_trace_strings`, `total_unique_strings_log`, `url_unwhitelisted_count_log`,
/// `url_ml_max_prob`, `url_ml_mean_prob`, `url_ml_high_count_log`) were retired from
/// PE v2 so they are used only in VirusKovAlyzer. Positions after them moved down by
/// 18 (181 -> 163); `train_pe_lgbm.py` drops them from old chunks via `RETIRED_V2_FEATURES`.
/// The unified PE model (`pe_trees.bin`) reads all of it.
pub const PE_V2_FEATURE_COUNT: usize = 65
    + 3
    + 65
    + 3
    + 4
    + 3
    + 2
    + 2 * PeMimicryMetrics::LEN
    + PeInfectorMetrics::LEN
    + super::pe_signature::LEN
    + PeOverlayMetrics::LEN
    + PeImportMetrics::LEN
    + PeEmuMetrics::LEN
    + PeSizeMetrics::LEN;

/// Code bytes against the real file size.
///
/// A virus that injects its stub into a large host leaves a file whose code is a sliver of
/// the whole (`code_share` near 0), a program built normally has most of the file as code,
/// and a packer's / dropper's tiny image makes `image_file_ratio` huge. The vector had
/// `size_of_code` and `size_of_image` but never the file size itself, so no ratio could be
/// taken and "10 KB of code in a 10 MB file" was not expressible at all.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct PeSizeMetrics {
    /// ln(1 + file size in bytes).
    pub file_log: f32,
    /// size_of_code / file size.
    pub code_share: f32,
    /// size_of_initialized_data / file size.
    pub data_share: f32,
    /// ln(1 + size_of_image / file size).
    pub image_file_ratio: f32,
    /// ln(1 + size_of_code / max(sections, 1)).
    pub code_per_section: f32,
    /// size_of_headers / file size.
    pub headers_share: f32,
}

impl PeSizeMetrics {
    pub const NAMES: [&'static str; 6] = [
        "shell_sz_file_log",
        "shell_sz_code_share",
        "shell_sz_data_share",
        "shell_sz_image_file_ratio",
        "shell_sz_code_per_section",
        "shell_sz_headers_share",
    ];
    pub const LEN: usize = 6;

    /// Positions in `PeFeatureVector::NAMES` (features.rs); the values there are ln(1 + x).
    const IDX_CODE: usize = 5;
    const IDX_DATA: usize = 6;
    const IDX_IMAGE: usize = 18;
    const IDX_HEADERS: usize = 19;
    const IDX_SECTIONS: usize = 45;

    pub fn to_array(&self) -> [f32; Self::LEN] {
        [
            self.file_log,
            self.code_share,
            self.data_share,
            self.image_file_ratio,
            self.code_per_section,
            self.headers_share,
        ]
    }

    /// `shell` is `extract_pe_features(data).to_array()`; `file_len` is the real file size.
    pub fn of(shell: &[f32; 65], file_len: usize) -> Self {
        let file = file_len.max(1) as f32;
        let raw = |v: f32| v.exp_m1().max(0.0);
        let code = raw(shell[Self::IDX_CODE]);
        let data = raw(shell[Self::IDX_DATA]);
        let image = raw(shell[Self::IDX_IMAGE]);
        let headers = raw(shell[Self::IDX_HEADERS]);
        let sections = shell[Self::IDX_SECTIONS].max(1.0);
        Self {
            file_log: file.ln_1p(),
            code_share: (code / file).min(1.0),
            data_share: (data / file).min(1.0),
            image_file_ratio: (image / file).ln_1p(),
            code_per_section: (code / sections).ln_1p(),
            headers_share: (headers / file).min(1.0),
        }
    }
}
/// Where the shell / inner `PeMimicryMetrics` and shell `PeInfectorMetrics` start in the v2 vector.
#[cfg(test)]
const SHELL_MIMICRY: usize = 145;
#[cfg(test)]
const INNER_MIMICRY: usize = SHELL_MIMICRY + PeMimicryMetrics::LEN;
#[cfg(test)]
const SHELL_INFECTOR: usize = INNER_MIMICRY + PeMimicryMetrics::LEN;

/// The v2 vector of `data`; None when the file is not a PE the v1 extractor reads or a
/// PE without code (`has_code`).
pub fn extract_pe_features_v2(data: &[u8]) -> Option<[f32; PE_V2_FEATURE_COUNT]> {
    crate::memtrack::measure(
        "scan:ml_pe_features",
        crate::memtrack::Kind::Scan,
        data.len(),
        || extract_pe_features_v2_inner(data),
    )
}

fn extract_pe_features_v2_inner(data: &[u8]) -> Option<[f32; PE_V2_FEATURE_COUNT]> {
    if !has_code(data) {
        return None;
    }
    // Sub-stages (own time each) so the scan timing shows where the features cost.
    let shell = {
        let _t = crate::memtrack::stage("ml:pe_header_features");
        extract_pe_features(data)?.to_array()
    };
    let shell_strings = {
        let _t = crate::memtrack::stage("ml:string_counts");
        StringCounts::of(data)
    };
    let (inner, inner_pe_cached) = inner_of_with_features(data);
    let inner_pe = inner_pe_cached
        .or_else(|| {
            let _t = crate::memtrack::stage("ml:pe_header_features");
            inner.pe.as_deref().and_then(extract_pe_features)
        })
        .map(|f| f.to_array())
        .unwrap_or([0.0; 65]);

    let mut v = [0f32; PE_V2_FEATURE_COUNT];
    let mut i = 0;
    let mut put = |xs: &[f32]| {
        v[i..i + xs.len()].copy_from_slice(xs);
        i += xs.len();
    };
    put(&shell);
    put(&shell_strings.features());
    put(&inner_pe);
    put(&inner.strings.features());
    put(&[
        inner.source as u8 as f32,
        inner.pe.is_some() as u8 as f32,
        (inner.members as f32).ln_1p(),
        // Inner bytes per shell byte (> 1: the content is larger than the file).
        if data.is_empty() {
            0.0
        } else {
            (inner.bytes as f32 / data.len() as f32).ln_1p()
        },
    ]);
    put(&shell_strings.add(inner.strings).features());
    put(&[
        dotnet_kind(data) as f32,
        inner.pe.as_deref().map_or(0.0, |p| dotnet_kind(p) as f32),
    ]);
    let mimicry = |d: &[u8]| {
        let _t = crate::memtrack::stage("ml:mimicry");
        extract_pe_mimicry(d).unwrap_or_default().to_array()
    };
    put(&mimicry(data));
    put(&inner
        .pe
        .as_deref()
        .map_or([0.0; PeMimicryMetrics::LEN], mimicry));
    put(&{
        let _t = crate::memtrack::stage("ml:pe_header_features");
        extract_pe_infector(data).unwrap_or_default().to_array()
    });
    put(&{
        let _t = crate::memtrack::stage("ml:pe_header_features");
        super::pe_signature::to_array(data)
    });
    put(&{
        let _t = crate::memtrack::stage("ml:pe_overlay");
        PeOverlayMetrics::of(data).to_array()
    });
    put(&{
        let _t = crate::memtrack::stage("ml:pe_imports");
        PeImportMetrics::of(data).to_array()
    });
    put(&{
        let _t = crate::memtrack::stage("ml:pe_emu_metrics");
        // The trace of the file's own run (not of an archive member inside it).
        let own_run = matches!(inner.source, InnerSource::Unpacked | InnerSource::Image);
        let trace = own_run.then_some(inner.trace.as_ref()).flatten();
        PeEmuMetrics::of(trace, inner.source == InnerSource::UnpackFailed).to_array()
    });
    put(&PeSizeMetrics::of(&shell, data.len()).to_array());
    Some(v)
}

/// The inner PE's strings split into malicious / benign / unknown, for the report.
/// Reuses the cached emulation of `extract_pe_features_v2`, so call it before
/// `forget_emulation`. `None` when there is no inner PE (the file's own string
/// features come from `extract_shell_pe_string_ml`).
pub fn pe_inner_string_breakdown(data: &[u8]) -> Option<super::pe_string_ml::PeStringBreakdown> {
    let inner = inner_of(data);
    let pe = inner.pe.as_deref()?;
    let extra_raw = (inner.source == InnerSource::Image).then_some(data);
    Some(super::pe_string_ml::classify_inner_pe_strings(
        pe,
        extra_raw,
        inner.trace.as_ref(),
    ))
}

/// `pe_v2_feature_names`, built once (the ML explanation keeps `&'static str` names).
pub fn pe_v2_feature_names_static() -> &'static [&'static str] {
    static NAMES: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    NAMES.get_or_init(|| {
        pe_v2_feature_names()
            .into_iter()
            .map(|s| &*Box::leak(s.into_boxed_str()))
            .collect()
    })
}

/// Names in `extract_pe_features_v2` order.
pub fn pe_v2_feature_names() -> Vec<String> {
    let strings = ["ascii_strings", "utf16_strings", "ascii_unicode_ratio"];
    let mut n: Vec<String> = Vec::with_capacity(PE_V2_FEATURE_COUNT);
    n.extend(PeFeatureVector::NAMES.iter().map(|s| format!("shell_{s}")));
    n.extend(strings.iter().map(|s| format!("shell_{s}")));
    n.extend(PeFeatureVector::NAMES.iter().map(|s| format!("inner_{s}")));
    n.extend(strings.iter().map(|s| format!("inner_{s}")));
    n.extend(
        [
            "inner_source",
            "inner_is_pe",
            "inner_members",
            "inner_size_ratio",
        ]
        .map(String::from),
    );
    n.extend(strings.iter().map(|s| format!("combined_{s}")));
    n.extend(["shell_is_dotnet", "inner_is_dotnet"].map(String::from));
    n.extend(PeMimicryMetrics::NAMES.iter().map(|s| format!("shell_{s}")));
    n.extend(PeMimicryMetrics::NAMES.iter().map(|s| format!("inner_{s}")));
    n.extend(
        PeInfectorMetrics::NAMES
            .iter()
            .map(|s| format!("shell_{s}")),
    );
    n.extend(
        super::pe_signature::NAMES
            .iter()
            .map(|s| format!("shell_{s}")),
    );
    n.extend(PeOverlayMetrics::NAMES.iter().map(|s| s.to_string()));
    n.extend(PeImportMetrics::NAMES.iter().map(|s| s.to_string()));
    n.extend(PeEmuMetrics::NAMES.iter().map(|s| s.to_string()));
    n.extend(PeSizeMetrics::NAMES.iter().map(|s| s.to_string()));
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal PE32+ (one `.text` section, 0x200 raw bytes) with `overlay` appended.
    fn pe_with_overlay(overlay: &[u8]) -> Vec<u8> {
        let mut d = vec![0u8; 0x400];
        d[0..2].copy_from_slice(b"MZ");
        d[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        d[0x80..0x84].copy_from_slice(b"PE\0\0");
        d[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        d[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        d[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
        let opt = 0x98;
        d[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        d[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        let sec = opt + 240;
        d[sec..sec + 5].copy_from_slice(b".text");
        d[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes());
        d[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        d[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
        d[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        d.extend_from_slice(overlay);
        d
    }

    #[test]
    fn overlay_metrics_describe_the_payload() {
        // No overlay: nothing to say.
        let none = pe_with_overlay(&[]);
        assert_eq!(
            PeOverlayMetrics::of(&none).to_array(),
            [0.0; PeOverlayMetrics::LEN]
        );

        // A flat, incompressible blob (every byte value twice): entropy ~8, no zero share.
        let blob: Vec<u8> = (0..2).flat_map(|_| 0u8..=255).collect();
        let m = PeOverlayMetrics::of(&pe_with_overlay(&blob));
        assert!(m.entropy > 7.9, "{}", m.entropy);
        assert!(m.zero_share < 0.01);
        assert!((m.file_ratio - blob.len() as f32 / (0x400 + blob.len()) as f32).abs() < 1e-6);
        assert_eq!((m.is_pe, m.compressed_magic), (0.0, 0.0));

        // Zeros: entropy 0, zero share 1.
        let z = PeOverlayMetrics::of(&pe_with_overlay(&[0u8; 512]));
        assert_eq!(z.entropy, 0.0);
        assert_eq!(z.zero_share, 1.0);

        // gzip magic and a stored PE are told apart from a raw payload.
        let mut gz = vec![0x1f, 0x8b];
        gz.extend_from_slice(&[7u8; 500]);
        assert_eq!(
            PeOverlayMetrics::of(&pe_with_overlay(&gz)).compressed_magic,
            1.0
        );

        let mut host = vec![0u8; 0x100];
        host[0..2].copy_from_slice(b"MZ");
        host[0x3c..0x40].copy_from_slice(b"PE\0\0");
        assert_eq!(PeOverlayMetrics::of(&pe_with_overlay(&host)).is_pe, 1.0);
    }

    #[test]
    fn import_metrics_read_the_table() {
        // Not a PE, and a PE with no imports: every metric stays 0.
        assert_eq!(
            PeImportMetrics::of(b"not a pe").to_array(),
            [0.0; PeImportMetrics::LEN]
        );
        let plain = pe_with_overlay(&[]);
        assert_eq!(
            PeImportMetrics::of(&plain).to_array(),
            [0.0; PeImportMetrics::LEN]
        );
        // An API name in the data without an import entry is the dynamic-resolution
        // signal: the count follows the strings that are there.
        let named = pe_with_overlay(b"VirtualAlloc\0WriteProcessMemory\0");
        assert!(PeImportMetrics::of(&named).dynamic_names_log > 0.0);
        let none = PeImportMetrics::of(&pe_with_overlay(&[0x41; 64]));
        assert_eq!(none.dynamic_names_log, 0.0);
    }

    #[test]
    fn emu_metrics_follow_the_trace() {
        assert_eq!(
            PeEmuMetrics::of(None, false).to_array(),
            [0.0; PeEmuMetrics::LEN]
        );
        assert_eq!(PeEmuMetrics::of(None, true).failed, 1.0);
        let call = |api: &str| hydradragonsig::models::ApiCall {
            api: api.into(),
            args: Vec::new(),
            ret: 0,
        };
        let trace = hydradragonsig::models::BehaviorTrace {
            calls: vec![
                call("VirtualAlloc"),
                call("VirtualProtect"),
                call("VirtualProtect"),
                call("CreateRemoteThread"),
                call("GetProcAddress"),
            ],
            files_read: vec!["C:\\x\\sample.exe".into()],
            ..Default::default()
        };
        let m = PeEmuMetrics::of(Some(&trace), false);
        assert!((m.calls_log - 6f32.ln()).abs() < 1e-5, "{}", m.calls_log);
        assert!(
            (m.distinct_apis_log - 4f32.ln()).abs() < 1e-5,
            "{}",
            m.distinct_apis_log
        );
        assert!((m.alloc_log - 2f32.ln()).abs() < 1e-5);
        assert!((m.protect_log - 3f32.ln()).abs() < 1e-5);
        assert!((m.thread_log - 2f32.ln()).abs() < 1e-5);
        assert!((m.file_read_log - 2f32.ln()).abs() < 1e-5);
        assert_eq!((m.network_log, m.failed), (0.0, 0.0));
    }

    #[test]
    fn string_runs_count_ascii_and_utf16_apart() {
        let mut d = b"\x00hello world\x00ab\x00".to_vec();
        for c in "Unicode text".encode_utf16() {
            d.extend_from_slice(&c.to_le_bytes());
        }
        d.extend_from_slice(&[0, 0]);
        let s = StringCounts::of(&d);
        assert_eq!(
            s.ascii, 1,
            "hello world (ab is too short; UTF-16 bytes are not ASCII runs)"
        );
        assert_eq!(s.utf16, 1);
        let f = s.features();
        assert!((f[2] - 0.5).abs() < 1e-6);
        assert_eq!(StringCounts::default().features(), [0.0, 0.0, 0.0]);
    }

    #[test]
    fn dotnet_kind_needs_real_metadata() {
        assert_eq!(dotnet_kind(b"not a pe"), 0);
        // Minimal PE32: one section at RVA 0x1000 / file 0x200, CLR header there,
        // metadata root right after it.
        let mut d = vec![0u8; 0x400];
        d[..2].copy_from_slice(b"MZ");
        d[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        d[0x40..0x44].copy_from_slice(b"PE\0\0");
        d[0x46..0x48].copy_from_slice(&1u16.to_le_bytes()); // sections
        d[0x54..0x56].copy_from_slice(&0xe0u16.to_le_bytes()); // optional header size
        let opt = 0x58;
        d[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes());
        d[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
        let clr = opt + 96 + 14 * 8;
        d[clr..clr + 4].copy_from_slice(&0x1000u32.to_le_bytes());
        d[clr + 4..clr + 8].copy_from_slice(&0x48u32.to_le_bytes());
        let sec = opt + 0xe0;
        d[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes()); // VirtualSize
        d[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
        d[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
        d[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
        d[0x208..0x20c].copy_from_slice(&0x1048u32.to_le_bytes()); // metadata RVA
        d[0x210..0x214].copy_from_slice(&1u32.to_le_bytes()); // ILONLY
        assert_eq!(dotnet_kind(&d), 0, "no BSJB root: not a managed image");
        d[0x248..0x24c].copy_from_slice(b"BSJB");
        assert_eq!(dotnet_kind(&d), 1);
        d[0x210..0x214].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(dotnet_kind(&d), 2, "metadata without ILONLY: mixed mode");
    }

    #[test]
    fn names_match_the_vector() {
        let names = pe_v2_feature_names();
        assert_eq!(names.len(), PE_V2_FEATURE_COUNT);
        assert_eq!(names[143], "shell_is_dotnet");
        assert_eq!(names[SHELL_MIMICRY], "shell_code_to_import_ratio");
        assert_eq!(names[INNER_MIMICRY], "inner_code_to_import_ratio");
        assert_eq!(names[136], "inner_source");
        assert_eq!(names[137], "inner_is_pe");
        for removed in [
            "unknown_str_ratio",
            "ben_str_hits",
            "mal_ben_str_ratio",
            "mal_str_hits",
            "mal_str_density",
            "decompiler_strings",
            "hydradragonemu_trace_strings",
            "total_unique_strings_log",
            "url_unwhitelisted_count_log",
            "url_ml_max_prob",
            "url_ml_mean_prob",
            "url_ml_high_count_log",
        ] {
            assert!(
                !names.iter().any(|n| n.contains(removed)),
                "{removed} removed from PE ML"
            );
        }
        assert_eq!(PE_V2_FEATURE_COUNT, 193);
        assert_eq!(SHELL_INFECTOR, 153);
        assert_eq!(names[SHELL_INFECTOR], "shell_inf_ep_section_position");
        assert_eq!(names[161], "shell_inf_overlay_pe_share");
        assert_eq!(names[162], "shell_signature_tampered");
        assert_eq!(names[163], "shell_ov_entropy");
        assert_eq!(names[171], "shell_imp_dlls_log");
        assert_eq!(names[179], "shell_emu_calls_log");
        assert_eq!(names[PE_V2_FEATURE_COUNT - 7], "shell_emu_failed");
        assert_eq!(names[PE_V2_FEATURE_COUNT - 6], "shell_sz_file_log");
        assert_eq!(names[PE_V2_FEATURE_COUNT - 1], "shell_sz_headers_share");
        assert_eq!(pe_v2_feature_names_static().len(), PE_V2_FEATURE_COUNT);
        assert!(extract_pe_features_v2(b"not a pe").is_none());
    }
}

/// Training only (`pe_feature_dump --harvest-strings`): keys of the inner PE's non-benign
/// strings, from the emulated / unpacked image. `None` when there is no inner PE.
pub fn pe_inner_harvest_keys(data: &[u8]) -> Option<Vec<u64>> {
    let inner = inner_of(data);
    let pe = inner.pe.as_deref()?;
    let extra_raw = (inner.source == InnerSource::Image).then_some(data);
    Some(super::pe_string_ml::harvest_inner_non_benign_keys(
        pe,
        extra_raw,
        inner.trace.as_ref(),
    ))
}
