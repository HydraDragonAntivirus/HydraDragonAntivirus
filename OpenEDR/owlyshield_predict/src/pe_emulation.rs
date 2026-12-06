use std::path::Path;
use std::sync::OnceLock;
use std::time::{Duration, UNIX_EPOCH};

use moka::sync::Cache;

const EMU_ENTROPY_MIN: f64 = 6.5;
const EMU_ENTROPY_MIN_RAW: usize = 512;
const EMU_CODE_WINDOW: usize = 4096;
const EMU_MOVADD_MIN_INSNS: usize = 64;
const EMU_MOVADD_RATIO: f64 = 0.50;
const EMU_SCRIPT_SCAN_BYTES: usize = 4 * 1024 * 1024;
const EMU_B64_RUN: usize = 256;
pub(crate) const MAX_FILE_BYTES: u64 = 128 * 1024 * 1024;

static FILE_REASON_CACHE: OnceLock<Cache<(String, u64, u64), Option<&'static str>>> =
    OnceLock::new();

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
    let (head_l, tail_l) = (head.to_ascii_lowercase(), tail.to_ascii_lowercase());
    let hits = KEYWORDS
        .iter()
        .filter(|k| count_keywords(&head_l, &[k]) + count_keywords(&tail_l, &[k]) > 0)
        .count();
    hits >= 2 || (hits >= 1 && (has_long_base64_run(head) || has_long_base64_run(tail)))
}

/// Exact parity with `openedr_static::ml::pe_combined::emulation_reason`:
/// returns why this PE is worth emulating / dumping, or `None` to leave it alone.
pub fn emulation_reason(data: &[u8]) -> Option<&'static str> {
    const EXEC: u32 = 0x2000_0000;
    const WRITE: u32 = 0x8000_0000;
    if data.len() < 0x1000
        || !pefile_rs::PE::parse(data)
            .is_ok_and(|pe| pe.optional_header.address_of_entry_point != 0)
    {
        return None;
    }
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

pub fn emulation_reason_for_file(path: &Path) -> Option<&'static str> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let size = meta.len();
    if size < 0x1000 || size > MAX_FILE_BYTES {
        return None;
    }
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let key = (path.to_string_lossy().to_ascii_lowercase(), size, mtime);
    let cache = FILE_REASON_CACHE.get_or_init(|| {
        Cache::builder()
            .max_capacity(4096)
            .time_to_live(Duration::from_secs(300))
            .build()
    });
    if let Some(cached) = cache.get(&key) {
        return cached;
    }
    let Ok(data) = std::fs::read(path) else {
        return None;
    };
    let reason = emulation_reason(&data);
    cache.insert(key, reason);
    reason
}
