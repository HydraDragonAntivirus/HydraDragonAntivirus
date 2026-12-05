//! Full disassembly of every section using hydradragonunicorn's own
//! PE parser + iced-x86. Emits Intel syntax per section.
//! Usage: cargo run --release --example disasm_all -- <pe> [out_file]

use std::fmt::Write as _;

use hydradragonunicorn::unpacker::engine::parse_pe_bytes;
use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter};

fn main() {
    let path = std::env::args()
        .nth(1)
        .expect("usage: disasm_all <pe> [out]");
    let out_path = std::env::args().nth(2);

    let bytes = std::fs::read(&path).expect("read pe");
    let (_dos, _pe, opt, secs) = parse_pe_bytes(&bytes).expect("parse_pe_bytes");

    let bitness = 64u32;
    let image_base = opt.image_base;

    let mut formatter = IntelFormatter::new();
    let mut out = String::new();
    let _ = writeln!(out, "; file={path}");
    let _ = writeln!(
        out,
        "; bitness={bitness} image_base={image_base:#x} sections={}",
        secs.len()
    );

    for sec in &secs {
        let name = if sec.name.is_empty() {
            "<unnamed>"
        } else {
            sec.name.as_str()
        };
        let raw_off = sec.pointer_to_raw_data as usize;
        // Only disassemble actual file bytes; don't pad to virtual_size (was blowing output up).
        let raw_size = sec.size_of_raw_data as usize;
        let va = image_base + sec.virtual_address as u64;

        let _ = writeln!(
            out,
            "\n; ============================================================"
        );
        let _ = writeln!(
            out,
            "; section {name} VA={va:#x} RVA={:#x} size={raw_size} raw_off={raw_off:#x}",
            sec.virtual_address
        );
        let _ = writeln!(
            out,
            "; ============================================================"
        );

        // Only disassemble executable (code) sections; skip pure data.
        if (sec.characteristics & 0x2000_0000) == 0 {
            let _ = writeln!(out, "; (non-executable section, skipped)");
            continue;
        }

        let end = raw_off.saturating_add(raw_size).min(bytes.len());
        if raw_off >= bytes.len() || end <= raw_off {
            let _ = writeln!(out, "; (no file contents)");
            continue;
        }
        let code = &bytes[raw_off..end];

        let mut off = 0usize;
        while off < code.len() {
            let ip = va + off as u64;
            let mut dec = Decoder::with_ip(bitness, &code[off..], ip, DecoderOptions::NONE);
            if !dec.can_decode() {
                break;
            }
            let ins = dec.decode();
            if ins.is_invalid() {
                let _ = writeln!(out, "{ip:016x}  db {:02x}", code[off]);
                off += 1;
                continue;
            }
            let len = ins.len();
            let mut hex = String::new();
            for i in 0..len.min(16) {
                if off + i < code.len() {
                    let _ = write!(hex, "{:02x}", code[off + i]);
                }
            }
            let mut text = String::new();
            formatter.format(&ins, &mut text);
            let _ = writeln!(out, "{:016x}  {:<24} {}", ins.ip(), hex, text);
            off += len.max(1);
        }
    }

    match out_path {
        Some(p) => {
            std::fs::write(&p, out).expect("write out");
            eprintln!("wrote {p}");
        }
        None => print!("{out}"),
    }
}
