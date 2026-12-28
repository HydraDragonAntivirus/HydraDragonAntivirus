use std::time::Instant;

use hydradragonemu::unpacker::engine::{Sample, UnpackerEngine, entrypoint};
use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter};
use hydradragonemu::emu::RegisterX86;

const DEFAULT_SAMPLE: &str = r"C:\Users\semae\OneDrive\Belgeler\usbdosyalar\datamaliciousorder\Adware.Gator.444.Trojan.Autorun_1.Worm.Win32.Convagent.gen.vir";

fn disasm(uc: &hydradragonemu::emu::GuestCpu<'_, ()>, start: u64, len: usize) {
    let mut buf = vec![0u8; len];
    if uc.mem_read(start, &mut buf).is_err() {
        return;
    }
    let mut decoder = Decoder::with_ip(32, &buf, start, DecoderOptions::NONE);
    let mut fmt = IntelFormatter::new();
    let mut insn = iced_x86::Instruction::default();
    let mut out = String::new();
    while decoder.can_decode() {
        decoder.decode_out(&mut insn);
        out.clear();
        fmt.format(&insn, &mut out);
        eprintln!("  {:08x}: {:<24} {}", insn.ip(), {
            let off = (insn.ip() - start) as usize;
            let end = (off + insn.len()).min(buf.len());
            buf[off..end].iter().map(|b| format!("{b:02x}")).collect::<String>()
        }, out);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).map(String::as_str).unwrap_or(DEFAULT_SAMPLE);
    let max_insns: usize = args
        .get(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(5_000_000);
    let runs: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(3);
    let dump = args.iter().any(|a| a == "--disasm");

    let data = std::fs::read(path).expect("read sample");
    let sample = Sample::from_bytes(&data).expect("parse PE");
    let ep = entrypoint(&sample.opt_header);

    for i in 0..runs {
        let mut eng = UnpackerEngine::new(sample.clone(), "memory").with_trace_mode(true).with_jit(true);
        eng.init_uc().expect("init_uc");
        eng.set_controls(false, false);
        eng.set_end_addr(u64::MAX);
        let t0 = Instant::now();
        let res = eng.emu_from(ep, 60_000_000, max_insns);
        let dt = t0.elapsed().as_secs_f64();
        let ic = eng.insn_count();
        let uc = eng.uc().unwrap();
        let eip = uc.reg_read(RegisterX86::EIP as i32).unwrap_or(0);
        let stats = uc.jit_stats();
        eprintln!(
            "run {i}: wall={dt:.4}s insns={ic} ({:.2} M/s) eip={eip:#x} end={:?} err={:?}",
            ic as f64 / dt / 1e6,
            eng.end,
            res.err().map(|e| e.to_string())
        );
        if i == 0 {
            if let Some(s) = stats {
                eprintln!("  jit_stats: {s:#?}");
            }
            if dump {
                eprintln!("--- EP {ep:#x} ---");
                disasm(uc, ep, 0x70);
                eprintln!("--- 0x443137 ---");
                disasm(uc, 0x443137, 0xd0);
                eprintln!("--- around EIP {eip:#x} ---");
                disasm(uc, eip.saturating_sub(0x30), 0x80);
            }
        }
    }
}
