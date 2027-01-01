//! Print the guest registers when the emulation reaches the given addresses.
//!
//! `probe_regs <file.exe> <addr[,addr...]> [max_hits_per_addr]`

use hydradragonemu::emu::{RegisterX86 as R, GuestCpu};
use hydradragonemu::unpacker::engine::{Sample, UnpackerEngine, entrypoint};

const NAMES: [(&str, R); 16] = [
    ("rax", R::RAX),
    ("rcx", R::RCX),
    ("rdx", R::RDX),
    ("rbx", R::RBX),
    ("rsp", R::RSP),
    ("rbp", R::RBP),
    ("rsi", R::RSI),
    ("rdi", R::RDI),
    ("r8", R::R8),
    ("r9", R::R9),
    ("r10", R::R10),
    ("r11", R::R11),
    ("r12", R::R12),
    ("r13", R::R13),
    ("r14", R::R14),
    ("r15", R::R15),
];

fn dump(uc: &GuestCpu<'static, ()>) {
    let mut s = String::new();
    for (n, r) in NAMES {
        s.push_str(&format!("{n}={:#x} ", uc.reg_read(r as i32).unwrap_or(0)));
    }
    println!("  {s}");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("Usage: probe_regs <file.exe> <addr[,addr...]> [max_hits]");
        std::process::exit(1);
    }
    let max_hits: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(3);
    let addrs: Vec<u64> = args[2]
        .split(',')
        .filter_map(|s| u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
        .collect();
    let data = std::fs::read(&args[1]).expect("read exe");
    let sample = Sample::from_bytes(&data).expect("PE");
    let ep = entrypoint(&sample.opt_header);
    let mut eng = UnpackerEngine::new(sample, "memory").with_trace_mode(true);
    eng.init_uc().expect("init");
    eng.set_controls(false, false);
    eng.set_end_addr(u64::MAX);
    if let Some(uc) = eng.emu_mut() {
        for a in &addrs {
            let (lo, hi) = (*a, *a);
            let mut hits = 0usize;
            uc.add_code_hook(lo, hi, move |uc, addr, _size| {
                if hits >= max_hits {
                    return;
                }
                hits += 1;
                println!("HIT {addr:#x} #{hits}");
                dump(uc);
            })
            .ok();
        }
    }
    let r = eng.emu_from(ep, 60_000_000, 200_000_000);
    println!("res={r:?} end={:?} ip={:?}", eng.end, eng.ip().map(|v| format!("{v:#x}")));
}
