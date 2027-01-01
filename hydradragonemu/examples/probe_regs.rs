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
    let rsp = uc.reg_read(R::RSP as i32).unwrap_or(0);
    let mut st = String::new();
    for i in 0..6u64 {
        let mut b = [0u8; 8];
        if uc.mem_read(rsp + i * 8, &mut b).is_ok() {
            st.push_str(&format!("[rsp+{:#x}]={:#x} ", i * 8, u64::from_le_bytes(b)));
        }
    }
    println!("  {st}");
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
    let dump_path = args.get(4).cloned();
    if let Some(uc) = eng.emu_mut() {
        for a in &addrs {
            let (lo, hi) = (*a, *a);
            let mut hits = 0usize;
            let dp = dump_path.clone();
            uc.add_code_hook(lo, hi, move |uc, addr, _size| {
                if hits >= max_hits {
                    return;
                }
                hits += 1;
                println!("HIT {addr:#x} #{hits}");
                dump(uc);
                if let Some(p) = &dp {
                    let lo = 0x1f0000u64;
                    let hi = 0x200000u64;
                    if let Ok(b) = uc.mem_read_as_vec(lo, (hi - lo) as usize) {
                        let _ = std::fs::write(p, &b);
                        println!("  stack dumped to {p}");
                    }
                }
            })
            .ok();
        }
    }
    let r = eng.emu_from(ep, 60_000_000, 200_000_000);
    println!("res={r:?} end={:?} ip={:?}", eng.end, eng.ip().map(|v| format!("{v:#x}")));
}
