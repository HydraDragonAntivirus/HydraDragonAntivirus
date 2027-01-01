//! Watch writes into a stack window while the engine runs one PE, so the
//! instruction that put a value there can be found.
//!
//! `stack_watch <file.exe> <lo_hex> <hi_hex>`

use hydradragonemu::emu::{HookType, RegisterX86};
use hydradragonemu::unpacker::engine::{Sample, UnpackerEngine, entrypoint};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        eprintln!("Usage: stack_watch <file.exe> <lo_hex> <hi_hex>");
        std::process::exit(1);
    }
    let parse = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap_or(0);
    let lo = parse(&args[2]);
    let hi = parse(&args[3]);
    let data = std::fs::read(&args[1]).expect("read exe");
    let sample = Sample::from_bytes(&data).expect("PE");
    let ep = entrypoint(&sample.opt_header);
    let mut eng = UnpackerEngine::new(sample, "memory").with_trace_mode(true);
    eng.init_uc().expect("init");
    eng.set_controls(false, false);
    eng.set_end_addr(u64::MAX);
    if let Some(uc) = eng.emu_mut() {
        uc.add_mem_hook(HookType::MEM_WRITE, lo, hi, move |uc, _t, addr, size, value| {
            let rip = uc.reg_read(RegisterX86::RIP).unwrap_or(0);
            println!("W addr={addr:#x} size={size} val={value:#x} rip={rip:#x}");
            true
        })
        .ok();
    }
    let r = eng.emu_from(ep, 60_000_000, 200_000_000);
    println!("res={r:?} end={:?} ip={:?}", eng.end, eng.ip().map(|v| format!("{v:#x}")));
}
