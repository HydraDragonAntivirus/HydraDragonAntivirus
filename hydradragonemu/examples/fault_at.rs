//! Run one PE through the unpacker engine and report where the emulation stopped
//! (IP, fault address, end reason).
//!
//! `fault_at <file.exe> [timeout_us]

use hydradragonemu::unpacker::engine::{Sample, UnpackerEngine, entrypoint};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: fault_at <file.exe> [timeout_us]");
        std::process::exit(1);
    }
    let timeout: u64 = args
        .get(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(20_000_000);
    let data = std::fs::read(&args[1]).expect("read exe");
    let sample = Sample::from_bytes(&data).expect("PE");
    let ep = entrypoint(&sample.opt_header);
    let mut eng = UnpackerEngine::new(sample, "memory").with_trace_mode(true);
    eng.init_uc().expect("init");
    eng.set_controls(false, false);
    eng.set_end_addr(u64::MAX);
    println!("ep={ep:#x}");
    let r = eng.emu_from(ep, timeout, 200_000_000);
    println!("result={r:?} end={:?}", eng.end);
    println!("ip={:?}", eng.ip().map(|v| format!("{v:#x}")));
    if let Some(f) = &eng.last_fault {
        println!("fault: addr={:#x} ip={:#x} access={:?}", f.address, f.instruction, f.access);
    }
    if let Some(uc) = eng.emu_mut() {
        use hydradragonemu::emu::{RegisterX86 as R};
        for (n, r) in [
            ("rax", R::RAX), ("rbx", R::RBX), ("rcx", R::RCX), ("rdx", R::RDX),
            ("rsp", R::RSP), ("rbp", R::RBP), ("rsi", R::RSI), ("rdi", R::RDI),
            ("r8", R::R8), ("r9", R::R9), ("r10", R::R10), ("r11", R::R11),
            ("r12", R::R12), ("r13", R::R13), ("r14", R::R14), ("r15", R::R15),
        ] {
            println!("  {n} = {:#x}", uc.reg_read(r as i32).unwrap_or(0));
        }
    }
    let calls = &eng.behavior_trace().calls;
    println!("api_calls={}", calls.len());
    for c in calls.iter().rev().take(14).rev() {
        let a = c.args.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
        println!("  {} ({a}) = {:#x}", c.api, c.ret);
    }
}
