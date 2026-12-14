//! Run one PE through the unpacker engine (the same emulation as
//! `unpack_profile`) and report where the emulation ended: the last APIs and
//! the `[engine-exit]` caller of a self-termination call.
//!
//! `engine_trace <file.exe>`

use hydradragonunicorn::unpacker::engine::{Sample, UnpackerEngine, entrypoint};

const TIMEOUT_US: u64 = 40_000_000;
const MAX_INSTRUCTIONS: usize = 40_000_000;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: {prog} <file.exe>", prog = args[0]);
        std::process::exit(1);
    }
    let data = std::fs::read(&args[1]).expect("read exe");
    let sample = match Sample::from_bytes(&data) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("not a loadable PE: {e:?}");
            std::process::exit(1);
        }
    };
    let ep = entrypoint(&sample.opt_header);
    let mut eng = UnpackerEngine::new(sample, "memory").with_trace_mode(true);
    if let Err(e) = eng.init_uc() {
        eprintln!("init failed: {e:?}");
        std::process::exit(1);
    }
    eng.set_controls(false, false);
    eng.set_end_addr(u64::MAX);
    let err = eng
        .emu_from(ep, TIMEOUT_US, MAX_INSTRUCTIONS)
        .err()
        .map(|e| e.to_string());
    println!("end: {:?}", eng.end);
    if let Some(e) = err {
        println!("emu error: {e}");
    }
    if let Some(f) = &eng.last_fault {
        println!(
            "fault: addr={:#x} ip={:#x} access={:?}",
            f.address, f.instruction, f.access
        );
    }
    let calls = &eng.behavior_trace().calls;
    println!("api_calls: {}", calls.len());
    for c in calls.iter().rev().take(40).rev() {
        let args = c.args.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
        println!("  {} ({args})", c.api);
    }
}
