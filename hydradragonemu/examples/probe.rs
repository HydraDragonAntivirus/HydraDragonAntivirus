//! Run one PE through the unpacker engine with a few code hooks, so we can see
//! which branch of the sample's own logic was taken.
//!
//! `probe <file.exe> <addr>[,<addr>...]`

use hydradragonemu::unpacker::engine::{Sample, UnpackerEngine, entrypoint};

const TIMEOUT_US: u64 = 40_000_000;
const MAX_INSTRUCTIONS: usize = 40_000_000;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("Usage: probe <file.exe> <addr[,addr...]>");
        std::process::exit(1);
    }
    let data = std::fs::read(&args[1]).expect("read exe");
    let sample = Sample::from_bytes(&data).expect("PE");
    let ep = entrypoint(&sample.opt_header);
    let mut eng = UnpackerEngine::new(sample, "memory").with_trace_mode(true);
    eng.init_uc().expect("init");
    eng.set_controls(false, false);
    eng.set_end_addr(u64::MAX);

    let addrs: Vec<u64> = args[2]
        .split(',')
        .filter_map(|s| u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
        .collect();
    if let Some(uc) = eng.emu_mut() {
        for a in &addrs {
            let (lo, hi) = (*a, *a);
            uc.add_code_hook(lo, hi, move |_uc, addr, _size| {
                println!("HIT {addr:#x}");
            })
            .ok();
        }
    }
    let _ = eng.emu_from(ep, TIMEOUT_US, MAX_INSTRUCTIONS);
    let _ = eng.continue_unpacking(TIMEOUT_US, MAX_INSTRUCTIONS);
    println!("end: {:?}", eng.end);
    if let Some(v) = eng.read_mem(0x14001DD98, 0x20) {
        println!("  string blob = {:02x?}", v);
    }
    for a in [0x140022B58u64, 0x140022B68, 0x140022B78] {
        if let Some(v) = eng.read_mem(a, 8) {
            println!("  [{a:#x}] = {:#x}", u64::from_le_bytes(v.try_into().unwrap()));
        }
    }
}
