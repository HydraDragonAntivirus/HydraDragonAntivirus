//! Run one PE through the unpacker engine and print every API call it made.
//!
//! `dump_calls <file.exe>`

use hydradragonemu::unpacker::engine::{Sample, UnpackerEngine, entrypoint};

const TIMEOUT_US: u64 = 40_000_000;
const MAX_INSTRUCTIONS: usize = 40_000_000;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: dump_calls <file.exe>");
        std::process::exit(1);
    }
    let data = std::fs::read(&args[1]).expect("read exe");
    let sample = Sample::from_bytes(&data).expect("PE");
    let ep = entrypoint(&sample.opt_header);
    let mut eng = UnpackerEngine::new(sample, "memory").with_trace_mode(true);
    if let Err(e) = eng.init_uc() {
        eprintln!("init failed: {e:?}");
        std::process::exit(1);
    }
    eng.set_controls(false, false);
    eng.set_end_addr(u64::MAX);
    let _ = eng.emu_from(ep, TIMEOUT_US, MAX_INSTRUCTIONS);
    let _ = eng.continue_unpacking(TIMEOUT_US, MAX_INSTRUCTIONS);
    println!("end: {:?}", eng.end);
    for a in [0x140022B58u64, 0x140022B68, 0x140022B78, 0x140021A48, 0x140021A49] {
        if let Some(v) = eng.read_mem(a, 8) {
            println!("  [{a:#x}] = {:#x}", u64::from_le_bytes(v.try_into().unwrap()));
        }
    }
    if let Some(f) = &eng.last_fault {
        println!("fault: addr={:#x} ip={:#x} access={:?}", f.address, f.instruction, f.access);
    }
    // what the ntdll scan sees
    for (name, base) in eng.loaded_dll_bases().iter().filter(|(n, _)| n.eq_ignore_ascii_case("ntdll.dll")) {
        let b = *base;
        let lfanew = eng.read_mem(b + 0x3c, 4).map(|v| u32::from_le_bytes(v.try_into().unwrap()) as u64).unwrap_or(0);
        let soc = eng.read_mem(b + lfanew + 0x1c, 4).map(|v| u32::from_le_bytes(v.try_into().unwrap()) as u64).unwrap_or(0);
        println!("  {name} base={b:#x} e_lfanew={lfanew:#x} SizeOfCode={soc:#x}");
        let mut found = None;
        let mut off = 0u64;
        while off < soc.min(0x400000) {
            let n = (soc - off).min(0x10000) as usize;
            let Some(chunk) = eng.read_mem(b + off, n) else { println!("  read fail at {:#x}", b + off); break };
            if let Some(i) = chunk.iter().position(|&x| x == 0xc3) { found = Some(off + i as u64); break; }
            off += n as u64;
        }
        println!("  first 0xC3 at {found:?}");
    }
    for (i, c) in eng.behavior_trace().calls.iter().enumerate() {
        let args = c.args.iter().take(4).cloned().collect::<Vec<_>>().join(", ");
        println!("{i:4} {} ({args}) = {:#x}", c.api, c.ret);
    }
}
