//! Run the unpacker engine on one PE in long slices, reporting how far the
//! loader got: instructions, API calls, and whether the virtual-only sections
//! (`.text`, `.rdata`, `.data`) have been filled in yet.
//!
//! `unpack_long <file.exe> [slice_seconds] [max_slices]`

use std::time::Instant;

use hydradragonemu::unpacker::engine::{Sample, UnpackerEngine, entrypoint};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: unpack_long <file.exe> [slice_seconds] [max_slices]");
        std::process::exit(1);
    }
    let slice_s: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(30);
    let max_slices: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(40);
    let data = std::fs::read(&args[1]).expect("read exe");
    let sample = Sample::from_bytes(&data).expect("PE");
    let base = sample.base_addr;
    let ep = entrypoint(&sample.opt_header);
    let mut eng = UnpackerEngine::new(sample, "memory").with_trace_mode(true).with_jit(true);
    eng.init_uc().expect("init");
    eng.set_controls(false, false);
    eng.set_end_addr(u64::MAX);

    let watch: Vec<(u64, u64)> = vec![
        (base + 0x1000, 0x1000),   // .text head
        (base + 0x92000, 0x1000),  // .rdata head
        (base + 0xad000, 0x1000),  // .data head
    ];
    let filled = |eng: &UnpackerEngine, at: u64| -> bool {
        eng.read_mem(at, 64).map(|b| b.iter().any(|&x| x != 0)).unwrap_or(false)
    };

    println!("ep={ep:#x} base={base:#x}");
    let mut ip = ep;
    let mut unpacked = false;
    let t0 = Instant::now();
    for i in 0..max_slices {
        let r = eng.emu_from(ip, slice_s * 1_000_000, 200_000_000);
        let lines: Vec<&str> = watch
            .iter()
            .map(|&(a, _)| if filled(&eng, a) { "filled" } else { "empty" })
            .collect();
        println!(
            "[{:>5}s] slice {i}: res={:?} end={:?} insns={} blocks={} apis={} text={} rdata={} data={} ip={:?}",
            t0.elapsed().as_secs(),
            r.as_ref().map(|_| "ok").map_err(|e| e.to_string().split(':').next().unwrap_or("err").to_string()),
            eng.end,
            eng.insn_count(),
            eng.total_blocks(),
            eng.behavior_trace().calls.len(),
            lines[0],
            lines[1],
            lines[2],
            eng.ip().map(|v| format!("{v:#x}")),
        );
        if r.is_err() {
            if let Some(f) = &eng.last_fault {
                println!("  fault: addr={:#x} ip={:#x} access={:?}", f.address, f.instruction, f.access);
            }
            break;
        }
        match eng.ip() {
            Some(next) if next != ip => ip = next,
            _ => break,
        }
        if lines[0] == "filled" && lines[1] == "filled" && !unpacked {
            unpacked = true;
            println!("  -> sections unpacked, continuing past the loader");
        }
        if eng.end != hydradragonemu::unpacker::engine::EmuEnd::Finished {
            println!("  stopped: {:?}", eng.end);
            break;
        }
    }
    for c in eng.behavior_trace().calls.iter().rev().take(10).rev() {
        println!("  {}", c.api);
    }
    if let Some(out) = args.get(4) {
        match eng.dump_bytes() {
            Ok(b) => {
                std::fs::write(out, &b).expect("write dump");
                println!("dumped {} bytes to {out}", b.len());
            }
            Err(e) => println!("dump failed: {e}"),
        }
    }
}
