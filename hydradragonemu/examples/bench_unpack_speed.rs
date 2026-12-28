//! rsemu vs Unicorn emulation speed on real PEs: the same generic unpacker run
//! `openedr_static::ml::pe_combined::run_emulation` does (trace mode, 20M instructions,
//! 20 s), reporting wall time and retired instructions per file.
//!
//! `bench_unpack_speed <files.lst>`

use std::time::Instant;

use hydradragonemu::unpacker::engine::{entrypoint, Sample, UnpackerEngine};

const MAX_INSTRUCTIONS: usize = 20_000_000;
const TIMEOUT_US: u64 = 20_000_000;

fn main() {
    let list = std::env::args().nth(1).expect("usage: bench_unpack_speed <files.lst>");
    let text = std::fs::read_to_string(&list).expect("file list");
    let files: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let mut total_ms = 0.0_f64;
    let mut total_insn = 0u64;
    let mut ran = 0usize;
    for p in &files {
        let Ok(bytes) = std::fs::read(p) else { continue };
        let Ok(sample) = Sample::from_bytes(&bytes) else { continue };
        let ep = entrypoint(&sample.opt_header);
        let use_jit = std::env::var("USE_JIT").map(|v| v != "0").unwrap_or(true);
        let trace = std::env::var("TRACE_MODE").map(|v| v != "0").unwrap_or(true);
        let mut eng = UnpackerEngine::new(sample, "memory").with_trace_mode(trace);
        eng.use_jit = use_jit;
        if eng.init_uc().is_err() {
            continue;
        }
        eng.set_controls(false, false);
        eng.set_end_addr(u64::MAX);
        let t0 = Instant::now();
        let _ = eng.emu_from(ep, TIMEOUT_US, MAX_INSTRUCTIONS);
        if std::env::var_os("BENCH_PC").is_some() {
            eprintln!("end ip={:?} fault={:?} limit={} insn={}", eng.ip(), eng.last_fault, eng.stopped_by_limit, eng.insn_count());
            let ip = eng.ip().unwrap_or(0);
            let mut b = [0u8; 8];
            if let Some(uc) = eng.emu_mut() {
                let _ = uc.mem_read(ip, &mut b);
            }
            eprintln!("  bytes at ip: {:02x?}", b);
        }
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        let insn = eng.insn_count();
        if std::env::var_os("BENCH_APIS").is_some() {
            let mut v: Vec<_> = eng.apicall_counter.iter().collect();
            v.sort_by_key(|(_, n)| std::cmp::Reverse(**n));
            for (k, n) in v.into_iter().take(8) { eprintln!("api {n} {k}"); }
        }
        let stats = eng.emu_mut().and_then(|uc| uc.jit_stats());
        if std::env::var_os("BENCH_STATS").is_some() {
            if let Some(s) = stats {
                eprintln!("blocks={} compiled={} chained={} self_linked={} translated={} invalidated={} retired={} interpreted={} fast_loads={} fast_stores={}",
                    s.blocks, s.compiled, s.chained, s.self_linked, s.translated, s.invalidated, s.retired, s.interpreted, s.fast_loads, s.fast_stores);
            }
        }
        total_ms += ms;
        total_insn += insn;
        ran += 1;
        println!("{ms:.1}\t{insn}\t{p}");
    }
    let _ = std::io::Write::flush(&mut std::io::stdout());
    eprintln!(
        "files={ran} total_ms={total_ms:.0} total_insn={total_insn} \
         rate={:.1} M insn/s",
        total_insn as f64 / total_ms / 1000.0
    );
}
