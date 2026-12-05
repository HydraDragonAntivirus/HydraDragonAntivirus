//! Custom Unicorn driver over hydradragonunicorn's UnpackerEngine.
//! Goal: run the VMProtect x64 crackme under Unicorn (anti-VM APIs are stubbed
//! by the engine), log every CMP/TEST the CPU executes, and dump anything that
//! looks like it compares against our injected password marker.
//!
//! NOTE: hydradragonunicorn's scanf stub does NOT write into your buffer, so
//! nothing real is injected; output is empirical, not a verified key.

use std::sync::{Arc, Mutex};

use hydradragonunicorn::unicorn_engine::{RegisterX86, Unicorn};
use hydradragonunicorn::unpacker::engine::{ENTRY_RETURN_ADDR, Sample, UnpackerEngine, entrypoint};
use hydradragonunicorn::unpacker::vm::DevirtConfig;

const MARKER: &[u8] = b"AAAAAAAAAAAAAAAA"; // 16-byte probe password

fn is_cmp_bytes(code: &[u8]) -> bool {
    if code.is_empty() {
        return false;
    }
    // skip trivial prefixes for a rough check
    let mut i = 0;
    while i < code.len() {
        match code[i] {
            0x66 | 0x67 | 0xF2 | 0xF3 | 0x2E | 0x36 | 0x3E | 0x26 | 0x64 | 0x65 | 0xF0 => i += 1,
            0x40..=0x4F => i += 1, // REX
            _ => break,
        }
    }
    if i >= code.len() {
        return false;
    }
    let op = code[i];
    // CMP r/m, r ; CMP r, r/m ; CMP al/eax, imm ; CMP r/m, imm ; TEST
    matches!(op, 0x38 | 0x39 | 0x3A | 0x3B | 0x3C | 0x3D | 0x84 | 0x85)
        || ((op == 0x80 || op == 0x81 || op == 0x83)
            && ((code.get(i + 1).copied().unwrap_or(0) >> 3) & 7) == 7)
        || ((op == 0xF6 || op == 0xF7) && ((code.get(i + 1).copied().unwrap_or(0) >> 3) & 7) == 0)
}

fn main() {
    let path = std::env::args()
        .nth(1)
        .expect("usage: crack_solve <pe> [max_insns]");
    let max_insns: usize = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(2_000_000);

    let bytes = std::fs::read(&path).expect("read pe");
    let sample = Sample::from_bytes(&bytes).expect("Sample::from_bytes");
    let start = entrypoint(&sample.opt_header);
    let base = sample.base_addr;

    let mut eng = UnpackerEngine::new(sample, &path).with_trace_mode(true);
    eng.init_uc().expect("init_uc");

    let is_64 = eng.is_64();

    let hits: Arc<Mutex<Vec<(u64, Vec<u8>)>>> = Arc::new(Mutex::new(Vec::new()));
    let hits2 = hits.clone();
    let total = Arc::new(Mutex::new(0u64));
    let total2 = total.clone();

    if let Some(uc) = eng.unicorn_mut() {
        // RETURN sentinel like vm_devirt uses for synthetic entries
        let rsp = uc.reg_read(RegisterX86::RSP as i32).unwrap_or(0);
        let ret_slot = rsp.saturating_sub(if is_64 { 8 } else { 4 });
        let _ = uc.mem_write(
            ret_slot,
            &ENTRY_RETURN_ADDR.to_le_bytes()[..if is_64 { 8 } else { 4 }],
        );
        let _ = uc.reg_write(RegisterX86::RSP as i32, ret_slot);

        // sprinkle our probe password marker across a scratch page & the stack,
        // in case anything reads a fixed buffer without a working scanf.
        let scratch = 0x7000_0000u64;
        let _ = uc.mem_map(
            scratch,
            0x1000,
            hydradragonunicorn::unicorn_engine::unicorn_const::Prot::ALL,
        );
        let _ = uc.mem_write(scratch, MARKER);
        let _ = uc.mem_write(ret_slot + 0x100, MARKER);

        let uc_ptr: *mut Unicorn<'static, ()> = uc as *mut _;
        let _ = uc.add_code_hook(0, u64::MAX, move |uc, addr, size| {
            *total2.lock().unwrap() += 1;
            if is_cmp_bytes(&uc.mem_read_as_vec(addr, size as usize).unwrap_or_default()) {
                let code = uc
                    .mem_read_as_vec(addr, (size as usize).max(8))
                    .unwrap_or_default();
                hits2.lock().unwrap().push((addr, code));
            }
            let _ = uc_ptr; // keep raw pointer unused; we use the passed `uc`
        });
    }

    println!("start={start:#x} base={base:#x} is64={is_64} max_insns={max_insns}");
    let cfg = DevirtConfig {
        max_insns,
        ..DevirtConfig::default()
    };
    match eng.devirtualize_trace(start, cfg) {
        Ok(rep) => {
            println!(
                "raw_insns={} kept={} exit_ip={:#x}",
                rep.raw_insn_count, rep.kept_insn_count, rep.end_addr
            );
            println!(
                "api_calls={} mem_writes={} decrypted_strings={}",
                rep.api_calls.len(),
                rep.mem_writes.len(),
                rep.decrypted_strings.len()
            );
            for c in rep.api_calls.iter() {
                println!("API {}({}) -> {:#x}", c.api, c.args.join(", "), c.ret);
            }
            for s in rep.decrypted_strings.iter().take(40) {
                println!("STR {s:?}");
            }
        }
        Err(e) => eprintln!("trace error: {e}"),
    }

    let h = hits.lock().unwrap();
    let n = total.lock().unwrap();
    println!("executed_insns={n} cmp_sites_seen={}", h.len());
    for (addr, code) in h.iter().take(60) {
        let hex: Vec<String> = code.iter().map(|b| format!("{b:02x}")).collect();
        println!("CMP {addr:#x}  {}", hex.join(" "));
    }
}
