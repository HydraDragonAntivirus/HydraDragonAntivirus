//! Raw rsemu speed on a PE image: map the image, run from the entry point with the JIT
//! (no engine hooks, no breakpoints), and report retired instructions / second.
//!
//! `bench_pe_raw <file> [iters] [jit=1|0]`

use std::time::Instant;

use hydradragonemu::rsemu_uc::{Arch, Mode, Prot, RegisterX86, RsEmu};

fn main() {
    let path = std::env::args().nth(1).expect("usage: bench_pe_raw <file> [iters] [jit]");
    let iters: u64 = std::env::args().nth(2).and_then(|s| s.parse().ok()).unwrap_or(200);
    let jit = std::env::args().nth(3).map(|s| s != "0").unwrap_or(true);
    let data = std::fs::read(&path).expect("read");
    // parse the headers by hand: e_lfanew, image base, size, entry point
    let pe = u32::from_le_bytes([data[0x3c], data[0x3d], data[0x3e], data[0x3f]]) as usize;
    let machine = u16::from_le_bytes([data[pe + 4], data[pe + 5]]);
    let nsec = u16::from_le_bytes([data[pe + 6], data[pe + 7]]) as usize;
    let opt = pe + 24;
    let magic = u16::from_le_bytes([data[opt], data[opt + 1]]);
    let is64 = magic == 0x20b;
    let ep = u32::from_le_bytes([data[opt + 16], data[opt + 17], data[opt + 18], data[opt + 19]]) as u64;
    let base = if is64 {
        u64::from_le_bytes(data[opt + 24..opt + 32].try_into().unwrap())
    } else {
        u32::from_le_bytes(data[opt + 28..opt + 32].try_into().unwrap()) as u64
    };
    let size = u32::from_le_bytes([data[opt + 56], data[opt + 57], data[opt + 58], data[opt + 59]]) as u64;
    let hdr = u32::from_le_bytes([data[opt + 60], data[opt + 61], data[opt + 62], data[opt + 63]]) as usize;
    let secs = opt + if is64 { 240 } else { 224 };
    let mut uc: RsEmu<()> =
        RsEmu::new_with_data_engine(Arch::X86, if is64 { Mode::MODE_64 } else { Mode::MODE_32 }, (), jit).unwrap();
    uc.mem_map(base, (size + 0xfff) & !0xfff, Prot::ALL).unwrap();
    let mut img = vec![0u8; ((size + 0xfff) & !0xfff) as usize];
    img[..hdr.min(data.len())].copy_from_slice(&data[..hdr.min(data.len())]);
    for i in 0..nsec {
        let s = secs + i * 40;
        let vsize = u32::from_le_bytes([data[s + 8], data[s + 9], data[s + 10], data[s + 11]]) as usize;
        let va = u32::from_le_bytes([data[s + 12], data[s + 13], data[s + 14], data[s + 15]]) as usize;
        let rsize = u32::from_le_bytes([data[s + 16], data[s + 17], data[s + 18], data[s + 19]]) as usize;
        let rptr = u32::from_le_bytes([data[s + 20], data[s + 21], data[s + 22], data[s + 23]]) as usize;
        let n = rsize.min(vsize.max(rsize)).min(data.len().saturating_sub(rptr));
        if va + n <= img.len() && rptr + n <= data.len() {
            img[va..va + n].copy_from_slice(&data[rptr..rptr + n]);
        }
    }
    uc.mem_write(base, &img).unwrap();
    let stack = 0x7000_0000u64;
    uc.mem_map(stack, 0x20_0000, Prot::ALL).unwrap();
    let sp = stack + 0x1f_0000;
    uc.reg_write(if is64 { RegisterX86::RSP as i32 } else { RegisterX86::ESP as i32 }, sp).unwrap();
    uc.reg_write(if is64 { RegisterX86::RIP as i32 } else { RegisterX86::EIP as i32 }, base + ep).unwrap();
    let t0 = Instant::now();
    for _ in 0..iters {
        let _ = uc.run_to_exit_ticks(2_000_000);
    }
    let dt = t0.elapsed().as_secs_f64();
    let st = uc.jit_stats().unwrap();
    let insns = st.retired + st.interpreted;
    println!("{:.3}s insns={} rate={:.1} M/s blocks={} compiled={} translated={} invalidated={} interpreted={}",
        dt, insns, insns as f64 / dt / 1e6, st.blocks, st.compiled, st.translated, st.invalidated, st.interpreted);
}
