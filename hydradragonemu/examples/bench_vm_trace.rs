//! Measures the VM-trace capture (`devirtualize_trace`): a small threaded-VM PE
//! is built once and traced `iters` times, so the trace recorder's per-step
//! cost can be compared between builds.
//!
//! `bench_vm_trace [iters]`

use std::time::Instant;

use hydradragonemu::emu::RegisterX86;
use hydradragonemu::unpacker::engine::{ENTRY_RETURN_ADDR, Sample, UnpackerEngine};
use hydradragonemu::unpacker::vm::DevirtConfig;

fn make_x64_pe_two_sections(sec0: &[u8], sec1: &[u8], sec1_name: &[u8; 8]) -> Vec<u8> {
    let mut pe = vec![0u8; 0x3000];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    pe[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes());
    pe[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
    pe[coff + 18..coff + 20].copy_from_slice(&0x22u16.to_le_bytes());

    let opt = coff + 20;
    pe[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
    pe[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
    pe[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    pe[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes());
    pe[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
    pe[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
    pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());

    let s0 = opt + 240;
    pe[s0..s0 + 5].copy_from_slice(b".text");
    pe[s0 + 8..s0 + 12].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[s0 + 12..s0 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[s0 + 16..s0 + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[s0 + 20..s0 + 24].copy_from_slice(&0x400u32.to_le_bytes());
    pe[s0 + 36..s0 + 40].copy_from_slice(&0x60000020u32.to_le_bytes());

    let s1 = s0 + 40;
    pe[s1..s1 + 8].copy_from_slice(sec1_name);
    pe[s1 + 8..s1 + 12].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[s1 + 12..s1 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
    pe[s1 + 16..s1 + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[s1 + 20..s1 + 24].copy_from_slice(&0x1400u32.to_le_bytes());
    pe[s1 + 36..s1 + 40].copy_from_slice(&0x60000020u32.to_le_bytes());

    pe[0x400..0x400 + sec0.len().min(0x1000)].copy_from_slice(&sec0[..sec0.len().min(0x1000)]);
    pe[0x1400..0x1400 + sec1.len().min(0x1000)]
        .copy_from_slice(&sec1[..sec1.len().min(0x1000)]);
    pe
}

fn build_vm_pe() -> Vec<u8> {
    let mut sec0 = vec![0x90u8; 0x200];
    let entry: &[u8] = &[
        0x53, 0x56, 0x57, 0x41, 0x54, // push rbx; rsi; rdi; r12
        0x48, 0x8D, 0x35, 0xF4, 0x10, 0x00, 0x00, // lea rsi, [rip+0x10f4] -> 0x2100
        0x48, 0x8D, 0x3D, 0xED, 0x11, 0x00, 0x00, // lea rdi, [rip+0x11ed] -> 0x2200
        0x48, 0x8D, 0x1D, 0xE6, 0x0F, 0x00, 0x00, // lea rbx, [rip+0x0fe6] -> 0x2000
        0x45, 0x31, 0xE4, // xor r12d, r12d
        0xEB, 0x01, // jmp +1 -> 0x20
    ];
    sec0[0..entry.len()].copy_from_slice(entry);

    let dispatch: &[u8] = &[
        0x0F, 0xB6, 0x06, // movzx eax, byte ptr [rsi]
        0x85, 0xC0, // test eax, eax
        0x41, 0x0F, 0x94, 0xC4, // sete r12b
        0x41, 0x0F, 0xB6, 0xD4, // movzx edx, r12b
        0x48, 0x8B, 0x04, 0xD3, // mov rax, [rbx + rdx*8]
        0xFF, 0xE0, // jmp rax
    ];
    sec0[0x20..0x20 + dispatch.len()].copy_from_slice(dispatch);

    let h_xor_store: &[u8] = &[
        0x0F, 0xB6, 0x0E, // movzx ecx, byte ptr [rsi]
        0x83, 0xF1, 0x5A, // xor ecx, 0x5A
        0x31, 0xD2, // xor edx, edx
        0x81, 0xC2, 0x34, 0x12, 0x00, 0x00, // add edx, 0x1234
        0x88, 0x0F, // mov byte ptr [rdi], cl
        0x48, 0xFF, 0xC6, // inc rsi
        0x48, 0xFF, 0xC7, // inc rdi
        0xEB, 0xC8, // jmp back to the dispatcher
    ];
    sec0[0x40..0x40 + h_xor_store.len()].copy_from_slice(h_xor_store);

    let h_done: &[u8] = &[
        0x41, 0x5C, 0x5F, 0x5E, 0x5B, // pop r12; rdi; rsi; rbx
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
        0xC3, // ret
    ];
    sec0[0x60..0x60 + h_done.len()].copy_from_slice(h_done);

    let mut sec1 = vec![0u8; 0x400];
    let base = 0x1_4000_0000u64;
    sec1[0..8].copy_from_slice(&(base + 0x1040).to_le_bytes());
    sec1[8..16].copy_from_slice(&(base + 0x1060).to_le_bytes());
    let secret = b"https://c2.example/payload";
    for (i, &b) in secret.iter().enumerate() {
        sec1[0x100 + i] = b ^ 0x5A;
    }
    sec1[0x100 + secret.len()] = 0;

    make_x64_pe_two_sections(&sec0, &sec1, b".textvm\0")
}

fn main() {
    let iters: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(20);
    let pe = build_vm_pe();
    let base = 0x1_4000_0000u64;
    let mut total = std::time::Duration::ZERO;
    let mut steps = 0usize;
    for _ in 0..iters {
        let sample = Sample::from_bytes(&pe).unwrap();
        let mut eng = UnpackerEngine::new(sample, "mem").with_trace_mode(true);
        eng.init_uc().unwrap();
        {
            let uc = eng.emu_mut().unwrap();
            let rsp = uc.reg_read(RegisterX86::RSP as i32).unwrap() - 8;
            uc.mem_write(rsp, &ENTRY_RETURN_ADDR.to_le_bytes()).unwrap();
            uc.reg_write(RegisterX86::RSP as i32, rsp).unwrap();
        }
        let t0 = Instant::now();
        let report = eng
            .devirtualize_trace(base + 0x1000, DevirtConfig::default())
            .unwrap();
        total += t0.elapsed();
        steps = report.raw_insn_count;
    }
    let us = total.as_secs_f64() * 1e6 / iters as f64;
    eprintln!(
        "iters={iters} steps={steps} avg={us:.1}us ({:.1} ns/step)",
        us * 1000.0 / steps.max(1) as f64
    );
}
