//! The memory-touching loop the Unicorn reference (`out/bench_unicorn_mem.py`)
//! runs, through the rsemu x86 host code generator:
//!   mov rax, [rsp] ; add rax, 1 ; mov [rsp], rax ; cmp rax, rcx ; jb back

use std::time::Instant;

use hydradragonemu::emu::{Arch, Mode, Prot, RegisterX86, RsEmu};

const CODE: u64 = 0x1000;
const STACK: u64 = 0x10000;

fn main() {
    let iters: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(2_000_000);

    let mut code: Vec<u8> = Vec::new();
    code.extend_from_slice(&[0x48, 0x8b, 0x04, 0x24]); // mov rax, [rsp]
    code.extend_from_slice(&[0x48, 0x83, 0xc0, 0x01]); // add rax, 1
    code.extend_from_slice(&[0x48, 0x89, 0x04, 0x24]); // mov [rsp], rax
    code.extend_from_slice(&[0x48, 0x39, 0xc8]); // cmp rax, rcx
    let back = (code.len() + 2) as i8;
    code.extend_from_slice(&[0x72, (-back) as u8]); // jb back
    let code_len = code.len() as u64;

    for mode in ["interp-block", "jit-block"] {
        let jit = mode == "jit-block";
        let mut uc: RsEmu<()> =
            RsEmu::new_with_data_engine(Arch::X86, Mode::MODE_64, (), jit).unwrap();
        uc.mem_map(CODE, 0x1000, Prot::ALL).unwrap();
        uc.mem_map(STACK, 0x10000, Prot::ALL).unwrap();
        uc.mem_write(CODE, &code).unwrap();
        uc.mem_write(STACK + 0x8000, &[0u8; 8]).unwrap();
        uc.reg_write(RegisterX86::RAX as i32, 0).unwrap();
        uc.reg_write(RegisterX86::RCX as i32, iters).unwrap();
        uc.reg_write(RegisterX86::RSP as i32, STACK + 0x8000).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, CODE).unwrap();

        let t0 = Instant::now();
        uc.run_budget(iters * 5);
        let dt = t0.elapsed().as_secs_f64();
        let done = {
            let mut b = [0u8; 8];
            uc.mem_read(STACK + 0x8000, &mut b).unwrap();
            u64::from_le_bytes(b)
        };
        let insns = done * 5;
        println!(
            "{mode:<12} iters_done={done:<11} insns={insns:<11} wall={dt:.3}s -> {:.1} M insn/s",
            insns as f64 / dt / 1e6
        );
        if let Some(s) = uc.jit_stats() {
            println!("             {s:?}");
        }
    }
}
