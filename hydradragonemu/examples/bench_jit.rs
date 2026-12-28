//! x86-64 throughput of the emulator facade (budgeted JIT runs).
//!
//! Same hot loop as the Unicorn reference test:
//!   inc rax ; cmp rax, rcx ; jb -8
//!
//! Usage: cargo run --release --example bench_jit -- [iterations]

use std::time::Instant;

use hydradragonemu::emu::{Arch, Mode, Prot, RegisterX86, GuestCpu};

const CODE: u64 = 0x1000;
const STACK: u64 = 0x10000;

fn main() {
    let iters: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(10_000_000);

    // 10 x nop ; add rax, 1 ; cmp rax, rcx ; jb back  (13 insns / iteration)
    let mut code: Vec<u8> = Vec::new();
    for _ in 0..10 {
        code.push(0x90); // nop
    }
    code.extend_from_slice(&[0x48, 0x83, 0xc0, 0x01]); // add rax, 1
    code.extend_from_slice(&[0x48, 0x39, 0xc8]); // cmp rax, rcx
    let back = (code.len() + 2) as i8;
    code.extend_from_slice(&[0x72, (-back) as u8]);
    let code_len = code.len() as u64;

    for mode in ["interp-step", "interp-block", "jit-block", "hooked-step"] {
        let jit = mode == "jit-block";
        let mut uc: GuestCpu<()> = match GuestCpu::new_with_data_engine(
            Arch::X86,
            Mode::MODE_64,
            (),
            jit,
        ) {
            Ok(u) => u,
            Err(e) => {
                eprintln!("init failed: {e}");
                return;
            }
        };
        uc.mem_map(CODE, 0x1000, Prot::ALL).unwrap();
        uc.mem_map(STACK, 0x10000, Prot::ALL).unwrap();
        uc.mem_write(CODE, &code).unwrap();
        uc.reg_write(RegisterX86::RAX as i32, 0).unwrap();
        uc.reg_write(RegisterX86::RCX as i32, iters).unwrap();
        uc.reg_write(RegisterX86::RSP as i32, STACK + 0x8000).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, CODE).unwrap();

        let insns = iters * 13;
        let t0 = Instant::now();
        if mode == "hooked-step" {
            uc.add_code_hook(1, 0, |_uc, _addr, _size| {}).unwrap();
            uc.emu_start(CODE, CODE + code_len, 0, 0).unwrap();
        } else if mode == "interp-step" {
            uc.emu_start(CODE, CODE + code_len, 0, 0).unwrap();
        } else {
            let t = uc.run_budget(insns);
            let _ = t;
        }
        let dt = t0.elapsed().as_secs_f64();
        let rax = uc.reg_read(RegisterX86::RAX as i32).unwrap();
        let done_insns = rax * 13;
        println!(
            "{mode:<12} iters_done={rax:<12} insns={done_insns:<12} wall={dt:.3}s -> {:.2} M insn/s",
            done_insns as f64 / dt / 1e6
        );
        if let Some(s) = uc.jit_stats() {
            println!("             {s:?}");
        }
    }
}
