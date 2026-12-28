//! Where the JIT's cycles go: cost per guest instruction against loop-body
//! length (per-block overhead) — temporary probe.

use std::time::Instant;

use hydradragonemu::emu::{Arch, Mode, Prot, RegisterX86, GuestCpu};

const CODE: u64 = 0x1000;
const STACK: u64 = 0x10000;

fn run(nops: usize, iters: u64) {
    let mut code: Vec<u8> = vec![0x90; nops];
    code.extend_from_slice(&[0x48, 0x83, 0xc0, 0x01]); // add rax, 1
    code.extend_from_slice(&[0x48, 0x39, 0xc8]); // cmp rax, rcx
    let back = (code.len() + 2) as i8;
    code.extend_from_slice(&[0x72, (-back) as u8]);
    let code_len = code.len() as u64;
    let per_iter = (nops + 3) as u64;

    let mut uc: GuestCpu<()> = GuestCpu::new_with_data_engine(Arch::X86, Mode::MODE_64, (), true).unwrap();
    uc.mem_map(CODE, 0x1000, Prot::ALL).unwrap();
    uc.mem_map(STACK, 0x10000, Prot::ALL).unwrap();
    uc.mem_write(CODE, &code).unwrap();
    uc.reg_write(RegisterX86::RAX as i32, 0).unwrap();
    uc.reg_write(RegisterX86::RCX as i32, iters).unwrap();
    uc.reg_write(RegisterX86::RSP as i32, STACK + 0x8000).unwrap();
    uc.reg_write(RegisterX86::RIP as i32, CODE).unwrap();

    let t0 = Instant::now();
    uc.run_budget(iters * per_iter);
    let dt = t0.elapsed().as_secs_f64();
    let rax = uc.reg_read(RegisterX86::RAX as i32).unwrap();
    let insns = rax * per_iter;
    println!(
        "nops={nops:<4} insns/iter={per_iter:<4} done={rax:<10} -> {:.2} M insn/s   {:.1} ns/insn",
        insns as f64 / dt / 1e6,
        dt * 1e9 / insns as f64
    );
}

fn main() {
    let iters: u64 = 1_000_000;
    for nops in [0usize, 5, 10, 20, 40, 80, 200] {
        run(nops, iters);
    }
}
