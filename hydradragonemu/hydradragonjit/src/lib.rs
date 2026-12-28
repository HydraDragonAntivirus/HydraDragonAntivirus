//! `hydradragonjit`: fast minimal user-mode x86/x86-64 JIT for PE unpacking
//! and analysis. Built for throughput without per-access cycle accounting,
//! open-bus latching, or cross-engine state-hash determinism overhead.

pub mod emit;
pub mod jit;
pub mod mem;
pub mod state;

pub use jit::JitEngine;
pub use mem::{MemSpace, PAGE_MASK, PAGE_SIZE};
pub use state::{CpuState, ExitReason};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tight_alu_loop_speed_and_correctness() {
        let mut eng = JitEngine::new(false).unwrap();
        let base = 0x40_0000u64;
        eng.mem.map(base, 0x2000).unwrap();
        // xor eax, eax
        // mov ecx, 1_000_000
        // loop: add eax, 3; sub ecx, 1; jne loop; hlt
        let code: [u8; 16] = [
            0x31, 0xc0, // xor eax, eax
            0xb9, 0x40, 0x42, 0x0f, 0x00, // mov ecx, 1_000_000
            0x83, 0xc0, 0x03, // add eax, 3
            0x83, 0xe9, 0x01, // sub ecx, 1
            0x75, 0xf8, // jne -8
            0xf4, // hlt
        ];
        eng.mem.write_bytes(base, &code);
        eng.state.rip = base;

        let t0 = std::time::Instant::now();
        let exit = eng.run(10_000_000);
        let dt = t0.elapsed().as_secs_f64();

        assert_eq!(exit, ExitReason::Halted);
        assert_eq!(eng.state.regs[0], 3_000_000);
        assert_eq!(eng.state.regs[1], 0);
        let mips = (eng.state.insn_count as f64) / dt / 1e6;
        eprintln!(
            "ALU loop: {} insns in {:.4} s = {:.1} M insn/s (blocks={})",
            eng.state.insn_count, dt, mips, eng.compiled_blocks
        );
    }

    #[test]
    fn wx_catches_write_then_jump_in_same_run() {
        let mut eng = JitEngine::new(false).unwrap();
        let base = 0x40_0000u64;
        let target = base + 0x1000;
        eng.mem.map(base, 0x3000).unwrap();
        let mut code = Vec::new();
        code.push(0xb8); // mov eax, target
        code.extend_from_slice(&(target as u32).to_le_bytes());
        code.extend_from_slice(&[0xc7, 0x00, 0x90, 0x90, 0x90, 0xf4]); // mov [eax], hlt
        code.extend_from_slice(&[0xff, 0xe0]); // jmp eax
        eng.mem.write_bytes(base, &code);
        eng.state.rip = base;
        eng.state.wx_stop = 1;

        let exit = eng.run(100_000);
        assert_eq!(exit, ExitReason::WxHit);
        assert_eq!(eng.state.wx_hit, target);
        assert_eq!(eng.state.rip, target);
    }

    #[test]
    fn call_ret_and_stack_work() {
        let mut eng = JitEngine::new(false).unwrap();
        let base = 0x40_0000u64;
        let stack = 0x20_0000u64;
        eng.mem.map(base, 0x2000).unwrap();
        eng.mem.map(stack, 0x4000).unwrap();
        eng.state.regs[state::REG_RSP] = stack + 0x3000;
        // call +6 (func); hlt; func: mov eax, 0x1234; ret
        let code: [u8; 12] = [
            0xe8, 0x01, 0x00, 0x00, 0x00, // call +1 -> base+6
            0xf4, // hlt
            0xb8, 0x34, 0x12, 0x00, 0x00, // mov eax, 0x1234
            0xc3, // ret
        ];
        eng.mem.write_bytes(base, &code);
        eng.state.rip = base;

        let exit = eng.run(100);
        assert_eq!(exit, ExitReason::Halted);
        assert_eq!(eng.state.regs[0], 0x1234);
        assert_eq!(eng.state.regs[state::REG_RSP], stack + 0x3000);
    }
}
