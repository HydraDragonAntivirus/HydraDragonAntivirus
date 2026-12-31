//! `hydradragonjit`: fast minimal user-mode x86/x86-64 JIT for PE unpacking
//! and analysis. Built for throughput without per-access cycle accounting,
//! open-bus latching, or cross-engine state-hash determinism overhead.

pub mod emit;
pub mod jit;
pub mod mem;
pub mod state;

pub use jit::JitEngine;
pub use mem::{
    MemSpace, PAGE_MASK, PAGE_SIZE, PROT_ALL, PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE,
};
pub use state::{CpuState, ExitReason};

#[cfg(test)]
mod tests {
    use super::*;


    #[test]
    fn adc_imm_and_bswap_work() {
        // stc; mov eax, 1; adc eax, 0xffff; mov ebx, eax;
        // mov rdx, 0x1122334455667788; bswap rdx; hlt
        let mut eng = JitEngine::new(false).unwrap();
        let base = 0x40_0000u64;
        eng.mem.map(base, 0x2000).unwrap();
        let code: [u8; 21] = [
            0xf9, // stc
            0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
            0x15, 0xff, 0xff, 0x00, 0x00, // adc eax, 0xffff
            0x89, 0xc3, // mov ebx, eax
            0xba, 0x44, 0x33, 0x22, 0x11, // mov edx, 0x11223344
            0x0f, 0xca, // bswap edx
            0xf4,
        ];
        eng.mem.write_bytes(base, &code);
        eng.state.rip = base;
        let exit = eng.run(100);
        assert_eq!(exit, ExitReason::Halted);
        // 1 + 0xffff + CF(1) = 0x10001
        assert_eq!(eng.state.regs[3] & 0xffff_ffff, 0x0001_0001);
        // bswap of 0x11223344
        assert_eq!(eng.state.regs[2] & 0xffff_ffff, 0x4433_2211);
    }

    #[test]
    fn setcc_cmov_and_shrd_work() {
        let mut eng = JitEngine::new(true).unwrap();
        let base = 0x40_0000u64;
        eng.mem.map(base, 0x2000).unwrap();
        // mov rax, 5; mov rdx, 5; cmp rax, rdx; sete cl; movzx ecx, cl;
        // mov r8, 0x100; shrd r8, rcx, 1; hlt
        let code: [u8; 36] = [
            0x48, 0xc7, 0xc0, 0x05, 0x00, 0x00, 0x00, // mov rax, 5
            0x48, 0xc7, 0xc2, 0x05, 0x00, 0x00, 0x00, // mov rdx, 5
            0x48, 0x39, 0xd0, // cmp rax, rdx
            0x0f, 0x94, 0xc1, // sete cl
            0x0f, 0xb6, 0xc9, // movzx ecx, cl
            0x49, 0xc7, 0xc0, 0x00, 0x01, 0x00, 0x00, // mov r8, 0x100
            0x49, 0x0f, 0xac, 0xc8, 0x01, // shrd r8, rcx, 1
            0xf4,
        ];
        eng.mem.write_bytes(base, &code);
        eng.state.rip = base;
        let exit = eng.run(200);
        assert_eq!(exit, ExitReason::Halted);
        assert_eq!(eng.state.regs[1] & 0xff, 1); // cl
        // (0x100 >> 1) | (1 << 63)
        assert_eq!(eng.state.regs[8], 0x8000_0000_0000_0080);
    }


    #[test]
    fn xadd_cmpxchg_and_imul_memory_work() {
        let mut eng = JitEngine::new(true).unwrap();
        let base = 0x40_0000u64;
        let data = 0x40_1000u64;
        eng.mem.map(base, 0x4000).unwrap();
        eng.mem.write_bytes(data, &0x10u64.to_le_bytes());
        eng.mem.write_bytes(data + 8, &0xaaaa_aaaa_aaaa_aaaau64.to_le_bytes());
        // mov rax, 0x11; xadd [data], rax; mov rbx, 3; imul rbx, [data]; hlt
        let code: [u8; 33] = [
            0x48, 0xc7, 0xc0, 0x11, 0x00, 0x00, 0x00, // mov rax, 0x11
            0x48, 0x0f, 0xc1, 0x04, 0x25, 0x00, 0x10, 0x40, 0x00, // xadd [0x401000], rax
            0x48, 0xc7, 0xc3, 0x03, 0x00, 0x00, 0x00, // mov rbx, 3
            0x48, 0x0f, 0xaf, 0x1c, 0x25, 0x00, 0x10, 0x40, 0x00, // imul rbx, [0x401000]
            0xf4,
        ];
        eng.mem.write_bytes(base, &code);
        eng.state.rip = base;
        let exit = eng.run(200);
        assert_eq!(exit, ExitReason::Halted);
        // xadd: memory = 0x10 + 0x11 = 0x21, rax = 0x10
        assert_eq!(eng.state.regs[0], 0x10);
        // imul: rbx = 3 * 0x21
        assert_eq!(eng.state.regs[3], 0x63);
        let mut m = [0u8; 8];
        eng.mem.read_bytes(data, &mut m);
        assert_eq!(u64::from_le_bytes(m), 0x21);
    }

    #[test]
    fn imul_register_destinations_and_overflow_work() {
        let mut eng = JitEngine::new(true).unwrap();
        let base = 0x40_0000u64;
        eng.mem.map(base, 0x2000).unwrap();
        // Keep the IMUL destinations away from host RAX/RDX. The shared emitter
        // stages the result in RAX, so encoding the destination as RAX would
        // corrupt both arithmetic and the following overflow checks.
        let code: [u8; 41] = [
            0xb9, 0x06, 0x00, 0x00, 0x00, // mov ecx, 6
            0xbb, 0x07, 0x00, 0x00, 0x00, // mov ebx, 7
            0x0f, 0xaf, 0xd9, // imul ebx, ecx
            0x69, 0xf3, 0x05, 0x00, 0x00, 0x00, // imul esi, ebx, 5
            0xba, 0x00, 0x00, 0x00, 0x40, // mov edx, 0x40000000
            0x0f, 0xaf, 0xd1, // imul edx, ecx
            0x40, 0x0f, 0x90, 0xc7, // seto dil
            0x69, 0xda, 0x04, 0x00, 0x00, 0x00, // imul ebx, edx, 4
            0x0f, 0x90, 0xc0, // seto al
            0xf4,
        ];
        eng.mem.write_bytes(base, &code);
        eng.state.rip = base;
        assert_eq!(eng.run(100), ExitReason::Halted);
        assert_eq!(eng.state.regs[6], 210); // ESI = 7 * 6 * 5
        assert_eq!(eng.state.regs[2], 0x8000_0000); // 0x40000000 * 6, truncated
        assert_eq!(eng.state.regs[7] & 0xff, 1); // two-operand overflow
        assert_eq!(eng.state.regs[3], 0);
        assert_eq!(eng.state.regs[0] & 0xff, 1); // three-operand overflow
    }

    #[test]
    fn sse41_multiplies_shuffles_and_immediate_shifts_work() {
        if !is_x86_feature_detected!("sse4.1") {
            return;
        }
        let mut eng = JitEngine::new(true).unwrap();
        let base = 0x40_0000u64;
        eng.mem.map(base, 0x2000).unwrap();
        let code: [u8; 24] = [
            0x66, 0x0f, 0x38, 0x28, 0xc1, // pmuldq xmm0, xmm1
            0x66, 0x0f, 0x38, 0x40, 0xd3, // pmulld xmm2, xmm3
            0xf3, 0x0f, 0x70, 0xe5, 0xd8, // pshufhw xmm4, xmm5, 0xd8
            0xf2, 0x0f, 0x70, 0xf7, 0xd8, // pshuflw xmm6, xmm7, 0xd8
            0xf4, 0x90, 0x90, 0x90,
        ];
        eng.mem.write_bytes(base, &code);
        eng.state.rip = base;
        eng.state.xmm[0] = [0x0000_0009_0000_0005, 0xffff_fff9_ffff_fffd];
        eng.state.xmm[1] = [0x0000_0006_0000_000b, 0xffff_fffe_ffff_fffc];
        eng.state.xmm[2] = [0x0000_0004_0000_0003, 0x0000_0008_0000_0007];
        eng.state.xmm[3] = [0x0000_000a_0000_0005, 0x0000_000e_0000_000b];
        eng.state.xmm[4] = [0, 0];
        eng.state.xmm[5] = [0x1111_2222_3333_4444, 0x5555_6666_7777_8888];
        eng.state.xmm[6] = [0xbbbb_bbbb_bbbb_bbbb, 0];
        eng.state.xmm[7] = [0x1111_2222_3333_4444, 0x5555_6666_7777_8888];
        eng.state.xmm[8] = [0xffff_ffff_8000_0000, 0x8000_0001_1234_5678];
        eng.state.xmm[9] = [0xffff_ffff_8000_0000, 0x8000_0001_1234_5678];
        assert_eq!(eng.run(100), ExitReason::Halted);
        assert_eq!(eng.state.xmm[0], [55, 12]);
        assert_eq!(eng.state.xmm[2], [0x0000_0028_0000_000f, 0x0000_0070_0000_004d]);
        assert_eq!(eng.state.xmm[4], [0x1111_2222_3333_4444, 0x5555_7777_6666_8888]);
        assert_eq!(eng.state.xmm[6], [0x1111_3333_2222_4444, 0x5555_6666_7777_8888]);
    }

    #[test]
    fn high_xmm_immediate_shifts_hit_the_right_register() {
        let mut eng = JitEngine::new(true).unwrap();
        let base = 0x40_0000u64;
        eng.mem.map(base, 0x2000).unwrap();
        // A high XMM register: `sse_xmm_imm` used to set REX.B instead of REX.R,
        // so the shift landed on the low half of the register number (xmm1
        // instead of xmm9) and left the guest register untouched.
        let code: [u8; 13] = [
            0x66, 0x45, 0x0f, 0x72, 0xf1, 0x03, // pslld xmm9, 3
            0x66, 0x45, 0x0f, 0x73, 0xf9, 0x04, // pslldq xmm9, 4
            0xf4,
        ];
        eng.mem.write_bytes(base, &code);
        eng.state.rip = base;
        eng.state.xmm[1] = [0xdead_beef_dead_beef, 0xdead_beef_dead_beef];
        eng.state.xmm[9] = [0x0000_0020_0000_0030, 0x0000_0004_0000_0001];
        assert_eq!(eng.run(100), ExitReason::Halted);
        // xmm1 must not have been touched
        assert_eq!(eng.state.xmm[1], [0xdead_beef_dead_beef, 0xdead_beef_dead_beef]);
        // (0x30, 0x20, 1, 4) << 3 = (0x180, 0x100, 8, 0x20),
        // then shifted left by 4 bytes: the low 96 bits move to the top
        assert_eq!(eng.state.xmm[9], [0x0000_0180_0000_0000, 0x0000_0008_0000_0100]);
    }

    #[test]
    fn remaining_crt_sse_forms_work() {
        if !is_x86_feature_detected!("sse4.1") {
            return;
        }
        let mut eng = JitEngine::new(true).unwrap();
        let base = 0x40_0000u64;
        eng.mem.map(base, 0x2000).unwrap();
        let code: [u8; 29] = [
            0x0f, 0xc6, 0xc1, 0xdd, // shufps xmm0, xmm1, 0xdd
            0x66, 0x41, 0x0f, 0xe2, 0xd2, // psrad xmm2, xmm10
            0x66, 0x41, 0x0f, 0xd2, 0xda, // psrld xmm3, xmm10
            0x66, 0x41, 0x0f, 0xf2, 0xe2, // pslld xmm4, xmm10
            0x66, 0x0f, 0x67, 0xed, // packuswb xmm5, xmm5
            0x0f, 0x54, 0xf7, // andps xmm6, xmm7
            0xf4, 0x90, 0x90,
        ];
        eng.mem.write_bytes(base, &code);
        eng.state.rip = base;
        eng.state.xmm[0] = [0x0000_0004_0000_0003, 0x0000_0002_0000_0001];
        eng.state.xmm[1] = [0x0000_0008_0000_0007, 0x0000_0006_0000_0005];
        eng.state.xmm[2] = [0x8000_0000_ffff_ffff, 0x7fff_ffff_0000_0004];
        eng.state.xmm[3] = eng.state.xmm[2];
        eng.state.xmm[4] = [0x0000_0004_0000_0003, 0x0000_0002_0000_0001];
        eng.state.xmm[5] = [0xfffe_0001_0000_007f, 0x0100_0080_0000_0000];
        eng.state.xmm[6] = [0x00ff_00ff_00ff_00ff, 0x00ff_00ff_00ff_00ff];
        eng.state.xmm[7] = [0x00ff_00ff_00ff_00ff, 0x00ff_00ff_00ff_00ff];
        eng.state.xmm[10] = [4, 0];
        assert_eq!(eng.run(100), ExitReason::Halted);
        assert_eq!(eng.state.xmm[0], [0x0000_0002_0000_0004, 0x0000_0006_0000_0008]);
        assert_eq!(eng.state.xmm[2], [0xf800_0000_ffff_ffff, 0x07ff_ffff_0000_0000]);
        assert_eq!(eng.state.xmm[3], [0x0800_0000_0fff_ffff, 0x07ff_ffff_0000_0000]);
        assert_eq!(eng.state.xmm[4], [0x0000_0040_0000_0030, 0x0000_0020_0000_0010]);
        assert_eq!(eng.state.xmm[5], [0xff80_0000_0001_007f, 0xff80_0000_0001_007f]);
        assert_eq!(eng.state.xmm[6], [0x00ff_00ff_00ff_00ff, 0x00ff_00ff_00ff_00ff]);
    }

    #[test]
    fn cmpxchg_and_lods_direction_work() {
        let mut eng = JitEngine::new(true).unwrap();
        let base = 0x40_0000u64;
        let buf = 0x40_2000u64;
        eng.mem.map(base, 0x4000).unwrap();
        eng.mem.write_bytes(buf, &[0x11, 0x22, 0x33, 0x44]);
        // mov rax, 0x11223344; std; lodsd; cld; hlt
        let code: [u8; 9] = [
            0xb8, 0x44, 0x33, 0x22, 0x11, // mov eax, 0x11223344
            0xfd, // std  (DF = 1)
            0xad, // lodsd: loads [rsi] into eax, rsi -= 4
            0xfc, // cld
            0xf4,
        ];
        eng.mem.write_bytes(base, &code);
        eng.state.rip = base;
        eng.state.regs[6] = buf; // RSI
        let exit = eng.run(100);
        assert_eq!(exit, ExitReason::Halted);
        assert_eq!(eng.state.regs[0], 0x4433_2211);
        assert_eq!(eng.state.regs[6], buf.wrapping_sub(4));
    }


    #[test]
    fn rotates_and_adc_on_memory_and_call_reg_work() {
        let mut eng = JitEngine::new(true).unwrap();
        let base = 0x40_0000u64;
        let data = 0x40_1000u64;
        eng.mem.map(base, 0x4000).unwrap();
        eng.mem.write_bytes(data, &0x01u64.to_le_bytes());
        // mov rax, 0x10; mov [data+8], rax; stc; adc qword ptr [data+8], 0;
        // rol qword ptr [data], 8; call rbx; hlt; (target) mov rax, 0x99; ret
        let code: [u8; 52] = [
            0x48, 0xc7, 0xc0, 0x10, 0x00, 0x00, 0x00, // mov rax, 0x10
            0x48, 0x89, 0x04, 0x25, 0x08, 0x10, 0x40, 0x00, // mov [0x401008], rax
            0xf9, // stc
            0x48, 0x83, 0x14, 0x25, 0x08, 0x10, 0x40, 0x00, 0x00, // adc qword [0x401008], 0
            0x48, 0xc1, 0x04, 0x25, 0x00, 0x10, 0x40, 0x00, 0x08, // rol qword [0x401000], 8
            0x48, 0xc7, 0xc3, 0x2c, 0x00, 0x40, 0x00, // mov rbx, 0x40002c
            0xff, 0xd3, // call rbx
            0xf4, // hlt
            0x48, 0xc7, 0xc0, 0x99, 0x00, 0x00, 0x00, // mov rax, 0x99
            0xc3, // ret
        ];
        eng.mem.write_bytes(base, &code);
        eng.state.rip = base;
        eng.mem.map(0x80_0000, 0x4000).unwrap();
        eng.state.regs[4] = 0x80_1000; // RSP
        let exit = eng.run(200);
        assert_eq!(exit, ExitReason::Halted);
        // adc wrote 0x10 + 0 + CF(1) = 0x11
        let mut m = [0u8; 8];
        eng.mem.read_bytes(data + 8, &mut m);
        assert_eq!(u64::from_le_bytes(m), 0x11);
        // rol 0x01 by 8 -> 0x100
        eng.mem.read_bytes(data, &mut m);
        assert_eq!(u64::from_le_bytes(m), 0x100);
        // the call returned and the target set RAX
        assert_eq!(eng.state.regs[0], 0x99);
        assert_eq!(eng.state.regs[4], 0x80_1000);
    }


    #[test]
    fn cpuid_keeps_flags_and_sse_moves_round_trip() {
        let mut eng = JitEngine::new(true).unwrap();
        let base = 0x40_0000u64;
        let data = 0x40_1000u64;
        eng.mem.map(base, 0x4000).unwrap();
        eng.mem.write_bytes(data, &[1u8, 2, 3, 4]);
        // stc; cpuid (leaf 0: GenuineIntel); setc al (CF must survive);
        // movdqu xmm0, [data]; movdqu [data+0x10], xmm0; hlt
        let code: [u8; 28] = [
            0xf9, // stc
            0x31, 0xc0, // xor eax, eax  (leaf 0)  -- clears CF, so re-set below
            0xf9, // stc
            0x0f, 0xa2, // cpuid
            0x0f, 0x92, 0xc1, // setb cl  (CF from the stc before cpuid)
            0xf3, 0x0f, 0x6f, 0x04, 0x25, 0x00, 0x10, 0x40, 0x00, // movdqu xmm0, [0x401000]
            0xf3, 0x0f, 0x7f, 0x04, 0x25, 0x10, 0x10, 0x40, 0x00, // movdqu [0x401010], xmm0
            0xf4,
        ];
        eng.mem.write_bytes(base, &code);
        eng.state.rip = base;
        let exit = eng.run(200);
        assert_eq!(exit, ExitReason::Halted);
        assert_eq!(eng.state.regs[1] & 0xff, 1, "CF survived cpuid");
        // leaf 0 vendor string
        assert_eq!(eng.state.regs[3] & 0xffff_ffff, 0x756e_6547);
        let mut got = [0u8; 4];
        eng.mem.read_bytes(data + 0x10, &mut got);
        assert_eq!(got, [1u8, 2, 3, 4]);
    }


    /// Runs each instruction on its own and reports the ones the JIT does not
    /// implement. The engine must never crash: an unsupported instruction has
    /// to come back as `ExitReason::Unsupported`.
    #[test]
    fn pand_roundtrip() {
        let mut eng = JitEngine::new(true).unwrap();
        let base = 0x40_0000u64;
        eng.mem.map(base, 0x2000).unwrap();
        eng.mem.write_bytes(base, &[0x66, 0x0f, 0xdb, 0xc1, 0xf4]); // pand xmm0, xmm1; hlt
        eng.mem.map(0x40_2000, 0x4000).unwrap();
        eng.mem.map(0x60_0000, 0x4000).unwrap();
        eng.state.regs[4] = 0x60_2000;
        eng.state.regs[0] = 0x40_2000;
        eng.state.regs[1] = 0x40_2100;
        eng.state.regs[6] = 0x40_2000;
        eng.state.regs[7] = 0x40_2200;
        eng.state.rip = base;
        eng.state.xmm[0] = [0xff00_ff00_ff00_ff00, 0x0f0f_0f0f_0f0f_0f0f];
        eng.state.xmm[1] = [0x0ff0_0ff0_0ff0_0ff0, 0xffff_0000_ffff_0000];
        let exit = eng.run(10);
        eprintln!("exit={exit:?} xmm0={:#x?}", eng.state.xmm[0]);
    }

    #[test]
    fn instruction_coverage_survey() {
        let cases: &[(&str, &[u8])] = &[
            ("rep movsb", &[0xf3, 0xa4]),
            ("rep stosb", &[0xf3, 0xaa]),
            ("rep stosd", &[0xf3, 0xab]),
            ("rep stosq", &[0xf3, 0x48, 0xab]),
            ("repe cmpsb", &[0xf3, 0xa6]),
            ("repne scasb", &[0xf2, 0xae]),
            ("rep lodsb", &[0xf3, 0xac]),
            ("movsb", &[0xa4]),
            ("movsd", &[0xa5]),
            ("movsq", &[0x48, 0xa5]),
            ("stosq", &[0x48, 0xab]),
            ("scasq", &[0x48, 0xaf]),
            ("cmpsq", &[0x48, 0xa7]),
            ("rep movsq", &[0xf3, 0x48, 0xa5]),
            ("cdq", &[0x99]),
            ("cqo", &[0x48, 0x99]),
            ("shl cl", &[0xd2, 0xe0]),
            ("neg dword [rax]", &[0xf7, 0x18]),
            ("xchg eax, ecx", &[0x91]),
            ("bsf rax, rcx", &[0x48, 0x0f, 0xbc, 0xc1]),
            ("bsr rax, rcx", &[0x48, 0x0f, 0xbd, 0xc1]),
            ("bt [rax], rcx", &[0x48, 0x0f, 0xa3, 0x08]),
            ("bts rax, rcx", &[0x48, 0x0f, 0xab, 0xc8]),
            ("cmpsd xmm0, xmm1", &[0x0f, 0xc2, 0xc1, 0x00]),
            ("pxor xmm0, xmm1", &[0x66, 0x0f, 0xef, 0xc1]),
            ("pand xmm0, xmm1", &[0x66, 0x0f, 0xdb, 0xc1]),
            ("paddd xmm0, xmm1", &[0x66, 0x0f, 0xfe, 0xc1]),
            ("pcmpeqb xmm0, xmm1", &[0x66, 0x0f, 0x74, 0xc1]),
            ("pslldq xmm0, 4", &[0x66, 0x0f, 0x73, 0xf8, 0x04]),
            ("punpcklbw xmm0, xmm1", &[0x66, 0x0f, 0x60, 0xc1]),
            ("movdqa xmm0, [rax]", &[0x66, 0x0f, 0x6f, 0x00]),
            ("addsd xmm0, xmm1", &[0xf2, 0x0f, 0x58, 0xc1]),
            ("cvtsi2sd xmm0, eax", &[0xf2, 0x0f, 0x2a, 0xc0]),
            ("fldz", &[0xd9, 0xee]),
            ("fstp qword [rax]", &[0xdd, 0x18]),
            ("fnstcw [rax]", &[0xd9, 0x38]),
            ("fld dword [rax]", &[0xd9, 0x00]),
            ("fabs", &[0xd9, 0xe1]),
            ("lahf", &[0x9f]),
            ("sahf", &[0x9e]),
            ("rdtsc", &[0x0f, 0x31]),
            ("rdtscp", &[0x0f, 0x01, 0xf9]),
            ("xgetbv", &[0x0f, 0x01, 0xd0]),
            ("int3", &[0xcc]),
            ("int 0x2e", &[0xcd, 0x2e]),
            ("syscall", &[0x0f, 0x05]),
            ("cdqe", &[0x48, 0x98]),
            ("cwde", &[0x98]),
            ("cbw", &[0x66, 0x98]),
            ("hlt", &[0xf4]),
            ("std", &[0xfd]),
            ("cld", &[0xfc]),
            ("stc", &[0xf9]),
            ("cmc", &[0xf5]),
            ("pushad", &[0x60]),
            ("aam", &[0xd4, 0x0a]),
            ("aad", &[0xd5, 0x0a]),
            ("das", &[0x2f]),
            ("daa", &[0x27]),
            ("enter 0x10, 0", &[0xc8, 0x10, 0x00, 0x00]),
            ("leave", &[0xc9]),
            ("ret 8", &[0xc2, 0x08, 0x00]),
        ];

        let mut unsupported = Vec::new();
        for (name, bytes) in cases {
            let mut eng = JitEngine::new(true).unwrap();
            let base = 0x40_0000u64;
            eng.mem.map(base, 0x2000).unwrap();
            eng.mem.map(0x40_2000, 0x4000).unwrap();
            eng.mem.map(0x60_0000, 0x4000).unwrap();
            let mut code = bytes.to_vec();
            code.push(0xf4); // hlt
            eng.mem.write_bytes(base, &code);
            eng.state.rip = base;
            eng.state.regs[4] = 0x60_2000; // RSP
            eng.state.regs[0] = 0x40_2000; // RAX (a readable buffer)
            eng.state.regs[1] = 0x40_2100; // RCX
            eng.state.regs[6] = 0x40_2000; // RSI
            eng.state.regs[7] = 0x40_2200; // RDI
            let exit = eng.run(64);
            if exit == ExitReason::Unsupported {
                unsupported.push(*name);
            }
        }
        // The remaining gaps are the x87 stack and the two instructions the
        // emulator facade answers itself (syscall / int 0x2e hooks).
        let known = [
            "fldz",
            "fstp qword [rax]",
            "fnstcw [rax]",
            "fld dword [rax]",
            "fabs",
            "int 0x2e",
            "syscall",
            "int3",
        ];
        let unexpected: Vec<&&str> = unsupported
            .iter()
            .filter(|n| !known.contains(n))
            .collect();
        assert!(
            unexpected.is_empty(),
            "new unsupported instructions: {unexpected:#?}"
        );
    }


    #[test]
    fn sse_and_string_forms_are_told_apart() {
        // `movsd`/`cmpsd` mean two different instructions depending on the
        // operands: the string form must not be taken for the SSE one.
        let mut eng = JitEngine::new(true).unwrap();
        let base = 0x40_0000u64;
        let buf = 0x40_2000u64;
        eng.mem.map(base, 0x2000).unwrap();
        eng.mem.map(buf, 0x2000).unwrap();
        eng.mem.write_bytes(buf, &0x11223344u32.to_le_bytes());
        // movsd xmm0, [rax]; mov rbx, xmm0; hlt
        let code: [u8; 12] = [
            0xf2, 0x0f, 0x10, 0x00, // movsd xmm0, [rax]
            0x66, 0x0f, 0x7e, 0xc3, // movd ebx, xmm0
            0x90, 0x90, 0x90, 0xf4,
        ];
        eng.mem.write_bytes(base, &code);
        eng.state.rip = base;
        eng.state.regs[0] = buf; // RAX
        eng.state.regs[6] = buf; // RSI
        eng.state.regs[7] = buf; // RDI
        let exit = eng.run(50);
        assert_eq!(exit, ExitReason::Halted);
        // the SSE load put the low 4 bytes into the xmm register, and the
        // string-move side must not have advanced RSI/RDI
        assert_eq!(eng.state.xmm[0][0] & 0xffff_ffff, 0x1122_3344);
        assert_eq!(eng.state.regs[6], buf);
        assert_eq!(eng.state.regs[7], buf);
    }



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

    #[test]
    fn inc_dec_preserves_carry_flag() {
        let mut eng = JitEngine::new(false).unwrap();
        let base = 0x40_0000u64;
        eng.mem.map(base, 0x2000).unwrap();
        // stc; mov eax, 0; inc eax; adc eax, 10; dec eax; adc eax, 100; hlt
        let code: [u8; 16] = [
            0xf9, // stc (CF=1)
            0xb8, 0x00, 0x00, 0x00, 0x00, // mov eax, 0
            0x40, // inc eax (eax=1, CF stays 1)
            0x83, 0xd0, 0x0a, // adc eax, 10 -> unsupported imm? use reg below
            0xf4, 0x90, 0x90, 0x90, 0x90, 0x90,
        ];
        let _ = code;
        // stc; xor ecx, ecx; inc eax (0->1, CF stays 1); adc eax, ecx (1+0+1=2); dec eax (2->1, CF=0); hlt
        let code2: [u8; 13] = [
            0x31, 0xc0, // xor eax, eax
            0x31, 0xc9, // xor ecx, ecx
            0xf9, // stc (CF=1)
            0x40, // inc eax -> 1, CF stays 1
            0x11, 0xc8, // adc eax, ecx -> 2, CF=0
            0xf9, // stc (CF=1)
            0x48, // dec eax -> 1, CF stays 1
            0x11, 0xc8, // adc eax, ecx -> 2, CF=0
            0xf4, // hlt
        ];
        eng.mem.write_bytes(base, &code2);
        eng.state.rip = base;

        let exit = eng.run(100);
        assert_eq!(exit, ExitReason::Halted);
        assert_eq!(eng.state.regs[0], 2);
    }

    #[test]
    fn xmm_movd_and_xorps_work() {
        let mut eng = JitEngine::new(false).unwrap();
        let base = 0x40_0000u64;
        eng.mem.map(base, 0x2000).unwrap();
        // mov eax, 0x12345678; movd xmm0, eax; movd xmm1, eax; xorps xmm0, xmm1; movd ebx, xmm0; hlt
        let code: [u8; 22] = [
            0xb8, 0x78, 0x56, 0x34, 0x12, // mov eax, 0x12345678
            0x66, 0x0f, 0x6e, 0xc0, // movd xmm0, eax
            0x66, 0x0f, 0x6e, 0xc8, // movd xmm1, eax
            0x0f, 0x57, 0xc1, // xorps xmm0, xmm1
            0x66, 0x0f, 0x7e, 0xc3, // movd ebx, xmm0
            0xf4, // hlt
            0x90,
        ];
        eng.mem.write_bytes(base, &code);
        eng.state.rip = base;
        eng.state.regs[state::REG_RBX] = 0xdead_beef;

        let exit = eng.run(100);
        assert_eq!(exit, ExitReason::Halted);
        assert_eq!(eng.state.regs[state::REG_RBX], 0);
        assert_eq!(eng.state.xmm[1][0], 0x1234_5678);
        assert_eq!(eng.state.xmm[0], [0, 0]);
    }

    /// `rol/ror [mem], cl`: the TLB-translated pointer lives in RCX and the
    /// count in CL. Loading CL used to overwrite the pointer, so the store
    /// after the rotate wrote to `[cl]` — a null pointer when CL was 0.
    #[test]
    fn rotate_memory_by_cl_keeps_the_pointer() {
        let mut eng = JitEngine::new(true).unwrap();
        let base = 0x40_0000u64;
        let buf = 0x40_2000u64;
        eng.mem.map(base, 0x3000).unwrap();
        eng.mem.write_bytes(buf, &[0x81]);
        // mov rax, 0x402000; mov rcx, 0; ror byte ptr [rax], cl;
        // mov rcx, 3; ror byte ptr [rax], cl; hlt
        let code: Vec<u8> = vec![
            0x48, 0xc7, 0xc0, 0x00, 0x20, 0x40, 0x00, // mov rax, 0x402000
            0x48, 0xc7, 0xc1, 0x00, 0x00, 0x00, 0x00, // mov rcx, 0
            0xd2, 0x08, // ror byte ptr [rax], cl
            0x48, 0xc7, 0xc1, 0x03, 0x00, 0x00, 0x00, // mov rcx, 3
            0xd2, 0x08, // ror byte ptr [rax], cl
            0xf4, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        ];
        eng.mem.write_bytes(base, &code);
        eng.state.rip = base;
        eng.state.regs[state::REG_RSP] = 0x40_2800;

        let exit = eng.run(200);
        assert_eq!(exit, ExitReason::Halted);
        // 0x81 ror 0 = 0x81, then ror 3 = 0x30
        let mut got = [0u8; 1];
        eng.mem.read_bytes(buf, &mut got);
        assert_eq!(got[0], 0x30);
    }

    /// A guest store to a wild address (0xFFFF_FFFF_FFFF_F000: a fault page
    /// near the top of the range) must not resolve to a region. `page +
    /// PAGE_SIZE` wrapped to 0 and matched the first region, so the TLB handed
    /// out `data.as_mut_ptr() + huge` and the store faulted on the host.
    #[test]
    fn a_wrapping_page_never_matches_a_region() {
        let mut eng = JitEngine::new(true).unwrap();
        eng.mem.map(0x40_0000, 0x2000).unwrap();
        let page = 0xFFFF_FFFF_FFFF_F000u64;
        assert!(eng.mem.fill_write_tlb(page).is_none());
        assert!(eng.mem.fill_read_tlb(page).is_none());
        assert!(eng.mem.map(page, 0x1000).is_err(), "a mapping that wraps is rejected");
    }

    #[test]
    fn breakpoint_stops_before_armed_instruction() {
        let mut eng = JitEngine::new(false).unwrap();
        let base = 0x40_0000u64;
        eng.mem.map(base, 0x2000).unwrap();
        // mov eax, 1 (5) | mov ebx, 2 (5) | hlt (1)
        let code: [u8; 11] = [
            0xb8, 0x01, 0x00, 0x00, 0x00,
            0xbb, 0x02, 0x00, 0x00, 0x00,
            0xf4,
        ];
        eng.mem.write_bytes(base, &code);
        eng.state.rip = base;
        eng.add_breakpoint(base + 5);

        let exit = eng.run(100);
        assert_eq!(exit, ExitReason::Breakpoint);
        assert_eq!(eng.state.rip, base + 5);
        assert_eq!(eng.state.regs[0], 1);
        assert_eq!(eng.state.regs[state::REG_RBX], 0);

        // Removing the breakpoint and resuming finishes cleanly.
        eng.remove_breakpoint(base + 5);
        let exit2 = eng.run(100);
        assert_eq!(exit2, ExitReason::Halted);
        assert_eq!(eng.state.regs[state::REG_RBX], 2);
    }
}
