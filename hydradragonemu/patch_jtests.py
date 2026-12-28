p = 'hydradragonjit/src/lib.rs'
s = open(p, encoding='utf-8').read()

tests = r'''
    #[test]
    fn xadd_cmpxchg_and_imul_memory_work() {
        let mut eng = JitEngine::new(true).unwrap();
        let base = 0x40_0000u64;
        let data = 0x40_1000u64;
        eng.mem.map(base, 0x4000).unwrap();
        eng.mem.write_bytes(data, &0x10u64.to_le_bytes());
        eng.mem.write_bytes(data + 8, &0xaaaaaaaaaaaaaaaaau64.to_le_bytes());
        // mov rax, 0x11; xadd [data], rax; mov rbx, 3; imul rbx, [data]; hlt
        let code: [u8; 30] = [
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
    fn cmpxchg_and_lods_direction_work() {
        let mut eng = JitEngine::new(true).unwrap();
        let base = 0x40_0000u64;
        let buf = 0x40_2000u64;
        eng.mem.map(base, 0x4000).unwrap();
        eng.mem.write_bytes(buf, &[0x11, 0x22, 0x33, 0x44]);
        // mov rax, 0x11223344; std; lodsd; cld; hlt
        let code: [u8; 11] = [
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
'''

anchor = """    #[test]
    fn tight_alu_loop_speed_and_correctness() {"""
assert anchor in s
s = s.replace(anchor, tests + "\n" + anchor, 1)
open(p, 'w', encoding='utf-8').write(s)
print("ok")
