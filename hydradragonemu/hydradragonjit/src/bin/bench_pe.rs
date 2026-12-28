//! Benchmark `hydradragonjit` on a tight ALU/memory loop and on `bench_pe_train.lst`.

use std::time::Instant;

use hydradragonjit::{ExitReason, JitEngine};

fn main() {
    // 1) Micro-benchmark: 20M iterations of ALU + branch (direct block chaining!)
    {
        let mut eng = JitEngine::new(false).unwrap();
        let base = 0x40_0000u64;
        eng.mem.map(base, 0x2000).unwrap();
        // xor eax, eax; mov ecx, 5_000_000; loop: add eax, 3; sub ecx, 1; jne loop; hlt
        let code: [u8; 16] = [
            0x31, 0xc0, // xor eax, eax
            0xb9, 0x40, 0x4b, 0x4c, 0x00, // mov ecx, 5_000_000
            0x83, 0xc0, 0x03, // add eax, 3
            0x83, 0xe9, 0x01, // sub ecx, 1
            0x75, 0xf8, // jne -8
            0xf4, // hlt
        ];
        eng.mem.write_bytes(base, &code);
        eng.state.rip = base;

        let t0 = Instant::now();
        let exit = eng.run(20_000_000);
        let dt = t0.elapsed().as_secs_f64();
        let mips = eng.state.insn_count as f64 / dt / 1e6;
        println!(
            "ALU+branch loop: {:?} | {} insns in {:.4} s = {:.1} M insn/s (entries={})",
            exit, eng.state.insn_count, dt, mips, eng.executed_entries
        );
    }

    // 2) Micro-benchmark: 20M-insn memory load/store loop (inline soft-TLB!)
    {
        let mut eng = JitEngine::new(false).unwrap();
        let base = 0x40_0000u64;
        let data = 0x50_0000u64;
        eng.mem.map(base, 0x2000).unwrap();
        eng.mem.map(data, 0x2000).unwrap();
        // mov ebx, data; mov ecx, 4_000_000
        // loop: mov eax, [ebx]; add eax, 1; mov [ebx], eax; sub ecx, 1; jne loop; hlt
        let mut code = Vec::new();
        code.push(0xbb);
        code.extend_from_slice(&(data as u32).to_le_bytes());
        code.push(0xb9);
        code.extend_from_slice(&4_000_000u32.to_le_bytes());
        code.extend_from_slice(&[
            0x8b, 0x03, // mov eax, [ebx]
            0x83, 0xc0, 0x01, // add eax, 1
            0x89, 0x03, // mov [ebx], eax
            0x83, 0xe9, 0x01, // sub ecx, 1
            0x75, 0xf4, // jne -12
            0xf4, // hlt
        ]);
        eng.mem.write_bytes(base, &code);
        eng.state.rip = base;

        let t0 = Instant::now();
        let exit = eng.run(25_000_000);
        let dt = t0.elapsed().as_secs_f64();
        let mips = eng.state.insn_count as f64 / dt / 1e6;
        println!(
            "MEM load/store loop: {:?} | {} insns in {:.4} s = {:.1} M insn/s (entries={}, eax={})",
            exit, eng.state.insn_count, dt, mips, eng.executed_entries, eng.state.regs[0]
        );
    }

    // 3) Optional: real PE list if passed as arg
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 1 {
        let list_path = &args[1];
        let text = std::fs::read_to_string(list_path).expect("read list");
        let t0 = Instant::now();
        let mut total_insns = 0u64;
        let mut count = 0usize;
        let mut budget_hits = 0usize;
        let mut unsupported = 0usize;
        let mut unmapped_r = 0usize;
        let mut unmapped_w = 0usize;
        let mut unmapped_f = 0usize;
        let mut unsup_hist: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        for line in text.lines() {
            let p = line.trim();
            if p.is_empty() {
                continue;
            }
            let Ok(bytes) = std::fs::read(p) else {
                continue;
            };
            if bytes.len() < 0x100 || &bytes[0..2] != b"MZ" {
                continue;
            }
            let pe_off = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
            if pe_off + 24 > bytes.len() || &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
                continue;
            }
            let num_sections =
                u16::from_le_bytes(bytes[pe_off + 6..pe_off + 8].try_into().unwrap()) as usize;
            let opt_size =
                u16::from_le_bytes(bytes[pe_off + 20..pe_off + 22].try_into().unwrap()) as usize;
            let opt_off = pe_off + 24;
            if opt_off + 64 > bytes.len() {
                continue;
            }
            let magic = u16::from_le_bytes(bytes[opt_off..opt_off + 2].try_into().unwrap());
            let is_64 = magic == 0x20b;
            let ep_rva = u32::from_le_bytes(bytes[opt_off + 16..opt_off + 20].try_into().unwrap());
            let image_base = if is_64 {
                u64::from_le_bytes(bytes[opt_off + 24..opt_off + 32].try_into().unwrap())
            } else {
                u32::from_le_bytes(bytes[opt_off + 28..opt_off + 32].try_into().unwrap()) as u64
            };
            let size_of_image =
                u32::from_le_bytes(bytes[opt_off + 56..opt_off + 60].try_into().unwrap()) as usize;
            let size_of_headers =
                u32::from_le_bytes(bytes[opt_off + 60..opt_off + 64].try_into().unwrap()) as usize;
            if size_of_image == 0 || size_of_image > 64 * 1024 * 1024 {
                continue;
            }
            let mut eng = JitEngine::new(is_64).unwrap();
            if eng.mem.map(image_base, size_of_image).is_err() {
                continue;
            }
            // Copy PE headers
            let hdr_len = size_of_headers.min(bytes.len()).min(size_of_image);
            eng.mem.write_bytes(image_base, &bytes[..hdr_len]);
            // Map each PE section at its VirtualAddress
            let sec_off = opt_off + opt_size;
            for i in 0..num_sections {
                let s = sec_off + i * 40;
                if s + 40 > bytes.len() {
                    break;
                }
                let va = u32::from_le_bytes(bytes[s + 12..s + 16].try_into().unwrap()) as usize;
                let raw_size =
                    u32::from_le_bytes(bytes[s + 16..s + 20].try_into().unwrap()) as usize;
                let raw_ptr =
                    u32::from_le_bytes(bytes[s + 20..s + 24].try_into().unwrap()) as usize;
                if raw_ptr < bytes.len() && va < size_of_image {
                    let n = raw_size
                        .min(bytes.len() - raw_ptr)
                        .min(size_of_image - va);
                    if n > 0 {
                        eng.mem
                            .write_bytes(image_base + va as u64, &bytes[raw_ptr..raw_ptr + n]);
                    }
                }
            }
            let stack_base = 0x20_0000u64;
            if eng.mem.map(stack_base, 0x10_0000).is_ok() {
                eng.state.regs[hydradragonjit::state::REG_RSP] = stack_base + 0xf_0000;
            }
            eng.state.rip = image_base + ep_rva as u64;
            let exit = eng.run(20_000_000);
            total_insns += eng.state.insn_count;
            count += 1;
            match exit {
                ExitReason::Budget => budget_hits += 1,
                ExitReason::UnmappedRead => unmapped_r += 1,
                ExitReason::UnmappedWrite => unmapped_w += 1,
                ExitReason::UnmappedFetch => unmapped_f += 1,
                ExitReason::Unsupported => {
                    unsupported += 1;
                    let addr = eng.state.fault_addr;
                    if let Some(s) = eng.mem.slice_from(addr) {
                        let bitness = if is_64 { 64 } else { 32 };
                        let mut dec = iced_x86::Decoder::with_ip(
                            bitness,
                            &s[..s.len().min(15)],
                            addr,
                            iced_x86::DecoderOptions::NONE,
                        );
                        let insn = dec.decode();
                        let key = format!(
                            "{:?} ({:?}, {:?})",
                            insn.mnemonic(),
                            insn.op0_kind(),
                            insn.op1_kind()
                        );
                        *unsup_hist.entry(key).or_insert(0) += 1;
                    }
                }
                _ => {}
            }
        }
        let dt = t0.elapsed().as_secs_f64();
        println!(
            "PE list ({count} files): {total_insns} insns in {dt:.3} s = {:.2} M insn/s (budget={budget_hits}, unm_r={unmapped_r}, unm_w={unmapped_w}, unm_f={unmapped_f}, unsupported={unsupported})",
            total_insns as f64 / dt / 1e6
        );
        let mut hist: Vec<_> = unsup_hist.into_iter().collect();
        hist.sort_by(|a, b| b.1.cmp(&a.1));
        for (k, v) in hist.into_iter().take(20) {
            println!("  {v:4}x  {k}");
        }
    }
}
