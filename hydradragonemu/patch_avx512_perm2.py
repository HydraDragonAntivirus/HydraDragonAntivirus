p = 'hydradragonjit/src/jit.rs'
s = open(p, encoding='utf-8').read()

s = s.replace("""    OFF_K, OFF_YMM_HI, OFF_ZMM_HI,""", """    OFF_K, OFF_SCRATCH, OFF_YMM_HI, OFF_ZMM_HI,""", 1)

anchor = """            // HLT -> clean halt exit. INT3 is left to the host (it raises the
            // breakpoint exception through the interrupt hook)."""

arms = r'''            // EVEX two-table permutes: VPERMT2{D,Q} and VPERMI2{D,Q}
            Mnemonic::Vpermt2d
            | Mnemonic::Vpermt2q
            | Mnemonic::Vpermi2d
            | Mnemonic::Vpermi2q
                if insn.op_count() == 3
                    && insn.encoding() == EncodingKind::EVEX
                    && insn.op0_kind() == OpKind::Register =>
            {
                let elem: i32 = match m {
                    Mnemonic::Vpermt2d | Mnemonic::Vpermi2d => 4,
                    _ => 8,
                };
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let lanes = reg_bits(insn.op0_register()) / 8 / elem;
                let kmask = evex_mask(insn);
                let src_mem = insn.op2_kind() == OpKind::Memory;
                let s2 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                // copy the old destination into the scratch area (it is also a table)
                for e in 0..lanes {
                    let off = e * elem;
                    if elem == 4 {
                        self.code
                            .load_r32(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(d, off));
                        self.code.store_r32(CodeBuf::R12, OFF_SCRATCH + off, CodeBuf::RAX);
                    } else {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(d, off));
                        self.code.store_r64(CodeBuf::R12, OFF_SCRATCH + off, CodeBuf::RAX);
                    }
                }
                let permt2 = matches!(m, Mnemonic::Vpermt2d | Mnemonic::Vpermt2q);
                for e in 0..lanes {
                    let off = e * elem;
                    let skip = if kmask != 0 {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + (kmask as i32) * 8);
                        self.code.u8(0x48);
                        self.code.u8(0x0f);
                        self.code.u8(0xba);
                        self.code.u8(0xe0);
                        self.code.u8(e as u8);
                        Some(self.code.jcc_rel32_slot(0x3))
                    } else {
                        None
                    };
                    // index lane from op1
                    if elem == 4 {
                        self.code
                            .load_r32(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                    } else {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                    }
                    if elem == 4 {
                        self.code.alu_r32_imm32(7, CodeBuf::RAX, 2 * lanes); // cmp eax, 2*lanes
                    } else {
                        self.code.alu_r64_imm32(7, CodeBuf::RAX, 2 * lanes);
                    }
                    let out_of_range = self.code.jcc_rel32_slot(0x3); // jae
                    if elem == 4 {
                        self.code.alu_r32_imm32(7, CodeBuf::RAX, lanes);
                    } else {
                        self.code.alu_r64_imm32(7, CodeBuf::RAX, lanes);
                    }
                    let in_primary = self.code.jcc_rel32_slot(0x2); // jb
                    // secondary table
                    if elem == 4 {
                        self.code.alu_r32_imm32(5, CodeBuf::RAX, lanes); // sub eax, lanes
                    } else {
                        self.code.alu_r64_imm32(5, CodeBuf::RAX, lanes);
                    }
                    self.code.shl_r64_imm8(CodeBuf::RAX, if elem == 4 { 2 } else { 3 });
                    if permt2 {
                        // secondary = op2 (register or memory through R11)
                        self.code.alu_r64_r64(0x01, CodeBuf::RAX, CodeBuf::R11);
                        if src_mem {
                            if elem == 4 {
                                self.code.load_r32(CodeBuf::RCX, CodeBuf::RAX, 0);
                            } else {
                                self.code.load_r64(CodeBuf::RCX, CodeBuf::RAX, 0);
                            }
                        } else {
                            // registered source: add the base of its slot
                            self.code
                                .alu_r64_imm32(0, CodeBuf::RAX, zmm_byte_off(s2, 0) - OFF_K * 0);
                            self.code.alu_r64_r64(0x01, CodeBuf::RAX, CodeBuf::R12);
                            if elem == 4 {
                                self.code.load_r32(CodeBuf::RCX, CodeBuf::RAX, 0);
                            } else {
                                self.code.load_r64(CodeBuf::RCX, CodeBuf::RAX, 0);
                            }
                        }
                    } else {
                        // secondary = the saved destination
                        self.code.alu_r64_imm32(0, CodeBuf::RAX, OFF_SCRATCH);
                        self.code.alu_r64_r64(0x01, CodeBuf::RAX, CodeBuf::R12);
                        if elem == 4 {
                            self.code.load_r32(CodeBuf::RCX, CodeBuf::RAX, 0);
                        } else {
                            self.code.load_r64(CodeBuf::RCX, CodeBuf::RAX, 0);
                        }
                    }
                    let have_secondary = self.code.jmp_rel32_slot();
                    // primary table
                    let prim_pos = self.code.len();
                    self.code.patch_rel32(in_primary, prim_pos);
                    self.code.shl_r64_imm8(CodeBuf::RAX, if elem == 4 { 2 } else { 3 });
                    if permt2 {
                        // primary = the saved destination
                        self.code.alu_r64_imm32(0, CodeBuf::RAX, OFF_SCRATCH);
                        self.code.alu_r64_r64(0x01, CodeBuf::RAX, CodeBuf::R12);
                    } else {
                        // primary = op1
                        self.code
                            .alu_r64_imm32(0, CodeBuf::RAX, zmm_byte_off(s1, 0));
                        self.code.alu_r64_r64(0x01, CodeBuf::RAX, CodeBuf::R12);
                    }
                    if elem == 4 {
                        self.code.load_r32(CodeBuf::RCX, CodeBuf::RAX, 0);
                    } else {
                        self.code.load_r64(CodeBuf::RCX, CodeBuf::RAX, 0);
                    }
                    let done_pos = self.code.len();
                    self.code.patch_rel32(have_secondary, done_pos);
                    self.code.patch_rel32(out_of_range, done_pos);
                    // store the selected element
                    if elem == 4 {
                        self.code
                            .store_r32(CodeBuf::R12, zmm_byte_off(d, off), CodeBuf::RCX);
                    } else {
                        self.code
                            .store_r64(CodeBuf::R12, zmm_byte_off(d, off), CodeBuf::RCX);
                    }
                    let after = if let Some(slot) = skip {
                        let over = self.code.jmp_rel32_slot();
                        let skip_pos = self.code.len();
                        self.code.patch_rel32(slot, skip_pos);
                        let over_pos = self.code.len();
                        self.code.patch_rel32(over, over_pos);
                        over_pos
                    } else {
                        self.code.len()
                    };
                    let _ = after;
                }
                EmitResult::Continue
            }

'''
assert anchor in s
s = s.replace(anchor, arms + anchor, 1)
open(p, 'w', encoding='utf-8').write(s)
print("perm2 ok")
