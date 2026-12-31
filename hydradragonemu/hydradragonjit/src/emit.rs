//! Executable code buffer (RWX on Windows/Unix) and minimal x86-64 emitter.

use std::ptr;

#[cfg(windows)]
unsafe extern "system" {
    fn VirtualAlloc(
        lp_address: *mut std::ffi::c_void,
        dw_size: usize,
        fl_allocation_type: u32,
        fl_protect: u32,
    ) -> *mut std::ffi::c_void;
    fn VirtualFree(
        lp_address: *mut std::ffi::c_void,
        dw_size: usize,
        dw_free_type: u32,
    ) -> i32;
}

#[cfg(windows)]
const MEM_COMMIT: u32 = 0x1000;
#[cfg(windows)]
const MEM_RESERVE: u32 = 0x2000;
#[cfg(windows)]
const MEM_RELEASE: u32 = 0x8000;
#[cfg(windows)]
const PAGE_EXECUTE_READWRITE: u32 = 0x40;

pub struct CodeBuf {
    base: *mut u8,
    cap: usize,
    len: usize,
}

impl CodeBuf {
    pub fn with_capacity(cap: usize) -> Result<Self, &'static str> {
        let cap = (cap + 0xfff) & !0xfff;
        #[cfg(windows)]
        let base = unsafe {
            VirtualAlloc(
                ptr::null_mut(),
                cap,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            ) as *mut u8
        };
        #[cfg(not(windows))]
        let base: *mut u8 = ptr::null_mut();

        if base.is_null() {
            return Err("failed to allocate executable memory");
        }
        Ok(Self { base, cap, len: 0 })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn remaining(&self) -> usize {
        self.cap - self.len
    }

    #[inline]
    pub fn cursor(&self) -> *const u8 {
        unsafe { self.base.add(self.len) }
    }

    #[inline]
    pub fn align(&mut self, align: usize) {
        let rem = self.len % align;
        if rem != 0 {
            let pad = align - rem;
            if self.len + pad <= self.cap {
                unsafe {
                    ptr::write_bytes(self.base.add(self.len), 0xcc, pad);
                }
                self.len += pad;
            }
        }
    }

    #[inline]
    pub fn u8(&mut self, b: u8) {
        debug_assert!(self.len < self.cap);
        unsafe {
            self.base.add(self.len).write(b);
        }
        self.len += 1;
    }

    #[inline]
    pub fn u32(&mut self, v: u32) {
        debug_assert!(self.len + 4 <= self.cap);
        unsafe {
            ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), self.base.add(self.len), 4);
        }
        self.len += 4;
    }

    #[inline]
    pub fn i32(&mut self, v: i32) {
        self.u32(v as u32);
    }

    #[inline]
    pub fn u64(&mut self, v: u64) {
        debug_assert!(self.len + 8 <= self.cap);
        unsafe {
            ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), self.base.add(self.len), 8);
        }
        self.len += 8;
    }

    #[inline]
    pub fn bytes(&mut self, s: &[u8]) {
        debug_assert!(self.len + s.len() <= self.cap);
        unsafe {
            ptr::copy_nonoverlapping(s.as_ptr(), self.base.add(self.len), s.len());
        }
        self.len += s.len();
    }

    /// Reserve a 4-byte `rel32` placeholder and return its byte offset.
    #[inline]
    pub fn patch_slot_rel32(&mut self) -> usize {
        let off = self.len;
        self.u32(0);
        off
    }

    /// Reserve a 4-byte immediate placeholder and return its byte offset.
    #[inline]
    pub fn patch_slot_u32(&mut self) -> usize {
        let off = self.len;
        self.u32(0);
        off
    }

    /// Patch a previously reserved 4-byte immediate.
    #[inline]
    pub fn patch_u32(&mut self, slot_off: usize, value: u32) {
        unsafe {
            ptr::copy_nonoverlapping(
                value.to_le_bytes().as_ptr(),
                self.base.add(slot_off),
                4,
            );
        }
    }

    /// `cmp [base + disp], imm8` (r/m64 against a sign-extended imm8).
    #[inline]
    pub fn cmp_r64_mem_imm8(&mut self, base: u8, disp: i32, imm: i8) {
        self.rex(true, 0, 0, base);
        self.u8(0x83);
        self.modrm_disp(7, base, disp);
        self.u8(imm as u8);
    }

    /// `lea dst, [base + disp32]` (never touches flags; base must not be
    /// RSP/R12, which would need a SIB byte).
    #[inline]
    pub fn lea_r64_disp32(&mut self, dst: u8, base: u8, disp: i32) {
        self.rex(true, dst, 0, base);
        self.u8(0x8d);
        self.u8(0x80 | ((dst & 7) << 3) | (base & 7));
        self.i32(disp);
    }


    /// An SSE instruction with a memory operand at `[base + disp]`:
    /// `prefix opcode... modrm(reg=xmm, [base + disp])`.
    #[inline]
    pub fn sse_mem_op(&mut self, prefix: Option<u8>, op: &[u8], xmm: u8, base: u8, disp: i32) {
        if let Some(p) = prefix {
            self.u8(p);
        }
        let rex = 0x40 | (if xmm >= 8 { 4 } else { 0 }) | (if base >= 8 { 1 } else { 0 });
        if rex != 0x40 {
            self.u8(rex);
        }
        for b in op {
            self.u8(*b);
        }
        self.u8(0x80 | ((xmm & 7) << 3) | 0x04); // mod=10, rm=SIB
        self.u8(0x20 | (base & 7)); // scale 0, no index, base
        self.i32(disp);
    }

    /// An SSE instruction with a GPR operand: `prefix opcode... modrm(xmm, gp)`.
    #[inline]
    pub fn sse_gp_op(&mut self, prefix: Option<u8>, op: &[u8], rex_w: bool, xmm: u8, gp: u8) {
        if let Some(p) = prefix {
            self.u8(p);
        }
        let rex = 0x40
            | (if rex_w { 8 } else { 0 })
            | (if xmm >= 8 { 4 } else { 0 })
            | (if gp >= 8 { 1 } else { 0 });
        if rex != 0x40 {
            self.u8(rex);
        }
        for b in op {
            self.u8(*b);
        }
        self.u8(0xc0 | ((xmm & 7) << 3) | (gp & 7));
    }


    /// Like [`CodeBuf::sse_mem_op`] but with a trailing imm8 operand.
    #[inline]
    pub fn sse_mem_op_with_imm(
        &mut self,
        prefix: Option<u8>,
        op: &[u8],
        xmm: u8,
        base: u8,
        disp: i32,
        imm: u8,
    ) {
        self.sse_mem_op(prefix, op, xmm, base, disp);
        self.u8(imm);
    }

    /// An SSE instruction whose destination is a GPR: `prefix op modrm(gp, xmm)`.
    #[inline]
    pub fn sse_xmm_to_gp(&mut self, prefix: Option<u8>, op: &[u8], rex_w: bool, gp: u8, xmm: u8) {
        if let Some(p) = prefix {
            self.u8(p);
        }
        let rex = 0x40
            | (if rex_w { 8 } else { 0 })
            | (if gp >= 8 { 4 } else { 0 })
            | (if xmm >= 8 { 1 } else { 0 });
        if rex != 0x40 {
            self.u8(rex);
        }
        for b in op {
            self.u8(*b);
        }
        self.u8(0xc0 | ((gp & 7) << 3) | (xmm & 7));
    }

    /// `pshufd xmm0, xmm0, imm8`.
    #[inline]
    pub fn pshufd_xmm0_imm(&mut self, imm: u8) {
        self.bytes(&[0x66, 0x0f, 0x70, 0xc0, imm]);
    }

    /// `xorps dst, src`.
    #[inline]
    pub fn xorps_xmm(&mut self, dst: u8, src: u8) {
        if dst >= 8 || src >= 8 {
            self.u8(0x40 | if dst >= 8 { 4 } else { 0 } | if src >= 8 { 1 } else { 0 });
        }
        self.u8(0x0f);
        self.u8(0x57);
        self.u8(0xc0 | ((dst & 7) << 3) | (src & 7));
    }

    /// `movzx r32, byte|word [base + disp]`.
    #[inline]
    pub fn movzx_r32_mem(&mut self, dst: u8, base: u8, disp: i32, byte: bool) {
        let rex = 0x40 | (if base >= 8 { 1 } else { 0 }) | (if dst >= 8 { 4 } else { 0 });
        self.u8(rex);
        self.u8(0x0f);
        self.u8(if byte { 0xb6 } else { 0xb7 });
        self.u8(0x80 | ((dst & 7) << 3) | 0x04);
        self.u8(0x20 | (base & 7));
        self.i32(disp);
    }

    /// `imul r32, r32, imm32` (0x69 /r id).
    #[inline]
    pub fn imul_r32_r32_imm32(&mut self, dst: u8, src: u8, imm: i32) {
        if dst >= 8 || src >= 8 {
            self.u8(0x40 | if dst >= 8 { 4 } else { 0 } | if src >= 8 { 1 } else { 0 });
        }
        self.u8(0x69);
        self.u8(0xc0 | ((dst & 7) << 3) | (src & 7));
        self.i32(imm);
    }

    /// Register-register form of a 3-byte VEX instruction.
    /// `map`: 1 = 0F, 2 = 0F38, 3 = 0F3A; `pp`: 0 none, 1 = 66, 2 = F3, 3 = F2.
    #[inline]
    pub fn vex3_reg(
        &mut self,
        map: u8,
        pp: u8,
        w: bool,
        l: bool,
        opcode: u8,
        reg: u8,
        vvvv: u8,
        rm: u8,
    ) {
        self.u8(0xc4);
        let r = u8::from(reg < 8);
        let b = u8::from(rm < 8);
        self.u8((r << 7) | (1 << 6) | (b << 5) | (map & 0x1f));
        self.u8(
            (if w { 0x80 } else { 0 })
                | (((!vvvv) & 0x0f) << 3)
                | (if l { 4 } else { 0 })
                | (pp & 3),
        );
        self.u8(opcode);
        self.u8(0xc0 | ((reg & 7) << 3) | (rm & 7));
    }

    /// Memory form of a 3-byte VEX instruction with a `[base + disp32]` operand.
    #[inline]
    pub fn vex3_mem(
        &mut self,
        map: u8,
        pp: u8,
        w: bool,
        l: bool,
        opcode: u8,
        reg: u8,
        vvvv: u8,
        base: u8,
        disp: i32,
    ) {
        self.u8(0xc4);
        let r = u8::from(reg < 8);
        let b = u8::from(base < 8);
        self.u8((r << 7) | (1 << 6) | (b << 5) | (map & 0x1f));
        self.u8(
            (if w { 0x80 } else { 0 })
                | (((!vvvv) & 0x0f) << 3)
                | (if l { 4 } else { 0 })
                | (pp & 3),
        );
        self.u8(opcode);
        self.u8(0x80 | ((reg & 7) << 3) | 0x04);
        self.u8(0x20 | (base & 7));
        self.i32(disp);
    }

    /// `pslldq`/`psrldq` style shift-by-immediate (the XMM is the r/m operand).
    /// `66 0F opcode /ext` on host `xmm0`, with an imm8 (the caller loads and
    /// stores the guest register around it).
    #[inline]
    pub fn sse_xmm0_imm(&mut self, op: &[u8], ext: u8, imm: u8) {
        self.u8(0x66);
        for b in op {
            self.u8(*b);
        }
        self.u8(0xc0 | ((ext & 7) << 3));
        self.u8(imm);
    }

    /// `psrad/psrld/pslld/pslldq/psrldq xmm, imm8` on the guest register
    /// `x`: the slot is loaded into host xmm15, shifted in place and stored
    /// back. (`66 0F 72..73 /r` has no memory-operand form the JIT could aim at
    /// the slot directly.)
    #[inline]
    pub fn sse_xmm_imm(&mut self, op: &[u8], ext: u8, base: u8, disp: i32, imm: u8) {
        self.sse_mem_op(Some(0xf3), &[0x0f, 0x6f], 15, base, disp); // movdqu xmm15, [slot]
        self.u8(0x66);
        self.u8(0x41); // REX.B: the shifted register is the r/m field, here xmm15
        for b in op {
            self.u8(*b);
        }
        self.u8(0xc0 | ((ext & 7) << 3) | 7); // mod=11, reg=/ext, rm=xmm15 (REX.B)
        self.u8(imm);
        self.sse_mem_op(Some(0xf3), &[0x0f, 0x7f], 15, base, disp); // movdqu [slot], xmm15
    }


    /// `lea dst, [base + idx*8 + disp32]` (SIB form, never touches flags).
    #[inline]
    pub fn lea_r64_idx8(&mut self, dst: u8, base: u8, idx: u8, disp: i32) {
        let rex = 0x48
            | (if dst >= 8 { 4 } else { 0 })
            | (if idx >= 8 { 2 } else { 0 })
            | (if base >= 8 { 1 } else { 0 });
        self.u8(rex);
        self.u8(0x8d);
        self.u8(0x80 | ((dst & 7) << 3) | 0x04); // mod=10, rm=SIB
        self.u8((3 << 6) | ((idx & 7) << 3) | (base & 7)); // scale 8
        self.i32(disp);
    }

    /// `movq xmm, r64` (66 REX.W 0F 6E /r).
    #[inline]
    pub fn movq_xmm_r64(&mut self, xmm: u8, gp: u8) {
        self.u8(0x66);
        let rex = 0x48 | (if xmm >= 8 { 4 } else { 0 }) | (if gp >= 8 { 1 } else { 0 });
        self.u8(rex);
        self.u8(0x0f);
        self.u8(0x6e);
        self.u8(0xc0 | ((xmm & 7) << 3) | (gp & 7));
    }

    /// `movq r64, xmm` (66 REX.W 0F 7E /r).
    #[inline]
    pub fn movq_r64_xmm(&mut self, gp: u8, xmm: u8) {
        self.u8(0x66);
        let rex = 0x48 | (if xmm >= 8 { 4 } else { 0 }) | (if gp >= 8 { 1 } else { 0 });
        self.u8(rex);
        self.u8(0x0f);
        self.u8(0x7e);
        self.u8(0xc0 | ((xmm & 7) << 3) | (gp & 7));
    }

    /// `movq xmm, [base + disp]` (F3 0F 7E /r).
    #[inline]
    pub fn movq_xmm_mem(&mut self, xmm: u8, base: u8, disp: i32) {
        self.u8(0xf3);
        let rex = 0x40 | (if xmm >= 8 { 4 } else { 0 }) | (if base >= 8 { 1 } else { 0 });
        if rex != 0x40 {
            self.u8(rex);
        }
        self.u8(0x0f);
        self.u8(0x7e);
        self.emit_disp_raw(xmm, base, disp);
    }

    /// `movq [base + disp], xmm` (66 0F D6 /r).
    #[inline]
    pub fn movq_mem_xmm(&mut self, base: u8, disp: i32, xmm: u8) {
        self.u8(0x66);
        let rex = 0x40 | (if xmm >= 8 { 4 } else { 0 }) | (if base >= 8 { 1 } else { 0 });
        if rex != 0x40 {
            self.u8(rex);
        }
        self.u8(0x0f);
        self.u8(0xd6);
        self.emit_disp_raw(xmm, base, disp);
    }

    /// `and r32, imm8` / `add r32, imm8` style op on a 32-bit register.
    #[inline]
    pub fn alu_r32_imm8(&mut self, ext: u8, dst: u8, imm: i8) {
        self.u8(0x83);
        self.u8(0xc0 | ((ext & 7) << 3) | (dst & 7));
        self.u8(imm as u8);
    }

    /// `cmp r64, r64` (opcode 0x39: `cmp rm64, r64`).
    #[inline]
    pub fn cmp_r64_r64(&mut self, a: u8, b: u8) {
        self.rex(true, b, 0, a);
        self.u8(0x39);
        self.u8(0xc0 | ((b & 7) << 3) | (a & 7));
    }

    /// Patch a previously reserved `rel32` displacement to jump to `target_off`.
    #[inline]
    pub fn patch_rel32(&mut self, slot_off: usize, target_off: usize) {
        let rel = (target_off as isize - (slot_off as isize + 4)) as i32;
        unsafe {
            ptr::copy_nonoverlapping(rel.to_le_bytes().as_ptr(), self.base.add(slot_off), 4);
        }
    }

    /// Patch a `jmp rel32` instruction's target at `slot_off` to an absolute pointer.
    #[inline]
    pub unsafe fn patch_rel32_ptr(&self, slot_off: usize, target: *const u8) {
        let next = unsafe { self.base.add(slot_off + 4) } as isize;
        let rel = (target as isize - next) as i32;
        unsafe {
            ptr::copy_nonoverlapping(rel.to_le_bytes().as_ptr(), self.base.add(slot_off), 4);
        }
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }

    // ---- Host x86-64 register numbers (0..15) ----
    pub const RAX: u8 = 0;
    pub const RCX: u8 = 1;
    pub const RDX: u8 = 2;
    pub const RBX: u8 = 3;
    pub const RSP: u8 = 4;
    pub const RBP: u8 = 5;
    pub const RSI: u8 = 6;
    pub const RDI: u8 = 7;
    pub const R8: u8 = 8;
    pub const R9: u8 = 9;
    pub const R10: u8 = 10;
    pub const R11: u8 = 11;
    pub const R12: u8 = 12; // &mut CpuState
    pub const R13: u8 = 13; // read_tlb base
    pub const R14: u8 = 14; // write_tlb base
    pub const R15: u8 = 15; // remaining block insn budget

    #[inline]
    fn rex(&mut self, w: bool, reg: u8, idx: u8, rm: u8) {
        let b = (if w { 8 } else { 0 })
            | (if reg >= 8 { 4 } else { 0 })
            | (if idx >= 8 { 2 } else { 0 })
            | (if rm >= 8 { 1 } else { 0 });
        if b != 0 {
            self.u8(0x40 | b);
        }
    }

    #[inline]
    fn modrm_disp(&mut self, reg: u8, base: u8, disp: i32) {
        let rm = base & 7;
        let reg = reg & 7;
        if disp == 0 && rm != 5 {
            self.u8((reg << 3) | rm);
            if rm == 4 {
                self.u8(0x24);
            }
        } else if (-128..=127).contains(&disp) {
            self.u8(0x40 | (reg << 3) | rm);
            if rm == 4 {
                self.u8(0x24);
            }
            self.u8(disp as u8);
        } else {
            self.u8(0x80 | (reg << 3) | rm);
            if rm == 4 {
                self.u8(0x24);
            }
            self.i32(disp);
        }
    }

    #[inline]
    pub fn push_r64(&mut self, r: u8) {
        if r >= 8 {
            self.u8(0x41);
        }
        self.u8(0x50 + (r & 7));
    }

    #[inline]
    pub fn pop_r64(&mut self, r: u8) {
        if r >= 8 {
            self.u8(0x41);
        }
        self.u8(0x58 + (r & 7));
    }

    #[inline]
    pub fn ret(&mut self) {
        self.u8(0xc3);
    }

    #[inline]
    pub fn mov_r64_r64(&mut self, dst: u8, src: u8) {
        self.rex(true, src, 0, dst);
        self.u8(0x89);
        self.u8(0xc0 | ((src & 7) << 3) | (dst & 7));
    }

    #[inline]
    pub fn mov_r64_imm64(&mut self, dst: u8, imm: u64) {
        self.rex(true, 0, 0, dst);
        self.u8(0xb8 + (dst & 7));
        self.u64(imm);
    }

    #[inline]
    pub fn mov_r32_imm32(&mut self, dst: u8, imm: u32) {
        self.rex(false, 0, 0, dst);
        self.u8(0xb8 + (dst & 7));
        self.u32(imm);
    }

    /// `mov dst, [base + disp]` (64-bit load)
    #[inline]
    pub fn load_r64(&mut self, dst: u8, base: u8, disp: i32) {
        self.rex(true, dst, 0, base);
        self.u8(0x8b);
        self.modrm_disp(dst, base, disp);
    }

    /// `mov [base + disp], src` (64-bit store)
    #[inline]
    pub fn store_r64(&mut self, base: u8, disp: i32, src: u8) {
        self.rex(true, src, 0, base);
        self.u8(0x89);
        self.modrm_disp(src, base, disp);
    }

    /// `mov dst32, [base + disp]` (32-bit zero-extending load)
    #[inline]
    pub fn load_r32(&mut self, dst: u8, base: u8, disp: i32) {
        self.rex(false, dst, 0, base);
        self.u8(0x8b);
        self.modrm_disp(dst, base, disp);
    }

    /// `mov [base + disp], src32` (32-bit store)
    #[inline]
    pub fn store_r32(&mut self, base: u8, disp: i32, src: u8) {
        self.rex(false, src, 0, base);
        self.u8(0x89);
        self.modrm_disp(src, base, disp);
    }

    /// `mov [base + disp], imm32` (64-bit sign-extended store)
    #[inline]
    pub fn store_m64_imm32(&mut self, base: u8, disp: i32, imm: i32) {
        self.rex(true, 0, 0, base);
        self.u8(0xc7);
        self.modrm_disp(0, base, disp);
        self.i32(imm);
    }

    /// `mov dword ptr [base + disp], imm32`
    #[inline]
    pub fn store_m32_imm32(&mut self, base: u8, disp: i32, imm: u32) {
        self.rex(false, 0, 0, base);
        self.u8(0xc7);
        self.modrm_disp(0, base, disp);
        self.u32(imm);
    }

    /// `add/sub/and/or/xor/cmp r64, r64` (opcode base: add=0x01, or=0x09, and=0x21, sub=0x29, xor=0x31, cmp=0x39)
    #[inline]
    pub fn alu_r64_r64(&mut self, op: u8, dst: u8, src: u8) {
        self.rex(true, src, 0, dst);
        self.u8(op);
        self.u8(0xc0 | ((src & 7) << 3) | (dst & 7));
    }

    #[inline]
    pub fn alu_r32_r32(&mut self, op: u8, dst: u8, src: u8) {
        self.rex(false, src, 0, dst);
        self.u8(op);
        self.u8(0xc0 | ((src & 7) << 3) | (dst & 7));
    }

    /// `not r64` (F7 /2).
    #[inline]
    pub fn not_r64(&mut self, reg: u8) {
        self.rex(true, 0, 0, reg);
        self.u8(0xf7);
        self.u8(0xd0 | (reg & 7));
    }

    /// `alu r64, imm32` (ext: add=0, or=1, and=4, sub=5, xor=6, cmp=7)
    #[inline]
    pub fn alu_r64_imm32(&mut self, ext: u8, dst: u8, imm: i32) {
        self.rex(true, 0, 0, dst);
        if (-128..=127).contains(&imm) {
            self.u8(0x83);
            self.u8(0xc0 | (ext << 3) | (dst & 7));
            self.u8(imm as u8);
        } else {
            self.u8(0x81);
            self.u8(0xc0 | (ext << 3) | (dst & 7));
            self.i32(imm);
        }
    }

    #[inline]
    pub fn alu_r32_imm32(&mut self, ext: u8, dst: u8, imm: i32) {
        self.rex(false, 0, 0, dst);
        if (-128..=127).contains(&imm) {
            self.u8(0x83);
            self.u8(0xc0 | (ext << 3) | (dst & 7));
            self.u8(imm as u8);
        } else {
            self.u8(0x81);
            self.u8(0xc0 | (ext << 3) | (dst & 7));
            self.i32(imm);
        }
    }

    #[inline]
    pub fn test_r64_r64(&mut self, a: u8, b: u8) {
        self.rex(true, b, 0, a);
        self.u8(0x85);
        self.u8(0xc0 | ((b & 7) << 3) | (a & 7));
    }

    #[inline]
    pub fn test_r32_r32(&mut self, a: u8, b: u8) {
        self.rex(false, b, 0, a);
        self.u8(0x85);
        self.u8(0xc0 | ((b & 7) << 3) | (a & 7));
    }

    #[inline]
    pub fn shl_r64_imm8(&mut self, dst: u8, count: u8) {
        self.rex(true, 0, 0, dst);
        self.u8(0xc1);
        self.u8(0xe0 | (dst & 7));
        self.u8(count);
    }

    #[inline]
    pub fn shr_r64_imm8(&mut self, dst: u8, count: u8) {
        self.rex(true, 0, 0, dst);
        self.u8(0xc1);
        self.u8(0xe8 | (dst & 7));
        self.u8(count);
    }

    #[inline]
    pub fn sar_r64_imm8(&mut self, dst: u8, count: u8) {
        self.rex(true, 0, 0, dst);
        self.u8(0xc1);
        self.u8(0xf8 | (dst & 7));
        self.u8(count);
    }

    #[inline]
    pub fn jmp_rel32_slot(&mut self) -> usize {
        self.u8(0xe9);
        self.patch_slot_rel32()
    }

    #[inline]
    pub fn jcc_rel32_slot(&mut self, cc: u8) -> usize {
        self.u8(0x0f);
        self.u8(0x80 | (cc & 0x0f));
        self.patch_slot_rel32()
    }

    #[inline]
    pub fn jmp_r64(&mut self, reg: u8) {
        self.rex(false, 0, 0, reg);
        self.u8(0xff);
        self.u8(0xe0 | (reg & 7));
    }

    /// `cmp r64, [base + idx]`
    #[inline]
    pub fn cmp_r64_mem_idx(&mut self, reg: u8, base: u8, idx: u8) {
        self.rex(true, reg, idx, base);
        self.u8(0x3b);
        // base == RBP/R13 (low 3 bits == 5) requires mod=01 with disp8=0.
        if (base & 7) == 5 {
            self.u8(0x44 | ((reg & 7) << 3));
            self.u8(((idx & 7) << 3) | (base & 7));
            self.u8(0);
        } else {
            self.u8(0x04 | ((reg & 7) << 3));
            self.u8(((idx & 7) << 3) | (base & 7));
        }
    }

    /// `add r64, [base + idx + 8]`
    #[inline]
    pub fn add_r64_mem_idx8(&mut self, reg: u8, base: u8, idx: u8) {
        self.rex(true, reg, idx, base);
        self.u8(0x03);
        self.u8(0x44 | ((reg & 7) << 3));
        self.u8(((idx & 7) << 3) | (base & 7));
        self.u8(8);
    }

    /// `pushfq; pop reg`
    #[inline]
    pub fn save_flags(&mut self, dst: u8) {
        self.u8(0x9c); // pushfq
        self.pop_r64(dst);
    }

    /// `push reg; popfq`
    #[inline]
    pub fn load_flags(&mut self, src: u8) {
        self.push_r64(src);
        self.u8(0x9d); // popfq
    }
}

impl Drop for CodeBuf {
    fn drop(&mut self) {
        if !self.base.is_null() {
            #[cfg(windows)]
            unsafe {
                VirtualFree(self.base as *mut std::ffi::c_void, 0, MEM_RELEASE);
            }
        }
    }
}
