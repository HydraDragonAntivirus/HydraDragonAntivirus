//! Fallback executor for the guest instructions the JIT does not emit.
//!
//! `hydradragonjit` covers the common x86-64 core; the rest (CPUID, fences,
//! LOCK-prefixed read-modify-write forms, memory-operand ROL/ROR/SHRD, the
//! SSE load/store moves, segment/control-register moves, ...) is executed here
//! directly on the guest state. One instruction per call, decoded with iced so
//! the semantics match what the JIT would have done.

use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use hydradragonjit::{PROT_READ, PROT_WRITE};

use super::Inner;

/// Where one guest instruction left the state.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct SlowStep {
    pub next_pc: u64,
    /// The instruction wrote guest memory (so W^X bookkeeping saw it).
    pub wrote: bool,
}

fn gpr(reg: Register) -> Option<(usize, u8, bool)> {
    use Register::*;
    Some(match reg {
        AL => (0, 1, false),
        CL => (1, 1, false),
        DL => (2, 1, false),
        BL => (3, 1, false),
        AH => (0, 1, true),
        CH => (1, 1, true),
        DH => (2, 1, true),
        BH => (3, 1, true),
        SPL => (4, 1, false),
        BPL => (5, 1, false),
        SIL => (6, 1, false),
        DIL => (7, 1, false),
        R8L => (8, 1, false),
        R9L => (9, 1, false),
        R10L => (10, 1, false),
        R11L => (11, 1, false),
        R12L => (12, 1, false),
        R13L => (13, 1, false),
        R14L => (14, 1, false),
        R15L => (15, 1, false),
        AX => (0, 2, false),
        CX => (1, 2, false),
        DX => (2, 2, false),
        BX => (3, 2, false),
        SP => (4, 2, false),
        BP => (5, 2, false),
        SI => (6, 2, false),
        DI => (7, 2, false),
        R8W => (8, 2, false),
        R9W => (9, 2, false),
        R10W => (10, 2, false),
        R11W => (11, 2, false),
        R12W => (12, 2, false),
        R13W => (13, 2, false),
        R14W => (14, 2, false),
        R15W => (15, 2, false),
        EAX => (0, 4, false),
        ECX => (1, 4, false),
        EDX => (2, 4, false),
        EBX => (3, 4, false),
        ESP => (4, 4, false),
        EBP => (5, 4, false),
        ESI => (6, 4, false),
        EDI => (7, 4, false),
        R8D => (8, 4, false),
        R9D => (9, 4, false),
        R10D => (10, 4, false),
        R11D => (11, 4, false),
        R12D => (12, 4, false),
        R13D => (13, 4, false),
        R14D => (14, 4, false),
        R15D => (15, 4, false),
        RAX => (0, 8, false),
        RCX => (1, 8, false),
        RDX => (2, 8, false),
        RBX => (3, 8, false),
        RSP => (4, 8, false),
        RBP => (5, 8, false),
        RSI => (6, 8, false),
        RDI => (7, 8, false),
        R8 => (8, 8, false),
        R9 => (9, 8, false),
        R10 => (10, 8, false),
        R11 => (11, 8, false),
        R12 => (12, 8, false),
        R13 => (13, 8, false),
        R14 => (14, 8, false),
        R15 => (15, 8, false),
        _ => return Option::None,
    })
}

fn xmm(reg: Register) -> Option<usize> {
    use Register::*;
    Some(match reg {
        XMM0 => 0,
        XMM1 => 1,
        XMM2 => 2,
        XMM3 => 3,
        XMM4 => 4,
        XMM5 => 5,
        XMM6 => 6,
        XMM7 => 7,
        XMM8 => 8,
        XMM9 => 9,
        XMM10 => 10,
        XMM11 => 11,
        XMM12 => 12,
        XMM13 => 13,
        XMM14 => 14,
        XMM15 => 15,
        _ => return Option::None,
    })
}

pub(crate) fn read_reg(inner: &Inner<'_, impl Sized>, reg: Register) -> Option<u64> {
    let (idx, width, high) = gpr(reg)?;
    let full = inner.jit.state.regs[idx];
    Some(match width {
        8 => full,
        4 => full & 0xffff_ffff,
        2 => full & 0xffff,
        _ => {
            if high {
                (full >> 8) & 0xff
            } else {
                full & 0xff
            }
        }
    })
}

pub(crate) fn write_reg(inner: &mut Inner<'_, impl Sized>, reg: Register, value: u64) {
    let Some((idx, width, high)) = gpr(reg) else {
        return;
    };
    let slot = &mut inner.jit.state.regs[idx];
    match width {
        8 => *slot = value,
        4 => *slot = value & 0xffff_ffff,
        2 => *slot = (*slot & !0xffff) | (value & 0xffff),
        _ => {
            if high {
                *slot = (*slot & !0xff00) | ((value & 0xff) << 8);
            } else {
                *slot = (*slot & !0xff) | (value & 0xff);
            }
        }
    }
}

fn read_seg(inner: &Inner<'_, impl Sized>, reg: Register) -> u64 {
    use Register::*;
    let default = match reg {
        CS => 0x08,
        FS | GS => 0x10,
        _ => 0x10,
    };
    let id = match reg {
        ES => super::RegisterX86::ES as i32,
        CS => super::RegisterX86::CS as i32,
        SS => super::RegisterX86::SS as i32,
        DS => super::RegisterX86::DS as i32,
        FS => super::RegisterX86::FS as i32,
        GS => super::RegisterX86::GS as i32,
        _ => return 0,
    };
    *inner.seg_selectors.get(&id).unwrap_or(&default) as u64
}

/// Effective address of a memory operand, applying the FS/GS base.
pub(crate) fn ea(inner: &Inner<'_, impl Sized>, insn: &Instruction) -> Option<u64> {
    let base = insn.memory_base();
    let index = insn.memory_index();
    let scale = insn.memory_index_scale();
    let disp = insn.memory_displacement64();
    let mut addr = disp;
    if base != Register::None {
        if base == Register::RIP || base == Register::EIP {
            addr = addr.wrapping_add(insn.next_ip());
        } else {
            addr = addr.wrapping_add(read_reg(inner, base)?);
        }
    }
    if index != Register::None {
        addr = addr.wrapping_add(read_reg(inner, index)?.wrapping_mul(scale as u64));
    }
    match insn.segment_prefix() {
        Register::FS => addr = addr.wrapping_add(inner.jit.state.fs_base),
        Register::GS => addr = addr.wrapping_add(inner.jit.state.gs_base),
        _ => {}
    }
    if inner.is_64 {
        Some(addr)
    } else {
        Some(addr & 0xffff_ffff)
    }
}

pub(crate) fn read_mem(inner: &Inner<'_, impl Sized>, addr: u64, size: usize) -> Option<u64> {
    if size == 0 || size > 8 {
        return None;
    }
    if inner.jit.mem.perms_of(addr) & PROT_READ == 0 {
        return None;
    }
    let mut buf = [0u8; 8];
    if !inner.jit.mem.read_bytes(addr, &mut buf[..size]) {
        return None;
    }
    Some(u64::from_le_bytes(buf))
}

fn note_write(inner: &mut Inner<'_, impl Sized>, addr: u64, size: usize) {
    for page in (addr >> 12)..=((addr + size as u64 - 1) >> 12) {
        inner.jit.mem.mark_written(page << 12);
    }
}

pub(crate) fn read_op(inner: &Inner<'_, impl Sized>, insn: &Instruction, op: u32) -> Option<u64> {
    match insn.op_kind(op) {
        OpKind::Register => {
            let reg = insn.op_register(op);
            if let Some(x) = xmm(reg) {
                return Some(inner.jit.state.xmm[x][0]);
            }
            read_reg(inner, reg)
        }
        OpKind::Memory => {
            let size = insn.memory_size().size();
            read_mem(inner, ea(inner, insn)?, size)
        }
        _ => Some(insn.immediate(op)),
    }
}

/// Byte width of a register or memory operand.
fn operand_size(insn: &Instruction, op: u32) -> Option<usize> {
    match insn.op_kind(op) {
        OpKind::Register => {
            let reg = insn.op_register(op);
            if xmm(reg).is_some() {
                return Some(16);
            }
            gpr(reg).map(|(_, w, _)| w as usize)
        }
        OpKind::Memory => Some(insn.memory_size().size()),
        _ => None,
    }
}

#[derive(Default, Clone, Copy)]
struct F {
    cf: bool,
    pf: bool,
    af: bool,
    zf: bool,
    sf: bool,
    of: bool,
}

/// Execute one guest instruction the JIT does not emit. Returns `None` when
/// the instruction is not one of the slow-path cases (the caller then treats
/// it as an unsupported instruction as before).
pub(crate) fn try_exec(inner: &mut Inner<'_, impl Sized>, pc: u64) -> Option<SlowStep> {
    let mut buf = [0u8; 16];
    if !inner.jit.mem.read_bytes(pc, &mut buf) {
        return None;
    }
    let bitness = if inner.is_64 { 64 } else { 32 };
    let mut dec = Decoder::with_ip(bitness, &buf, pc, DecoderOptions::NONE);
    let insn = dec.decode();
    if insn.is_invalid() {
        return None;
    }
    let m = insn.mnemonic();
    let next = insn.next_ip();
    if std::env::var_os("EMU_DEBUG_SLOW").is_some() {
        use iced_x86::Formatter;
        let mut fmt = iced_x86::IntelFormatter::new();
        let mut out = String::new();
        fmt.format(&insn, &mut out);
        eprintln!("[slow] {out}");
    }

    match m {
        // ---- CPUID: report a plain SSE2-era Intel part -------------------
        Mnemonic::Cpuid => {
            let leaf = read_reg(inner, Register::EAX)? as u32;
            let (a, b, c, d): (u32, u32, u32, u32) = match leaf {
                0 => (0x16, 0x756e_6547, 0x6c65_746e, 0x4965_6e69),
                1 => (0x0009_06e9, 0x0010_0800, 0x7ffa_fbbf, 0xbfeb_fbff),
                0x8000_0000 => (0x8000_0008, 0, 0, 0),
                0x8000_0001 => (0, 0, 0x0000_0001, 0x2010_0800),
                _ => (0, 0, 0, 0),
            };
            write_reg(inner, Register::EAX, u64::from(a));
            write_reg(inner, Register::EBX, u64::from(b));
            write_reg(inner, Register::ECX, u64::from(c));
            write_reg(inner, Register::EDX, u64::from(d));
            Some(SlowStep {
                next_pc: next,
                wrote: false,
            })
        }

        // ---- fences and hints -------------------------------------------
        Mnemonic::Lfence | Mnemonic::Mfence | Mnemonic::Sfence | Mnemonic::Pause => {
            Some(SlowStep {
                next_pc: next,
                wrote: false,
            })
        }

        // ---- SSE moves (16-byte loads and stores) ------------------------
        Mnemonic::Movups
        | Mnemonic::Movdqu
        | Mnemonic::Movaps
        | Mnemonic::Movapd
        | Mnemonic::Movdqa
        | Mnemonic::Movq
        | Mnemonic::Movd => {
            let dst_x = xmm(insn.op0_register());
            let src_x = xmm(insn.op1_register());
            match (insn.op_kind(0), insn.op_kind(1)) {
                (OpKind::Register, OpKind::Memory) if dst_x.is_some() => {
                    let x = dst_x?;
                    let size = insn.memory_size().size().min(16);
                    let addr = ea(inner, &insn)?;
                    if inner.jit.mem.perms_of(addr) & PROT_READ == 0 {
                        return None;
                    }
                    let mut b = [0u8; 16];
                    if !inner.jit.mem.read_bytes(addr, &mut b[..size]) {
                        return None;
                    }
                    let lo = u64::from_le_bytes(b[..8].try_into().ok()?);
                    let hi = u64::from_le_bytes(b[8..16].try_into().ok()?);
                    if size <= 8 {
                        inner.jit.state.xmm[x] = [lo, 0];
                    } else {
                        inner.jit.state.xmm[x] = [lo, hi];
                    }
                    Some(SlowStep {
                        next_pc: next,
                        wrote: false,
                    })
                }
                (OpKind::Memory, OpKind::Register) if src_x.is_some() => {
                    let x = src_x?;
                    let size = insn.memory_size().size().min(16);
                    let addr = ea(inner, &insn)?;
                    let mut b = [0u8; 16];
                    b[..8].copy_from_slice(&inner.jit.state.xmm[x][0].to_le_bytes());
                    b[8..16].copy_from_slice(&inner.jit.state.xmm[x][1].to_le_bytes());
                    if inner.jit.mem.perms_of(addr) & PROT_WRITE == 0 {
                        return None;
                    }
                    if !inner.jit.mem.write_bytes(addr, &b[..size]) {
                        return None;
                    }
                    note_write(inner, addr, size);
                    Some(SlowStep {
                        next_pc: next,
                        wrote: true,
                    })
                }
                (OpKind::Register, OpKind::Register)
                    if dst_x.is_some() && src_x.is_some() =>
                {
                    let (d, s) = (dst_x?, src_x?);
                    inner.jit.state.xmm[d] = inner.jit.state.xmm[s];
                    Some(SlowStep {
                        next_pc: next,
                        wrote: false,
                    })
                }
                // MOVQ / MOVD between an XMM register and a GPR.
                (OpKind::Register, OpKind::Register) if src_x.is_some() => {
                    let x = src_x?;
                    let src_size = operand_size(&insn, 0)?;
                    let v = match src_size {
                        4 => inner.jit.state.xmm[x][0] & 0xffff_ffff,
                        _ => inner.jit.state.xmm[x][0],
                    };
                    write_reg(inner, insn.op0_register(), v);
                    Some(SlowStep {
                        next_pc: next,
                        wrote: false,
                    })
                }
                (OpKind::Register, OpKind::Register) if dst_x.is_some() => {
                    let x = dst_x?;
                    let src_size = operand_size(&insn, 1)?;
                    let v = read_reg(inner, insn.op1_register())?;
                    inner.jit.state.xmm[x] = [if src_size == 4 { v & 0xffff_ffff } else { v }, 0];
                    Some(SlowStep {
                        next_pc: next,
                        wrote: false,
                    })
                }
                _ => None,
            }
        }

        // ---- MOV with a segment or control register ----------------------
        Mnemonic::Mov
            if is_special_reg(insn.op0_register())
                || is_special_reg(insn.op1_register()) =>
        {
            if is_special_reg(insn.op0_register()) {
                // MOV CR/DR/seg, r: flat mode keeps only FS/GS bases.
                let dst = insn.op0_register();
                let v = read_op(inner, &insn, 1)?;
                if dst == Register::FS {
                    inner.seg_selectors.insert(super::RegisterX86::FS as i32, v as u16);
                } else if dst == Register::GS {
                    inner.seg_selectors.insert(super::RegisterX86::GS as i32, v as u16);
                }
            } else {
                // MOV r, CR/DR/seg: CR8 reads as 0, segments as their selector.
                let src = insn.op1_register();
                let v = match src {
                    Register::CR0 | Register::CR2 | Register::CR3 | Register::CR4 => 0,
                    Register::CR8 => 0,
                    Register::FS | Register::GS | Register::ES | Register::CS
                    | Register::SS | Register::DS => read_seg(inner, src),
                    _ => 0,
                };
                write_reg(inner, insn.op0_register(), v);
            }
            Some(SlowStep {
                next_pc: next,
                wrote: false,
            })
        }

        _ => None,
    }
}

fn is_special_reg(reg: Register) -> bool {
    use Register::*;
    matches!(
        reg,
        CR0 | CR1 | CR2 | CR3 | CR4 | CR8 | DR0 | DR1 | DR2 | DR3 | DR6 | DR7
            | ES | CS | SS | DS | FS | GS
    )
}

fn mask_for(size: usize) -> u64 {
    match size {
        1 => 0xff,
        2 => 0xffff,
        4 => 0xffff_ffff,
        _ => u64::MAX,
    }
}

/// The value a memory-writing instruction is about to store, for the memory
/// write hook (the JIT reports the store *before* it happens).
pub(crate) fn write_value(inner: &Inner<'_, impl Sized>, pc: u64) -> Option<(i64, usize)> {
    let mut buf = [0u8; 16];
    if !inner.jit.mem.read_bytes(pc, &mut buf) {
        return None;
    }
    let bitness = if inner.is_64 { 64 } else { 32 };
    let mut dec = Decoder::with_ip(bitness, &buf, pc, DecoderOptions::NONE);
    let insn = dec.decode();
    if insn.is_invalid() {
        return None;
    }
    let size = insn.memory_size().size().max(1);
    if size > 8 {
        // A 16-byte SIMD store: report the low quadword of the source.
        let reg = insn.op_register(if insn.op_count() >= 2 { 1 } else { 0 });
        let value = xmm(reg).map(|x| inner.jit.state.xmm[x][0]).unwrap_or(0);
        return Some((value as i64, 8));
    }
    let mask = mask_for(size);
    let src = if insn.op_count() >= 2 {
        read_op(inner, &insn, 1).unwrap_or(0) & mask
    } else {
        0
    };
    let value = match insn.mnemonic() {
        Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd => src,
        Mnemonic::Add => {
            let dst = read_op(inner, &insn, 0).unwrap_or(0);
            dst.wrapping_add(src) & mask
        }
        Mnemonic::Sub => {
            let dst = read_op(inner, &insn, 0).unwrap_or(0);
            dst.wrapping_sub(src) & mask
        }
        Mnemonic::And => read_op(inner, &insn, 0).unwrap_or(0) & src & mask,
        Mnemonic::Or => (read_op(inner, &insn, 0).unwrap_or(0) | src) & mask,
        Mnemonic::Xor => (read_op(inner, &insn, 0).unwrap_or(0) ^ src) & mask,
        Mnemonic::Inc => read_op(inner, &insn, 0).unwrap_or(0).wrapping_add(1) & mask,
        Mnemonic::Dec => read_op(inner, &insn, 0).unwrap_or(0).wrapping_sub(1) & mask,
        Mnemonic::Push => read_op(inner, &insn, 0).unwrap_or(0) & mask,
        _ => src,
    };
    Some((value as i64, size))
}
