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

fn write_mem(inner: &mut Inner<'_, impl Sized>, addr: u64, size: usize, value: u64) -> Option<()> {
    if inner.jit.mem.perms_of(addr) & PROT_WRITE == 0 {
        return None;
    }
    let bytes = value.to_le_bytes();
    if size > 8 || !inner.jit.mem.write_bytes(addr, &bytes[..size]) {
        return None;
    }
    note_write(inner, addr, size);
    Some(())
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

fn write_op(inner: &mut Inner<'_, impl Sized>, insn: &Instruction, op: u32, value: u64) -> Option<()> {
    let size = operand_size(insn, op)?;
    match insn.op_kind(op) {
        OpKind::Register => {
            write_reg(inner, insn.op_register(op), value);
            Some(())
        }
        OpKind::Memory => write_mem(inner, ea(inner, insn)?, size, value),
        _ => None,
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

fn mask_for(size: usize) -> u64 {
    match size {
        1 => 0xff,
        2 => 0xffff,
        4 => 0xffff_ffff,
        _ => u64::MAX,
    }
}

fn bits_for(size: usize) -> u32 {
    (size * 8) as u32
}

fn parity(v: u64) -> bool {
    (v as u8).count_ones() % 2 == 0
}

fn sign_bit(v: u64, size: usize) -> bool {
    (v >> (size * 8 - 1)) & 1 != 0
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

fn store_flags(inner: &mut Inner<'_, impl Sized>, f: &F, keep_cf: bool) {
    const MASK: u64 = 0x1 | 0x4 | 0x10 | 0x40 | 0x80 | 0x800;
    let mut r = inner.jit.state.rflags;
    if keep_cf {
        r &= !(MASK & !0x1);
    } else {
        r &= !MASK;
        if f.cf {
            r |= 0x1;
        }
    }
    if f.pf {
        r |= 0x4;
    }
    if f.af {
        r |= 0x10;
    }
    if f.zf {
        r |= 0x40;
    }
    if f.sf {
        r |= 0x80;
    }
    if f.of {
        r |= 0x800;
    }
    inner.jit.state.rflags = r;
}

fn flags_cf(inner: &Inner<'_, impl Sized>) -> bool {
    inner.jit.state.rflags & 1 != 0
}

fn logic_flags(res: u64, size: usize) -> F {
    F {
        cf: false,
        pf: parity(res),
        af: false,
        zf: (res & mask_for(size)) == 0,
        sf: sign_bit(res, size),
        of: false,
    }
}

fn add_flags(a: u64, b: u64, carry: u64, res: u64, size: usize) -> F {
    let bits = bits_for(size);
    let mask = mask_for(size);
    let a = a & mask;
    let b = b & mask;
    let sum = a as u128 + b as u128 + carry as u128;
    F {
        cf: (sum >> bits) & 1 != 0,
        pf: parity(res),
        af: ((a ^ b ^ res) & 0x10) != 0,
        zf: res & mask == 0,
        sf: sign_bit(res, size),
        of: (((a ^ res) & (b ^ res)) >> (bits - 1)) & 1 != 0,
    }
}

fn sub_flags(a: u64, b: u64, borrow: u64, res: u64, size: usize) -> F {
    let bits = bits_for(size);
    let mask = mask_for(size);
    let a = a & mask;
    let b = b & mask;
    F {
        cf: (a as u128) < (b as u128 + borrow as u128),
        pf: parity(res),
        af: ((a ^ b ^ res) & 0x10) != 0,
        zf: res & mask == 0,
        sf: sign_bit(res, size),
        of: (((a ^ b) & (a ^ res)) >> (bits - 1)) & 1 != 0,
    }
}

fn cc_true(cc: u8, f: &F) -> bool {
    match cc & 0xf {
        0x0 => f.of,
        0x1 => !f.of,
        0x2 => f.cf,
        0x3 => !f.cf,
        0x4 => f.zf,
        0x5 => !f.zf,
        0x6 => f.cf || f.zf,
        0x7 => !f.cf && !f.zf,
        0x8 => f.sf,
        0x9 => !f.sf,
        0xa => f.pf,
        0xb => !f.pf,
        0xc => f.sf != f.of,
        0xd => f.sf == f.of,
        0xe => f.zf || (f.sf != f.of),
        _ => !f.zf && (f.sf == f.of),
    }
}

fn current_flags(inner: &Inner<'_, impl Sized>) -> F {
    let r = inner.jit.state.rflags;
    F {
        cf: r & 0x1 != 0,
        pf: r & 0x4 != 0,
        af: r & 0x10 != 0,
        zf: r & 0x40 != 0,
        sf: r & 0x80 != 0,
        of: r & 0x800 != 0,
    }
}

fn setcc_code(m: Mnemonic) -> Option<u8> {
    use Mnemonic::*;
    Some(match m {
        Seto => 0,
        Setno => 1,
        Setb => 2,
        Setae => 3,
        Sete => 4,
        Setne => 5,
        Setbe => 6,
        Seta => 7,
        Sets => 8,
        Setns => 9,
        Setp => 10,
        Setnp => 11,
        Setl => 12,
        Setge => 13,
        Setle => 14,
        Setg => 15,
        _ => return Option::None,
    })
}

fn cmovcc_code(m: Mnemonic) -> Option<u8> {
    use Mnemonic::*;
    Some(match m {
        Cmovo => 0,
        Cmovno => 1,
        Cmovb => 2,
        Cmovae => 3,
        Cmove => 4,
        Cmovne => 5,
        Cmovbe => 6,
        Cmova => 7,
        Cmovs => 8,
        Cmovns => 9,
        Cmovp => 10,
        Cmovnp => 11,
        Cmovl => 12,
        Cmovge => 13,
        Cmovle => 14,
        Cmovg => 15,
        _ => return Option::None,
    })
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
    let wrote = |i: &Instruction| -> bool {
        (0..i.op_count()).any(|op| i.op_kind(op) == OpKind::Memory)
    };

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

        // ---- XCHG r/m, r -------------------------------------------------
        Mnemonic::Xchg => {
            let a = read_op(inner, &insn, 0)?;
            let b = read_op(inner, &insn, 1)?;
            let size = operand_size(&insn, 0)?;
            write_op(inner, &insn, 0, b & mask_for(size))?;
            write_op(inner, &insn, 1, a & mask_for(size))?;
            Some(SlowStep {
                next_pc: next,
                wrote: wrote(&insn),
            })
        }

        // ---- general ALU (1/2-byte and immediate forms) -------------------
        Mnemonic::Add
        | Mnemonic::Or
        | Mnemonic::And
        | Mnemonic::Sub
        | Mnemonic::Xor
        | Mnemonic::Cmp
        | Mnemonic::Adc
        | Mnemonic::Sbb => {
            let size = operand_size(&insn, 0)?;
            let mask = mask_for(size);
            let a = read_op(inner, &insn, 0)? & mask;
            let b = read_op(inner, &insn, 1)? & mask;
            let carry = match m {
                Mnemonic::Adc | Mnemonic::Sbb => u64::from(flags_cf(inner)),
                _ => 0,
            };
            let (res, f) = match m {
                Mnemonic::Add | Mnemonic::Adc => {
                    let res = a.wrapping_add(b).wrapping_add(carry) & mask;
                    (res, add_flags(a, b, carry, res, size))
                }
                Mnemonic::Sub | Mnemonic::Sbb | Mnemonic::Cmp => {
                    let res = a.wrapping_sub(b).wrapping_sub(carry) & mask;
                    (res, sub_flags(a, b, carry, res, size))
                }
                Mnemonic::And => {
                    let res = (a & b) & mask;
                    (res, logic_flags(res, size))
                }
                Mnemonic::Or => {
                    let res = (a | b) & mask;
                    (res, logic_flags(res, size))
                }
                _ => {
                    let res = (a ^ b) & mask;
                    (res, logic_flags(res, size))
                }
            };
            store_flags(inner, &f, false);
            if m != Mnemonic::Cmp {
                write_op(inner, &insn, 0, res)?;
            }
            Some(SlowStep {
                next_pc: next,
                wrote: m != Mnemonic::Cmp && wrote(&insn),
            })
        }

        // ---- BSWAP r -----------------------------------------------------
        Mnemonic::Bswap => {
            let size = operand_size(&insn, 0)?;
            let v = read_op(inner, &insn, 0)?;
            let res = match size {
                8 => v.swap_bytes(),
                4 => u64::from((v as u32).swap_bytes()),
                2 => u64::from((v as u16).swap_bytes()),
                _ => return None,
            };
            write_op(inner, &insn, 0, res)?;
            Some(SlowStep {
                next_pc: next,
                wrote: false,
            })
        }

        // ---- CWD (16-bit CDQ) --------------------------------------------
        Mnemonic::Cwd => {
            let ax = read_reg(inner, Register::AX)? & 0xffff;
            let dx = if ax & 0x8000 != 0 { 0xffff } else { 0 };
            write_reg(inner, Register::DX, dx);
            Some(SlowStep {
                next_pc: next,
                wrote: false,
            })
        }

        // ---- indirect CALL / JMP -----------------------------------------
        Mnemonic::Call | Mnemonic::Jmp
            if insn.op_kind(0) == OpKind::Register || insn.op_kind(0) == OpKind::Memory =>
        {
            let target = read_op(inner, &insn, 0)?;
            if m == Mnemonic::Call {
                let step = if inner.is_64 { 8 } else { 4 };
                let sp = read_reg(inner, Register::RSP)?;
                let new_sp = sp.wrapping_sub(step) & if inner.is_64 { u64::MAX } else { 0xffff_ffff };
                write_mem(inner, new_sp, step as usize, next)?;
                write_reg(inner, Register::RSP, new_sp);
            }
            inner.jit.state.rip = if inner.is_64 {
                target
            } else {
                target & 0xffff_ffff
            };
            return Some(SlowStep {
                next_pc: inner.jit.state.rip,
                wrote: m == Mnemonic::Call,
            });
        }

        // ---- TEST r/m, imm ----------------------------------------------
        Mnemonic::Test => {
            let size = operand_size(&insn, 0)?;
            let a = read_op(inner, &insn, 0)?;
            let b = read_op(inner, &insn, 1)?;
            let res = (a & b) & mask_for(size);
            let f = logic_flags(res, size);
            store_flags(inner, &f, false);
            Some(SlowStep {
                next_pc: next,
                wrote: false,
            })
        }

        // ---- XADD r/m, r -------------------------------------------------
        Mnemonic::Xadd => {
            let size = operand_size(&insn, 0)?;
            let dst = read_op(inner, &insn, 0)?;
            let src = read_op(inner, &insn, 1)?;
            let res = dst.wrapping_add(src) & mask_for(size);
            let f = add_flags(dst, src, 0, res, size);
            store_flags(inner, &f, false);
            // Intel: SRC <- DEST (original), then DEST <- sum, so a register
            // that is both operands ends up holding the sum.
            write_op(inner, &insn, 1, dst)?;
            write_op(inner, &insn, 0, res)?;
            Some(SlowStep {
                next_pc: next,
                wrote: wrote(&insn),
            })
        }

        // ---- CMPXCHG r/m, r ---------------------------------------------
        Mnemonic::Cmpxchg => {
            let size = operand_size(&insn, 0)?;
            let acc = read_acc(inner, size);
            let dst = read_op(inner, &insn, 0)?;
            let src = read_op(inner, &insn, 1)?;
            let res = acc.wrapping_sub(dst) & mask_for(size);
            let f = sub_flags(acc, dst, 0, res, size);
            store_flags(inner, &f, false);
            if res == 0 {
                write_op(inner, &insn, 0, src)?;
            } else {
                write_acc(inner, size, dst);
            }
            Some(SlowStep {
                next_pc: next,
                wrote: wrote(&insn),
            })
        }

        // ---- INC / DEC (memory forms and LOCK variants) ------------------
        Mnemonic::Inc | Mnemonic::Dec => {
            let size = operand_size(&insn, 0)?;
            let v = read_op(inner, &insn, 0)?;
            let (res, f) = if m == Mnemonic::Inc {
                let res = v.wrapping_add(1) & mask_for(size);
                (res, add_flags(v, 1, 0, res, size))
            } else {
                let res = v.wrapping_sub(1) & mask_for(size);
                (res, sub_flags(v, 1, 0, res, size))
            };
            store_flags(inner, &f, true);
            write_op(inner, &insn, 0, res)?;
            Some(SlowStep {
                next_pc: next,
                wrote: wrote(&insn),
            })
        }

        // ---- NEG / NOT memory -------------------------------------------
        Mnemonic::Neg | Mnemonic::Not => {
            let size = operand_size(&insn, 0)?;
            let v = read_op(inner, &insn, 0)?;
            let res = if m == Mnemonic::Neg {
                (0u64.wrapping_sub(v)) & mask_for(size)
            } else {
                (!v) & mask_for(size)
            };
            if m == Mnemonic::Neg {
                let f = sub_flags(0, v, 0, res, size);
                store_flags(inner, &f, false);
            }
            write_op(inner, &insn, 0, res)?;
            Some(SlowStep {
                next_pc: next,
                wrote: wrote(&insn),
            })
        }

        // ---- double-precision shifts ------------------------------------
        Mnemonic::Shrd | Mnemonic::Shld => {
            let size = operand_size(&insn, 0)?;
            let dst = read_op(inner, &insn, 0)? & mask_for(size);
            let src = read_op(inner, &insn, 1)? & mask_for(size);
            let count = if insn.op2_kind() == OpKind::Register {
                read_reg(inner, Register::CL)?
            } else {
                insn.immediate(2)
            };
            let bits = bits_for(size);
            let masked = (count & if bits == 64 { 63 } else { 31 }) as u32;
            if masked == 0 {
                return Some(SlowStep {
                    next_pc: next,
                    wrote: wrote(&insn),
                });
            }
            let c = masked % bits;
            let (res, cf, of) = if c == 0 {
                let cf = if m == Mnemonic::Shrd {
                    (dst >> (masked - 1)) & 1 != 0
                } else {
                    (dst >> (bits - masked)) & 1 != 0
                };
                (dst, cf, false)
            } else if m == Mnemonic::Shrd {
                let res = ((dst >> c) | (src << (bits - c))) & mask_for(size);
                let cf = (dst >> (c - 1)) & 1 != 0;
                let of = if masked == 1 {
                    sign_bit(dst, size) != sign_bit(res, size)
                } else {
                    false
                };
                (res, cf, of)
            } else {
                let res = ((dst << c) | (src >> (bits - c))) & mask_for(size);
                let cf = (dst >> (bits - c)) & 1 != 0;
                let of = if masked == 1 {
                    sign_bit(res, size) != sign_bit(dst, size)
                } else {
                    false
                };
                (res, cf, of)
            };
            let mut f = logic_flags(res, size);
            f.cf = cf;
            f.of = of;
            store_flags(inner, &f, false);
            write_op(inner, &insn, 0, res)?;
            Some(SlowStep {
                next_pc: next,
                wrote: wrote(&insn),
            })
        }

        // ---- rotates (memory forms and RCL/RCR) -------------------------
        Mnemonic::Rol | Mnemonic::Ror | Mnemonic::Rcl | Mnemonic::Rcr => {
            let size = operand_size(&insn, 0)?;
            let v = read_op(inner, &insn, 0)? & mask_for(size);
            let count = if insn.op1_kind() == OpKind::Register {
                read_reg(inner, Register::CL)?
            } else {
                insn.immediate(1)
            };
            let bits = bits_for(size);
            let masked = (count & if bits == 64 { 63 } else { 31 }) as u32;
            if masked != 0 {
                let c = masked % bits;
                let mask = mask_for(size);
                let msb = 1u64 << (bits - 1);
                let old_cf = u64::from(flags_cf(inner));
                let (res, cf, of) = match m {
                    Mnemonic::Rol => {
                        let res = if c == 0 {
                            v
                        } else {
                            ((v << c) | (v >> (bits - c))) & mask
                        };
                        let cf = res & 1 != 0;
                        let of = ((res & msb) != 0) != cf;
                        (res, cf, of)
                    }
                    Mnemonic::Ror => {
                        let res = if c == 0 {
                            v
                        } else {
                            ((v >> c) | (v << (bits - c))) & mask
                        };
                        let cf = res & msb != 0;
                        let of = ((res >> (bits - 2)) & 1 != 0) != cf;
                        (res, cf, of)
                    }
                    Mnemonic::Rcl => {
                        let res = if c == 0 {
                            v
                        } else if c == 1 {
                            ((v << 1) | old_cf) & mask
                        } else {
                            let wide = (u128::from(old_cf) << bits) | u128::from(v);
                            let rot = c as u32;
                            let total = bits + 1;
                            let wide = ((wide << rot) | (wide >> (total - rot)))
                                & ((1u128 << total) - 1);
                            ((wide >> 1) as u64) & mask
                        };
                        let cf = if c == 0 {
                            old_cf != 0
                        } else if c == 1 {
                            (v & msb) != 0
                        } else {
                            let wide = (u128::from(old_cf) << bits) | u128::from(v);
                            let rot = c as u32;
                            let total = bits + 1;
                            let shifted = ((wide << rot) | (wide >> (total - rot)))
                                & ((1u128 << total) - 1);
                            shifted & 1 != 0
                        };
                        (res, cf, false)
                    }
                    _ => {
                        // RCR
                        let res = if c == 0 {
                            v
                        } else if c == 1 {
                            ((v >> 1) | (old_cf << (bits - 1))) & mask
                        } else {
                            let wide = (u128::from(old_cf) << bits) | u128::from(v);
                            let rot = c as u32;
                            let total = bits + 1;
                            let shifted = ((wide >> rot) | (wide << (total - rot)))
                                & ((1u128 << total) - 1);
                            ((shifted >> 1) as u64) & mask
                        };
                        let cf = (v & 1) != 0;
                        (res, cf, false)
                    }
                };
                // Rotates touch CF (and OF for a count of one) only.
                let mut f = current_flags(inner);
                f.cf = cf;
                f.of = if masked == 1 { of } else { f.of };
                store_flags(inner, &f, false);
                write_op(inner, &insn, 0, res)?;
            }
            Some(SlowStep {
                next_pc: next,
                wrote: wrote(&insn),
            })
        }

        // ---- MUL / IMUL (one operand forms and memory forms) ------------
        Mnemonic::Mul => {
            let size = operand_size(&insn, 0)?;
            let src = read_op(inner, &insn, 0)? & mask_for(size);
            let (lo, hi, carry) = match size {
                8 => {
                    let a = read_reg(inner, Register::RAX)?;
                    let p = u128::from(a) * u128::from(src);
                    (p as u64, (p >> 64) as u64, (p >> 64) != 0)
                }
                4 => {
                    let a = read_reg(inner, Register::EAX)? & 0xffff_ffff;
                    let p = a * src;
                    (p & 0xffff_ffff, (p >> 32) & 0xffff_ffff, (p >> 32) != 0)
                }
                2 => {
                    let a = read_reg(inner, Register::AX)? & 0xffff;
                    let p = a * src;
                    (p & 0xffff, (p >> 16) & 0xffff, (p >> 16) != 0)
                }
                _ => {
                    let a = read_reg(inner, Register::AL)? & 0xff;
                    let p = a * src;
                    (p & 0xffff, 0, (p & 0xff00) != 0)
                }
            };
            write_acc(inner, size, lo);
            match size {
                8 => write_reg(inner, Register::RDX, hi),
                4 => write_reg(inner, Register::EDX, hi),
                2 => write_reg(inner, Register::DX, hi),
                _ => {}
            }
            let mut f = current_flags(inner);
            f.cf = carry;
            f.of = carry;
            store_flags(inner, &f, false);
            Some(SlowStep {
                next_pc: next,
                wrote: false,
            })
        }

        Mnemonic::Imul => {
            let size = operand_size(&insn, 0)?;
            let bits = bits_for(size);
            let mask = mask_for(size);
            let sext = |v: u64| -> i128 {
                match size {
                    1 => (v as u8) as i8 as i128,
                    2 => (v as u16) as i16 as i128,
                    4 => (v as u32) as i32 as i128,
                    _ => v as i64 as i128,
                }
            };
            let (res, overflow, writes_acc) = match insn.op_count() {
                1 => {
                    let src = read_op(inner, &insn, 0)? & mask;
                    let a = read_acc(inner, size) & mask;
                    let p = sext(a) * sext(src);
                    let lo = (p as u64) & mask;
                    let overflow = sext(lo) != p;
                    write_acc(inner, size, lo);
                    if bits == 64 {
                        write_reg(inner, Register::RDX, ((p >> 64) as u64) & mask);
                    } else if bits >= 16 {
                        let hi = ((p >> bits) as u64) & mask;
                        match size {
                            4 => write_reg(inner, Register::EDX, hi),
                            2 => write_reg(inner, Register::DX, hi),
                            _ => {}
                        }
                    }
                    (lo, overflow, true)
                }
                2 => {
                    let dst = read_op(inner, &insn, 0)? & mask;
                    let src = read_op(inner, &insn, 1)? & mask;
                    let p = sext(dst) * sext(src);
                    let res = (p as u64) & mask;
                    let overflow = sext(res) != p;
                    write_op(inner, &insn, 0, res)?;
                    (res, overflow, false)
                }
                _ => {
                    let src = read_op(inner, &insn, 1)? & mask;
                    let imm = insn.immediate(2) as i32 as i64 as i128;
                    let p = sext(src) * imm;
                    let res = (p as u64) & mask;
                    let overflow = sext(res) != p;
                    write_op(inner, &insn, 0, res)?;
                    (res, overflow, false)
                }
            };
            let _ = res;
            let _ = writes_acc;
            let mut f = current_flags(inner);
            f.cf = overflow;
            f.of = overflow;
            store_flags(inner, &f, false);
            Some(SlowStep {
                next_pc: next,
                wrote: insn.op_count() >= 2 && insn.op_kind(0) == OpKind::Memory,
            })
        }

        // ---- MOVSX / MOVSXD / MOVZX -------------------------------------
        Mnemonic::Movsx | Mnemonic::Movsxd | Mnemonic::Movzx => {
            let dst_size = operand_size(&insn, 0)?;
            let src_size = if insn.op1_kind() == OpKind::Memory {
                insn.memory_size().size()
            } else {
                operand_size(&insn, 1)?
            };
            let raw = read_op(inner, &insn, 1)?;
            let res = match m {
                Mnemonic::Movzx => raw & mask_for(src_size),
                _ => match src_size {
                    1 => (raw as u8) as i8 as i64 as u64,
                    2 => (raw as u16) as i16 as i64 as u64,
                    4 => (raw as u32) as i32 as i64 as u64,
                    _ => raw,
                },
            };
            write_op(inner, &insn, 0, res & mask_for(dst_size))?;
            Some(SlowStep {
                next_pc: next,
                wrote: false,
            })
        }

        // ---- SETcc ------------------------------------------------------
        m if setcc_code(m).is_some() => {
            let cc = setcc_code(m)?;
            let f = current_flags(inner);
            write_op(inner, &insn, 0, u64::from(cc_true(cc, &f)))?;
            Some(SlowStep {
                next_pc: next,
                wrote: wrote(&insn),
            })
        }

        // ---- CMOVcc -----------------------------------------------------
        m if cmovcc_code(m).is_some() => {
            let cc = cmovcc_code(m)?;
            let f = current_flags(inner);
            if cc_true(cc, &f) {
                let size = operand_size(&insn, 0)?;
                let v = read_op(inner, &insn, 1)?;
                write_op(inner, &insn, 0, v & mask_for(size))?;
            }
            Some(SlowStep {
                next_pc: next,
                wrote: false,
            })
        }

        // ---- CBW / CWDE / CDQE ------------------------------------------
        Mnemonic::Cbw => {
            let v = read_reg(inner, Register::AL)? as u8 as i8 as i16 as u16;
            write_reg(inner, Register::AX, u64::from(v));
            Some(SlowStep {
                next_pc: next,
                wrote: false,
            })
        }
        Mnemonic::Cwde => {
            let v = read_reg(inner, Register::AX)? as u16 as i16 as i32 as u32;
            write_reg(inner, Register::EAX, u64::from(v));
            Some(SlowStep {
                next_pc: next,
                wrote: false,
            })
        }
        Mnemonic::Cdqe => {
            let v = read_reg(inner, Register::EAX)? as u32 as i32 as i64 as u64;
            write_reg(inner, Register::RAX, v);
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

        // ---- LODS (single, no REP) ---------------------------------------
        Mnemonic::Lodsb | Mnemonic::Lodsw | Mnemonic::Lodsd | Mnemonic::Lodsq
            if !insn.has_rep_prefix() && !insn.has_repne_prefix() =>
        {
            let size = match m {
                Mnemonic::Lodsb => 1,
                Mnemonic::Lodsw => 2,
                Mnemonic::Lodsd => 4,
                _ => 8,
            };
            let si = if inner.is_64 {
                read_reg(inner, Register::RSI)?
            } else {
                read_reg(inner, Register::ESI)?
            };
            let addr = if inner.is_64 { si } else { si & 0xffff_ffff };
            let v = read_mem(inner, addr, size)?;
            write_acc(inner, size, v);
            let step = size as u64;
            let df = inner.jit.state.rflags & 0x400 != 0;
            let new_si = if df {
                addr.wrapping_sub(step)
            } else {
                addr.wrapping_add(step)
            };
            if inner.is_64 {
                write_reg(inner, Register::RSI, new_si);
            } else {
                write_reg(inner, Register::ESI, new_si & 0xffff_ffff);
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

fn read_acc(inner: &Inner<'_, impl Sized>, size: usize) -> u64 {
    let reg = match size {
        1 => Register::AL,
        2 => Register::AX,
        4 => Register::EAX,
        _ => Register::RAX,
    };
    read_reg(inner, reg).unwrap_or(0)
}

fn write_acc(inner: &mut Inner<'_, impl Sized>, size: usize, value: u64) {
    let reg = match size {
        1 => Register::AL,
        2 => Register::AX,
        4 => Register::EAX,
        _ => Register::RAX,
    };
    write_reg(inner, reg, value);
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
