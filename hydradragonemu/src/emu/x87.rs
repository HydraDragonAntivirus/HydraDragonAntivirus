//! x87 floating-point instructions.
//!
//! `hydradragonjit` does not emit x87: it is rare in packer code and needs a
//! register stack of its own. The JIT therefore answers `Unsupported` and this
//! module executes the instruction against the x87 area of `CpuState`
//! (`x87`, `x87_top`, `x87_cw`, `x87_sw`), keeping values as `f64` — enough for
//! the CRT-style uses (load, store, compare, a few arithmetic ops).

use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use hydradragonjit::{PROT_READ, PROT_WRITE};

use super::Inner;

fn get_st(state: &hydradragonjit::CpuState, i: u32) -> f64 {
    let idx = ((state.x87_top + i) & 7) as usize;
    f64::from_bits(state.x87[idx])
}

fn set_st(state: &mut hydradragonjit::CpuState, i: u32, v: f64) {
    let idx = ((state.x87_top + i) & 7) as usize;
    state.x87[idx] = v.to_bits();
}

fn push(state: &mut hydradragonjit::CpuState, v: f64) {
    state.x87_top = state.x87_top.wrapping_sub(1) & 7;
    set_st(state, 0, v);
}

fn pop(state: &mut hydradragonjit::CpuState) -> f64 {
    let v = get_st(state, 0);
    state.x87_top = (state.x87_top + 1) & 7;
    v
}

/// `ST(i)`'s slot index for an iced operand register.
fn st_index(reg: Register) -> Option<u32> {
    use Register::*;
    Some(match reg {
        ST0 => 0,
        ST1 => 1,
        ST2 => 2,
        ST3 => 3,
        ST4 => 4,
        ST5 => 5,
        ST6 => 6,
        ST7 => 7,
        _ => return Option::None,
    })
}

/// The 64-bit GPR index (0..15) of an iced register.
fn gpr_index(reg: Register) -> Option<usize> {
    use Register::*;
    Some(match reg {
        RAX | EAX | AX | AL | AH => 0,
        RCX | ECX | CX | CL | CH => 1,
        RDX | EDX | DX | DL | DH => 2,
        RBX | EBX | BX | BL | BH => 3,
        RSP | ESP | SP | SPL => 4,
        RBP | EBP | BP | BPL => 5,
        RSI | ESI | SI | SIL => 6,
        RDI | EDI | DI | DIL => 7,
        R8 | R8D | R8W | R8L => 8,
        R9 | R9D | R9W | R9L => 9,
        R10 | R10D | R10W | R10L => 10,
        R11 | R11D | R11W | R11L => 11,
        R12 | R12D | R12W | R12L => 12,
        R13 | R13D | R13W | R13L => 13,
        R14 | R14D | R14W | R14L => 14,
        R15 | R15D | R15W | R15L => 15,
        _ => return Option::None,
    })
}

fn ea(inner: &Inner<'_, impl Sized>, insn: &Instruction) -> Option<u64> {
    let base = insn.memory_base();
    let index = insn.memory_index();
    let scale = insn.memory_index_scale();
    let mut addr = insn.memory_displacement64();
    if base != Register::None {
        if base == Register::RIP || base == Register::EIP {
            addr = addr.wrapping_add(insn.next_ip());
        } else {
            let i = gpr_index(base)?;
            addr = addr.wrapping_add(inner.jit.state.regs[i]);
        }
    }
    if index != Register::None {
        let i = gpr_index(index)?;
        addr = addr.wrapping_add(inner.jit.state.regs[i].wrapping_mul(scale as u64));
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

/// Reads a memory operand as a raw integer (width in bytes).
fn read_int(inner: &Inner<'_, impl Sized>, addr: u64, size: usize) -> Option<u64> {
    if inner.jit.mem.perms_of(addr) & PROT_READ == 0 {
        return None;
    }
    let mut buf = [0u8; 8];
    if !inner.jit.mem.read_bytes(addr, &mut buf[..size]) {
        return None;
    }
    Some(u64::from_le_bytes(buf))
}

fn write_int(inner: &mut Inner<'_, impl Sized>, addr: u64, size: usize, v: u64) -> Option<()> {
    if inner.jit.mem.perms_of(addr) & PROT_WRITE == 0 {
        return None;
    }
    let bytes = v.to_le_bytes();
    if !inner.jit.mem.write_bytes(addr, &bytes[..size]) {
        return None;
    }
    for page in (addr >> 12)..=((addr + size as u64 - 1) >> 12) {
        inner.jit.mem.mark_written(page << 12);
    }
    Some(())
}

fn read_float(inner: &Inner<'_, impl Sized>, addr: u64, size: usize) -> Option<f64> {
    let raw = read_int(inner, addr, size)?;
    Some(match size {
        4 => f64::from(f32::from_bits(raw as u32)),
        8 => f64::from_bits(raw),
        _ => return None,
    })
}

fn write_float(inner: &mut Inner<'_, impl Sized>, addr: u64, size: usize, v: f64) -> Option<()> {
    match size {
        4 => write_int(inner, addr, 4, f64::to_bits(v) as u32 as u64),
        8 => write_int(inner, addr, 8, f64::to_bits(v)),
        _ => None,
    }
}

/// Round using the control word's rounding mode.
fn round_with(cw: u32, v: f64) -> f64 {
    match (cw >> 10) & 3 {
        0 => v.round_ties_even(),
        1 => v.floor(),
        2 => v.ceil(),
        _ => v.trunc(),
    }
}

fn set_compare_flags(state: &mut hydradragonjit::CpuState, a: f64, b: f64) {
    // C3 = bit 14, C2 = bit 10, C0 = bit 8 of the status word
    let mut sw = state.x87_sw & !((1 << 14) | (1 << 10) | (1 << 8));
    if a.is_nan() || b.is_nan() {
        sw |= (1 << 14) | (1 << 10) | (1 << 8);
    } else if a > b {
        // all clear
    } else if a < b {
        sw |= 1 << 8;
    } else {
        sw |= 1 << 14;
    }
    state.x87_sw = sw;
}

/// `FCOMI` / `FUCOMI` set the integer flags instead.
fn set_eflags_compare(state: &mut hydradragonjit::CpuState, a: f64, b: f64) {
    let mut r = state.rflags & !(0x1 | 0x4 | 0x40); // CF, PF, ZF
    if a.is_nan() || b.is_nan() {
        r |= 0x1 | 0x4 | 0x40;
    } else if a > b {
        // all clear
    } else if a < b {
        r |= 0x1;
    } else {
        r |= 0x40;
    }
    state.rflags = r;
}

/// Execute one x87 instruction; returns the next IP when it was handled.
pub(crate) fn try_exec(inner: &mut Inner<'_, impl Sized>, pc: u64) -> Option<u64> {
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
    let mem_size = insn.memory_size().size();
    let is_mem = insn.op0_kind() == OpKind::Memory;

    // memory operand value for the arithmetic/load instructions
    fn mem_f64(inner: &Inner<'_, impl Sized>, insn: &Instruction, size: usize) -> Option<f64> {
        let addr = ea(inner, insn)?;
        read_float(inner, addr, size)
    }
    fn mem_int(inner: &Inner<'_, impl Sized>, insn: &Instruction, size: usize) -> Option<u64> {
        let addr = ea(inner, insn)?;
        if size == 2 {
            return read_int(inner, addr, 2).map(|v| v as i16 as i64 as u64);
        }
        if size == 4 {
            return read_int(inner, addr, 4).map(|v| v as i32 as i64 as u64);
        }
        read_int(inner, addr, 8)
    }

    match m {
        // ---- loads ----------------------------------------------------------
        Mnemonic::Fld => {
            let v = if is_mem {
                mem_f64(inner, &insn, mem_size)?
            } else {
                get_st(&inner.jit.state, st_index(insn.op0_register())?)
            };
            push(&mut inner.jit.state, v);
        }
        Mnemonic::Fild => {
            let raw = mem_int(inner, &insn, mem_size)?;
            let v = match mem_size {
                2 => raw as u16 as i16 as f64,
                4 => raw as u32 as i32 as f64,
                _ => raw as i64 as f64,
            };
            push(&mut inner.jit.state, v);
        }
        Mnemonic::Fldz => push(&mut inner.jit.state, 0.0),
        Mnemonic::Fld1 => push(&mut inner.jit.state, 1.0),
        Mnemonic::Fldpi => push(&mut inner.jit.state, std::f64::consts::PI),
        Mnemonic::Fldl2t => push(&mut inner.jit.state, std::f64::consts::LOG2_10),
        Mnemonic::Fldl2e => push(&mut inner.jit.state, std::f64::consts::LOG2_E),
        Mnemonic::Fldln2 => push(&mut inner.jit.state, std::f64::consts::LN_2),
        Mnemonic::Fldlg2 => push(&mut inner.jit.state, std::f64::consts::LOG10_2),

        // ---- stores ---------------------------------------------------------
        Mnemonic::Fst | Mnemonic::Fstp => {
            let v = get_st(&inner.jit.state, 0);
            let addr = ea(inner, &insn)?;
            write_float(inner, addr, mem_size, v)?;
            if m == Mnemonic::Fstp {
                pop(&mut inner.jit.state);
            }
        }
        Mnemonic::Fist | Mnemonic::Fistp | Mnemonic::Fisttp => {
            let v = get_st(&inner.jit.state, 0);
            let cw = inner.jit.state.x87_cw;
            let r = if m == Mnemonic::Fisttp {
                v.trunc()
            } else {
                round_with(cw, v)
            };
            let addr = ea(inner, &insn)?;
            let raw = match mem_size {
                2 => (r as i64 as i16 as u16) as u64,
                4 => (r as i64 as i32 as u32) as u64,
                _ => r as i64 as u64,
            };
            write_int(inner, addr, mem_size, raw)?;
            if m != Mnemonic::Fist {
                pop(&mut inner.jit.state);
            }
        }

        // ---- arithmetic -----------------------------------------------------
        Mnemonic::Fadd
        | Mnemonic::Fsub
        | Mnemonic::Fsubr
        | Mnemonic::Fmul
        | Mnemonic::Fdiv
        | Mnemonic::Fdivr => {
            let other = if is_mem {
                if mem_size == 2 || mem_size == 4 || mem_size == 8 {
                    mem_f64(inner, &insn, mem_size)?
                } else {
                    return None;
                }
            } else if insn.op_count() >= 1 {
                get_st(&inner.jit.state, st_index(insn.op0_register())?)
            } else {
                get_st(&inner.jit.state, 1)
            };
            let dst_slot = if is_mem { 0 } else { 0 };
            let a = get_st(&inner.jit.state, dst_slot);
            let r = match m {
                Mnemonic::Fadd => a + other,
                Mnemonic::Fsub => a - other,
                Mnemonic::Fsubr => other - a,
                Mnemonic::Fmul => a * other,
                Mnemonic::Fdiv => a / other,
                _ => other / a,
            };
            set_st(&mut inner.jit.state, dst_slot, r);
        }
        Mnemonic::Faddp
        | Mnemonic::Fsubp
        | Mnemonic::Fsubrp
        | Mnemonic::Fmulp
        | Mnemonic::Fdivp
        | Mnemonic::Fdivrp => {
            let i = if insn.op_count() >= 1 {
                st_index(insn.op0_register())?
            } else {
                1
            };
            let a = get_st(&inner.jit.state, 0);
            let b = get_st(&inner.jit.state, i);
            let r = match m {
                Mnemonic::Faddp => b + a,
                Mnemonic::Fsubp => b - a,
                Mnemonic::Fsubrp => a - b,
                Mnemonic::Fmulp => b * a,
                Mnemonic::Fdivp => b / a,
                _ => a / b,
            };
            pop(&mut inner.jit.state);
            set_st(&mut inner.jit.state, 0, r);
        }
        Mnemonic::Fabs => {
            let v = get_st(&inner.jit.state, 0).abs();
            set_st(&mut inner.jit.state, 0, v);
        }
        Mnemonic::Fchs => {
            let v = -get_st(&inner.jit.state, 0);
            set_st(&mut inner.jit.state, 0, v);
        }
        Mnemonic::Fsqrt => {
            let v = get_st(&inner.jit.state, 0).sqrt();
            set_st(&mut inner.jit.state, 0, v);
        }
        Mnemonic::Frndint => {
            let cw = inner.jit.state.x87_cw;
            let v = round_with(cw, get_st(&inner.jit.state, 0));
            set_st(&mut inner.jit.state, 0, v);
        }
        Mnemonic::Fscale => {
            let a = get_st(&inner.jit.state, 0);
            let b = get_st(&inner.jit.state, 1);
            set_st(&mut inner.jit.state, 0, a * (2f64).powf(b.trunc()));
        }
        Mnemonic::Fprem => {
            let a = get_st(&inner.jit.state, 0);
            let b = get_st(&inner.jit.state, 1);
            let r = a % b;
            set_st(&mut inner.jit.state, 0, r);
            inner.jit.state.x87_sw &= !(1 << 10); // C2 = 0 (done)
        }
        Mnemonic::Fxch => {
            let i = if insn.op_count() >= 1 {
                st_index(insn.op0_register())?
            } else {
                1
            };
            let a = get_st(&inner.jit.state, 0);
            let b = get_st(&inner.jit.state, i);
            set_st(&mut inner.jit.state, 0, b);
            set_st(&mut inner.jit.state, i, a);
        }
        Mnemonic::Fnop => {}

        // ---- compares -------------------------------------------------------
        Mnemonic::Fcom | Mnemonic::Fcomp | Mnemonic::Fcompp | Mnemonic::Fucom
        | Mnemonic::Fucomp | Mnemonic::Fucompp => {
            let other = if is_mem {
                mem_f64(inner, &insn, mem_size)?
            } else if insn.op_count() >= 1 {
                get_st(&inner.jit.state, st_index(insn.op0_register())?)
            } else {
                get_st(&inner.jit.state, 1)
            };
            let a = get_st(&inner.jit.state, 0);
            set_compare_flags(&mut inner.jit.state, a, other);
            match m {
                Mnemonic::Fcomp | Mnemonic::Fucomp => {
                    pop(&mut inner.jit.state);
                }
                Mnemonic::Fcompp | Mnemonic::Fucompp => {
                    pop(&mut inner.jit.state);
                    pop(&mut inner.jit.state);
                }
                _ => {}
            }
        }
        Mnemonic::Fcomi | Mnemonic::Fcomip | Mnemonic::Fucomi | Mnemonic::Fucomip => {
            let i = if insn.op_count() >= 1 {
                st_index(insn.op0_register())?
            } else {
                1
            };
            let a = get_st(&inner.jit.state, 0);
            let b = get_st(&inner.jit.state, i);
            set_eflags_compare(&mut inner.jit.state, a, b);
            if m == Mnemonic::Fcomip || m == Mnemonic::Fucomip {
                pop(&mut inner.jit.state);
            }
        }
        Mnemonic::Ftst => {
            let a = get_st(&inner.jit.state, 0);
            set_compare_flags(&mut inner.jit.state, a, 0.0);
        }

        // ---- control / status ----------------------------------------------
        Mnemonic::Fnstcw => {
            if is_mem {
                let addr = ea(inner, &insn)?;
                let cw = inner.jit.state.x87_cw as u16 as u64;
                write_int(inner, addr, 2, cw)?;
            }
        }
        Mnemonic::Fldcw => {
            let addr = ea(inner, &insn)?;
            inner.jit.state.x87_cw = (read_int(inner, addr, 2)? & 0xffff) as u32;
        }
        Mnemonic::Fnstsw => {
            let sw = inner.jit.state.x87_sw as u16 as u64;
            if is_mem {
                let addr = ea(inner, &insn)?;
                write_int(inner, addr, 2, sw)?;
            } else {
                // FNSTSW AX
                let ax = (inner.jit.state.regs[0] & !0xffff) | (sw & 0xffff);
                inner.jit.state.regs[0] = ax;
            }
        }
        Mnemonic::Fninit | Mnemonic::Finit => {
            inner.jit.state.x87_cw = 0x037f;
            inner.jit.state.x87_sw = 0;
            inner.jit.state.x87_top = 0;
        }
        Mnemonic::Fclex | Mnemonic::Fnclex => {
            inner.jit.state.x87_sw &= 0xff00;
        }

        _ => return None,
    }

    Some(next)
}
