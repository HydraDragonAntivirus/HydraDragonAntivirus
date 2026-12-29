//! What a memory-writing instruction is about to store.
//!
//! The JIT reports a guest store to the memory-write hooks *before* it
//! happens, with the guest address; the GuestCpu-shaped hook signature also
//! carries the value, so this decodes the instruction at the current IP and
//! works out the value it will write. That keeps the hook contract intact
//! without the JIT having to thread the value register into the hook exit.

use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};

use super::Inner;

/// Maps an iced-x86 GPR to `(reg_index 0..15, byte_width 1/2/4/8, high_byte)`.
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

fn read_reg(inner: &Inner<'_, impl Sized>, reg: Register) -> Option<u64> {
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

/// Effective address of a memory operand, applying the FS/GS base.
fn ea(inner: &Inner<'_, impl Sized>, insn: &Instruction) -> Option<u64> {
    let base = insn.memory_base();
    let index = insn.memory_index();
    let scale = insn.memory_index_scale();
    let mut addr = insn.memory_displacement64();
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

fn read_mem(inner: &Inner<'_, impl Sized>, addr: u64, size: usize) -> Option<u64> {
    if size == 0 || size > 8 {
        return None;
    }
    if inner.jit.mem.perms_of(addr) & hydradragonjit::PROT_READ == 0 {
        return None;
    }
    let mut buf = [0u8; 8];
    if !inner.jit.mem.read_bytes(addr, &mut buf[..size]) {
        return None;
    }
    Some(u64::from_le_bytes(buf))
}

fn read_op(inner: &Inner<'_, impl Sized>, insn: &Instruction, op: u32) -> Option<u64> {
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

fn mask_for(size: usize) -> u64 {
    match size {
        1 => 0xff,
        2 => 0xffff,
        4 => 0xffff_ffff,
        _ => u64::MAX,
    }
}


/// How the value of a store at a given address is computed: the operand shape
/// is decoded once and cached, since a store hook fires hundreds of thousands
/// of times for the same instruction.
#[derive(Clone, Copy)]
enum Arith {
    Set,
    Add,
    Sub,
    And,
    Or,
    Xor,
    Inc,
    Dec,
    Push,
}

/// Where the source value comes from.
#[derive(Clone, Copy)]
enum Source {
    /// An immediate operand.
    Imm(u64),
    /// A guest GPR: slot 0..15, byte width, high-byte flag.
    Reg(usize, u8, bool),
    /// Anything else: fall back to decoding the instruction.
    Unknown,
}

/// A cached store: operand width, arithmetic kind and the source operand.
#[derive(Clone, Copy)]
pub(crate) struct StoreShape {
    size: usize,
    arith: Arith,
    source: Source,
}

fn gpr_slot(reg: Register) -> Option<(usize, u8, bool)> {
    gpr(reg)
}

/// Decodes the instruction at `pc` into a reusable shape.
pub(crate) fn compile_shape(inner: &Inner<'_, impl Sized>, pc: u64) -> Option<StoreShape> {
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
        return None;
    }
    let arith = match insn.mnemonic() {
        Mnemonic::Add => Arith::Add,
        Mnemonic::Sub => Arith::Sub,
        Mnemonic::And => Arith::And,
        Mnemonic::Or => Arith::Or,
        Mnemonic::Xor => Arith::Xor,
        Mnemonic::Inc => Arith::Inc,
        Mnemonic::Dec => Arith::Dec,
        Mnemonic::Push => Arith::Push,
        _ => Arith::Set,
    };
    let source = if insn.op_count() >= 2 && insn.op1_kind() == OpKind::Register {
        match gpr_slot(insn.op1_register()) {
            Some((slot, width, high)) => Source::Reg(slot, width, high),
            None => Source::Unknown,
        }
    } else if insn.op_count() >= 2 && matches!(
        insn.op1_kind(),
        OpKind::Immediate8
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate32to64
            | OpKind::Immediate64
    ) {
        Source::Imm(insn.immediate(1))
    } else {
        Source::Unknown
    };
    Some(StoreShape { size, arith, source })
}

fn read_source(inner: &Inner<'_, impl Sized>, source: Source) -> Option<u64> {
    match source {
        Source::Imm(v) => Some(v),
        Source::Reg(slot, width, high) => {
            let full = inner.jit.state.regs[slot];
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
        Source::Unknown => None,
    }
}

/// Computes the value a cached store writes.
pub(crate) fn shape_value(
    inner: &Inner<'_, impl Sized>,
    pc: u64,
    shape: &StoreShape,
) -> Option<(i64, usize)> {
    let mask = mask_for(shape.size);
    let src = read_source(inner, shape.source)? & mask;
    fn dst_of(inner: &Inner<'_, impl Sized>, pc: u64, mask: u64) -> u64 {
        // the destination is the memory operand; read it through the cache-less
        // decoder only for the read-modify-write forms
        let mut buf = [0u8; 16];
        if !inner.jit.mem.read_bytes(pc, &mut buf) {
            return 0;
        }
        let bitness = if inner.is_64 { 64 } else { 32 };
        let mut dec = Decoder::with_ip(bitness, &buf, pc, DecoderOptions::NONE);
        let insn = dec.decode();
        read_op(inner, &insn, 0).unwrap_or(0) & mask
    }
    let value = match shape.arith {
        Arith::Set => src,
        Arith::Add => dst_of(inner, pc, mask).wrapping_add(src) & mask,
        Arith::Sub => dst_of(inner, pc, mask).wrapping_sub(src) & mask,
        Arith::And => dst_of(inner, pc, mask) & src & mask,
        Arith::Or => (dst_of(inner, pc, mask) | src) & mask,
        Arith::Xor => (dst_of(inner, pc, mask) ^ src) & mask,
        Arith::Inc => dst_of(inner, pc, mask).wrapping_add(1) & mask,
        Arith::Dec => dst_of(inner, pc, mask).wrapping_sub(1) & mask,
        Arith::Push => src,
    };
    Some((value as i64, shape.size))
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
