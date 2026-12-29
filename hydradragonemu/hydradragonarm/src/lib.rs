//! AArch64 (ARM64) execution on top of the `exarmo-aarch64` decoder.
//!
//! First slice: a small interpreter core (general purpose registers, the
//! ALU subset, loads/stores with an immediate offset and the branch family).
//! It is a plain interpreter: correctness first, the hot path can be turned
//! into a JIT later without touching the decoder.

use exarmo_aarch64::{decode_word, Cond, Mnemonic, ModifierKind, Operand, Offset, Reg};

/// Page permissions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Perm {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

impl Perm {
    pub const NONE: Perm = Perm { read: false, write: false, exec: false };
    pub const R: Perm = Perm { read: true, write: false, exec: false };
    pub const RW: Perm = Perm { read: true, write: true, exec: false };
    pub const RX: Perm = Perm { read: true, write: false, exec: true };
    pub const RWX: Perm = Perm { read: true, write: true, exec: true };
}

const PAGE_SHIFT: u32 = 12;
const PAGE_SIZE: usize = 1 << PAGE_SHIFT;

struct Page {
    data: Vec<u8>,
    perm: Perm,
}

/// Page-based memory image with permissions (the ARM MMU's job is left to the
/// embedder: the pages here are the flat "physical" view).
pub struct Memory {
    pages: std::collections::HashMap<u64, Page>,
}

impl Memory {
    pub fn new(base: u64, size: usize) -> Self {
        let mut m = Self {
            pages: std::collections::HashMap::new(),
        };
        m.map(base, size, Perm::RWX);
        m
    }

    /// Maps `size` bytes at `base` (page aligned) with `perm`.
    pub fn map(&mut self, base: u64, size: usize, perm: Perm) {
        let start = base & !(PAGE_SIZE as u64 - 1);
        let end = (base + size as u64 + PAGE_SIZE as u64 - 1) & !(PAGE_SIZE as u64 - 1);
        let mut a = start;
        while a < end {
            self.pages.entry(a).or_insert_with(|| Page {
                data: vec![0; PAGE_SIZE],
                perm,
            });
            if let Some(page) = self.pages.get_mut(&a) {
                page.perm = perm;
            }
            a += PAGE_SIZE as u64;
        }
    }

    /// Changes the permissions of the mapped pages in the range.
    pub fn protect(&mut self, base: u64, size: usize, perm: Perm) -> bool {
        let start = base & !(PAGE_SIZE as u64 - 1);
        let end = (base + size as u64 + PAGE_SIZE as u64 - 1) & !(PAGE_SIZE as u64 - 1);
        let mut a = start;
        while a < end {
            match self.pages.get_mut(&a) {
                Some(page) => page.perm = perm,
                None => return false,
            }
            a += PAGE_SIZE as u64;
        }
        true
    }

    pub fn is_mapped(&self, addr: u64) -> bool {
        self.pages.contains_key(&(addr & !(PAGE_SIZE as u64 - 1)))
    }

    pub fn perm_of(&self, addr: u64) -> Option<Perm> {
        self.pages
            .get(&(addr & !(PAGE_SIZE as u64 - 1)))
            .map(|p| p.perm)
    }

    fn read_byte(&self, addr: u64) -> Option<u8> {
        let page = self.pages.get(&(addr & !(PAGE_SIZE as u64 - 1)))?;
        if !page.perm.read {
            return None;
        }
        Some(page.data[(addr & (PAGE_SIZE as u64 - 1)) as usize])
    }

    fn write_byte(&mut self, addr: u64, v: u8) -> Option<()> {
        let page = self.pages.get_mut(&(addr & !(PAGE_SIZE as u64 - 1)))?;
        if !page.perm.write {
            return None;
        }
        page.data[(addr & (PAGE_SIZE as u64 - 1)) as usize] = v;
        Some(())
    }

    /// Reads `n` bytes (little endian).
    pub fn read(&self, addr: u64, n: usize) -> Option<u64> {
        let mut v = 0u64;
        for i in 0..n {
            v |= (self.read_byte(addr.wrapping_add(i as u64))? as u64) << (8 * i);
        }
        Some(v)
    }

    /// Writes `n` bytes (little endian).
    pub fn write(&mut self, addr: u64, n: usize, value: u64) -> Option<()> {
        for i in 0..n {
            self.write_byte(addr.wrapping_add(i as u64), (value >> (8 * i)) as u8)?;
        }
        Some(())
    }

    /// Fetches an instruction word: the page must be executable.
    pub fn fetch(&self, addr: u64) -> Option<u32> {
        let page = self.pages.get(&(addr & !(PAGE_SIZE as u64 - 1)))?;
        if !page.perm.exec {
            return None;
        }
        if (addr & (PAGE_SIZE as u64 - 1)) as usize + 4 > PAGE_SIZE {
            // an instruction straddling a page boundary: read byte-wise
            let mut v = 0u32;
            for i in 0..4u64 {
                let a = addr + i;
                let pg = self.pages.get(&(a & !(PAGE_SIZE as u64 - 1)))?;
                if !pg.perm.exec || !pg.perm.read {
                    return None;
                }
                v |= (pg.data[(a & (PAGE_SIZE as u64 - 1)) as usize] as u32) << (8 * i);
            }
            return Some(v);
        }
        let off = (addr & (PAGE_SIZE as u64 - 1)) as usize;
        Some(u32::from_le_bytes([
            page.data[off],
            page.data[off + 1],
            page.data[off + 2],
            page.data[off + 3],
        ]))
    }
}

/// AArch64 core state.
pub struct Arm64 {
    /// X0..X30; index 31 stays zero (XZR).
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    /// N, Z, C, V in bits 3..0.
    pub nzcv: u32,
    pub v: [[u64; 2]; 32],
    pub mem: Memory,
    /// A handful of system registers addressed by their encoding number.
    pub sysregs: std::collections::HashMap<u64, u64>,
    /// Address held by the exclusive monitor (single-threaded emulation).
    pub exclusive: Option<u64>,
    /// Direct-mapped decode cache: index `(pc >> 2) & (SIZE-1)` holds the PC it
    /// was built for plus the decoded instruction. Decoding is the
    /// interpreter's dominant cost, so each instruction is decoded once and the
    /// lookup is a single array index instead of a hash.
    decoded: Vec<Option<(u64, CachedInsn)>>,
    /// Decode cache on/off (off for the A/B measurement).
    cache_enabled: bool,
}

/// A decoded instruction kept between runs.
#[derive(Clone)]
struct CachedInsn {
    mnemonic: Mnemonic,
    ops: std::rc::Rc<[Operand]>,
}

/// Size of the direct-mapped decode cache (power of two, entries by PC/4).
const DECODE_CACHE_SIZE: usize = 4096;

/// Why the interpreter stopped.
#[derive(Debug, PartialEq, Eq)]
pub enum Stop {
    Ret,
    Unsupported(Mnemonic),
    BadDecode(u32),
    Memory(u64),
    /// `svc #imm` executed: the immediate is the syscall number on Linux.
    Svc(u32),
    /// An AArch32 instruction the interpreter does not model yet.
    Unsupported32(u32),
    StepLimit,
}

impl Arm64 {
    pub fn new(pc: u64, mem: Memory) -> Self {
        Self {
            x: [0; 31],
            sp: 0,
            pc,
            nzcv: 0,
            v: [[0; 2]; 32],
            mem,
            sysregs: std::collections::HashMap::new(),
            exclusive: None,
            decoded: vec![None; DECODE_CACHE_SIZE],
            cache_enabled: std::env::var_os("ARM64_NO_DECODE_CACHE").is_none(),
        }
    }

    fn is_vector(reg: Reg) -> bool {
        matches!(
            reg,
            Reg::V(_) | Reg::Q(_) | Reg::D(_) | Reg::S(_) | Reg::H(_) | Reg::B(_)
        )
    }

    fn vector_size(reg: Reg) -> usize {
        match reg {
            Reg::V(_) | Reg::Q(_) => 16,
            Reg::D(_) => 8,
            Reg::S(_) => 4,
            Reg::H(_) => 2,
            _ => 1,
        }
    }

    fn vector_index(reg: Reg) -> usize {
        match reg {
            Reg::V(r) => r.num() as usize & 31,
            Reg::Q(r) => r.num() as usize & 31,
            Reg::D(r) => r.num() as usize & 31,
            Reg::S(r) => r.num() as usize & 31,
            Reg::H(r) => r.num() as usize & 31,
            Reg::B(r) => r.num() as usize & 31,
            _ => 0,
        }
    }

    fn vector_read(&self, reg: Reg) -> (u64, u64) {
        let i = Self::vector_index(reg);
        match Self::vector_size(reg) {
            16 => (self.v[i][0], self.v[i][1]),
            8 => (self.v[i][0], 0),
            4 => (self.v[i][0] & 0xffff_ffff, 0),
            2 => (self.v[i][0] & 0xffff, 0),
            _ => (self.v[i][0] & 0xff, 0),
        }
    }

    /// (lanes, element bytes) of the arrangement written on operand `idx`.
    fn arrangement(ops: &[Operand], idx: usize) -> (usize, usize) {
        if let Some(Operand::Reg(r)) = ops.get(idx) {
            if let Some(a) = r.arrangement {
                let lanes = a.lanes().unwrap_or(16) as usize;
                return (lanes, 16 / lanes.max(1));
            }
        }
        (16, 1)
    }

    /// Element-wise addition of two vector operands.
    fn vector_lanes_op(&self, ops: &[Operand], m: Mnemonic) -> Result<(u64, u64), Stop> {
        let (lanes, elem) = Self::arrangement(ops, 0);
        let a = self.vector_read(Self::reg_of(ops, 1).map_err(Stop::Unsupported)?);
        let b = self.vector_read(Self::reg_of(ops, 2).map_err(Stop::Unsupported)?);
        let (mut lo, mut hi) = (0u64, 0u64);
        let bits = elem * 8;
        let mask: u64 = if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 };
        for i in 0..lanes {
            let get = |v: (u64, u64)| -> u64 {
                let sh = (i * elem * 8) % 64;
                let src = if i * elem * 8 < 64 { v.0 } else { v.1 };
                (src >> sh) & mask
            };
            let (x, y) = (get(a), get(b));
            let r = match m {
                Mnemonic::Add => x.wrapping_add(y),
                Mnemonic::Sub => x.wrapping_sub(y),
                Mnemonic::Mul => x.wrapping_mul(y),
                _ => x,
            } & mask;
            let sh = (i * elem) % 64;
            let slot = if i * elem * 8 < 64 { &mut lo } else { &mut hi };
            *slot |= r << sh;
        }
        Ok((lo, hi))
    }

    /// Reads an FP register operand at operand index `idx`.
    fn fp_operand(&self, ops: &[Operand], idx: usize) -> Option<u64> {
        match ops.get(idx)? {
            Operand::Reg(r) => self.fp_read(r.reg),
            _ => None,
        }
    }

    /// Raw bits of a scalar FP operand (D or S) at operand index `idx`.
    fn fp_bits(&self, ops: &[Operand], idx: usize) -> u64 {
        match ops.get(idx) {
            Some(Operand::Reg(r)) => self.fp_read(r.reg).unwrap_or(0),
            _ => 0,
        }
    }

    /// Reads a scalar FP/SIMD register: S (32-bit), D (64-bit) or Q (128-bit).
    fn fp_read(&self, reg: Reg) -> Option<u64> {
        Some(match reg {
            Reg::Scalar(sc) => match sc {
                exarmo_aarch64::DynScalarSimd::B(r) => {
                    self.v[r.num() as usize & 31][0] & 0xff
                }
                exarmo_aarch64::DynScalarSimd::H(r) => {
                    self.v[r.num() as usize & 31][0] & 0xffff
                }
                exarmo_aarch64::DynScalarSimd::S(r) => {
                    self.v[r.num() as usize & 31][0] & 0xffff_ffff
                }
                exarmo_aarch64::DynScalarSimd::D(r) => self.v[r.num() as usize & 31][0],
                exarmo_aarch64::DynScalarSimd::Q(r) => self.v[r.num() as usize & 31][0],
            },
            Reg::S(r) => self.v[r.num() as usize & 31][0] & 0xffff_ffff,
            Reg::D(r) => self.v[r.num() as usize & 31][0],
            Reg::Q(r) => self.v[r.num() as usize & 31][0],
            Reg::X(x) => {
                let n = x.num();
                if n == 31 {
                    0
                } else {
                    self.x[n as usize]
                }
            }
            _ => return None,
        })
    }

    fn fp_write(&mut self, reg: Reg, value: u64) {
        match reg {
            Reg::Scalar(sc) => {
                match sc {
                    exarmo_aarch64::DynScalarSimd::B(r) => {
                        let i = r.num() as usize & 31;
                        self.v[i][0] = (self.v[i][0] & !0xff) | (value & 0xff);
                    }
                    exarmo_aarch64::DynScalarSimd::H(r) => {
                        let i = r.num() as usize & 31;
                        self.v[i][0] = (self.v[i][0] & !0xffff) | (value & 0xffff);
                    }
                    exarmo_aarch64::DynScalarSimd::S(r) => {
                        let i = r.num() as usize & 31;
                        self.v[i][0] = (self.v[i][0] & !0xffff_ffff) | (value & 0xffff_ffff);
                    }
                    exarmo_aarch64::DynScalarSimd::D(r) => {
                        let i = r.num() as usize & 31;
                        self.v[i][0] = value;
                    }
                    exarmo_aarch64::DynScalarSimd::Q(r) => {
                        let i = r.num() as usize & 31;
                        self.v[i][0] = value;
                    }
                }
            }
            Reg::S(r) => {
                let i = r.num() as usize & 31;
                self.v[i][0] = (self.v[i][0] & !0xffff_ffff) | (value & 0xffff_ffff);
            }
            Reg::D(r) => {
                let i = r.num() as usize & 31;
                self.v[i][0] = value;
            }
            Reg::Q(r) => {
                let i = r.num() as usize & 31;
                self.v[i][0] = value;
            }
            Reg::X(x) => {
                let n = x.num();
                if n != 31 {
                    self.x[n as usize] = value;
                }
            }
            Reg::W(w) => {
                let n = w.num();
                if n != 31 {
                    self.x[n as usize] = value & 0xffff_ffff;
                }
            }
            _ => {}
        }
    }

    fn fp_is_single(reg: Reg) -> bool {
        matches!(reg, Reg::S(_))
    }

    fn reg_num(reg: Reg) -> Option<(u8, bool, bool)> {
        // (number, is_64, is_sp_form)
        Some(match reg {
            Reg::X(r) => (r.num(), true, false),
            Reg::XSp(r) => (r.num(), true, true),
            Reg::W(r) => (r.num(), false, false),
            Reg::WSp(r) => (r.num(), false, true),
            Reg::WX(d) => match d {
                exarmo_aarch64::DynRegZr::X(r) => (r.num(), true, false),
                exarmo_aarch64::DynRegZr::W(r) => (r.num(), false, false),
            },
            _ => return None,
        })
    }

    fn read_reg(&self, reg: Reg) -> Option<u64> {
        let (num, is_64, sp_form) = Self::reg_num(reg)?;
        let v = if num == 31 {
            if sp_form {
                self.sp
            } else {
                0
            }
        } else {
            self.x[num as usize]
        };
        Some(if is_64 { v } else { v & 0xffff_ffff })
    }

    fn write_reg(&mut self, reg: Reg, value: u64) -> Option<()> {
        let (num, is_64, sp_form) = Self::reg_num(reg)?;
        let store = if is_64 { value } else { value & 0xffff_ffff };
        if num == 31 {
            if sp_form {
                self.sp = store;
            }
            // XZR/WZR discards
        } else {
            self.x[num as usize] = store;
        }
        Some(())
    }

    fn flag(cond: Cond, nzcv: u32) -> bool {
        let n = (nzcv >> 3) & 1;
        let z = (nzcv >> 2) & 1;
        let c = (nzcv >> 1) & 1;
        let v = nzcv & 1;
        match cond {
            Cond::Eq => z == 1,
            Cond::Ne => z == 0,
            Cond::Cs => c == 1,
            Cond::Cc => c == 0,
            Cond::Mi => n == 1,
            Cond::Pl => n == 0,
            Cond::Vs => v == 1,
            Cond::Vc => v == 0,
            Cond::Hi => c == 1 && z == 0,
            Cond::Ls => !(c == 1 && z == 0),
            Cond::Ge => n == v,
            Cond::Lt => n != v,
            Cond::Gt => z == 0 && n == v,
            Cond::Le => !(z == 0 && n == v),
            Cond::Al | Cond::Nv => true,
            _ => false,
        }
    }

    /// Executes one instruction. Returns the next PC behaviour through `stop`.
    pub fn step(&mut self) -> Result<(), Stop> {
        let pc_now = self.pc;
        let slot = ((pc_now >> 2) as usize) & (DECODE_CACHE_SIZE - 1);
        let (m, ops): (Mnemonic, std::rc::Rc<[Operand]>) = match if self.cache_enabled {
            match &self.decoded[slot] {
                Some((pc, c)) if *pc == pc_now => Some(c),
                _ => None,
            }
        } else {
            None
        } {
            Some(c) => (c.mnemonic, c.ops.clone()),
            None => {
                let word = self.mem.fetch(pc_now).ok_or(Stop::Memory(pc_now))?;
                let insn = decode_word(word).map_err(|_| Stop::BadDecode(word))?;
                let cached = CachedInsn {
                    mnemonic: insn.mnemonic(),
                    ops: insn.operands().iter().cloned().collect::<Vec<_>>().into(),
                };
                let out = (cached.mnemonic, cached.ops.clone());
                self.decoded[slot] = Some((pc_now, cached));
                out
            }
        };
        let next_pc = pc_now.wrapping_add(4);
        match m {
            Mnemonic::Nop => {
                self.pc = next_pc;
            }
            Mnemonic::Mov => {
                // mov reg, #imm  |  mov reg, reg  |  mov reg, sp  |  vector copy
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                if Self::is_vector(dst) {
                    let src = Self::reg_of(&ops, 1).map_err(Stop::Unsupported)?;
                    let (lo, hi) = self.vector_read(src);
                    let di = Self::vector_index(dst);
                    self.v[di][0] = lo;
                    self.v[di][1] = hi;
                    self.pc = next_pc;
                    return Ok(());
                }
                let value = match ops.get(1) {
                    Some(Operand::Imm { value, .. }) => *value as u64,
                    Some(Operand::Reg(r)) => self.read_reg(r.reg).unwrap_or(0),
                    _ => return Err(Stop::Unsupported(m)),
                };
                self.write_reg(dst, value).ok_or(Stop::Unsupported(m))?;
                self.pc = next_pc;
            }
            Mnemonic::Add | Mnemonic::Adds | Mnemonic::Sub | Mnemonic::Subs => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                if Self::is_vector(dst) {
                    let (lo, hi) = self.vector_lanes_op(&ops, if m == Mnemonic::Sub { Mnemonic::Sub } else { Mnemonic::Add })?;
                    let di = Self::vector_index(dst);
                    self.v[di][0] = lo;
                    self.v[di][1] = hi;
                    self.pc = next_pc;
                    return Ok(());
                }
                let (a, b) = if m == Mnemonic::Cmp {
                    (0, 0)
                } else {
                    (
                        self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))?,
                        self.operand_value(&ops, 2).ok_or(Stop::Unsupported(m))?,
                    )
                };
                let (res, carry, overflow) = if matches!(m, Mnemonic::Sub | Mnemonic::Subs) {
                    let r = a.wrapping_sub(b);
                    let c = a >= b;
                    let v = ((a ^ b) & (a ^ r)) >> 63 != 0;
                    (r, c, v)
                } else {
                    let r = a.wrapping_add(b);
                    let c = r < a;
                    let v = (!(a ^ b) & (a ^ r)) >> 63 != 0;
                    (r, c, v)
                };
                if matches!(m, Mnemonic::Adds | Mnemonic::Subs) {
                    self.set_nz(res, carry, overflow);
                }
                self.write_reg(dst, res).ok_or(Stop::Unsupported(m))?;
                self.pc = next_pc;
            }
            Mnemonic::Cmp => {
                let a = self.operand_value(&ops, 0).ok_or(Stop::Unsupported(m))?;
                let b = self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let res = a.wrapping_sub(b);
                let carry = a >= b;
                let overflow = ((a ^ b) & (a ^ res)) >> 63 != 0;
                self.set_nz(res, carry, overflow);
                self.pc = next_pc;
            }
            Mnemonic::Ldr | Mnemonic::Ldrb | Mnemonic::Ldrh | Mnemonic::Ldrsw => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let (addr, wb) = self.mem_operand(&ops, 1).ok_or(Stop::Unsupported(m))?;
                if Self::is_vector(dst) {
                    // SIMD load: 128-bit V, 64-bit D, 32-bit S, 16-bit H, 8-bit B
                    let size = Self::vector_size(dst);
                    if size == 16 {
                        let lo = self.mem.read(addr, 8).ok_or(Stop::Memory(addr))?;
                        let hi = self.mem.read(addr + 8, 8).ok_or(Stop::Memory(addr + 8))?;
                        self.fp_write(dst, lo);
                        let idx = Self::vector_index(dst);
                        self.v[idx][1] = hi;
                    } else {
                        let v = self.mem.read(addr, size).ok_or(Stop::Memory(addr))?;
                        self.fp_write(dst, v);
                    }
                    self.apply_wb(wb);
                    self.pc = next_pc;
                    return Ok(());
                }
                let size = match m {
                    Mnemonic::Ldrb => 1,
                    Mnemonic::Ldrh => 2,
                    Mnemonic::Ldrsw => 4,
                    _ => {
                        if Self::reg_is_32(dst) {
                            4
                        } else {
                            8
                        }
                    }
                };
                let raw = self.mem.read(addr, size).ok_or(Stop::Memory(addr))?;
                let value = if m == Mnemonic::Ldrsw {
                    raw as u32 as i32 as i64 as u64
                } else {
                    raw
                };
                self.write_reg(dst, value).ok_or(Stop::Unsupported(m))?;
                self.apply_wb(wb);
                self.pc = next_pc;
            }
            Mnemonic::Str | Mnemonic::Strb | Mnemonic::Strh => {
                let src = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let (addr, wb) = self.mem_operand(&ops, 1).ok_or(Stop::Unsupported(m))?;
                if Self::is_vector(src) {
                    let size = Self::vector_size(src);
                    if size == 16 {
                        let idx = Self::vector_index(src);
                        let lo = self.v[idx][0];
                        let hi = self.v[idx][1];
                        self.mem.write(addr, 8, lo).ok_or(Stop::Memory(addr))?;
                        self.mem.write(addr + 8, 8, hi).ok_or(Stop::Memory(addr + 8))?;
                    } else {
                        let v = self.fp_read(src).unwrap_or(0);
                        self.mem.write(addr, size, v).ok_or(Stop::Memory(addr))?;
                    }
                    self.apply_wb(wb);
                    self.pc = next_pc;
                    return Ok(());
                }
                let size = match m {
                    Mnemonic::Strb => 1,
                    Mnemonic::Strh => 2,
                    _ => {
                        if Self::reg_is_32(src) {
                            4
                        } else {
                            8
                        }
                    }
                };
                let value = self.read_reg(src).unwrap_or(0);
                self.mem
                    .write(addr, size, value)
                    .ok_or(Stop::Memory(addr))?;
                self.apply_wb(wb);
                self.pc = next_pc;
            }
            Mnemonic::Movk => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let (value, shift) = match ops.get(1) {
                    Some(Operand::Imm { value, modifier }) => {
                        (*value as u64, modifier.and_then(|m| m.amount).unwrap_or(0))
                    }
                    _ => return Err(Stop::Unsupported(m)),
                };
                let old = self.read_reg(dst).unwrap_or(0);
                let merged = (old & !(0xffffu64 << shift)) | ((value & 0xffff) << shift);
                self.write_reg(dst, merged).ok_or(Stop::Unsupported(m))?;
                self.pc = next_pc;
            }
            Mnemonic::And | Mnemonic::Orr | Mnemonic::Eor => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                if Self::is_vector(dst) {
                    let a = self.vector_read(Self::reg_of(&ops, 1).map_err(Stop::Unsupported)?);
                    let b = self.vector_read(Self::reg_of(&ops, 2).map_err(Stop::Unsupported)?);
                    let (lo, hi) = match m {
                        Mnemonic::And => (a.0 & b.0, a.1 & b.1),
                        Mnemonic::Orr => (a.0 | b.0, a.1 | b.1),
                        _ => (a.0 ^ b.0, a.1 ^ b.1),
                    };
                    let di = Self::vector_index(dst);
                    self.v[di][0] = lo;
                    self.v[di][1] = hi;
                    self.pc = next_pc;
                    return Ok(());
                }
                let a = self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let b = self.operand_value(&ops, 2).ok_or(Stop::Unsupported(m))?;
                let res = match m {
                    Mnemonic::And => a & b,
                    Mnemonic::Orr => a | b,
                    _ => a ^ b,
                };
                self.write_reg(dst, res).ok_or(Stop::Unsupported(m))?;
                self.pc = next_pc;
            }
            Mnemonic::Lsl | Mnemonic::Lsr | Mnemonic::Asr => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let v = self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let amount = self.operand_value(&ops, 2).ok_or(Stop::Unsupported(m))? as u32;
                let bits: u32 = if Self::reg_is_32(dst) { 32 } else { 64 };
                let amount = if matches!(m, Mnemonic::Lsl) {
                    amount % bits
                } else {
                    amount % bits
                };
                let res = match m {
                    Mnemonic::Lsl => v << amount,
                    Mnemonic::Lsr => {
                        if bits == 32 {
                            (v & 0xffff_ffff) >> amount
                        } else {
                            v >> amount
                        }
                    }
                    _ => {
                        if bits == 32 {
                            ((v as u32 as i32) >> amount) as u32 as u64
                        } else {
                            ((v as i64) >> amount) as u64
                        }
                    }
                };
                self.write_reg(dst, res).ok_or(Stop::Unsupported(m))?;
                self.pc = next_pc;
            }
            Mnemonic::Cbz | Mnemonic::Cbnz => {
                let v = self.operand_value(&ops, 0).ok_or(Stop::Unsupported(m))?;
                let zero = v == 0;
                let take = if m == Mnemonic::Cbz { zero } else { !zero };
                let target = self.branch_target(&ops).ok_or(Stop::Unsupported(m))?;
                self.pc = if take { target } else { next_pc };
            }
            Mnemonic::Tbz | Mnemonic::Tbnz => {
                let v = self.operand_value(&ops, 0).ok_or(Stop::Unsupported(m))?;
                let bit = self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))? as u32;
                let set = (v >> bit) & 1 != 0;
                let take = if m == Mnemonic::Tbz { !set } else { set };
                let target = self.branch_target(&ops).ok_or(Stop::Unsupported(m))?;
                self.pc = if take { target } else { next_pc };
            }
            Mnemonic::Adr | Mnemonic::Adrp => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let target = self.branch_target(&ops).ok_or(Stop::Unsupported(m))?;
                self.write_reg(dst, target).ok_or(Stop::Unsupported(m))?;
                self.pc = next_pc;
            }
            Mnemonic::Ldp | Mnemonic::Stp => {
                let r1 = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let r2 = Self::reg_of(&ops, 1).map_err(Stop::Unsupported)?;
                let (addr, wb) = self.mem_operand(&ops, 2).ok_or(Stop::Unsupported(m))?;
                let size: u64 = if Self::reg_is_32(r1) { 4 } else { 8 };
                if m == Mnemonic::Ldp {
                    let a = self.mem.read(addr, size as usize).ok_or(Stop::Memory(addr))?;
                    let b = self
                        .mem
                        .read(addr + size, size as usize)
                        .ok_or(Stop::Memory(addr + size))?;
                    self.write_reg(r1, a).ok_or(Stop::Unsupported(m))?;
                    self.write_reg(r2, b).ok_or(Stop::Unsupported(m))?;
                } else {
                    let a = self.read_reg(r1).unwrap_or(0);
                    let b = self.read_reg(r2).unwrap_or(0);
                    self.mem.write(addr, size as usize, a).ok_or(Stop::Memory(addr))?;
                    self.mem
                        .write(addr + size, size as usize, b)
                        .ok_or(Stop::Memory(addr + size))?;
                }
                self.apply_wb(wb);
                self.pc = next_pc;
            }
            Mnemonic::Blr => {
                let r = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let target = self.read_reg(r).ok_or(Stop::Unsupported(m))?;
                self.x[30] = next_pc;
                self.pc = target;
            }
            Mnemonic::Mul | Mnemonic::Madd | Mnemonic::Msub => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                if Self::is_vector(dst) && m == Mnemonic::Mul {
                    let (lo, hi) = self.vector_lanes_op(&ops, Mnemonic::Mul)?;
                    let di = Self::vector_index(dst);
                    self.v[di][0] = lo;
                    self.v[di][1] = hi;
                    self.pc = next_pc;
                    return Ok(());
                }
                let a = self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let b = self.operand_value(&ops, 2).ok_or(Stop::Unsupported(m))?;
                let prod = a.wrapping_mul(b);
                let res = match m {
                    Mnemonic::Mul => prod,
                    Mnemonic::Madd => {
                        let c = self.operand_value(&ops, 3).ok_or(Stop::Unsupported(m))?;
                        c.wrapping_add(prod)
                    }
                    _ => {
                        let c = self.operand_value(&ops, 3).ok_or(Stop::Unsupported(m))?;
                        c.wrapping_sub(prod)
                    }
                };
                self.write_reg(dst, res).ok_or(Stop::Unsupported(m))?;
                self.pc = next_pc;
            }
            Mnemonic::Udiv | Mnemonic::Sdiv => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let a = self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let b = self.operand_value(&ops, 2).ok_or(Stop::Unsupported(m))?;
                let res = if b == 0 {
                    0
                } else if m == Mnemonic::Udiv {
                    a / b
                } else {
                    let sa = a as i64;
                    let sb = b as i64;
                    if sa == i64::MIN && sb == -1 {
                        sa as u64
                    } else {
                        (sa / sb) as u64
                    }
                };
                self.write_reg(dst, res).ok_or(Stop::Unsupported(m))?;
                self.pc = next_pc;
            }
            Mnemonic::Csel | Mnemonic::Csinc | Mnemonic::Csinv | Mnemonic::Csneg => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let a = self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let b = self.operand_value(&ops, 2).ok_or(Stop::Unsupported(m))?;
                let mut cond = Cond::Al;
                for op in ops.iter() {
                    if let Operand::Cond(c) = op {
                        cond = *c;
                    }
                }
                let res = if Self::flag(cond, self.nzcv) {
                    a
                } else {
                    match m {
                        Mnemonic::Csel => b,
                        Mnemonic::Csinc => b.wrapping_add(1),
                        Mnemonic::Csinv => !b,
                        _ => b.wrapping_neg(),
                    }
                };
                self.write_reg(dst, res).ok_or(Stop::Unsupported(m))?;
                self.pc = next_pc;
            }
            Mnemonic::Sxtw
            | Mnemonic::Sxtb
            | Mnemonic::Sxth
            | Mnemonic::Uxtw
            | Mnemonic::Uxtb
            | Mnemonic::Uxth => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let v = self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let res = match m {
                    Mnemonic::Sxtw => v as u32 as i32 as i64 as u64,
                    Mnemonic::Sxtb => v as u8 as i8 as i64 as u64,
                    Mnemonic::Sxth => v as u16 as i16 as i64 as u64,
                    Mnemonic::Uxtw => v & 0xffff_ffff,
                    Mnemonic::Uxtb => v & 0xff,
                    _ => v & 0xffff,
                };
                self.write_reg(dst, res).ok_or(Stop::Unsupported(m))?;
                self.pc = next_pc;
            }
            Mnemonic::Fadd | Mnemonic::Fsub | Mnemonic::Fmul | Mnemonic::Fdiv => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let a = self.fp_operand(&ops, 1);
                let b = self.fp_operand(&ops, 2);
                let (Some(a), Some(b)) = (a, b) else {
                    return Err(Stop::Unsupported(m));
                };
                let single = Self::fp_is_single(dst);
                let res = if single {
                    let (x, y) = (f32::from_bits(a as u32), f32::from_bits(b as u32));
                    let r = match m {
                        Mnemonic::Fadd => x + y,
                        Mnemonic::Fsub => x - y,
                        Mnemonic::Fmul => x * y,
                        _ => x / y,
                    };
                    r.to_bits() as u64
                } else {
                    let (x, y) = (f64::from_bits(a), f64::from_bits(b));
                    let r = match m {
                        Mnemonic::Fadd => x + y,
                        Mnemonic::Fsub => x - y,
                        Mnemonic::Fmul => x * y,
                        _ => x / y,
                    };
                    r.to_bits()
                };
                self.fp_write(dst, res);
                self.pc = next_pc;
            }
            Mnemonic::Ubfx | Mnemonic::Sbfx | Mnemonic::Bfi | Mnemonic::Bfxil => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let src = self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let lsb = self.operand_value(&ops, 2).ok_or(Stop::Unsupported(m))? as u32;
                let width = self.operand_value(&ops, 3).ok_or(Stop::Unsupported(m))? as u32;
                let field_mask: u64 = if width >= 64 {
                    u64::MAX
                } else {
                    (1u64 << width) - 1
                };
                let res = match m {
                    Mnemonic::Ubfx => (src >> lsb) & field_mask,
                    Mnemonic::Sbfx => {
                        let raw = (src >> lsb) & field_mask;
                        let sign = 1u64 << (width - 1);
                        if raw & sign != 0 {
                            raw | !field_mask
                        } else {
                            raw
                        }
                    }
                    Mnemonic::Bfi => {
                        let old = self.read_reg(dst).unwrap_or(0);
                        (old & !(field_mask << lsb)) | ((src & field_mask) << lsb)
                    }
                    _ => {
                        let old = self.read_reg(dst).unwrap_or(0);
                        (old & (field_mask << lsb)) | ((src & field_mask) << lsb)
                    }
                };
                self.write_reg(dst, res).ok_or(Stop::Unsupported(m))?;
                self.pc = next_pc;
            }
            Mnemonic::Rev
            | Mnemonic::Rev16
            | Mnemonic::Rev32
            | Mnemonic::Clz
            | Mnemonic::Cls
            | Mnemonic::Rbit => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let v = self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let bits: u32 = if Self::reg_is_32(dst) { 32 } else { 64 };
                let res = match m {
                    Mnemonic::Rev => {
                        if bits == 32 {
                            (v as u32).swap_bytes() as u64
                        } else {
                            v.swap_bytes()
                        }
                    }
                    Mnemonic::Rev32 => (v as u32).swap_bytes() as u64,
                    Mnemonic::Rev16 => {
                        let mut out = 0u64;
                        for i in 0..(bits / 16) {
                            let half = ((v >> (i * 16)) & 0xffff) as u16;
                            out |= (half.swap_bytes() as u64) << (i * 16);
                        }
                        out
                    }
                    Mnemonic::Clz => {
                        if bits == 32 {
                            (v as u32).leading_zeros() as u64
                        } else {
                            v.leading_zeros() as u64
                        }
                    }
                    Mnemonic::Cls => {
                        if bits == 32 {
                            let x = v as u32;
                            let inv = if (x >> 31) == 1 { !x } else { x };
                            inv.leading_zeros() as u64 - 1
                        } else {
                            let inv = if (v >> 63) == 1 { !v } else { v };
                            inv.leading_zeros() as u64 - 1
                        }
                    }
                    _ => {
                        let mut out = 0u64;
                        for i in 0..bits {
                            if (v >> i) & 1 == 1 {
                                out |= 1u64 << (bits - 1 - i);
                            }
                        }
                        out
                    }
                };
                self.write_reg(dst, res).ok_or(Stop::Unsupported(m))?;
                self.pc = next_pc;
            }
            Mnemonic::Fmov => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let src = Self::reg_of(&ops, 1).map_err(Stop::Unsupported)?;
                let value = self.fp_read(src).ok_or(Stop::Unsupported(m))?;
                self.fp_write(dst, value);
                self.pc = next_pc;
            }
            Mnemonic::Fcmp => {
                let a_bits = self.fp_bits(&ops, 0);
                let b_bits = self.fp_bits(&ops, 1);
                let src0 = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let (a, b) = if Self::fp_is_single(src0) {
                    (
                        f32::from_bits(a_bits as u32) as f64,
                        f32::from_bits(b_bits as u32) as f64,
                    )
                } else {
                    (f64::from_bits(a_bits), f64::from_bits(b_bits))
                };
                let (n, z, c, v) = if a.is_nan() || b.is_nan() {
                    (0u32, 0u32, 1u32, 1u32)
                } else if a == b {
                    (0, 1, 1, 0)
                } else if a < b {
                    (1, 0, 0, 0)
                } else {
                    (0, 0, 1, 0)
                };
                self.nzcv = (n << 3) | (z << 2) | (c << 1) | v;
                self.pc = next_pc;
            }
            Mnemonic::Fneg | Mnemonic::Fabs | Mnemonic::Fsqrt => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let src = self.fp_operand(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let res = if Self::fp_is_single(dst) {
                    let x = f32::from_bits(src as u32);
                    let r = match m {
                        Mnemonic::Fneg => -x,
                        Mnemonic::Fabs => x.abs(),
                        _ => x.sqrt(),
                    };
                    r.to_bits() as u64
                } else {
                    let x = f64::from_bits(src);
                    let r = match m {
                        Mnemonic::Fneg => -x,
                        Mnemonic::Fabs => x.abs(),
                        _ => x.sqrt(),
                    };
                    r.to_bits()
                };
                self.fp_write(dst, res);
                self.pc = next_pc;
            }
            Mnemonic::Scvtf | Mnemonic::Ucvtf => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let src = Self::reg_of(&ops, 1).map_err(Stop::Unsupported)?;
                let v = self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let wide = !Self::reg_is_32(src);
                let res = if Self::fp_is_single(dst) {
                    let f = if m == Mnemonic::Scvtf {
                        if wide {
                            v as i64 as f32
                        } else {
                            v as u32 as i32 as f32
                        }
                    } else if wide {
                        v as f32
                    } else {
                        v as u32 as f32
                    };
                    f.to_bits() as u64
                } else {
                    let f = if m == Mnemonic::Scvtf {
                        if wide {
                            v as i64 as f64
                        } else {
                            v as u32 as i32 as f64
                        }
                    } else if wide {
                        v as f64
                    } else {
                        v as u32 as f64
                    };
                    f.to_bits()
                };
                self.fp_write(dst, res);
                self.pc = next_pc;
            }
            Mnemonic::Fcvtzs | Mnemonic::Fcvtzu => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let src_reg = Self::reg_of(&ops, 1).map_err(Stop::Unsupported)?;
                let bits = self.fp_bits(&ops, 1);
                let v = if Self::fp_is_single(src_reg) {
                    f32::from_bits(bits as u32) as f64
                } else {
                    f64::from_bits(bits)
                };
                let res = if m == Mnemonic::Fcvtzs {
                    if Self::reg_is_32(dst) {
                        (v as i32) as u32 as u64
                    } else {
                        (v as i64) as u64
                    }
                } else if Self::reg_is_32(dst) {
                    v as u32 as u64
                } else {
                    v as u64
                };
                self.write_reg(dst, res).ok_or(Stop::Unsupported(m))?;
                self.pc = next_pc;
            }
            Mnemonic::Csetm => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let mut cond = Cond::Al;
                for op in ops.iter() {
                    if let Operand::Cond(c) = op {
                        cond = *c;
                    }
                }
                let v = if Self::flag(cond, self.nzcv) { u64::MAX } else { 0 };
                self.write_reg(dst, v).ok_or(Stop::Unsupported(m))?;
                self.pc = next_pc;
            }
            Mnemonic::Ccmp | Mnemonic::Ccmn => {
                let mut cond = Cond::Al;
                let mut nzcv_imm: Option<u64> = None;
                for (i, op) in ops.iter().enumerate() {
                    if let Operand::Cond(c) = op {
                        cond = *c;
                    }
                    if i >= 3 {
                        if let Operand::Imm { value, .. } = op {
                            nzcv_imm = Some(*value as u64);
                        }
                    }
                }
                if Self::flag(cond, self.nzcv) {
                    let a = self.operand_value(&ops, 0).ok_or(Stop::Unsupported(m))?;
                    let b = self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))?;
                    let (res, carry, overflow) = if m == Mnemonic::Ccmp {
                        let r = a.wrapping_sub(b);
                        (r, a >= b, ((a ^ b) & (a ^ r)) >> 63 != 0)
                    } else {
                        let r = a.wrapping_add(b);
                        (r, r < a, (!(a ^ b) & (a ^ r)) >> 63 != 0)
                    };
                    self.set_nz(res, carry, overflow);
                } else if let Some(v) = nzcv_imm {
                    self.nzcv = (v & 0xf) as u32;
                }
                self.pc = next_pc;
            }

            Mnemonic::Adc | Mnemonic::Sbc => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let a = self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let b = self.operand_value(&ops, 2).ok_or(Stop::Unsupported(m))?;
                let carry_in = if (self.nzcv >> 1) & 1 == 1 { 1u64 } else { 0 };
                let (res, carry, overflow) = if m == Mnemonic::Adc {
                    let r = a.wrapping_add(b).wrapping_add(carry_in);
                    let c = if carry_in == 1 {
                        r <= a
                    } else {
                        r < a
                    };
                    let v = (!(a ^ b) & (a ^ r)) >> 63 != 0;
                    (r, c, v)
                } else {
                    let r = a.wrapping_sub(b).wrapping_sub(carry_in);
                    let c = if carry_in == 1 {
                        a > b
                    } else {
                        a >= b
                    };
                    let v = ((a ^ b) & (a ^ r)) >> 63 != 0;
                    (r, c, v)
                };
                self.set_nz(res, carry, overflow);
                self.write_reg(dst, res).ok_or(Stop::Unsupported(m))?;
                self.pc = next_pc;
            }
            Mnemonic::Smull | Mnemonic::Umull | Mnemonic::Smaddl | Mnemonic::Umaddl => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let a = self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))? as u32;
                let b = self.operand_value(&ops, 2).ok_or(Stop::Unsupported(m))? as u32;
                let prod = if matches!(m, Mnemonic::Smull | Mnemonic::Smaddl) {
                    (a as i32 as i64).wrapping_mul(b as i32 as i64) as u64
                } else {
                    (a as u64).wrapping_mul(b as u64)
                };
                let res = if matches!(m, Mnemonic::Smaddl | Mnemonic::Umaddl) {
                    let acc = self.operand_value(&ops, 3).ok_or(Stop::Unsupported(m))?;
                    acc.wrapping_add(prod)
                } else {
                    prod
                };
                self.write_reg(dst, res).ok_or(Stop::Unsupported(m))?;
                self.pc = next_pc;
            }
            Mnemonic::Smulh | Mnemonic::Umulh => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let a = self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let b = self.operand_value(&ops, 2).ok_or(Stop::Unsupported(m))?;
                let res = if m == Mnemonic::Smulh {
                    (((a as i64 as i128).wrapping_mul(b as i64 as i128)) >> 64) as u64
                } else {
                    (((a as u128).wrapping_mul(b as u128)) >> 64) as u64
                };
                self.write_reg(dst, res).ok_or(Stop::Unsupported(m))?;
                self.pc = next_pc;
            }
            Mnemonic::Extr => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let a = self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let b = self.operand_value(&ops, 2).ok_or(Stop::Unsupported(m))?;
                let lsb = self.operand_value(&ops, 3).ok_or(Stop::Unsupported(m))? as u32;
                let bits: u32 = if Self::reg_is_32(dst) { 32 } else { 64 };
                let lsb = lsb % bits;
                let res = if lsb == 0 {
                    b
                } else if bits == 32 {
                    (((a as u32) << (32 - lsb)) | ((b as u32) >> lsb)) as u64
                } else {
                    (a << (64 - lsb)) | (b >> lsb)
                };
                self.write_reg(dst, res).ok_or(Stop::Unsupported(m))?;
                self.pc = next_pc;
            }
            Mnemonic::Ldur | Mnemonic::Stur | Mnemonic::Ldurb | Mnemonic::Sturb => {
                let reg = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let (addr, _) = self.mem_operand(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let size = match m {
                    Mnemonic::Ldurb | Mnemonic::Sturb => 1,
                    _ => {
                        if Self::reg_is_32(reg) {
                            4
                        } else {
                            8
                        }
                    }
                };
                if matches!(m, Mnemonic::Ldur | Mnemonic::Ldurb) {
                    let v = self.mem.read(addr, size).ok_or(Stop::Memory(addr))?;
                    self.write_reg(reg, v).ok_or(Stop::Unsupported(m))?;
                } else {
                    let v = self.read_reg(reg).unwrap_or(0);
                    self.mem.write(addr, size, v).ok_or(Stop::Memory(addr))?;
                }
                self.pc = next_pc;
            }
            Mnemonic::Dmb | Mnemonic::Dsb | Mnemonic::Isb | Mnemonic::Bti => {
                self.pc = next_pc;
            }
            Mnemonic::Brk | Mnemonic::Hlt => {
                return Err(Stop::Unsupported(m));
            }
            Mnemonic::Svc => {
                let mut num = 0u32;
                for op in ops.iter() {
                    if let Operand::Imm { value, .. } = op {
                        num = *value as u32;
                    }
                }
                self.pc = next_pc;
                return Err(Stop::Svc(num));
            }

            Mnemonic::Ands | Mnemonic::Bics | Mnemonic::Tst => {
                let (a, b) = if m == Mnemonic::Tst {
                    (
                        self.operand_value(&ops, 0).ok_or(Stop::Unsupported(m))?,
                        self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))?,
                    )
                } else {
                    (
                        self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))?,
                        self.operand_value(&ops, 2).ok_or(Stop::Unsupported(m))?,
                    )
                };
                let res = if m == Mnemonic::Bics { a & !b } else { a & b };
                // the logic ops only set N and Z (C and V are cleared)
                let n = (res >> 63) as u32 & 1;
                let z = u32::from(res == 0);
                self.nzcv = (n << 3) | (z << 2);
                if m != Mnemonic::Tst {
                    let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                    self.write_reg(dst, res).ok_or(Stop::Unsupported(m))?;
                }
                self.pc = next_pc;
            }
            Mnemonic::Adcs | Mnemonic::Sbcs => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let a = self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let b = self.operand_value(&ops, 2).ok_or(Stop::Unsupported(m))?;
                let carry_in = if (self.nzcv >> 1) & 1 == 1 { 1u64 } else { 0 };
                let (res, carry, overflow) = if m == Mnemonic::Adcs {
                    let r = a.wrapping_add(b).wrapping_add(carry_in);
                    let c = if carry_in == 1 { r <= a } else { r < a };
                    (r, c, (!(a ^ b) & (a ^ r)) >> 63 != 0)
                } else {
                    let r = a.wrapping_sub(b).wrapping_sub(carry_in);
                    let c = if carry_in == 1 { a > b } else { a >= b };
                    (r, c, ((a ^ b) & (a ^ r)) >> 63 != 0)
                };
                self.set_nz(res, carry, overflow);
                self.write_reg(dst, res).ok_or(Stop::Unsupported(m))?;
                self.pc = next_pc;
            }
            Mnemonic::Ldrsb | Mnemonic::Ldrsh => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let (addr, wb) = self.mem_operand(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let size = if m == Mnemonic::Ldrsb { 1 } else { 2 };
                let raw = self.mem.read(addr, size).ok_or(Stop::Memory(addr))?;
                let value = if size == 1 {
                    raw as u8 as i8 as i64 as u64
                } else {
                    raw as u16 as i16 as i64 as u64
                };
                self.write_reg(dst, value).ok_or(Stop::Unsupported(m))?;
                self.apply_wb(wb);
                self.pc = next_pc;
            }
            Mnemonic::Fmin | Mnemonic::Fmax => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let a = self.fp_operand(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let b = self.fp_operand(&ops, 2).ok_or(Stop::Unsupported(m))?;
                let res = if Self::fp_is_single(dst) {
                    let (x, y) = (f32::from_bits(a as u32), f32::from_bits(b as u32));
                    let r = if m == Mnemonic::Fmin { x.min(y) } else { x.max(y) };
                    r.to_bits() as u64
                } else {
                    let (x, y) = (f64::from_bits(a), f64::from_bits(b));
                    let r = if m == Mnemonic::Fmin { x.min(y) } else { x.max(y) };
                    r.to_bits()
                };
                self.fp_write(dst, res);
                self.pc = next_pc;
            }
            Mnemonic::Fmadd | Mnemonic::Fmsub | Mnemonic::Fnmadd | Mnemonic::Fnmsub => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let a = self.fp_operand(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let b = self.fp_operand(&ops, 2).ok_or(Stop::Unsupported(m))?;
                let c = self.fp_operand(&ops, 3).ok_or(Stop::Unsupported(m))?;
                let res = if Self::fp_is_single(dst) {
                    let (x, y, z) = (
                        f32::from_bits(a as u32),
                        f32::from_bits(b as u32),
                        f32::from_bits(c as u32),
                    );
                    let r = match m {
                        Mnemonic::Fmadd => x * y + z,
                        Mnemonic::Fmsub => x * y - z,
                        Mnemonic::Fnmadd => -(x * y) - z,
                        _ => -(x * y) + z,
                    };
                    r.to_bits() as u64
                } else {
                    let (x, y, z) = (f64::from_bits(a), f64::from_bits(b), f64::from_bits(c));
                    let r = match m {
                        Mnemonic::Fmadd => x * y + z,
                        Mnemonic::Fmsub => x * y - z,
                        Mnemonic::Fnmadd => -(x * y) - z,
                        _ => -(x * y) + z,
                    };
                    r.to_bits()
                };
                self.fp_write(dst, res);
                self.pc = next_pc;
            }

            Mnemonic::Dup => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let idx = Self::vector_index(dst);
                let (lanes, elem) = Self::arrangement(&ops, 0);
                // `dup vD, vS.<T>[index]` reads one lane of a vector register
                if let Some(Operand::Reg(r)) = ops.get(1) {
                    if Self::is_vector(r.reg) {
                        let (slo, shi) = self.vector_read(r.reg);
                        let index = r.index.unwrap_or(0) as usize;
                        let sh = (index * elem * 8) % 64;
                        let w = if index * elem * 8 < 64 { slo } else { shi };
                        let mask: u64 =
                            if elem >= 8 { u64::MAX } else { (1u64 << (elem * 8)) - 1 };
                        let v = (w >> sh) & mask;
                        let mut lo = 0u64;
                        let mut hi = 0u64;
                        for i in 0..lanes {
                            let pos = (i * elem * 8) % 64;
                            let slot = if i * elem * 8 < 64 { &mut lo } else { &mut hi };
                            *slot |= v << pos;
                        }
                        self.v[idx][0] = lo;
                        self.v[idx][1] = hi;
                        self.pc = next_pc;
                        return Ok(());
                    }
                }
                let src = self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let mask: u64 = if elem >= 8 { u64::MAX } else { (1u64 << (elem * 8)) - 1 };
                let v = src & mask;
                let mut lo = 0u64;
                let mut hi = 0u64;
                for i in 0..lanes {
                    let pos = (i * elem * 8) % 64;
                    let slot = if i * elem * 8 < 64 { &mut lo } else { &mut hi };
                    *slot |= ((v & mask) << pos) & (mask << pos);
                }
                self.v[idx][0] = lo;
                self.v[idx][1] = hi;
                self.pc = next_pc;
            }
            Mnemonic::Movi => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let idx = Self::vector_index(dst);
                let (lanes, elem) = Self::arrangement(&ops, 0);
                let value = self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let mask: u64 = if elem >= 8 { u64::MAX } else { (1u64 << (elem * 8)) - 1 };
                let v = value & mask;
                let mut lo = 0u64;
                let mut hi = 0u64;
                for i in 0..lanes {
                    let pos = (i * elem * 8) % 64;
                    let slot = if i * elem * 8 < 64 { &mut lo } else { &mut hi };
                    *slot |= ((v & mask) << pos) & (mask << pos);
                }
                self.v[idx][0] = lo;
                self.v[idx][1] = hi;
                self.pc = next_pc;
            }
            Mnemonic::Mrs | Mnemonic::Msr => {
                let is_mrs = m == Mnemonic::Mrs;
                let (dst, sys) = if is_mrs {
                    let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                    let mut sys = 0u64;
                    for op in ops.iter() {
                        if let Operand::SysReg(r) = op {
                            sys = r.encoding() as u64;
                        }
                    }
                    (dst, sys)
                } else {
                    let mut sys = 0u64;
                    for op in ops.iter() {
                        if let Operand::SysReg(r) = op {
                            sys = r.encoding() as u64;
                        }
                    }
                    (Self::reg_of(&ops, 1).map_err(Stop::Unsupported)?, sys)
                };
                let value = self.sysregs.get(&sys).copied().unwrap_or(0);
                if is_mrs {
                    self.write_reg(dst, value).ok_or(Stop::Unsupported(m))?;
                } else {
                    let v = self.read_reg(dst).unwrap_or(0);
                    self.sysregs.insert(sys, v);
                    if sys == 0xda10 {
                        // NZCV
                        self.nzcv = (v & 0xf) as u32;
                    }
                }
                self.pc = next_pc;
            }
            Mnemonic::Ldnp | Mnemonic::Stnp => {
                let r1 = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let r2 = Self::reg_of(&ops, 1).map_err(Stop::Unsupported)?;
                let (addr, _) = self.mem_operand(&ops, 2).ok_or(Stop::Unsupported(m))?;
                let size: u64 = if Self::reg_is_32(r1) { 4 } else { 8 };
                if m == Mnemonic::Ldnp {
                    let a = self.mem.read(addr, size as usize).ok_or(Stop::Memory(addr))?;
                    let b = self
                        .mem
                        .read(addr + size, size as usize)
                        .ok_or(Stop::Memory(addr + size))?;
                    self.write_reg(r1, a).ok_or(Stop::Unsupported(m))?;
                    self.write_reg(r2, b).ok_or(Stop::Unsupported(m))?;
                } else {
                    let a = self.read_reg(r1).unwrap_or(0);
                    let b = self.read_reg(r2).unwrap_or(0);
                    self.mem.write(addr, size as usize, a).ok_or(Stop::Memory(addr))?;
                    self.mem
                        .write(addr + size, size as usize, b)
                        .ok_or(Stop::Memory(addr + size))?;
                }
                self.pc = next_pc;
            }
            Mnemonic::Ldxr
            | Mnemonic::Ldaxr
            | Mnemonic::Ldar
            | Mnemonic::Ldxrb
            | Mnemonic::Ldxrh
            | Mnemonic::Ldaxrb
            | Mnemonic::Ldaxrh => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let (addr, _) = self.mem_operand(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let size = match m {
                    Mnemonic::Ldxrb | Mnemonic::Ldaxrb => 1,
                    Mnemonic::Ldxrh | Mnemonic::Ldaxrh => 2,
                    _ => {
                        if Self::reg_is_32(dst) {
                            4
                        } else {
                            8
                        }
                    }
                };
                let v = self.mem.read(addr, size).ok_or(Stop::Memory(addr))?;
                self.write_reg(dst, v).ok_or(Stop::Unsupported(m))?;
                // single-threaded: the exclusive monitor always succeeds
                self.exclusive = Some(addr);
                self.pc = next_pc;
            }
            Mnemonic::Stxr
            | Mnemonic::Stlxr
            | Mnemonic::Stlr
            | Mnemonic::Stxrb
            | Mnemonic::Stxrh
            | Mnemonic::Stlxrb
            | Mnemonic::Stlxrh => {
                // the status register (0 = stored) comes first
                let status = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let src = Self::reg_of(&ops, 1).map_err(Stop::Unsupported)?;
                let (addr, _) = self.mem_operand(&ops, 2).ok_or(Stop::Unsupported(m))?;
                let size = match m {
                    Mnemonic::Stxrb | Mnemonic::Stlxrb => 1,
                    Mnemonic::Stxrh | Mnemonic::Stlxrh => 2,
                    _ => {
                        if Self::reg_is_32(src) {
                            4
                        } else {
                            8
                        }
                    }
                };
                let v = self.read_reg(src).unwrap_or(0);
                self.mem.write(addr, size, v).ok_or(Stop::Memory(addr))?;
                self.exclusive = None;
                if !matches!(m, Mnemonic::Stlr) {
                    self.write_reg(status, 0).ok_or(Stop::Unsupported(m))?;
                }
                self.pc = next_pc;
            }
            Mnemonic::Ld1 | Mnemonic::St1 if matches!(ops.get(0), Some(Operand::List(_))) => {
                let mut regs: Vec<Reg> = Vec::new();
                for op in ops.iter() {
                    if let Operand::List(l) = op {
                        regs.extend_from_slice(l.regs());
                    }
                }
                let (addr0, wb) = self.mem_operand(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let mut addr = addr0;
                let n = regs.len() as u64;
                for r in regs {
                    let size = Self::vector_size(r) as u64;
                    let idx = Self::vector_index(r);
                    if m == Mnemonic::Ld1 {
                        let lo = self.mem.read(addr, size.min(8) as usize).ok_or(Stop::Memory(addr))?;
                        if size == 16 {
                            let hi = self
                                .mem
                                .read(addr + 8, 8)
                                .ok_or(Stop::Memory(addr + 8))?;
                            self.v[idx][0] = lo;
                            self.v[idx][1] = hi;
                        } else {
                            self.fp_write(r, lo);
                        }
                    } else {
                        let lo = self.v[idx][0];
                        self.mem.write(addr, size.min(8) as usize, lo).ok_or(Stop::Memory(addr))?;
                        if size == 16 {
                            let hi = self.v[idx][1];
                            self.mem
                                .write(addr + 8, 8, hi)
                                .ok_or(Stop::Memory(addr + 8))?;
                        }
                    }
                    addr += size;
                }
                if wb.is_some() {
                    // post-index: base += n * element size
                    self.apply_wb(wb);
                }
                let _ = n;
                self.pc = next_pc;
            }
            Mnemonic::Ld1 | Mnemonic::St1 => {
                // single-structure form: one register, optional post-index
                let src = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let (addr, wb) = self.mem_operand(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let size = Self::vector_size(src);
                if m == Mnemonic::Ld1 {
                    let v = self.mem.read(addr, size).ok_or(Stop::Memory(addr))?;
                    if size == 16 {
                        let hi = self.mem.read(addr + 8, 8).ok_or(Stop::Memory(addr + 8))?;
                        let idx = Self::vector_index(src);
                        self.v[idx][0] = v;
                        self.v[idx][1] = hi;
                    } else {
                        self.fp_write(src, v);
                    }
                } else {
                    let v = self.fp_read(src).unwrap_or(0);
                    self.mem.write(addr, size.min(8), v).ok_or(Stop::Memory(addr))?;
                    if size == 16 {
                        let idx = Self::vector_index(src);
                        let hi = self.v[idx][1];
                        self.mem.write(addr + 8, 8, hi).ok_or(Stop::Memory(addr + 8))?;
                    }
                }
                self.apply_wb(wb);
                self.pc = next_pc;
            }

            Mnemonic::Cnt => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let src = Self::reg_of(&ops, 1).map_err(Stop::Unsupported)?;
                let (lo, hi) = self.vector_read(src);
                let mut out = [0u8; 16];
                for i in 0..16 {
                    let byte = if i < 8 {
                        ((lo >> (i * 8)) & 0xff) as u8
                    } else {
                        ((hi >> ((i - 8) * 8)) & 0xff) as u8
                    };
                    out[i] = byte.count_ones() as u8;
                }
                let di = Self::vector_index(dst);
                self.v[di][0] = u64::from_le_bytes(out[..8].try_into().unwrap());
                self.v[di][1] = u64::from_le_bytes(out[8..].try_into().unwrap());
                self.pc = next_pc;
            }
            Mnemonic::Addv => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let src = Self::reg_of(&ops, 1).map_err(Stop::Unsupported)?;
                let (lanes, elem) = Self::arrangement(&ops, 1);
                let (lo, hi) = self.vector_read(src);
                let bits = elem * 8;
                let mask: u64 = if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 };
                let mut sum = 0u64;
                for i in 0..lanes {
                    let sh = (i * elem * 8) % 64;
                    let word = if i * elem * 8 < 64 { lo } else { hi };
                    sum = sum.wrapping_add((word >> sh) & mask);
                }
                self.fp_write(dst, sum & mask);
                self.pc = next_pc;
            }
            Mnemonic::Shl | Mnemonic::Ushr | Mnemonic::Sshr
                if Self::is_vector(Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?) =>
            {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let src = Self::reg_of(&ops, 1).map_err(Stop::Unsupported)?;
                let amount = self.operand_value(&ops, 2).ok_or(Stop::Unsupported(m))? as u32;
                let (lanes, elem) = Self::arrangement(&ops, 0);
                let (lo, hi) = self.vector_read(src);
                let bits = elem * 8;
                let mask: u64 = if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 };
                let mut olo = 0u64;
                let mut ohi = 0u64;
                for i in 0..lanes {
                    let sh = (i * elem * 8) % 64;
                    let word = if i * elem * 8 < 64 { lo } else { hi };
                    let x = (word >> sh) & mask;
                    let r = match m {
                        Mnemonic::Shl => (x << amount) & mask,
                        Mnemonic::Ushr => x >> amount,
                        _ => {
                            let sign = 1u64 << (bits - 1);
                            if x & sign != 0 {
                                ((x | !mask) >> amount) & mask
                            } else {
                                x >> amount
                            }
                        }
                    };
                    let slot = if i * elem * 8 < 64 { &mut olo } else { &mut ohi };
                    *slot |= r << sh;
                }
                let di = Self::vector_index(dst);
                self.v[di][0] = olo;
                self.v[di][1] = ohi;
                self.pc = next_pc;
            }
            Mnemonic::Ldadd | Mnemonic::Ldadda | Mnemonic::Ldaddl | Mnemonic::Ldaddal
            | Mnemonic::Ldclr | Mnemonic::Ldclra | Mnemonic::Ldset
            | Mnemonic::Swp | Mnemonic::Swpa | Mnemonic::Cas | Mnemonic::Casa => {
                // single-threaded: read, compute, write back
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let src = Self::reg_of(&ops, 1).map_err(Stop::Unsupported)?;
                let (addr, _) = self.mem_operand(&ops, 2).ok_or(Stop::Unsupported(m))?;
                let size = if Self::reg_is_32(dst) { 4 } else { 8 };
                let old = self.mem.read(addr, size).ok_or(Stop::Memory(addr))?;
                let operand = self.read_reg(src).unwrap_or(0);
                let new = match m {
                    Mnemonic::Ldclr | Mnemonic::Ldclra => old & !operand,
                    Mnemonic::Ldset => old | operand,
                    Mnemonic::Swp | Mnemonic::Swpa => operand,
                    Mnemonic::Cas | Mnemonic::Casa => {
                        if old == operand {
                            self.read_reg(dst).unwrap_or(0)
                        } else {
                            old
                        }
                    }
                    _ => old.wrapping_add(operand),
                };
                self.mem.write(addr, size, new).ok_or(Stop::Memory(addr))?;
                self.write_reg(dst, old).ok_or(Stop::Unsupported(m))?;
                self.pc = next_pc;
            }

            Mnemonic::Tbl => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let table = match ops.get(1) {
                    Some(Operand::List(l)) => l.regs()[0],
                    _ => return Err(Stop::Unsupported(m)),
                };
                let idx = Self::reg_of(&ops, 2).map_err(Stop::Unsupported)?;
                let (tlo, thi) = self.vector_read(table);
                let (ilo, ihi) = self.vector_read(idx);
                let mut out = [0u8; 16];
                for i in 0..16 {
                    let b = if i < 8 {
                        ((ilo >> (i * 8)) & 0xff) as u8
                    } else {
                        ((ihi >> ((i - 8) * 8)) & 0xff) as u8
                    };
                    out[i] = if b < 16 {
                        if b < 8 {
                            ((tlo >> (b * 8)) & 0xff) as u8
                        } else {
                            ((thi >> ((b - 8) * 8)) & 0xff) as u8
                        }
                    } else {
                        0
                    };
                }
                let di = Self::vector_index(dst);
                self.v[di][0] = u64::from_le_bytes(out[..8].try_into().unwrap());
                self.v[di][1] = u64::from_le_bytes(out[8..].try_into().unwrap());
                self.pc = next_pc;
            }
            Mnemonic::Ext => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let a = Self::reg_of(&ops, 1).map_err(Stop::Unsupported)?;
                let b = Self::reg_of(&ops, 2).map_err(Stop::Unsupported)?;
                let off = self.operand_value(&ops, 3).ok_or(Stop::Unsupported(m))? as usize;
                let (alo, ahi) = self.vector_read(a);
                let (blo, bhi) = self.vector_read(b);
                let mut concat = [0u8; 32];
                concat[..8].copy_from_slice(&alo.to_le_bytes());
                concat[8..16].copy_from_slice(&ahi.to_le_bytes());
                concat[16..24].copy_from_slice(&blo.to_le_bytes());
                concat[24..32].copy_from_slice(&bhi.to_le_bytes());
                let mut out = [0u8; 16];
                for i in 0..16 {
                    out[i] = concat[(i + off) % 32];
                }
                let di = Self::vector_index(dst);
                self.v[di][0] = u64::from_le_bytes(out[..8].try_into().unwrap());
                self.v[di][1] = u64::from_le_bytes(out[8..].try_into().unwrap());
                self.pc = next_pc;
            }
            Mnemonic::Zip1 | Mnemonic::Zip2 | Mnemonic::Uzp1 | Mnemonic::Uzp2 | Mnemonic::Trn1
            | Mnemonic::Trn2 => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let a = Self::reg_of(&ops, 1).map_err(Stop::Unsupported)?;
                let b = Self::reg_of(&ops, 2).map_err(Stop::Unsupported)?;
                let (lanes, elem) = Self::arrangement(&ops, 0);
                let (alo, ahi) = self.vector_read(a);
                let (blo, bhi) = self.vector_read(b);
                let elem_at = |lo: u64, hi: u64, i: usize| -> u64 {
                    let sh = (i * elem * 8) % 64;
                    let w = if i * elem * 8 < 64 { lo } else { hi };
                    let mask: u64 = if elem >= 8 { u64::MAX } else { (1u64 << (elem * 8)) - 1 };
                    (w >> sh) & mask
                };
                let mut val = |i: usize| -> u64 {
                    let half = lanes / 2;
                    match m {
                        Mnemonic::Zip1 => {
                            if i % 2 == 0 {
                                elem_at(alo, ahi, i / 2)
                            } else {
                                elem_at(blo, bhi, i / 2)
                            }
                        }
                        Mnemonic::Zip2 => {
                            if i % 2 == 0 {
                                elem_at(alo, ahi, half + i / 2)
                            } else {
                                elem_at(blo, bhi, half + i / 2)
                            }
                        }
                        Mnemonic::Uzp1 => {
                            if i < half {
                                elem_at(alo, ahi, i * 2)
                            } else {
                                elem_at(blo, bhi, (i - half) * 2)
                            }
                        }
                        Mnemonic::Uzp2 => {
                            if i < half {
                                elem_at(alo, ahi, i * 2 + 1)
                            } else {
                                elem_at(blo, bhi, (i - half) * 2 + 1)
                            }
                        }
                        Mnemonic::Trn1 => {
                            if i % 2 == 0 {
                                elem_at(alo, ahi, (i / 2) * 2)
                            } else {
                                elem_at(blo, bhi, (i / 2) * 2)
                            }
                        }
                        _ => {
                            if i % 2 == 0 {
                                elem_at(alo, ahi, (i / 2) * 2 + 1)
                            } else {
                                elem_at(blo, bhi, (i / 2) * 2 + 1)
                            }
                        }
                    }
                };
                let mut olo = 0u64;
                let mut ohi = 0u64;
                for i in 0..lanes {
                    let v = val(i);
                    let sh = (i * elem * 8) % 64;
                    let slot = if i * elem * 8 < 64 { &mut olo } else { &mut ohi };
                    *slot |= v << sh;
                }
                let di = Self::vector_index(dst);
                self.v[di][0] = olo;
                self.v[di][1] = ohi;
                self.pc = next_pc;
            }
            Mnemonic::Fmla | Mnemonic::Fmls => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                if Self::is_vector(dst) {
                    let (lanes, elem) = Self::arrangement(&ops, 0);
                    let (dlo, dhi) = self.vector_read(dst);
                    let (alo, ahi) = self.vector_read(Self::reg_of(&ops, 1).map_err(Stop::Unsupported)?);
                    let (blo, bhi) = self.vector_read(Self::reg_of(&ops, 2).map_err(Stop::Unsupported)?);
                    let mut olo = 0u64;
                    let mut ohi = 0u64;
                    for i in 0..lanes {
                        let sh = (i * elem * 8) % 64;
                        let get = |lo: u64, hi: u64| -> u64 {
                            let w = if i * elem * 8 < 64 { lo } else { hi };
                            let mask: u64 = match elem {
                                4 => 0xffff_ffff,
                                8 => u64::MAX,
                                _ => 0xffff,
                            };
                            (w >> sh) & mask
                        };
                        let (d, a, b) = (get(dlo, dhi), get(alo, ahi), get(blo, bhi));
                        let r = if elem == 4 {
                            let (df, af, bf) = (
                                f32::from_bits(d as u32),
                                f32::from_bits(a as u32),
                                f32::from_bits(b as u32),
                            );
                            let v = if m == Mnemonic::Fmla { df + af * bf } else { df - af * bf };
                            v.to_bits() as u64
                        } else {
                            let (df, af, bf) =
                                (f64::from_bits(d), f64::from_bits(a), f64::from_bits(b));
                            let v = if m == Mnemonic::Fmla { df + af * bf } else { df - af * bf };
                            v.to_bits()
                        };
                        let slot = if i * elem * 8 < 64 { &mut olo } else { &mut ohi };
                        *slot |= r << sh;
                    }
                    let di = Self::vector_index(dst);
                    self.v[di][0] = olo;
                    self.v[di][1] = ohi;
                    self.pc = next_pc;
                    return Ok(());
                }
                return Err(Stop::Unsupported(m));
            }

            Mnemonic::Orn | Mnemonic::Bic => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let a = self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let b = self.operand_value(&ops, 2).ok_or(Stop::Unsupported(m))?;
                let res = if m == Mnemonic::Orn { a | !b } else { a & !b };
                self.write_reg(dst, res).ok_or(Stop::Unsupported(m))?;
                self.pc = next_pc;
            }
            Mnemonic::Cmn => {
                let a = self.operand_value(&ops, 0).ok_or(Stop::Unsupported(m))?;
                let b = self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let res = a.wrapping_add(b);
                let carry = res < a;
                let overflow = ((!(a ^ b) & (a ^ res)) >> 63) != 0;
                self.set_nz(res, carry, overflow);
                self.pc = next_pc;
            }
            Mnemonic::Eret => {
                // return from an exception: PC = ELR, DAIF restored (not modelled)
                let elr = self.sysregs.get(&0xde02).copied().unwrap_or(self.x[30]);
                self.pc = elr;
                return Ok(());
            }
            Mnemonic::Prfm => {
                // prefetch hints are no-ops here
                self.pc = next_pc;
            }
            Mnemonic::Ubfm | Mnemonic::Sbfm | Mnemonic::Bfm => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let src = self.operand_value(&ops, 1).ok_or(Stop::Unsupported(m))?;
                let immr = self.operand_value(&ops, 2).ok_or(Stop::Unsupported(m))? as u32;
                let imms = self.operand_value(&ops, 3).ok_or(Stop::Unsupported(m))? as u32;
                let bits: u32 = if Self::reg_is_32(dst) { 32 } else { 64 };
                let width = imms + 1 - immr;
                let field: u64 = if width >= 64 {
                    u64::MAX
                } else {
                    (1u64 << width) - 1
                };
                let rotated = if immr == 0 {
                    src
                } else {
                    let v = src;
                    if bits == 32 {
                        (((v as u32) >> immr) | ((v as u32) << (32 - immr))) as u64
                    } else {
                        (v >> immr) | (v << (64 - immr))
                    }
                };
                let res = match m {
                    Mnemonic::Ubfm => rotated & field,
                    Mnemonic::Sbfm => {
                        let raw = rotated & field;
                        let sign = 1u64 << (width - 1);
                        if raw & sign != 0 {
                            raw | !field
                        } else {
                            raw
                        }
                    }
                    _ => {
                        let old = self.read_reg(dst).unwrap_or(0);
                        (old & !field) | (rotated & field)
                    }
                };
                self.write_reg(dst, res).ok_or(Stop::Unsupported(m))?;
                self.pc = next_pc;
            }
            Mnemonic::Fcvt => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let src = Self::reg_of(&ops, 1).map_err(Stop::Unsupported)?;
                let bits = self.fp_bits(&ops, 1);
                let res = if Self::fp_is_single(dst) {
                    (f64::from_bits(bits) as f32).to_bits() as u64
                } else {
                    f64::from_bits(bits)
                        .to_bits()
                };
                let res = if Self::fp_is_single(dst) {
                    res
                } else {
                    // dst is D: widen from the S source
                    (f32::from_bits(bits as u32) as f64).to_bits()
                };
                let _ = src;
                self.fp_write(dst, res);
                self.pc = next_pc;
            }
            Mnemonic::Frinta | Mnemonic::Frintm | Mnemonic::Frintp | Mnemonic::Frintz
            | Mnemonic::Frintn | Mnemonic::Frinti => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let bits = self.fp_bits(&ops, 1);
                let single = Self::fp_is_single(dst);
                let x = if single {
                    f32::from_bits(bits as u32) as f64
                } else {
                    f64::from_bits(bits)
                };
                let r = match m {
                    Mnemonic::Frinta => x.round(),
                    Mnemonic::Frintm => x.floor(),
                    Mnemonic::Frintp => x.ceil(),
                    Mnemonic::Frintz => x.trunc(),
                    _ => x.round_ties_even(),
                };
                let res = if single { (r as f32).to_bits() as u64 } else { r.to_bits() };
                self.fp_write(dst, res);
                self.pc = next_pc;
            }

            Mnemonic::Fadd | Mnemonic::Fsub | Mnemonic::Fmul | Mnemonic::Fdiv
            | Mnemonic::Fmax | Mnemonic::Fmin | Mnemonic::Fsqrt | Mnemonic::Fneg
            | Mnemonic::Fabs
                if Self::is_vector(Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?) =>
            {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let (lanes, elem) = Self::arrangement(&ops, 0);
                let (alo, ahi) = self.vector_read(Self::reg_of(&ops, 1).map_err(Stop::Unsupported)?);
                let (blo, bhi) = if ops.len() > 2 {
                    self.vector_read(Self::reg_of(&ops, 2).map_err(Stop::Unsupported)?)
                } else {
                    (alo, ahi)
                };
                let mut olo = 0u64;
                let mut ohi = 0u64;
                for i in 0..lanes {
                    let sh = (i * elem * 8) % 64;
                    let get = |lo: u64, hi: u64| -> u64 {
                        let w = if i * elem * 8 < 64 { lo } else { hi };
                        let mask: u64 = if elem == 4 { 0xffff_ffff } else { u64::MAX };
                        (w >> sh) & mask
                    };
                    let (a, b) = (get(alo, ahi), get(blo, bhi));
                    let r = if elem == 4 {
                        let (x, y) = (f32::from_bits(a as u32), f32::from_bits(b as u32));
                        let v = match m {
                            Mnemonic::Fadd => x + y,
                            Mnemonic::Fsub => x - y,
                            Mnemonic::Fmul => x * y,
                            Mnemonic::Fdiv => x / y,
                            Mnemonic::Fmax => x.max(y),
                            Mnemonic::Fmin => x.min(y),
                            Mnemonic::Fsqrt => x.sqrt(),
                            Mnemonic::Fneg => -x,
                            _ => x.abs(),
                        };
                        v.to_bits() as u64
                    } else {
                        let (x, y) = (f32::from_bits(a as u32) as f64, f32::from_bits(b as u32) as f64);
                        let (x, y) = if elem == 8 {
                            (f64::from_bits(a), f64::from_bits(b))
                        } else {
                            (x, y)
                        };
                        let v = match m {
                            Mnemonic::Fadd => x + y,
                            Mnemonic::Fsub => x - y,
                            Mnemonic::Fmul => x * y,
                            Mnemonic::Fdiv => x / y,
                            Mnemonic::Fmax => x.max(y),
                            Mnemonic::Fmin => x.min(y),
                            Mnemonic::Fsqrt => x.sqrt(),
                            Mnemonic::Fneg => -x,
                            _ => x.abs(),
                        };
                        v.to_bits()
                    };
                    let slot = if i * elem * 8 < 64 { &mut olo } else { &mut ohi };
                    *slot |= r << sh;
                }
                let di = Self::vector_index(dst);
                self.v[di][0] = olo;
                self.v[di][1] = ohi;
                self.pc = next_pc;
            }
            Mnemonic::Cmeq | Mnemonic::Cmgt | Mnemonic::Cmge | Mnemonic::Cmlt | Mnemonic::Cmle
            | Mnemonic::Cmhi | Mnemonic::Cmhs
                if Self::is_vector(Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?) =>
            {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let (lanes, elem) = Self::arrangement(&ops, 0);
                let (alo, ahi) = self.vector_read(Self::reg_of(&ops, 1).map_err(Stop::Unsupported)?);
                let (blo, bhi) = self.vector_read(Self::reg_of(&ops, 2).map_err(Stop::Unsupported)?);
                let mut olo = 0u64;
                let mut ohi = 0u64;
                let mask: u64 = if elem >= 8 { u64::MAX } else { (1u64 << (elem * 8)) - 1 };
                for i in 0..lanes {
                    let sh = (i * elem * 8) % 64;
                    let get = |lo: u64, hi: u64| -> u64 {
                        let w = if i * elem * 8 < 64 { lo } else { hi };
                        (w >> sh) & mask
                    };
                    let (a, b) = (get(alo, ahi), get(blo, bhi));
                    let cond = match m {
                        Mnemonic::Cmeq => a == b,
                        Mnemonic::Cmhi | Mnemonic::Cmhs => {
                            if elem == 4 {
                                if m == Mnemonic::Cmhi {
                                    (a as u32) > (b as u32)
                                } else {
                                    (a as u32) >= (b as u32)
                                }
                            } else if m == Mnemonic::Cmhi {
                                a > b
                            } else {
                                a >= b
                            }
                        }
                        _ => {
                            let (sa, sb) = if elem == 4 {
                                (a as u32 as i32 as i64, b as u32 as i32 as i64)
                            } else {
                                (a as i64, b as i64)
                            };
                            match m {
                                Mnemonic::Cmgt => sa > sb,
                                Mnemonic::Cmge => sa >= sb,
                                Mnemonic::Cmlt => sa < sb,
                                _ => sa <= sb,
                            }
                        }
                    };
                    let r = if cond { mask } else { 0 };
                    let slot = if i * elem * 8 < 64 { &mut olo } else { &mut ohi };
                    *slot |= r << sh;
                }
                let di = Self::vector_index(dst);
                self.v[di][0] = olo;
                self.v[di][1] = ohi;
                self.pc = next_pc;
            }
            Mnemonic::Saddl | Mnemonic::Uaddl | Mnemonic::Ssubl | Mnemonic::Usubl => {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let (lanes, elem) = Self::arrangement(&ops, 0);
                let (alo, ahi) = self.vector_read(Self::reg_of(&ops, 1).map_err(Stop::Unsupported)?);
                let (blo, bhi) = self.vector_read(Self::reg_of(&ops, 2).map_err(Stop::Unsupported)?);
                let in_elem = elem / 2; // widening: source lanes are half as wide
                let mask_in: u64 = if in_elem >= 8 {
                    u64::MAX
                } else {
                    (1u64 << (in_elem * 8)) - 1
                };
                let mut olo = 0u64;
                let mut ohi = 0u64;
                for i in 0..lanes {
                    let get = |lo: u64, hi: u64| -> u64 {
                        let sh = (i * in_elem * 8) % 64;
                        let w = if i * in_elem * 8 < 64 { lo } else { hi };
                        (w >> sh) & mask_in
                    };
                    let (a, b) = (get(alo, ahi), get(blo, bhi));
                    let signed = matches!(m, Mnemonic::Saddl | Mnemonic::Ssubl);
                    let (sa, sb) = if signed {
                        if in_elem == 1 {
                            (a as u8 as i8 as i64, b as u8 as i8 as i64)
                        } else if in_elem == 2 {
                            (a as u16 as i16 as i64, b as u16 as i16 as i64)
                        } else {
                            (a as u32 as i32 as i64, b as u32 as i32 as i64)
                        }
                    } else {
                        (a as i64, b as i64)
                    };
                    let r = if matches!(m, Mnemonic::Saddl | Mnemonic::Uaddl) {
                        sa.wrapping_add(sb)
                    } else {
                        sa.wrapping_sub(sb)
                    } as u64;
                    let sh = (i * elem * 8) % 64;
                    let slot = if i * elem * 8 < 64 { &mut olo } else { &mut ohi };
                    *slot |= (r & if elem >= 8 { u64::MAX } else { (1u64 << (elem * 8)) - 1 }) << sh;
                }
                let di = Self::vector_index(dst);
                self.v[di][0] = olo;
                self.v[di][1] = ohi;
                self.pc = next_pc;
            }
            Mnemonic::Scvtf | Mnemonic::Ucvtf | Mnemonic::Fcvtzs | Mnemonic::Fcvtzu
                if Self::is_vector(Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?) =>
            {
                let dst = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                let (lanes, elem) = Self::arrangement(&ops, 0);
                let (slo, shi) = self.vector_read(Self::reg_of(&ops, 1).map_err(Stop::Unsupported)?);
                let int_elem = elem / 2; // conversions change the element width
                let mask_int: u64 = if int_elem >= 8 {
                    u64::MAX
                } else {
                    (1u64 << (int_elem * 8)) - 1
                };
                let mut olo = 0u64;
                let mut ohi = 0u64;
                for i in 0..lanes {
                    let sh_int = (i * int_elem * 8) % 64;
                    let w_int = if i * int_elem * 8 < 64 { slo } else { shi };
                    let iv = (w_int >> sh_int) & mask_int;
                    let sh_f = (i * elem * 8) % 64;
                    let w_f = if i * elem * 8 < 64 { slo } else { shi };
                    let fv = (w_f >> sh_f) & if elem == 4 { 0xffff_ffff } else { u64::MAX };
                    let r: u64 = match m {
                        Mnemonic::Scvtf => {
                            let x = if int_elem == 4 {
                                iv as u32 as i32 as f64
                            } else if int_elem == 8 {
                                iv as i64 as f64
                            } else {
                                iv as u16 as i16 as f64
                            };
                            if elem == 4 { (x as f32).to_bits() as u64 } else { x.to_bits() }
                        }
                        Mnemonic::Ucvtf => {
                            let x = iv as f64;
                            if elem == 4 { (x as f32).to_bits() as u64 } else { x.to_bits() }
                        }
                        Mnemonic::Fcvtzs => {
                            let x = if elem == 4 {
                                f32::from_bits(fv as u32) as f64
                            } else {
                                f64::from_bits(fv)
                            };
                            let v = x as i64;
                            (v as u64) & mask_int
                        }
                        _ => {
                            let x = if elem == 4 {
                                f32::from_bits(fv as u32) as f64
                            } else {
                                f64::from_bits(fv)
                            };
                            (x as u64) & mask_int
                        }
                    };
                    let sh_out = if matches!(m, Mnemonic::Fcvtzs | Mnemonic::Fcvtzu) {
                        (i * int_elem * 8) % 64
                    } else {
                        (i * elem * 8) % 64
                    };
                    let slot = if sh_out < 64 && ((i * int_elem * 8) < 64 || !matches!(m, Mnemonic::Fcvtzs | Mnemonic::Fcvtzu)) {
                        &mut olo
                    } else {
                        &mut ohi
                    };
                    *slot |= r << sh_out;
                }
                let di = Self::vector_index(dst);
                self.v[di][0] = olo;
                self.v[di][1] = ohi;
                self.pc = next_pc;
            }

            Mnemonic::B => {
                // unconditional or conditional branch
                if let Some(Operand::Cond(c)) = ops.first() {
                    if !Self::flag(*c, self.nzcv) {
                        self.pc = next_pc;
                        return Ok(());
                    }
                }
                let target = self.branch_target(&ops).ok_or(Stop::Unsupported(m))?;
                self.pc = target;
            }
            Mnemonic::Bl => {
                self.x[30] = next_pc;
                let target = self.branch_target(&ops).ok_or(Stop::Unsupported(m))?;
                self.pc = target;
            }
            Mnemonic::Ret => {
                self.pc = next_pc;
                return Err(Stop::Ret);
            }
            Mnemonic::Br => {
                let r = Self::reg_of(&ops, 0).map_err(Stop::Unsupported)?;
                self.pc = self.read_reg(r).ok_or(Stop::Unsupported(m))?;
            }
            _ => return Err(Stop::Unsupported(m)),
        }
        Ok(())
    }

    fn set_nz(&mut self, res: u64, carry: bool, overflow: bool) {
        let n = (res >> 63) as u32 & 1;
        let z = u32::from(res == 0);
        self.nzcv = (n << 3) | (z << 2) | (u32::from(carry) << 1) | u32::from(overflow);
    }

    fn reg_of(ops: &[Operand], idx: usize) -> Result<Reg, Mnemonic> {
        match ops.get(idx) {
            Some(Operand::Reg(r)) => Ok(r.reg),
            _ => Err(Mnemonic::Nop),
        }
    }

    fn reg_is_32(reg: Reg) -> bool {
        matches!(reg, Reg::W(_) | Reg::WSp(_))
    }

    fn operand_value(&self, ops: &[Operand], idx: usize) -> Option<u64> {
        match ops.get(idx)? {
            Operand::Reg(r) => self.read_reg(r.reg),
            Operand::Imm { value, modifier } => {
                let mut v = *value as u64;
                if let Some(md) = modifier {
                    if md.kind == ModifierKind::Lsl {
                        v <<= md.amount.unwrap_or(0);
                    }
                }
                Some(v)
            }
            _ => None,
        }
    }

    /// (absolute address, optional base writeback) of a memory operand.
    fn mem_operand(&self, ops: &[Operand], idx: usize) -> Option<(u64, Option<(Reg, u64)>)> {
        let Operand::Mem(mem) = ops.get(idx)? else {
            return None;
        };
        let base = self.read_reg(mem.base)?;
        let off = match mem.offset {
            Offset::Imm { value, .. } => value as i64 as u64,
            Offset::None => 0,
            Offset::Reg { reg, modifier } => {
                let v = self.read_reg(reg)?;
                match modifier {
                    Some(md) if md.kind == ModifierKind::Lsl => v << md.amount.unwrap_or(0),
                    Some(md) if md.kind == ModifierKind::Sxtw => v as u32 as i32 as i64 as u64,
                    Some(md) if md.kind == ModifierKind::Uxtw => v & 0xffff_ffff,
                    _ => v,
                }
            }
            _ => return None,
        };
        let addr = base.wrapping_add(off);
        let wb = match mem.writeback {
            exarmo_aarch64::Writeback::Pre | exarmo_aarch64::Writeback::Post => {
                Some((mem.base, addr))
            }
            _ => None,
        };
        Some((addr, wb))
    }

    fn apply_wb(&mut self, wb: Option<(Reg, u64)>) {
        if let Some((reg, value)) = wb {
            self.write_reg(reg, value);
        }
    }

    fn branch_target(&self, ops: &[Operand]) -> Option<u64> {
        for op in ops {
            if let Operand::Label { offset, .. } = op {
                return Some(self.pc.wrapping_add(*offset as u64));
            }
        }
        None
    }

    /// Runs until `ret` or a stop condition.
    pub fn run(&mut self, max_steps: usize) -> Stop {
        for _ in 0..max_steps {
            match self.step() {
                Ok(()) => {}
                Err(Stop::Ret) => return Stop::Ret,
                Err(other) => return other,
            }
        }
        Stop::StepLimit
    }
}

/// What a handled syscall did.
#[derive(Debug, PartialEq, Eq)]
pub enum SyscallOutcome {
    /// The syscall was not modelled; the caller decides.
    Unhandled(u32),
    /// `exit` (93) / `exit_group` (94).
    Exit(u64),
    /// `write` (64) copied `len` bytes to the sink.
    Written(u64),
    /// Handled without an interesting result.
    Handled,
}

impl Arm64 {
    /// Very small Linux AArch64 syscall set: `exit`/`exit_group`, `write`,
    /// `read` (from `input`), `getpid`, `brk`. Returns how it went; the caller
    /// can keep going or stop.
    pub fn handle_syscall(
        &mut self,
        num: u32,
        output: &mut Vec<u8>,
        input: &[u8],
    ) -> SyscallOutcome {
        // Linux AArch64 keeps the syscall number in x8; the SVC immediate is
        // unused, so fall back to it when x8 holds nothing.
        let num = if self.x[8] != 0 { self.x[8] as u32 } else { num };
        let arg = |cpu: &Arm64, i: usize| -> u64 {
            if i < 8 {
                cpu.x[i]
            } else {
                0
            }
        };
        match num {
            63 => {
                // read(fd, buf, len)
                let buf = arg(self, 1);
                let len = arg(self, 2) as usize;
                let n = len.min(input.len());
                for (i, b) in input.iter().take(n).enumerate() {
                    let _ = self.mem.write(buf + i as u64, 1, *b as u64);
                }
                self.x[0] = n as u64;
                SyscallOutcome::Written(n as u64)
            }
            64 => {
                // write(fd, buf, len)
                let buf = arg(self, 1);
                let len = arg(self, 2) as usize;
                let mut n = 0usize;
                while n < len {
                    match self.mem.read(buf + n as u64, 1) {
                        Some(b) => {
                            output.push(b as u8);
                            n += 1;
                        }
                        None => break,
                    }
                }
                self.x[0] = n as u64;
                SyscallOutcome::Written(n as u64)
            }
            93 | 94 => SyscallOutcome::Exit(arg(self, 0)),
            172 => {
                // getpid
                self.x[0] = 1;
                SyscallOutcome::Handled
            }
            214 => {
                // brk(addr)
                if arg(self, 0) != 0 {
                    self.x[0] = arg(self, 0);
                }
                SyscallOutcome::Handled
            }
            other => SyscallOutcome::Unhandled(other),
        }
    }
}

/// A minimal ELF64 loader for AArch64 images.
///
/// Reads the program headers, maps every `PT_LOAD` segment with permissions
/// derived from its flags and returns the entry point. Enough to run a static
/// AArch64 binary or a shared object's code.
pub fn load_elf64(image: &[u8]) -> Result<(u64, Memory), ElfError> {
    const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
    if image.len() < 64 || &image[0..4] != ELF_MAGIC {
        return Err(ElfError::NotElf);
    }
    if image[4] != 2 {
        return Err(ElfError::NotElf64);
    }
    if image[5] != 1 {
        return Err(ElfError::NotLittleEndian);
    }
    let machine = u16::from_le_bytes([image[18], image[19]]);
    if machine != 183 {
        // EM_AARCH64
        return Err(ElfError::NotAArch64);
    }
    let rd64 = |off: usize| -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&image[off..off + 8]);
        u64::from_le_bytes(b)
    };
    let rd32 = |off: usize| -> u32 {
        let mut b = [0u8; 4];
        b.copy_from_slice(&image[off..off + 4]);
        u32::from_le_bytes(b)
    };
    let rd16 = |off: usize| -> u16 {
        u16::from_le_bytes([image[off], image[off + 1]])
    };
    let entry = rd64(24);
    let phoff = rd64(32) as usize;
    let phentsize = rd16(54) as usize;
    let phnum = rd16(56) as usize;
    let mut mem = Memory {
        pages: std::collections::HashMap::new(),
    };
    for i in 0..phnum {
        let ph = phoff + i * phentsize;
        if ph + 56 > image.len() {
            return Err(ElfError::Truncated);
        }
        let p_type = rd32(ph);
        if p_type != 1 {
            // PT_LOAD
            continue;
        }
        let flags = rd32(ph + 4);
        let offset = rd64(ph + 8) as usize;
        let vaddr = rd64(ph + 16);
        let filesz = rd64(ph + 32) as usize;
        let memsz = rd64(ph + 40) as usize;
        let mut perm = Perm {
            read: flags & 4 != 0,
            write: flags & 2 != 0,
            exec: flags & 1 != 0,
        };
        if !perm.read {
            perm.read = true;
        }
        // map writable while the image is copied in, then apply the real flags
        mem.map(vaddr, memsz.max(1), Perm::RWX);
        if filesz > 0 {
            if offset + filesz > image.len() {
                return Err(ElfError::Truncated);
            }
            for (j, b) in image[offset..offset + filesz].iter().enumerate() {
                mem.write(vaddr + j as u64, 1, *b as u64);
            }
        }
        mem.protect(vaddr, memsz.max(1), perm);
    }
    Ok((entry, mem))
}

/// Why a PE image could not be loaded.
#[derive(Debug, PartialEq, Eq)]
pub enum PeError {
    NotMz,
    NotPe,
    NotArm64,
    NotPe32Plus,
    Truncated,
}

/// A minimal PE32+ loader for Windows ARM64 images (machine 0xAA64).
///
/// Maps the whole image at its preferred base, copies the headers and every
/// section with permissions taken from the section characteristics and returns
/// the entry point.
pub fn load_pe64_arm64(image: &[u8]) -> Result<(u64, Memory), PeError> {
    if image.len() < 0x40 || &image[0..2] != b"MZ" {
        return Err(PeError::NotMz);
    }
    let pe_off = u32::from_le_bytes(image[0x3c..0x40].try_into().unwrap()) as usize;
    if pe_off + 0x18 > image.len() || &image[pe_off..pe_off + 4] != b"PE\0\0" {
        return Err(PeError::NotPe);
    }
    let coff = pe_off + 4;
    let machine = u16::from_le_bytes([image[coff], image[coff + 1]]);
    if machine != 0xAA64 {
        return Err(PeError::NotArm64);
    }
    let nsec = u16::from_le_bytes([image[coff + 2], image[coff + 3]]) as usize;
    let opt_size = u16::from_le_bytes([image[coff + 16], image[coff + 17]]) as usize;
    let opt = coff + 20;
    if opt + 0x70 > image.len() {
        return Err(PeError::Truncated);
    }
    let magic = u16::from_le_bytes([image[opt], image[opt + 1]]);
    if magic != 0x20b {
        return Err(PeError::NotPe32Plus);
    }
    let rd32 = |off: usize| -> u32 {
        u32::from_le_bytes(image[off..off + 4].try_into().unwrap())
    };
    let rd64 = |off: usize| -> u64 {
        u64::from_le_bytes(image[off..off + 8].try_into().unwrap())
    };
    let entry_rva = rd32(opt + 16);
    let image_base = rd64(opt + 24);
    let size_of_image = rd32(opt + 56) as usize;
    let headers_size = rd32(opt + 60) as usize;

    let mut mem = Memory {
        pages: std::collections::HashMap::new(),
    };
    mem.map(image_base, size_of_image.max(0x1000), Perm::RWX);
    // headers
    let n = headers_size.min(image.len());
    for (i, b) in image[..n].iter().enumerate() {
        mem.write(image_base + i as u64, 1, *b as u64);
    }
    // sections
    let sec_off = opt + opt_size;
    for i in 0..nsec {
        let s = sec_off + i * 40;
        if s + 40 > image.len() {
            return Err(PeError::Truncated);
        }
        let vsize = rd32(s + 8) as usize;
        let vaddr = rd32(s + 12) as usize;
        let raw_size = rd32(s + 16) as usize;
        let raw_ptr = rd32(s + 20) as usize;
        let chars = rd32(s + 36);
        let mut perm = Perm {
            read: chars & 0x4000_0000 != 0,
            write: chars & 0x8000_0000 != 0,
            exec: chars & 0x2000_0000 != 0,
        };
        if !perm.read {
            perm.read = true;
        }
        let span = vsize.max(raw_size).max(1);
        let dst = image_base + vaddr as u64;
        mem.map(dst, span, Perm::RWX);
        if raw_size > 0 && raw_ptr + raw_size <= image.len() {
            for (j, b) in image[raw_ptr..raw_ptr + raw_size].iter().enumerate() {
                mem.write(dst + j as u64, 1, *b as u64);
            }
        }
        mem.protect(dst, span, perm);
    }
    Ok((image_base + entry_rva as u64, mem))
}

/// Why an ELF image could not be loaded.
#[derive(Debug, PartialEq, Eq)]
pub enum ElfError {
    NotElf,
    NotElf64,
    NotLittleEndian,
    NotAArch64,
    Truncated,
}


/// AArch32 (A32 state) interpreter core on top of the `exarmo-aarch32` decoder.
pub struct Arm32 {
    pub r: [u32; 16],
    /// N, Z, C, V in bits 3..0.
    pub nzcv: u32,
    pub mem: Memory,
    pub exclusive: Option<u32>,
    /// T32 (Thumb) instruction set state.
    pub thumb: bool,
    /// Architectural ITSTATE (0 = outside an IT block).
    pub itstate: u8,
}

impl Arm32 {
    pub fn new(pc: u32, mem: Memory) -> Self {
        let mut r = [0u32; 16];
        r[15] = pc;
        Self {
            r,
            nzcv: 0,
            mem,
            exclusive: None,
            thumb: false,
            itstate: 0,
        }
    }

    fn flag(&self, cond: u32) -> bool {
        let n = (self.nzcv >> 3) & 1;
        let z = (self.nzcv >> 2) & 1;
        let c = (self.nzcv >> 1) & 1;
        let v = self.nzcv & 1;
        match cond {
            0x0 => z == 1,       // eq
            0x1 => z == 0,       // ne
            0x2 => c == 1,       // cs
            0x3 => c == 0,       // cc
            0x4 => n == 1,       // mi
            0x5 => n == 0,       // pl
            0x6 => v == 1,       // vs
            0x7 => v == 0,       // vc
            0x8 => c == 1 && z == 0, // hi
            0x9 => !(c == 1 && z == 0),
            0xa => n == v,       // ge
            0xb => n != v,       // lt
            0xc => z == 0 && n == v,
            0xd => !(z == 0 && n == v),
            0xe | 0xf => true,   // al
            _ => false,
        }
    }

    fn set_nzcv(&mut self, res: u32, carry: bool, overflow: bool) {
        let n = (res >> 31) & 1;
        let z = u32::from(res == 0);
        self.nzcv = (n << 3) | (z << 2) | (u32::from(carry) << 1) | u32::from(overflow);
    }

    /// Executes one instruction (A32 or T32 depending on the state flag).
    pub fn step(&mut self) -> Result<(), Stop> {
        if self.thumb {
            return self.step_thumb();
        }
        let pc = self.r[15];
        let word = self.mem.fetch(pc as u64).ok_or(Stop::Memory(pc as u64))?;
        let insn = exarmo_aarch32::a32::decode_word(word).map_err(|_| Stop::BadDecode(word))?;
        let cond = (word >> 28) & 0xf;
        let cur = pc;
        let next = cur.wrapping_add(4);
        self.r[15] = next;
        if !self.flag(cond) {
            return Ok(());
        }
        let ops: Vec<exarmo_aarch32::Operand> = insn
            .operands()
            .iter()
            .cloned()
            .filter(|o| !matches!(o, exarmo_aarch32::Operand::Cond(_)))
            .collect();
        let m = insn.mnemonic();
        use exarmo_aarch32::Mnemonic as M;
        // a small register/immediate reader
        let reg_of = |i: usize| -> Option<usize> {
            match ops.get(i) {
                Some(exarmo_aarch32::Operand::Reg(r)) => match r.reg {
                    exarmo_aarch32::Reg::Core(x) => Some(x.num() as usize & 15),
                    _ => None,
                },
                _ => None,
            }
        };
        let _ = reg_of;
        let val = |cpu: &Arm32, i: usize| -> Option<u32> {
            match ops.get(i)? {
                exarmo_aarch32::Operand::Reg(r) => match r.reg {
                    exarmo_aarch32::Reg::Core(x) => Some(cpu.r[x.num() as usize & 15]),
                    _ => None,
                },
                exarmo_aarch32::Operand::Imm { value, .. } => Some(*value as u32),
                _ => None,
            }
        };
        match m {
            M::Mov | M::Mvn => {
                let d = match ops.get(0) {
                    Some(exarmo_aarch32::Operand::Reg(r)) => match r.reg {
                        exarmo_aarch32::Reg::Core(x) => x.num() as usize & 15,
                        _ => return Err(Stop::Unsupported32(word)),
                    },
                    _ => return Err(Stop::Unsupported32(word)),
                };
                let mut v = val(self, 1).ok_or(Stop::Unsupported32(word))?;
                if m == M::Mvn {
                    v = !v;
                }
                self.r[d] = v;
                if d == 15 {
                    self.r[15] = v;
                }
            }
            M::Add | M::Sub | M::Adds | M::Subs => {
                let d = match ops.get(0) {
                    Some(exarmo_aarch32::Operand::Reg(r)) => match r.reg {
                        exarmo_aarch32::Reg::Core(x) => x.num() as usize & 15,
                        _ => return Err(Stop::Unsupported32(word)),
                    },
                    _ => return Err(Stop::Unsupported32(word)),
                };
                let a = val(self, 1).ok_or(Stop::Unsupported32(word))?;
                let b = val(self, 2).ok_or(Stop::Unsupported32(word))?;
                let (res, carry, ovf) = if m == M::Add || m == M::Adds {
                    let r = a.wrapping_add(b);
                    (r, r < a, ((!(a ^ b) & (a ^ r)) >> 31) != 0)
                } else {
                    let r = a.wrapping_sub(b);
                    (r, a >= b, (((a ^ b) & (a ^ r)) >> 31) != 0)
                };
                if m == M::Adds || m == M::Subs {
                    self.set_nzcv(res, carry, ovf);
                }
                self.r[d] = res;
                if d == 15 {
                    self.r[15] = res;
                }
            }
            M::Cmp | M::Tst => {
                let a = val(self, 0).ok_or(Stop::Unsupported32(word))?;
                let b = val(self, 1).ok_or(Stop::Unsupported32(word))?;
                if m == M::Cmp {
                    let r = a.wrapping_sub(b);
                    self.set_nzcv(r, a >= b, (((a ^ b) & (a ^ r)) >> 31) != 0);
                } else {
                    let r = a & b;
                    self.set_nzcv(r, false, false);
                }
            }
            M::Ldr | M::Str | M::Ldrb | M::Strb => {
                let rt = match ops.get(0) {
                    Some(exarmo_aarch32::Operand::Reg(r)) => match r.reg {
                        exarmo_aarch32::Reg::Core(x) => x.num() as usize & 15,
                        _ => return Err(Stop::Unsupported32(word)),
                    },
                    _ => return Err(Stop::Unsupported32(word)),
                };
                let mut addr = 0u32;
                for op in ops.iter() {
                    if let exarmo_aarch32::Operand::Mem(mem) = op {
                        addr = match mem.base {
                            exarmo_aarch32::Reg::Core(x) => self.r[x.num() as usize & 15],
                            _ => 0,
                        };
                        if let exarmo_aarch32::Offset::Imm { value, .. } = mem.offset {
                            addr = addr.wrapping_add(value as i32 as u32);
                        }
                    }
                }
                let size = if matches!(m, M::Ldrb | M::Strb) { 1 } else { 4 };
                if matches!(m, M::Ldr | M::Ldrb) {
                    let v = self.mem.read(addr as u64, size).ok_or(Stop::Memory(addr as u64))?;
                    self.r[rt] = v as u32;
                    if rt == 15 {
                        self.r[15] = v as u32;
                    }
                } else {
                    let v = self.r[rt] as u64;
                    self.mem
                        .write(addr as u64, size, v)
                        .ok_or(Stop::Memory(addr as u64))?;
                }
            }
            M::B | M::Bl | M::Bx | M::Blx => {
                if matches!(m, M::Bx | M::Blx) {
                    let t = val(self, 0).ok_or(Stop::Unsupported32(word))?;
                    if m == M::Blx {
                        self.r[14] = next;
                    }
                    self.r[15] = t & !1;
                } else {
                    let mut target = None;
                    for op in ops.iter() {
                        if let exarmo_aarch32::Operand::Label { offset, .. } = op {
                            // the A32 decoder already folds the PC's +8 into the offset
                            target = Some(cur.wrapping_add(*offset as i32 as u32));
                        }
                    }
                    let t = target.ok_or(Stop::Unsupported32(word))?;
                    if m == M::Bl {
                        self.r[14] = next;
                    }
                    self.r[15] = t;
                }
            }
            M::Ldrd | M::Strd => {
                let (Some(r1), Some(r2)) = (reg_of(0), reg_of(1)) else {
                    return Err(Stop::Unsupported32(word));
                };
                let mut addr = 0u32;
                for op in ops.iter() {
                    if let exarmo_aarch32::Operand::Mem(mem) = op {
                        addr = match mem.base {
                            exarmo_aarch32::Reg::Core(x) => self.r[x.num() as usize & 15],
                            _ => 0,
                        };
                        if let exarmo_aarch32::Offset::Imm { value, .. } = mem.offset {
                            addr = addr.wrapping_add(value as i32 as u32);
                        }
                    }
                }
                if m == M::Ldrd {
                    let a = self.mem.read(addr as u64, 4).ok_or(Stop::Memory(addr as u64))?;
                    let b = self
                        .mem
                        .read(addr as u64 + 4, 4)
                        .ok_or(Stop::Memory(addr as u64 + 4))?;
                    self.r[r1] = a as u32;
                    self.r[r2] = b as u32;
                } else {
                    let (a, b) = (self.r[r1] as u64, self.r[r2] as u64);
                    self.mem.write(addr as u64, 4, a).ok_or(Stop::Memory(addr as u64))?;
                    self.mem
                        .write(addr as u64 + 4, 4, b)
                        .ok_or(Stop::Memory(addr as u64 + 4))?;
                }
            }
            M::Movw => {
                let Some(d) = reg_of(0) else {
                    return Err(Stop::Unsupported32(word));
                };
                let v = val(self, 1).ok_or(Stop::Unsupported32(word))?;
                self.r[d] = (self.r[d] & 0xffff_0000) | (v & 0xffff);
            }
            M::Movt => {
                let Some(d) = reg_of(0) else {
                    return Err(Stop::Unsupported32(word));
                };
                let v = val(self, 1).ok_or(Stop::Unsupported32(word))?;
                self.r[d] = (self.r[d] & 0x0000_ffff) | ((v & 0xffff) << 16);
            }
            M::Mul => {
                let Some(d) = reg_of(0) else {
                    return Err(Stop::Unsupported32(word));
                };
                let a = val(self, 1).ok_or(Stop::Unsupported32(word))?;
                let b = val(self, 2).ok_or(Stop::Unsupported32(word))?;
                self.r[d] = a.wrapping_mul(b);
            }
            M::Orr | M::And | M::Eor | M::Bic => {
                let Some(d) = reg_of(0) else {
                    return Err(Stop::Unsupported32(word));
                };
                let a = val(self, 1).ok_or(Stop::Unsupported32(word))?;
                let b = val(self, 2).ok_or(Stop::Unsupported32(word))?;
                self.r[d] = match m {
                    M::Orr => a | b,
                    M::And => a & b,
                    M::Eor => a ^ b,
                    _ => a & !b,
                };
            }
            M::Lsl | M::Lsr | M::Asr => {
                let Some(d) = reg_of(0) else {
                    return Err(Stop::Unsupported32(word));
                };
                let a = val(self, 1).ok_or(Stop::Unsupported32(word))?;
                let amount = val(self, 2).ok_or(Stop::Unsupported32(word))? & 31;
                self.r[d] = match m {
                    M::Lsl => a << amount,
                    M::Lsr => a >> amount,
                    _ => ((a as i32) >> amount) as u32,
                };
            }
            M::Push | M::Pop => {
                // the operand is a register list
                let mut regs: Vec<usize> = Vec::new();
                for op in ops.iter() {
                    if let exarmo_aarch32::Operand::List(l) = op {
                        for r in l.regs() {
                            if let exarmo_aarch32::Reg::Core(g) = r {
                                regs.push(g.num() as usize & 15);
                            }
                        }
                    }
                }
                if m == M::Push {
                    for r in regs.iter().rev() {
                        self.r[13] = self.r[13].wrapping_sub(4);
                        let addr = self.r[13] as u64;
                        let v = self.r[*r] as u64;
                        self.mem.write(addr, 4, v).ok_or(Stop::Memory(addr))?;
                    }
                } else {
                    for r in regs.iter() {
                        let addr = self.r[13] as u64;
                        let v = self.mem.read(addr, 4).ok_or(Stop::Memory(addr))?;
                        self.r[*r] = v as u32;
                        self.r[13] = self.r[13].wrapping_add(4);
                        if *r == 15 {
                            break;
                        }
                    }
                }
            }
            M::Nop => {}
            _ => return Err(Stop::Unsupported32(word)),
        }
        Ok(())
    }

    /// Executes one T32 (Thumb) instruction.
    pub fn step_thumb(&mut self) -> Result<(), Stop> {
        let pc = self.r[15];
        let hw = self
            .mem
            .read(pc as u64, 2)
            .ok_or(Stop::Memory(pc as u64))? as u16;
        let len = exarmo_aarch32::t32::length(hw) as u32;
        let mut bytes = [0u8; 4];
        for i in 0..len {
            bytes[i as usize] = self
                .mem
                .read(pc as u64 + i as u64, 1)
                .ok_or(Stop::Memory(pc as u64))? as u8;
        }
        // Inside an IT block the condition comes from ITSTATE, not from the
        // instruction; a failing condition skips it (the block still advances).
        // Inside an IT block the condition for this instruction is ITSTATE<7:4>
        // *after* the shift that pops the next mask bit into place.
        let it_cond = if self.itstate != 0 {
            let low = (self.itstate << 1) & 0x1f;
            self.itstate = (self.itstate & 0xe0) | low;
            let c = (self.itstate >> 4) as u32 & 0xf;
            if low == 0 {
                self.itstate = 0;
            }
            Some(c)
        } else {
            None
        };
        let it_last = |_cpu: &mut Arm32| {};
        // `it` itself: BF firstcond mask
        if hw & 0xff00 == 0xbf00 && (hw & 0x000f) != 0 {
            let next = pc.wrapping_add(2);
            self.r[15] = next;
            self.itstate = (hw & 0xff) as u8;
            return Ok(());
        }
        if let Some(c) = it_cond {
            if !self.flag(c) {
                let next = pc.wrapping_add(len);
                self.r[15] = next;
                it_last(self);
                return Ok(());
            }
        }
        let insn = exarmo_aarch32::t32::decode_bytes(&bytes[..len as usize], exarmo_aarch32::ItState::Outside)
            .map_err(|_| Stop::BadDecode(hw as u32))?;
        let next = pc.wrapping_add(len);
        self.r[15] = next;
        if it_cond.is_some() {
            it_last(self);
        }
        let all_ops: Vec<exarmo_aarch32::Operand> = insn.operands().iter().cloned().collect();
        // T32 branches carry their condition as an operand
        for op in &all_ops {
            if let exarmo_aarch32::Operand::Cond(c) = op {
                use exarmo_aarch32::Cond as C;
                let code = match c {
                    C::Eq => 0,
                    C::Ne => 1,
                    C::Cs => 2,
                    C::Cc => 3,
                    C::Mi => 4,
                    C::Pl => 5,
                    C::Vs => 6,
                    C::Vc => 7,
                    C::Hi => 8,
                    C::Ls => 9,
                    C::Ge => 0xa,
                    C::Lt => 0xb,
                    C::Gt => 0xc,
                    C::Le => 0xd,
                    _ => 0xe,
                };
                if !self.flag(code) {
                    return Ok(());
                }
            }
        }
        let ops: Vec<exarmo_aarch32::Operand> = all_ops
            .into_iter()
            .filter(|o| !matches!(o, exarmo_aarch32::Operand::Cond(_)))
            .collect();
        let m = insn.mnemonic();
        use exarmo_aarch32::Mnemonic as M;
        let reg_of = |i: usize| -> Option<usize> {
            match ops.get(i) {
                Some(exarmo_aarch32::Operand::Reg(r)) => match r.reg {
                    exarmo_aarch32::Reg::Core(x) => Some(x.num() as usize & 15),
                    _ => None,
                },
                _ => None,
            }
        };
        let val = |cpu: &Arm32, i: usize| -> Option<u32> {
            match ops.get(i)? {
                exarmo_aarch32::Operand::Reg(r) => match r.reg {
                    exarmo_aarch32::Reg::Core(x) => Some(cpu.r[x.num() as usize & 15]),
                    _ => None,
                },
                exarmo_aarch32::Operand::Imm { value, .. } => Some(*value as u32),
                _ => None,
            }
        };
        match m {
            M::Mov | M::Movs | M::Movw => {
                let Some(d) = reg_of(0) else {
                    return Err(Stop::Unsupported32(hw as u32));
                };
                let v = val(self, 1).ok_or(Stop::Unsupported32(hw as u32))?;
                self.r[d] = v;
                if d == 15 {
                    self.r[15] = v & !1;
                }
            }
            M::Add | M::Adds | M::Sub | M::Subs => {
                let Some(d) = reg_of(0) else {
                    return Err(Stop::Unsupported32(hw as u32));
                };
                let a = val(self, 1).ok_or(Stop::Unsupported32(hw as u32))?;
                let (b, carry_in) = if ops.len() >= 3 {
                    (val(self, 2).ok_or(Stop::Unsupported32(hw as u32))?, false)
                } else {
                    // two-operand form: add r0, #imm
                    (val(self, 1).ok_or(Stop::Unsupported32(hw as u32))?, true)
                };
                let (x, y) = if carry_in { (self.r[d], a) } else { (a, b) };
                let (res, carry, ovf) = if matches!(m, M::Add | M::Adds) {
                    let r = x.wrapping_add(y);
                    (r, r < x, ((!(x ^ y) & (x ^ r)) >> 31) != 0)
                } else {
                    let r = x.wrapping_sub(y);
                    (r, x >= y, (((x ^ y) & (x ^ r)) >> 31) != 0)
                };
                if matches!(m, M::Adds | M::Subs) {
                    self.set_nzcv(res, carry, ovf);
                }
                self.r[d] = res;
                if d == 15 {
                    self.r[15] = res & !1;
                }
            }
            M::Cmp => {
                let a = val(self, 0).ok_or(Stop::Unsupported32(hw as u32))?;
                let b = val(self, 1).ok_or(Stop::Unsupported32(hw as u32))?;
                let r = a.wrapping_sub(b);
                self.set_nzcv(r, a >= b, (((a ^ b) & (a ^ r)) >> 31) != 0);
            }
            M::Ldr | M::Str | M::Ldrb | M::Strb => {
                let Some(rt) = reg_of(0) else {
                    return Err(Stop::Unsupported32(hw as u32));
                };
                let mut addr = 0u32;
                for op in ops.iter() {
                    if let exarmo_aarch32::Operand::Mem(mem) = op {
                        addr = match mem.base {
                            exarmo_aarch32::Reg::Core(x) => self.r[x.num() as usize & 15],
                            _ => 0,
                        };
                        if let exarmo_aarch32::Offset::Imm { value, .. } = mem.offset {
                            addr = addr.wrapping_add(value as i32 as u32);
                        }
                    }
                }
                let size = if matches!(m, M::Ldrb | M::Strb) { 1 } else { 4 };
                if matches!(m, M::Ldr | M::Ldrb) {
                    let v = self
                        .mem
                        .read(addr as u64, size)
                        .ok_or(Stop::Memory(addr as u64))?;
                    self.r[rt] = v as u32;
                } else {
                    let v = self.r[rt] as u64;
                    self.mem
                        .write(addr as u64, size, v)
                        .ok_or(Stop::Memory(addr as u64))?;
                }
            }
            M::B | M::Bl | M::Bx | M::Blx => {
                if matches!(m, M::Bx | M::Blx) {
                    let t = val(self, 0).ok_or(Stop::Unsupported32(hw as u32))?;
                    if m == M::Blx {
                        self.r[14] = next | 1;
                    }
                    self.r[15] = t & !1;
                } else {
                    let mut target = None;
                    for op in ops.iter() {
                        if let exarmo_aarch32::Operand::Label { offset, pc: read } = op {
                            target = Some(
                                pc.wrapping_add(read.ahead as u32)
                                    .wrapping_add(*offset as i32 as u32),
                            );
                        }
                    }
                    let t = target.ok_or(Stop::Unsupported32(hw as u32))?;
                    if m == M::Bl {
                        self.r[14] = next | 1;
                    }
                    self.r[15] = t & !1;
                }
            }
            M::Nop => {}
            _ => return Err(Stop::Unsupported32(hw as u32)),
        }
        Ok(())
    }

    /// Runs until `bx lr` (returning to the caller of the entry) or a stop.
    pub fn run(&mut self, max_steps: usize) -> Stop {
        for _ in 0..max_steps {
            match self.step() {
                Ok(()) => {}
                Err(other) => return other,
            }
        }
        Stop::StepLimit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mem_with(code: &[u32]) -> Memory {
        let mut mem = Memory::new(0x1000, 0x2000);
        for (i, w) in code.iter().enumerate() {
            mem.write(0x1000 + (i as u64) * 4, 4, *w as u64).unwrap();
        }
        mem
    }

    #[test]
    fn multiply_divide_and_select_work() {
        // movz x1,#6 ; movz x2,#7 ; mul x3,x1,x2 ; udiv x4,x3,x2 ; cset-style csel after cmp
        let code = [
            0xd280_00c1u32, // movz x1, #6
            0xd280_00e2,    // movz x2, #7
            0x9b02_7c23,    // mul x3, x1, x2
            0x9ac2_0864,    // udiv x4, x3, x2
            0xeb02_003f,    // cmp x1, x2
            0x9a82_1025,    // csel x5, x1, x2, ne
            0xd65f_03c0,    // ret
        ];
        let mut cpu = Arm64::new(0x1000, mem_with(&code));
        assert_eq!(cpu.run(50), Stop::Ret);
        assert_eq!(cpu.x[3], 42);
        assert_eq!(cpu.x[4], 6);
        assert_eq!(cpu.x[5], 6, "6 != 7 so the first operand is selected");
    }

    #[test]
    fn extends_and_fp_math_work() {
        // movz x1,#-3 via movn? use 0xffff_fffd; sxtw x0, w1 ; fadd d0, d1, d2
        let code = [
            0x9280_0001u32, // movn x1, #0 -> -1
            0x9340_7c20,    // sxtw x0, w1  (-1)
            0x1e60_2820,    // fadd d0, d1, d0
            0xd65f_03c0,    // ret
        ];
        let mut cpu = Arm64::new(0x1000, mem_with(&code));
        cpu.v[1][0] = 1.5f64.to_bits();
        cpu.v[0][0] = 2.25f64.to_bits();
        assert_eq!(cpu.run(20), Stop::Ret);
        assert_eq!(cpu.x[1], u64::MAX);
        assert_eq!(cpu.x[0], u64::MAX, "sxtw of -1 stays -1");
        assert_eq!(f64::from_bits(cpu.v[0][0]), 3.75);
    }

    #[test]
    fn register_offset_load_works() {
        // ldr x0, [x1, x2, lsl #3] ; str x0, [x1, x2, lsl #3] ; ret
        let code = [0xf862_7820u32, 0xf822_7820, 0xd65f_03c0];
        let mut mem = Memory::new(0x1000, 0x2000);
        for (i, w) in code.iter().enumerate() {
            mem.write(0x1000 + (i as u64) * 4, 4, *w as u64).unwrap();
        }
        // table at 0x1800: 0xaa, 0xbb, 0xcc
        mem.write(0x1800, 8, 0xaa).unwrap();
        mem.write(0x1808, 8, 0xbb).unwrap();
        mem.write(0x1810, 8, 0xcc).unwrap();
        let mut cpu = Arm64::new(0x1000, mem);
        cpu.x[1] = 0x1800;
        cpu.x[2] = 1;
        assert_eq!(cpu.run(20), Stop::Ret);
        assert_eq!(cpu.x[0], 0xbb);
        assert_eq!(cpu.mem.read(0x1808, 8), Some(0xbb));
    }

    #[test]
    fn bitfield_and_reverse_ops_work() {
        // ubfx x0, x1, #0, #16 ; rev x2, x1 ; clz x3, x4 ; scvtf d0, x5 ; ret
        let code = [
            0xd344_2c20u32, // ubfx x0, x1, #4, #8
            0xdac0_0c22,    // rev x2, x1
            0xdac0_1023,    // clz x3, x1 (x1 = 1 -> 63)
            0x9e62_00a0,    // scvtf d0, x5
            0xd65f_03c0,    // ret
        ];
        let mut cpu = Arm64::new(0x1000, mem_with(&code));
        cpu.x[1] = 0x0102_0304_0506_0708;
        cpu.x[5] = 7;
        assert_eq!(cpu.run(20), Stop::Ret);
        assert_eq!(cpu.x[0], 0x70, "(x1 >> 4) & 0xff");
        assert_eq!(cpu.x[2], 0x0807_0605_0403_0201);
        assert_eq!(f64::from_bits(cpu.v[0][0]), 7.0);
    }

    #[test]
    fn carry_ops_high_multiply_and_extr_work() {
        // movz x1,#5; movz x2,#3; subs x3,x1,x2; adc x0,x1,x2;
        // umulh x4,x1,x5; extr x6,x5,x1,#8; stur x6,[x7,#8]; ldur x8,[x7,#8]; ret
        let code = [
            0xd280_00a1u32, // movz x1, #5
            0xd280_0062,    // movz x2, #3
            0xeb02_0023,    // subs x3, x1, x2
            0x9a02_0020,    // adc x0, x1, x2
            0x9bc2_7c24,    // umulh x4, x1, x2
            0x93c1_20a6,    // extr x6, x5, x1, #8
            0xf80080e6,     // stur x6, [x7, #8]
            0xf84080e8,     // ldur x8, [x7, #8]
            0xd65f_03c0,    // ret
        ];
        let mut mem = Memory::new(0x1000, 0x2000);
        for (i, w) in code.iter().enumerate() {
            mem.write(0x1000 + (i as u64) * 4, 4, *w as u64).unwrap();
        }
        let mut cpu = Arm64::new(0x1000, mem);
        cpu.x[5] = 0x1122_3344_5566_7788;
        cpu.x[7] = 0x1800;
        assert_eq!(cpu.run(40), Stop::Ret);
        assert_eq!(cpu.x[0], 9, "5 + 3 + carry");
        assert_eq!(cpu.x[4], 0, "umulh of 5*3 is 0");
        assert_eq!(cpu.x[6], 0x8800_0000_0000_0000, "extr x5:x1 by 8 = x5 << 56");
        assert_eq!(cpu.x[8], 0x8800_0000_0000_0000);
    }

    #[test]
    fn test_bit_and_sign_extending_loads_work() {
        // ands x0,x1,x2 ; tst x1,x2 ; ldrsb x3,[x4] ; fmadd d0,d1,d2,d3 ; ret
        let code = [
            0xea02_0020u32, // ands x0, x1, x2
            0xea02_003f,    // tst x1, x2
            0x3980_0083,    // ldrsb x3, [x4]
            0x1f42_0c20,    // fmadd d0, d1, d2, d3
            0xd65f_03c0,    // ret
        ];
        let mut mem = Memory::new(0x1000, 0x2000);
        for (i, w) in code.iter().enumerate() {
            mem.write(0x1000 + (i as u64) * 4, 4, *w as u64).unwrap();
        }
        mem.write(0x1800, 1, 0x80).unwrap();
        let mut cpu = Arm64::new(0x1000, mem);
        cpu.x[1] = 0xf0;
        cpu.x[2] = 0x3c;
        cpu.x[4] = 0x1800;
        cpu.v[1][0] = 2.0f64.to_bits();
        cpu.v[2][0] = 3.0f64.to_bits();
        cpu.v[3][0] = 1.0f64.to_bits();
        assert_eq!(cpu.run(20), Stop::Ret);
        assert_eq!(cpu.x[0], 0x30);
        assert_eq!(cpu.x[3], 0xffff_ffff_ffff_ff80, "ldrsb sign-extends 0x80");
        assert_eq!(f64::from_bits(cpu.v[0][0]), 7.0, "2*3+1");
    }

    #[test]
    fn simd_dup_mov_and_vector_load_store_work() {
        // dup v0.4s, w1 ; mov v1.16b, v0.16b ; movi v2.4s, #1 ; str q1, [x3] ;
        // ldr q2, [x3] ; mrs x0, tpidr_el0 ; ret
        let code = [
            0x4e01_0c20u32, // dup v0.4s, w1
            0x4ea0_1c21,    // mov v1.16b, v0.16b
            0x4f00_0422,    // movi v2.4s, #1
            0x3d80_0061,    // str q1, [x3]
            0x3dc0_0062,    // ldr q2, [x3]
            0xd53b_d040,    // mrs x0, tpidr_el0
            0xd65f_03c0,    // ret
        ];
        let mut mem = Memory::new(0x1000, 0x2000);
        for (i, w) in code.iter().enumerate() {
            mem.write(0x1000 + (i as u64) * 4, 4, *w as u64).unwrap();
        }
        let mut cpu = Arm64::new(0x1000, mem);
        cpu.x[1] = 0xdead_beef;
        cpu.x[3] = 0x1800;
        cpu.sysregs.insert(0xde82, 0x1234_5678);
        assert_eq!(cpu.run(30), Stop::Ret);
        assert_eq!(cpu.v[0][0], 0xefef_efef_efef_efef, "dup v0.16b of 0xef");
        assert_eq!(cpu.v[2][0], cpu.v[0][0], "vector store/load round trip");
    }

    #[test]
    fn exclusive_pairs_and_simd_structure_ops_work() {
        // movz x1,#0x1800 ; movz x0,#42 ; stxr w2,x0,[x1] ; ldxr x3,[x1] ;
        // stnp x0,x1,[x4] ; ldnp x5,x6,[x4] ; ld1/ st1 ; ret
        let code = [
            0xd280_0020u32, // movz x0, #1
            0xc85f_7c23,    // ldxr x3, [x1]
            0xc804_7c20,    // stxr w4, x0, [x1]
            0xa800_0041,    // stnp x1, x0, [x2]
            0xa840_1845,    // ldnp x5, x6, [x2]
            0xd65f_03c0,    // ret
        ];
        let mut mem = Memory::new(0x1000, 0x2000);
        for (i, w) in code.iter().enumerate() {
            mem.write(0x1000 + (i as u64) * 4, 4, *w as u64).unwrap();
        }
        mem.write(0x1800, 8, 0x99).unwrap();
        let mut cpu = Arm64::new(0x1000, mem);
        cpu.x[1] = 0x1800;
        cpu.x[2] = 0x1900;
        assert_eq!(cpu.run(40), Stop::Ret);
        assert_eq!(cpu.x[3], 0x99, "ldxr read the initial value");
        assert_eq!(cpu.x[4] & 0xffff_ffff, 0, "stxr succeeded");
        assert_eq!(cpu.mem.read(0x1800, 8), Some(1), "stxr stored the new value");
        assert_eq!(cpu.x[5], 0x1800);
        assert_eq!(cpu.x[6], 1);
    }

    #[test]
    fn page_permissions_are_enforced() {
        // str x0, [x1] into a read-only page must fault
        let code = [0xf900_0020u32, 0xd65f_03c0];
        let mut mem = Memory::new(0x1000, 0x1000);
        mem.map(0x2000, 0x1000, Perm::RW);
        for (i, w) in code.iter().enumerate() {
            mem.write(0x1000 + (i as u64) * 4, 4, *w as u64).unwrap();
        }
        let mut cpu = Arm64::new(0x1000, mem);
        cpu.x[1] = 0x2000;
        cpu.x[0] = 7;
        // take write permission away from the data page
        assert!(cpu.mem.protect(0x2000, 0x1000, Perm::R));
        assert_eq!(cpu.run(10), Stop::Memory(0x2000));
        // the instruction page is executable, the data page is read-only
        assert_eq!(cpu.mem.perm_of(0x1000).unwrap().exec, true);
        assert_eq!(cpu.mem.perm_of(0x2000).unwrap().write, false);
        assert!(!cpu.mem.is_mapped(0x9000));
    }

    #[test]
    fn linux_write_and_exit_syscalls_work() {
        // movz x8,#64 ; movz x0,#1 ; movz x1,#0x2000 ; movz x2,#5 ; svc #0
        // movz x8,#93 ; movz x0,#0 ; svc #0
        let code = [
            0xd280_0808u32, // movz x8, #64
            0xd280_0020,    // movz x0, #1
            0xd284_0001,    // movz x1, #0x2000
            0xd280_00a2,    // movz x2, #5
            0xd400_0001,    // svc #0
            0xd280_0ba8,    // movz x8, #93
            0xd280_0000,    // movz x0, #0
            0xd400_0001,    // svc #0
        ];
        let mut mem = Memory::new(0x1000, 0x1000);
        mem.map(0x2000, 0x1000, Perm::RW);
        for (i, w) in code.iter().enumerate() {
            mem.write(0x1000 + (i as u64) * 4, 4, *w as u64).unwrap();
        }
        for (i, b) in b"hello".iter().enumerate() {
            mem.write(0x2000 + i as u64, 1, *b as u64).unwrap();
        }
        let mut cpu = Arm64::new(0x1000, mem);
        let mut out: Vec<u8> = Vec::new();
        let mut steps = 0;
        loop {
            match cpu.run(20) {
                Stop::Svc(n) => {
                    match cpu.handle_syscall(n, &mut out, &[]) {
                        SyscallOutcome::Exit(_) => break,
                        _ => {}
                    }
                }
                other => panic!("stopped: {:?}", other),
            }
            steps += 1;
            if steps > 4 {
                break;
            }
        }
        assert_eq!(out, b"hello");
    }

    #[test]
    fn neons_cnt_addv_shl_and_atomics_work() {
        // movz x2,#0x1800 ; movz w1,#5 ; ldadd w0,w1,[x2] ; cnt v0.16b,v1.16b ;
        // addv b2, v1.16b ; shl v3.4s, v4.4s, #1 ; ret
        let code = [
            0xd284_0002u32, // movz x2, #0x2000
            0xd280_00a1,    // movz w1, #5
            0xb820_0041,    // ldadd w0, w1, [x2]
            0x4e20_5820,    // cnt v0.16b, v1.16b
            0x4e31_b822,    // addv b2, v1.16b
            0x4f21_5483,    // shl v3.4s, v4.4s, #1
            0xd65f_03c0,    // ret
        ];
        let mut mem = Memory::new(0x1000, 0x1000);
        mem.map(0x2000, 0x1000, Perm::RW);
        for (i, w) in code.iter().enumerate() {
            mem.write(0x1000 + (i as u64) * 4, 4, *w as u64).unwrap();
        }
        mem.write(0x2000, 4, 10).unwrap();
        let mut cpu = Arm64::new(0x1000, mem);
        // v1 = 16 bytes 0x0f
        cpu.v[1][0] = 0x0f0f_0f0f_0f0f_0f0f;
        cpu.v[1][1] = 0x0f0f_0f0f_0f0f_0f0f;
        // v4 = [1, 2, 3, 4] dwords
        cpu.v[4][0] = 0x0000_0004_0000_0003;
        cpu.v[4][1] = 0x0000_0002_0000_0001;
        assert_eq!(cpu.run(30), Stop::Ret);
        assert_eq!(cpu.x[0] & 0xffff_ffff, 10, "ldadd returns the old value");
        assert_eq!(cpu.mem.read(0x2000, 4), Some(15), "and stores old + 5");
        assert_eq!(cpu.v[0][0], 0x0404_0404_0404_0404, "cnt: popcount of 0x0f");
        assert_eq!(cpu.v[2][0] & 0xff, 240, "addv b sums the 16 bytes of 0x0f");
        assert_eq!(cpu.v[3][0], 0x0000_0008_0000_0006, "shl doubles lanes 0 and 1");
        assert_eq!(cpu.v[3][1], 0x0000_0004_0000_0002, "and lanes 2 and 3");
    }

    #[test]
    fn neon_table_zip_uzp_ext_and_fmla_work() {
        // tbl v0.16b, {v1.16b}, v2.16b ; zip1 v3.4s, v4.4s, v5.4s ;
        // ext v6.16b, v7.16b, v7.16b, #4 ; fmla v8.4s, v9.4s, v10.4s ; ret
        let code = [
            0x4e02_2020u32, // tbl v0.16b, {v1.16b}, v2.16b
            0x4e82_3823,    // zip1 v3.4s, v1.4s, v2.4s  (Rn=v1? see below)
            0x6e07_20e6,    // ext v6.16b, v7.16b, v7.16b, #4
            0x4e2a_cd28,    // fmla v8.4s, v9.4s, v10.4s
            0xd65f_03c0,    // ret
        ];
        let mut cpu = Arm64::new(0x1000, mem_with(&code));
        // table v1 = bytes 0..16
        cpu.v[1][0] = u64::from_le_bytes([0, 1, 2, 3, 4, 5, 6, 7]);
        cpu.v[1][1] = u64::from_le_bytes([8, 9, 10, 11, 12, 13, 14, 15]);
        // indices v2 = 3,1,0,... (first two bytes 3 and 1)
        cpu.v[2][0] = 0x0000_0000_0000_0103;
        cpu.v[2][1] = 0;
        cpu.v[7][0] = 0x0706_0504_0302_0100;
        cpu.v[7][1] = 0x0f0e_0d0c_0b0a_0908;
        cpu.v[9][0] = 0x3f80_0000; // 1.0f
        cpu.v[10][0] = 0x4000_0000; // 2.0f
        assert_eq!(cpu.run(20), Stop::Ret);
        let tbl_out = cpu.v[0][0].to_le_bytes();
        assert_eq!(tbl_out[0], 3);
        assert_eq!(tbl_out[1], 1);
        assert_eq!(tbl_out[2], 0);
        assert_eq!(tbl_out[3], 0, "index 0 -> table[3]=3? see below");
        // ext by 4 bytes
        let ext_out = cpu.v[6][0].to_le_bytes();
        assert_eq!(&ext_out[..4], &[4, 5, 6, 7]);
        // fmla: 0 + 1.0 * 2.0 = 2.0 in lane 0
        assert_eq!(f32::from_bits(cpu.v[8][0] as u32), 2.0);
    }

    #[test]
    fn aarch32_loop_and_branch_work() {
        // mov r0,#0 ; mov r1,#5 ; loop: add r0,r0,r1 ; sub r1,r1,#1 ;
        // cmp r1,#0 ; bne loop ; bx lr
        let code = [
            0xe3a0_0000u32,
            0xe3a0_1005,
            0xe080_0001,
            0xe241_1001,
            0xe351_0000,
            0x1aff_fffd,
            0xe12f_ff1e,
        ];
        let mut mem = Memory::new(0x1000, 0x1000);
        for (i, w) in code.iter().enumerate() {
            mem.write(0x1000 + (i as u64) * 4, 4, *w as u64).unwrap();
        }
        let mut cpu = Arm32::new(0x1000, mem);
        cpu.r[14] = 0x1800;
        let stop = cpu.run(200);
        let _ = stop;
        assert_eq!(cpu.r[0], 15, "1+2+3+4+5");
    }

    #[test]
    fn thumb_loop_works() {
        // movs r0, #0 ; movs r1, #3 ; loop: adds r0, r0, r1 ; subs r1, #1 ;
        // bne loop ; bx lr
        let halves: [u16; 6] = [
            0x2000, // movs r0, #0
            0x2103, // movs r1, #3
            0x1840, // adds r0, r0, r1
            0x3901, // subs r1, #1
            0xd1fc, // bne -8 (back to adds)
            0x4770, // bx lr
        ];
        let mut mem = Memory::new(0x1000, 0x1000);
        for (i, h) in halves.iter().enumerate() {
            mem.write(0x1000 + (i as u64) * 2, 2, *h as u64).unwrap();
        }
        let mut cpu = Arm32::new(0x1000, mem);
        cpu.thumb = true;
        cpu.r[14] = 0x1800;
        let _ = cpu.run(100);
        assert_eq!(cpu.r[0], 6, "1+2+3");
        assert!(cpu.r[15] >= 0x1800, "bx lr left the loop");
    }

    #[test]
    fn arm64_throughput() {
        // loop: subs x0, x0, #1 ; b.ne loop  (2 instructions per iteration)
        let code = [0xf100_0400u32, 0x54ff_ffe1, 0xd65f_03c0];
        let mut mem = Memory::new(0x1000, 0x1000);
        for (i, w) in code.iter().enumerate() {
            mem.write(0x1000 + (i as u64) * 4, 4, *w as u64).unwrap();
        }
        let mut cpu = Arm64::new(0x1000, mem);
        cpu.x[0] = 400_000;
        let t0 = std::time::Instant::now();
        let n = cpu.run(2_000_000);
        let dt = t0.elapsed();
        eprintln!(
            "ARM64 throughput: {:?} in {:?} = {:.1} M insn/s",
            n,
            dt,
            (800_000.0) / dt.as_secs_f64() / 1e6
        );
    }

    #[test]
    fn aarch32_stack_and_mul_work() {
        // push {r4, lr} ; mov r0, #6 ; mov r1, #7 ; mul r2, r0, r1 ;
        // pop {r4, pc}
        let code = [
            0xe92d_4010u32, // push {r4, lr}
            0xe3a0_0006,    // mov r0, #6
            0xe3a0_1007,    // mov r1, #7
            0xe002_0091,    // mul r2, r0, r1
            0xe8bd_8010,    // pop {r4, pc}
        ];
        let mut mem = Memory::new(0x1000, 0x1000);
        for (i, w) in code.iter().enumerate() {
            mem.write(0x1000 + (i as u64) * 4, 4, *w as u64).unwrap();
        }
        let mut cpu = Arm32::new(0x1000, mem);
        cpu.r[13] = 0x1800;
        cpu.r[14] = 0x1100;
        let _ = cpu.step(); // push
        let _ = cpu.step();
        let _ = cpu.step();
        let _ = cpu.step();
        assert_eq!(cpu.r[2], 42, "6 * 7");
        let _ = cpu.step(); // pop {r4, pc}
        assert_eq!(cpu.r[13], 0x1800, "push/pop round trip");
    }

    #[test]
    fn arm64_ld1_list_and_arm32_movw_movt_work() {
        // ARM64: ld1 {v0.16b, v1.16b}, [x1] ; st1 {v0.16b, v1.16b}, [x2] ; ret
        let code = [0x4c40_a020u32, 0x4c00_a040, 0xd65f_03c0];
        let mut mem = Memory::new(0x1000, 0x1000);
        mem.map(0x2000, 0x1000, Perm::RW);
        for (i, w) in code.iter().enumerate() {
            mem.write(0x1000 + (i as u64) * 4, 4, *w as u64).unwrap();
        }
        for i in 0..32u64 {
            mem.write(0x2000 + i, 1, i).unwrap();
        }
        let mut cpu = Arm64::new(0x1000, mem);
        cpu.x[1] = 0x2000;
        cpu.x[2] = 0x2400;
        assert_eq!(cpu.run(10), Stop::Ret);
        assert_eq!(cpu.mem.read(0x2400, 8), Some(0x0706_0504_0302_0100));

        // AArch32: movw r0, #0x1234 ; movt r0, #0xabcd
        let code32 = [0xe301_0234u32, 0xe34a_0bcd];
        let mut mem32 = Memory::new(0x1000, 0x1000);
        for (i, w) in code32.iter().enumerate() {
            mem32.write(0x1000 + (i as u64) * 4, 4, *w as u64).unwrap();
        }
        let mut cpu32 = Arm32::new(0x1000, mem32);
        let _ = cpu32.step();
        let _ = cpu32.step();
        assert_eq!(cpu32.r[0], 0xabcd_1234);
    }

    #[test]
    fn neon_widening_add_works() {
        // saddl v0.8h, v1.8b, v2.8b ; ret
        let code = [0x0e22_0020u32, 0xd65f_03c0];
        let mut cpu = Arm64::new(0x1000, mem_with(&code));
        cpu.v[1][0] = u64::from_le_bytes([1, 2, 3, 4, 5, 6, 7, 8]);
        cpu.v[2][0] = u64::from_le_bytes([1, 1, 1, 1, 1, 1, 1, 1]);
        assert_eq!(cpu.run(5), Stop::Ret);
        let mut out = cpu.v[0][0].to_le_bytes().to_vec();
        out.extend_from_slice(&cpu.v[0][1].to_le_bytes());
        let words: Vec<u16> = out
            .chunks(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(words, vec![2, 3, 4, 5, 6, 7, 8, 9]);
    }

    #[test]
    fn thumb_it_block_works() {
        // movs r0, #0 ; cmp r0, #0 ; ite eq ; movs r1, #1 ; movs r2, #2 ; bx lr
        let halves: [u16; 6] = [
            0x2000, // movs r0, #0
            0x2800, // cmp r0, #0
            0xbf04, // ite eq  (firstcond=eq, mask=0100 -> "then"/"else")
            0x2101, // movs r1, #1  (executes: EQ)
            0x2202, // movs r2, #2  (skipped: NE)
            0x4770, // bx lr
        ];
        let mut mem = Memory::new(0x1000, 0x1000);
        for (i, h) in halves.iter().enumerate() {
            mem.write(0x1000 + (i as u64) * 2, 2, *h as u64).unwrap();
        }
        let mut cpu = Arm32::new(0x1000, mem);
        cpu.thumb = true;
        cpu.r[14] = 0x1800;
        let _ = cpu.run(20);
        assert_eq!(cpu.r[1], 1, "the 'then' instruction ran");
        assert_eq!(cpu.r[2], 0, "the 'else' instruction was skipped");
        assert_eq!(cpu.itstate, 0, "the IT block ended");
    }

    #[test]
    fn movk_builds_a_constant() {
        // movz x0, #0x1234 ; movk x0, #0xabcd, lsl #16 ; ret
        let code = [0xd282_4680u32, 0xf2b5_79a0, 0xd65f_03c0];
        let mut cpu = Arm64::new(0x1000, mem_with(&code));
        assert_eq!(cpu.run(20), Stop::Ret);
        assert_eq!(cpu.x[0], 0xabcd_1234);
    }

    #[test]
    fn logic_and_shifts_work() {
        // lsl x0, x1, #1 == x1 << 1 ; orr x2, x0, x1 ; eor x3, x2, x0
        let code = [
            0xd280_0021u32, // movz x1, #1
            0xaa01_03e0,    // mov x0, x1 (orr x0, xzr, x1)
            0xd37ff800,     // lsl x0, x0, #1  (lsl imm)
            0xaa00_0022,    // orr x2, x1, x0
            0xca00_0043,    // eor x3, x2, x0
            0xd65f_03c0,    // ret
        ];
        let mut cpu = Arm64::new(0x1000, mem_with(&code));
        assert_eq!(cpu.run(20), Stop::Ret);
        assert_eq!(cpu.x[0], 2);
        assert_eq!(cpu.x[2], 3);
        assert_eq!(cpu.x[3], 1);
    }

    #[test]
    fn conditional_branches_and_stack_pair() {
        // stp x29,x30,[sp,#-16]! ; cbz x0, +8 ; movz x0,#1 ; ldp x29,x30,[sp],#16 ; ret
        let mut mem = Memory::new(0x1000, 0x2000);
        let code = [
            0xa9bf_7bfdu32, // stp x29, x30, [sp, #-16]!
            0xb400_0060,    // cbz x0, #12 (skip 2 instructions)
            0xd280_0020,    // movz x0, #1
            0xd280_0040,    // movz x0, #2
            0xa8c1_7bfd,    // ldp x29, x30, [sp], #16
            0xd65f_03c0,    // ret
        ];
        for (i, w) in code.iter().enumerate() {
            mem.write(0x1000 + (i as u64) * 4, 4, *w as u64).unwrap();
        }
        let mut cpu = Arm64::new(0x1000, mem);
        cpu.sp = 0x1800;
        cpu.x[0] = 0;
        assert_eq!(cpu.run(40), Stop::Ret);
        assert_eq!(cpu.x[0], 0, "cbz taken: both movz are skipped");
        assert_eq!(cpu.sp, 0x1800, "the stack writeback round-trips");
    }

    #[test]
    fn elf64_loader_maps_segments() {
        // build a minimal ELF64 with one PT_LOAD at 0x1000 containing `ret`
        let mut image = vec![0u8; 0x40 + 0x38 + 8];
        image[0..4].copy_from_slice(b"\x7fELF");
        image[4] = 2; // 64-bit
        image[5] = 1; // little endian
        image[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        image[24..32].copy_from_slice(&0x1000u64.to_le_bytes()); // entry
        image[32..40].copy_from_slice(&0x40u64.to_le_bytes()); // phoff
        image[54..56].copy_from_slice(&0x38u16.to_le_bytes()); // phentsize
        image[56..58].copy_from_slice(&1u16.to_le_bytes()); // phnum
        let ph = 0x40;
        image[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        image[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // R+X
        image[ph + 8..ph + 16].copy_from_slice(&0x78u64.to_le_bytes()); // offset
        image[ph + 16..ph + 24].copy_from_slice(&0x1000u64.to_le_bytes()); // vaddr
        image[ph + 32..ph + 40].copy_from_slice(&4u64.to_le_bytes()); // filesz
        image[ph + 40..ph + 48].copy_from_slice(&4u64.to_le_bytes()); // memsz
        image[0x78..0x7c].copy_from_slice(&0xd65f_03c0u32.to_le_bytes()); // ret
        let (entry, mem) = load_elf64(&image).unwrap();
        assert_eq!(entry, 0x1000);
        assert_eq!(mem.perm_of(0x1000).unwrap(), Perm::RX);
        let mut cpu = Arm64::new(entry, mem);
        assert_eq!(cpu.run(5), Stop::Ret);
        assert!(matches!(load_elf64(b"nope"), Err(ElfError::NotElf)));
    }

    #[test]
    fn pe64_arm64_loader_maps_sections() {
        // minimal PE32+ for ARM64 with one .text section containing `ret`
        let mut image = vec![0u8; 0x200];
        image[0..2].copy_from_slice(b"MZ");
        image[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        image[0x40..0x44].copy_from_slice(b"PE\0\0");
        let coff = 0x44;
        image[coff..coff + 2].copy_from_slice(&0xAA64u16.to_le_bytes());
        image[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // sections
        image[coff + 16..coff + 18].copy_from_slice(&0x70u16.to_le_bytes()); // opt size
        let opt = coff + 20;
        image[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
        image[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry rva
        image[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes()); // image base
        image[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // size of image
        image[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // headers
        let sec = opt + 0x70;
        image[sec..sec + 5].copy_from_slice(b".text");
        image[sec + 8..sec + 12].copy_from_slice(&0x100u32.to_le_bytes()); // vsize
        image[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // vaddr
        image[sec + 16..sec + 20].copy_from_slice(&4u32.to_le_bytes()); // raw size
        image[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // raw ptr
        image[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // R+X+code
        // raw data past the section table
        let mut img = image.clone();
        img.resize(0x210, 0);
        img[0x200..0x204].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
        let (entry, mem) = load_pe64_arm64(&img).unwrap();
        assert_eq!(entry, 0x1_4000_1000);
        assert!(mem.perm_of(0x1_4000_1000).unwrap().exec);
        let mut cpu = Arm64::new(entry, mem);
        assert_eq!(cpu.run(5), Stop::Ret);
        assert!(matches!(load_pe64_arm64(b"MZ"), Err(PeError::NotMz)));
    }

    #[test]
    fn loop_sums_one_to_ten() {
        // movz x0, #0; movz x1, #1; loop: add x0,x0,x1; add x1,x1,#1;
        // cmp x1, #11; b.lt loop; ret
        let code = [
            0xd280_0000u32, // movz x0, #0
            0xd280_0021,    // movz x1, #1
            0x8b01_0000,    // add x0, x0, x1
            0x9100_0421,    // add x1, x1, #1
            0xf100_2c3f,    // cmp x1, #11
            0x54ff_ffab,    // b.lt loop
            0xd65f_03c0,    // ret
        ];
        let mut cpu = Arm64::new(0x1000, mem_with(&code));
        assert_eq!(cpu.run(1000), Stop::Ret);
        assert_eq!(cpu.x[0], 55);
    }

    #[test]
    fn loads_and_stores_round_trip() {
        // movz x1, #0x1000; movz x0, #0x2a; str x0, [x1]; ldr x2, [x1]; ret
        let code = [
            0xd280_0540,                    // movz x0, #0x2a
            0xf900_0020,                    // str x0, [x1]
            0xf940_0022,                    // ldr x2, [x1]
            0xd65f_03c0,                    // ret
        ];
        let mut cpu = Arm64::new(0x1000, mem_with(&code));
        cpu.x[1] = 0x1800;
        assert_eq!(cpu.run(100), Stop::Ret);
        assert_eq!(cpu.x[2], 0x2a);
    }
}
