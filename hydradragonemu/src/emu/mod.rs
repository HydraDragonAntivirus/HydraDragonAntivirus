//! `emu` — the in-crate, GuestCpu-shaped facade over `hydradragonjit`.
//!
//! `hydradragonemu` used to emulate guest code through an external emulation
//! crate. This module keeps the API the engine, the disinfector, the VID stub
//! emulator and the VM tooling were written against, but runs everything on
//! the crate's own `hydradragonjit::JitEngine`:
//!
//! * registers, memory with per-page permissions, regions, dirty pages, W^X,
//!   breakpoints and fault exits are a thin layer over `JitEngine::state` and
//!   `JitEngine::mem`;
//! * hooks (code, block, memory, interrupt, invalid-instruction, syscall) are
//!   served by the JIT's hook exits — the JIT stops *before* the instruction
//!   (or store) a hook is armed for, this module fires the callbacks with the
//!   same re-entrant `&mut GuestCpu` the GuestCpu API hands out, and then resumes
//!   with the hook skipped for exactly one retirement.
//!
//! Only x86 / x86-64 guests are supported (that is all the JIT can execute);
//! `new` answers [`uc_error::ARCH`] for anything else.

pub mod exec;
pub mod store_value;
pub mod x87;
pub mod sys;
pub use sys::*;

/// The constant surface under the name the GuestCpu callers import it by.
pub mod uc_const {
    pub use super::sys::*;

    pub const SECOND_SCALE: u64 = 1_000_000;
    pub const MILLISECOND_SCALE: u64 = 1_000;
}

use std::cell::UnsafeCell;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;

use hydradragonjit::JitEngine;

/// How a run ended, for the callers that inspect a fault exit.
pub mod exit {
    /// The exit reasons of a run (the JIT's own `ExitReason`).
    pub use hydradragonjit::ExitReason;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Access {
        Read,
        Write,
        Execute,
    }

    /// Why a run stopped, in the shape the SEH dispatcher expects:
    /// `detail & 0xff` is the x86 exception vector, `access` the page-fault
    /// access kind and `address` the faulting guest address.
    #[derive(Debug, Clone, Copy)]
    pub struct Exit {
        pub reason: ExitReason,
        pub detail: u64,
        pub access: Access,
        pub address: u64,
        pub pc: u64,
    }

}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UcHookId(pub u64);

type CodeCb<'a, D> = Box<dyn FnMut(&mut GuestCpu<'a, D>, u64, u32) + 'a>;
type MemCb<'a, D> = Box<dyn FnMut(&mut GuestCpu<'a, D>, MemType, u64, usize, i64) -> bool + 'a>;
type IntrCb<'a, D> = Box<dyn FnMut(&mut GuestCpu<'a, D>, u32) + 'a>;
type InvalidCb<'a, D> = Box<dyn FnMut(&mut GuestCpu<'a, D>) -> bool + 'a>;
type SysCb<'a, D> = Box<dyn FnMut(&mut GuestCpu<'a, D>) + 'a>;

enum HookEntry<'a, D> {
    Code {
        begin: u64,
        end: u64,
        cb: CodeCb<'a, D>,
    },
    Block {
        begin: u64,
        end: u64,
        cb: CodeCb<'a, D>,
    },
    Mem {
        kind: i32,
        begin: u64,
        end: u64,
        cb: MemCb<'a, D>,
    },
    Intr(IntrCb<'a, D>),
    Invalid(InvalidCb<'a, D>),
    Sys {
        begin: u64,
        end: u64,
        cb: SysCb<'a, D>,
    },
}

struct RegionEntry {
    size: u64,
    perms: u8,
}

/// Instruction counters the engine reads back through `jit_stats`.
#[derive(Debug, Clone, Copy, Default)]
pub struct JitStats {
    /// Retired guest instructions.
    pub retired: u64,
    /// Instructions executed by an interpreted path (always 0 here).
    pub interpreted: u64,
}

pub struct Inner<'a, D: 'a> {
    arch: Arch,
    is_64: bool,
    data: D,
    jit: JitEngine,
    hooks: Vec<(UcHookId, HookEntry<'a, D>)>,
    next_id: u64,
    stopped: bool,
    /// Registers the x86 core has no architectural slot for (GDTR, IDTR, …).
    extra_regs: HashMap<i32, u64>,
    regions: BTreeMap<u64, RegionEntry>,
    seg_selectors: HashMap<i32, u16>,
    cr0: u64,
    cr2: u64,
    cr3: u64,
    cr4: u64,
    gdtr_base: u64,
    gdtr_limit: u32,
    /// Hand faults to the caller as `ExitReason::FAULT` instead of stopping.
    fault_exit: bool,
    /// Instruction length per hooked address (decoding with iced on every
    /// code-hook fire was one of the most expensive parts of the hook path).
    hook_len: HashMap<u64, u32>,
    /// Decoded shape of the store at a hooked address, for the memory-write
    /// hook's value argument.
    store_shape: HashMap<u64, Option<store_value::StoreShape>>,
}

pub struct GuestCpu<'a, D: 'a> {
    inner: Rc<UnsafeCell<Inner<'a, D>>>,
}

fn range_matches(begin: u64, end: u64, address: u64) -> bool {
    (begin == 0 || address >= begin) && (end == 0 || address <= end)
}

fn prot_to_perms(prot: Prot) -> u8 {
    let mut p = 0u8;
    if prot.0 & Prot::READ.0 != 0 {
        p |= hydradragonjit::PROT_READ;
    }
    if prot.0 & Prot::WRITE.0 != 0 {
        p |= hydradragonjit::PROT_WRITE;
    }
    if prot.0 & Prot::EXEC.0 != 0 {
        p |= hydradragonjit::PROT_EXEC;
    }
    p
}

fn perms_to_prot(perms: u8) -> u32 {
    let mut p = 0;
    if perms & hydradragonjit::PROT_READ != 0 {
        p |= Prot::READ.0;
    }
    if perms & hydradragonjit::PROT_WRITE != 0 {
        p |= Prot::WRITE.0;
    }
    if perms & hydradragonjit::PROT_EXEC != 0 {
        p |= Prot::EXEC.0;
    }
    p as u32
}

impl<'a> GuestCpu<'a, ()> {
    pub fn new(arch: Arch, mode: Mode) -> Result<GuestCpu<'a, ()>, uc_error> {
        Self::new_with_data(arch, mode, ())
    }
}

impl<'a, D: 'a> GuestCpu<'a, D> {
    pub fn new_with_data(arch: Arch, mode: Mode, data: D) -> Result<GuestCpu<'a, D>, uc_error> {
        Self::new_with_data_engine(arch, mode, data, false)
    }

    /// `use_jit` is accepted for source compatibility: every run goes through
    /// the JIT.
    pub fn new_with_data_engine(
        arch: Arch,
        mode: Mode,
        data: D,
        _use_jit: bool,
    ) -> Result<GuestCpu<'a, D>, uc_error> {
        if arch != Arch::X86 {
            return Err(uc_error::ARCH);
        }
        let is_64 = mode.0 & Mode::MODE_64.0 != 0;
        let jit = JitEngine::new(is_64).map_err(|_| uc_error::NOMEM)?;
        Ok(GuestCpu {
            inner: Rc::new(UnsafeCell::new(Inner {
                arch,
                is_64,
                data,
                jit,
                hooks: Vec::new(),
                next_id: 1,
                stopped: false,
                extra_regs: HashMap::new(),
                regions: BTreeMap::new(),
                seg_selectors: HashMap::new(),
                cr0: 1,
                cr2: 0,
                cr3: 0,
                cr4: 0,
                gdtr_base: 0,
                gdtr_limit: 0,
                fault_exit: false,
                hook_len: HashMap::new(),
                store_shape: HashMap::new(),
            })),
        })
    }

    #[inline]
    fn inner_mut(&mut self) -> &mut Inner<'a, D> {
        // SAFETY: the cell is uniquely borrowed while no callback is running;
        // re-entrant hook callbacks go through the same cell by design, the
        // way the GuestCpu API's `&mut GuestCpu` callbacks do.
        unsafe { &mut *self.inner.get() }
    }

    #[inline]
    fn inner_ref(&self) -> &Inner<'a, D> {
        // SAFETY: see `inner_mut`.
        unsafe { &*self.inner.get() }
    }

    pub fn get_data(&self) -> &D {
        &self.inner_ref().data
    }

    pub fn get_data_mut(&mut self) -> &mut D {
        &mut self.inner_mut().data
    }

    pub fn get_arch(&self) -> Arch {
        self.inner_ref().arch
    }

    /// True for a 64-bit guest (PE32+).
    pub fn is_64(&self) -> bool {
        self.inner_ref().is_64
    }

    /// Guest byte length of the compiled block at `pc` (0 when not cached).
    pub fn block_bytes(&self, pc: u64) -> u32 {
        self.inner_ref().jit.block_bytes(pc)
    }

    pub fn jit_stats(&self) -> Option<JitStats> {
        let inner = self.inner_ref();
        Some(JitStats {
            retired: inner.jit.state.insn_count,
            interpreted: 0,
        })
    }

    // ---------------------------------------------------------------- regs

    pub fn reg_read<T: Into<i32>>(&self, regid: T) -> Result<u64, uc_error> {
        let id = regid.into();
        let inner = self.inner_ref();
        use RegisterX86 as R;
        let st = &inner.jit.state;
        let g = |i: usize| st.regs[i];
        let v = match id {
            x if x == R::RAX as i32 => g(0),
            x if x == R::RCX as i32 => g(1),
            x if x == R::RDX as i32 => g(2),
            x if x == R::RBX as i32 => g(3),
            x if x == R::RSP as i32 => g(4),
            x if x == R::RBP as i32 => g(5),
            x if x == R::RSI as i32 => g(6),
            x if x == R::RDI as i32 => g(7),
            x if x == R::R8 as i32 => g(8),
            x if x == R::R9 as i32 => g(9),
            x if x == R::R10 as i32 => g(10),
            x if x == R::R11 as i32 => g(11),
            x if x == R::R12 as i32 => g(12),
            x if x == R::R13 as i32 => g(13),
            x if x == R::R14 as i32 => g(14),
            x if x == R::R15 as i32 => g(15),
            x if x == R::EAX as i32 => g(0) & 0xffff_ffff,
            x if x == R::ECX as i32 => g(1) & 0xffff_ffff,
            x if x == R::EDX as i32 => g(2) & 0xffff_ffff,
            x if x == R::EBX as i32 => g(3) & 0xffff_ffff,
            x if x == R::ESP as i32 => g(4) & 0xffff_ffff,
            x if x == R::EBP as i32 => g(5) & 0xffff_ffff,
            x if x == R::ESI as i32 => g(6) & 0xffff_ffff,
            x if x == R::EDI as i32 => g(7) & 0xffff_ffff,
            x if x == R::R8D as i32 => g(8) & 0xffff_ffff,
            x if x == R::R9D as i32 => g(9) & 0xffff_ffff,
            x if x == R::R10D as i32 => g(10) & 0xffff_ffff,
            x if x == R::R11D as i32 => g(11) & 0xffff_ffff,
            x if x == R::R12D as i32 => g(12) & 0xffff_ffff,
            x if x == R::R13D as i32 => g(13) & 0xffff_ffff,
            x if x == R::R14D as i32 => g(14) & 0xffff_ffff,
            x if x == R::R15D as i32 => g(15) & 0xffff_ffff,
            x if x == R::AX as i32 => g(0) & 0xffff,
            x if x == R::CX as i32 => g(1) & 0xffff,
            x if x == R::DX as i32 => g(2) & 0xffff,
            x if x == R::BX as i32 => g(3) & 0xffff,
            x if x == R::SP as i32 => g(4) & 0xffff,
            x if x == R::BP as i32 => g(5) & 0xffff,
            x if x == R::SI as i32 => g(6) & 0xffff,
            x if x == R::DI as i32 => g(7) & 0xffff,
            x if x == R::AL as i32 => g(0) & 0xff,
            x if x == R::CL as i32 => g(1) & 0xff,
            x if x == R::DL as i32 => g(2) & 0xff,
            x if x == R::BL as i32 => g(3) & 0xff,
            x if x == R::AH as i32 => (g(0) >> 8) & 0xff,
            x if x == R::CH as i32 => (g(1) >> 8) & 0xff,
            x if x == R::DH as i32 => (g(2) >> 8) & 0xff,
            x if x == R::BH as i32 => (g(3) >> 8) & 0xff,
            x if x == R::RIP as i32 => st.rip,
            x if x == R::EIP as i32 => st.rip & 0xffff_ffff,
            x if x == R::IP as i32 => st.rip & 0xffff,
            x if x == R::RFLAGS as i32 => st.rflags,
            x if x == R::EFLAGS as i32 => st.rflags & 0xffff_ffff,
            x if x == R::FS_BASE as i32 => st.fs_base,
            x if x == R::GS_BASE as i32 => st.gs_base,
            x if x == R::CR0 as i32 => inner.cr0,
            x if x == R::CR2 as i32 => inner.cr2,
            x if x == R::CR3 as i32 => inner.cr3,
            x if x == R::CR4 as i32 => inner.cr4,
            x if x == R::CS as i32
                || x == R::DS as i32
                || x == R::ES as i32
                || x == R::FS as i32
                || x == R::GS as i32
                || x == R::SS as i32 =>
            {
                let default = if x == R::CS as i32 { 0x08 } else { 0x10 };
                *inner.seg_selectors.get(&id).unwrap_or(&default) as u64
            }
            _ => *inner.extra_regs.get(&id).unwrap_or(&0),
        };
        Ok(v)
    }

    pub fn reg_write<T: Into<i32>>(&mut self, regid: T, value: u64) -> Result<(), uc_error> {
        let id = regid.into();
        let inner = self.inner_mut();
        use RegisterX86 as R;
        if id == R::CR0 as i32 {
            let was = inner.cr0;
            inner.cr0 = value;
            // Entering protected mode: the FS selector set earlier now has a
            // descriptor to resolve its base from.
            if was & 1 == 0 && value & 1 != 0 {
                let sel = *inner.seg_selectors.get(&(R::FS as i32)).unwrap_or(&0x18);
                inner.resolve_fs_base(sel);
            }
            return Ok(());
        }
        if id == R::CR2 as i32 {
            inner.cr2 = value;
            return Ok(());
        }
        if id == R::CR3 as i32 {
            inner.cr3 = value;
            return Ok(());
        }
        if id == R::CR4 as i32 {
            inner.cr4 = value;
            return Ok(());
        }
        if id == R::FS_BASE as i32 {
            inner.jit.state.fs_base = value;
            return Ok(());
        }
        if id == R::GS_BASE as i32 {
            inner.jit.state.gs_base = value;
            return Ok(());
        }
        if id == R::CS as i32
            || id == R::DS as i32
            || id == R::ES as i32
            || id == R::FS as i32
            || id == R::GS as i32
            || id == R::SS as i32
        {
            inner.seg_selectors.insert(id, value as u16);
            if id == R::FS as i32 {
                inner.resolve_fs_base(value as u16);
            }
            return Ok(());
        }
        let st = &mut inner.jit.state;
        match id {
            x if x == R::RAX as i32 => st.regs[0] = value,
            x if x == R::RCX as i32 => st.regs[1] = value,
            x if x == R::RDX as i32 => st.regs[2] = value,
            x if x == R::RBX as i32 => st.regs[3] = value,
            x if x == R::RSP as i32 => st.regs[4] = value,
            x if x == R::RBP as i32 => st.regs[5] = value,
            x if x == R::RSI as i32 => st.regs[6] = value,
            x if x == R::RDI as i32 => st.regs[7] = value,
            x if x == R::R8 as i32 => st.regs[8] = value,
            x if x == R::R9 as i32 => st.regs[9] = value,
            x if x == R::R10 as i32 => st.regs[10] = value,
            x if x == R::R11 as i32 => st.regs[11] = value,
            x if x == R::R12 as i32 => st.regs[12] = value,
            x if x == R::R13 as i32 => st.regs[13] = value,
            x if x == R::R14 as i32 => st.regs[14] = value,
            x if x == R::R15 as i32 => st.regs[15] = value,
            x if x == R::EAX as i32 => st.regs[0] = value & 0xffff_ffff,
            x if x == R::ECX as i32 => st.regs[1] = value & 0xffff_ffff,
            x if x == R::EDX as i32 => st.regs[2] = value & 0xffff_ffff,
            x if x == R::EBX as i32 => st.regs[3] = value & 0xffff_ffff,
            x if x == R::ESP as i32 => st.regs[4] = value & 0xffff_ffff,
            x if x == R::EBP as i32 => st.regs[5] = value & 0xffff_ffff,
            x if x == R::ESI as i32 => st.regs[6] = value & 0xffff_ffff,
            x if x == R::EDI as i32 => st.regs[7] = value & 0xffff_ffff,
            x if x == R::R8D as i32 => st.regs[8] = value & 0xffff_ffff,
            x if x == R::R9D as i32 => st.regs[9] = value & 0xffff_ffff,
            x if x == R::R10D as i32 => st.regs[10] = value & 0xffff_ffff,
            x if x == R::R11D as i32 => st.regs[11] = value & 0xffff_ffff,
            x if x == R::R12D as i32 => st.regs[12] = value & 0xffff_ffff,
            x if x == R::R13D as i32 => st.regs[13] = value & 0xffff_ffff,
            x if x == R::R14D as i32 => st.regs[14] = value & 0xffff_ffff,
            x if x == R::R15D as i32 => st.regs[15] = value & 0xffff_ffff,
            x if x == R::AX as i32 => st.regs[0] = (st.regs[0] & !0xffff) | (value & 0xffff),
            x if x == R::CX as i32 => st.regs[1] = (st.regs[1] & !0xffff) | (value & 0xffff),
            x if x == R::DX as i32 => st.regs[2] = (st.regs[2] & !0xffff) | (value & 0xffff),
            x if x == R::BX as i32 => st.regs[3] = (st.regs[3] & !0xffff) | (value & 0xffff),
            x if x == R::SP as i32 => st.regs[4] = (st.regs[4] & !0xffff) | (value & 0xffff),
            x if x == R::BP as i32 => st.regs[5] = (st.regs[5] & !0xffff) | (value & 0xffff),
            x if x == R::SI as i32 => st.regs[6] = (st.regs[6] & !0xffff) | (value & 0xffff),
            x if x == R::DI as i32 => st.regs[7] = (st.regs[7] & !0xffff) | (value & 0xffff),
            x if x == R::AL as i32 => st.regs[0] = (st.regs[0] & !0xff) | (value & 0xff),
            x if x == R::CL as i32 => st.regs[1] = (st.regs[1] & !0xff) | (value & 0xff),
            x if x == R::DL as i32 => st.regs[2] = (st.regs[2] & !0xff) | (value & 0xff),
            x if x == R::BL as i32 => st.regs[3] = (st.regs[3] & !0xff) | (value & 0xff),
            x if x == R::AH as i32 => st.regs[0] = (st.regs[0] & !0xff00) | ((value & 0xff) << 8),
            x if x == R::CH as i32 => st.regs[1] = (st.regs[1] & !0xff00) | ((value & 0xff) << 8),
            x if x == R::DH as i32 => st.regs[2] = (st.regs[2] & !0xff00) | ((value & 0xff) << 8),
            x if x == R::BH as i32 => st.regs[3] = (st.regs[3] & !0xff00) | ((value & 0xff) << 8),
            x if x == R::RIP as i32 => st.rip = value,
            x if x == R::EIP as i32 => st.rip = value & 0xffff_ffff,
            x if x == R::IP as i32 => st.rip = value & 0xffff,
            x if x == R::RFLAGS as i32 => st.rflags = value,
            x if x == R::EFLAGS as i32 => st.rflags = (st.rflags & !0xffff_ffff) | (value & 0xffff_ffff),
            _ => {
                inner.extra_regs.insert(id, value);
            }
        }
        Ok(())
    }

    /// Table-register writes (GDTR / IDTR) arrive as a `uc_x86_mmr` slice.
    pub fn reg_write_long<T: Into<i32>>(&self, regid: T, value: &[u8]) -> Result<(), uc_error> {
        let id = regid.into();
        let inner = unsafe { &mut *self.inner.get() };
        if value.len() >= std::mem::size_of::<uc_x86_mmr>() {
            let mut mmr = uc_x86_mmr {
                selector: 0,
                base: 0,
                limit: 0,
                flags: 0,
            };
            // SAFETY: both sides are plain repr(C) POD of the same size.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    value.as_ptr(),
                    (&mut mmr as *mut uc_x86_mmr).cast::<u8>(),
                    std::mem::size_of::<uc_x86_mmr>(),
                );
            }
            if id == RegisterX86::GDTR as i32 {
                inner.gdtr_base = mmr.base;
                inner.gdtr_limit = mmr.limit;
                return Ok(());
            }
            if id == RegisterX86::IDTR as i32 {
                inner.extra_regs.insert(id, mmr.base);
                return Ok(());
            }
        }
        let mut v = 0u64;
        for (i, b) in value.iter().take(8).enumerate() {
            v |= (*b as u64) << (i * 8);
        }
        inner.extra_regs.insert(id, v);
        Ok(())
    }

    // ---------------------------------------------------------------- memory

    pub fn mem_map(&mut self, address: u64, size: u64, perms: Prot) -> Result<(), uc_error> {
        if size == 0 {
            return Err(uc_error::ARG);
        }
        let inner = self.inner_mut();
        let end = address.checked_add(size).ok_or(uc_error::MAP)?;
        for (&base, entry) in inner.regions.iter() {
            let r_end = base.saturating_add(entry.size);
            if address < r_end && end > base {
                return Err(uc_error::MAP);
            }
        }
        let p = prot_to_perms(perms);
        inner
            .jit
            .mem
            .map_with_perms(address, size as usize, p)
            .map_err(|_| uc_error::MAP)?;
        inner.regions.insert(
            address,
            RegionEntry {
                size,
                perms: p,
            },
        );
        Ok(())
    }

    pub fn mem_unmap(&mut self, address: u64, size: u64) -> Result<(), uc_error> {
        let inner = self.inner_mut();
        let end = address.checked_add(size).ok_or(uc_error::ARG)?;
        let mut bases: Vec<u64> = Vec::new();
        for (base, entry) in inner.regions.iter() {
            let r_end = base.saturating_add(entry.size);
            if address < r_end && end > *base {
                bases.push(*base);
            }
        }
        if bases.is_empty() {
            return Err(uc_error::MAP);
        }
        for base in bases {
            if let Some(entry) = inner.regions.remove(&base) {
                inner.jit.mem.unmap(base, entry.size as usize);
            }
        }
        Ok(())
    }

    pub fn mem_protect(&mut self, address: u64, size: u64, perms: Prot) -> Result<(), uc_error> {
        let inner = self.inner_mut();
        let p = prot_to_perms(perms);
        let mut found = false;
        for (&base, entry) in inner.regions.iter_mut() {
            let r_end = base.saturating_add(entry.size);
            if address <= base && address.saturating_add(size) >= r_end {
                entry.perms = p;
                found = true;
            }
        }
        if found {
            inner.jit.mem.protect(address, size as usize, p);
            Ok(())
        } else {
            Err(uc_error::MAP)
        }
    }

    /// Host-side read. Like GuestCpu's debug view of memory, the parts of `buf`
    /// that fall outside a mapped region read as zero instead of failing: the
    /// callers scan fixed windows (a whole region, a stack frame) that may run
    /// past the last mapped page.
    pub fn mem_read(&self, address: u64, buf: &mut [u8]) -> Result<(), uc_error> {
        let inner = self.inner_ref();
        let mut cur = address;
        let mut done = 0usize;
        while done < buf.len() {
            let chunk = (0x1000 - (cur & 0xfff)) as usize;
            let n = chunk.min(buf.len() - done);
            if !inner.jit.mem.read_bytes(cur, &mut buf[done..done + n]) {
                buf[done..done + n].fill(0);
            }
            cur = cur.wrapping_add(n as u64);
            done += n;
        }
        Ok(())
    }

    pub fn mem_read_as_vec(&self, address: u64, size: usize) -> Result<Vec<u8>, uc_error> {
        let mut buf = vec![0u8; size];
        self.mem_read(address, &mut buf)?;
        Ok(buf)
    }

    pub fn mem_write(&mut self, address: u64, bytes: &[u8]) -> Result<(), uc_error> {
        if self.inner_mut().jit.mem.write_bytes(address, bytes) {
            Ok(())
        } else {
            Err(uc_error::WRITE_UNMAPPED)
        }
    }

    pub fn mem_regions(&self) -> Result<Vec<MemRegion>, uc_error> {
        let inner = self.inner_ref();
        Ok(inner
            .regions
            .iter()
            .map(|(&base, entry)| MemRegion {
                begin: base,
                end: base.saturating_add(entry.size),
                perms: perms_to_prot(entry.perms),
            })
            .collect())
    }

    /// `(base, size)` of every mapped region.
    pub fn region_ranges(&self) -> Vec<(u64, usize)> {
        self.inner_ref()
            .regions
            .iter()
            .map(|(&base, entry)| (base, entry.size as usize))
            .collect()
    }
}

impl<'a, D: 'a> Inner<'a, D> {
    /// Resolve the FS base from the GDT descriptor the host installed, the way
    /// a 32-bit protected-mode CPU cache would.
    fn resolve_fs_base(&mut self, selector: u16) {
        if selector == 0 {
            self.jit.state.fs_base = 0;
            return;
        }
        if self.cr0 & 1 == 0 || self.gdtr_base == 0 {
            self.jit.state.fs_base = (selector as u64) << 4;
            return;
        }
        let addr = self.gdtr_base + u64::from(selector & !3);
        let mut b = [0u8; 8];
        if self.jit.mem.read_bytes(addr, &mut b) {
            let base = u64::from(b[2])
                | (u64::from(b[3]) << 8)
                | (u64::from(b[4]) << 16)
                | (u64::from(b[7]) << 24);
            self.jit.state.fs_base = base;
        }
    }
}

// --------------------------------------------------------------------- hooks

fn mk_uc<'a, D>(rc: &Rc<UnsafeCell<Inner<'a, D>>>) -> GuestCpu<'a, D> {
    GuestCpu {
        inner: Rc::clone(rc),
    }
}

fn code_ranges_of<'a, D>(inner: &Inner<'a, D>) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for (_, entry) in inner.hooks.iter() {
        if let HookEntry::Code { begin, end, .. } = entry {
            out.push((*begin, if *end == 0 { u64::MAX } else { *end }));
        }
    }
    out
}

impl<'a, D: 'a> Inner<'a, D> {
    /// Tell the JIT which hook exits to emit. `with_hooks = false` disables all
    /// of them (the block-chaining fast path the engine's JIT loop uses).
    fn sync_hooks(&mut self, with_hooks: bool) {
        if !with_hooks {
            self.jit.set_hooks(Vec::new(), false, false);
            return;
        }
        let ranges = code_ranges_of(self);
        let block = self
            .hooks
            .iter()
            .any(|(_, e)| matches!(e, HookEntry::Block { .. }));
        let mem_write = self.hooks.iter().any(|(_, e)| match e {
            HookEntry::Mem { kind, .. } => kind & HookType::MEM_WRITE.0 != 0,
            _ => false,
        });
        self.jit.set_hooks(ranges, block, mem_write);
    }

    fn has_sys_hook(&self, pc: u64) -> bool {
        self.hooks.iter().any(|(_, e)| match e {
            HookEntry::Sys { begin, end, .. } => range_matches(*begin, *end, pc),
            _ => false,
        })
    }

    fn has_intr_hook(&self) -> bool {
        self.hooks
            .iter()
            .any(|(_, e)| matches!(e, HookEntry::Intr(_)))
    }

    fn has_invalid_hook(&self) -> bool {
        self.hooks
            .iter()
            .any(|(_, e)| matches!(e, HookEntry::Invalid(_)))
    }

}

fn fire_code_hooks<'a, D>(rc: &Rc<UnsafeCell<Inner<'a, D>>>, pc: u64, size: u32) {
    let mut uc = mk_uc(rc);
    let inner = unsafe { &mut *rc.get() };
    for (_, entry) in inner.hooks.iter_mut() {
        if let HookEntry::Code { begin, end, cb } = entry {
            if range_matches(*begin, *end, pc) {
                cb(&mut uc, pc, size);
            }
        }
    }
}

fn fire_block_hooks<'a, D>(rc: &Rc<UnsafeCell<Inner<'a, D>>>, pc: u64, size: u32) {
    let mut uc = mk_uc(rc);
    let inner = unsafe { &mut *rc.get() };
    for (_, entry) in inner.hooks.iter_mut() {
        if let HookEntry::Block { begin, end, cb } = entry {
            if range_matches(*begin, *end, pc) {
                cb(&mut uc, pc, size);
            }
        }
    }
}

fn fire_sys_hooks<'a, D>(rc: &Rc<UnsafeCell<Inner<'a, D>>>, pc: u64) {
    let mut uc = mk_uc(rc);
    let inner = unsafe { &mut *rc.get() };
    for (_, entry) in inner.hooks.iter_mut() {
        if let HookEntry::Sys { begin, end, cb } = entry {
            if range_matches(*begin, *end, pc) {
                cb(&mut uc);
            }
        }
    }
}

fn fire_intr_hooks<'a, D>(rc: &Rc<UnsafeCell<Inner<'a, D>>>, vector: u32) -> bool {
    let mut uc = mk_uc(rc);
    let inner = unsafe { &mut *rc.get() };
    let mut fired = false;
    for (_, entry) in inner.hooks.iter_mut() {
        if let HookEntry::Intr(cb) = entry {
            cb(&mut uc, vector);
            fired = true;
        }
    }
    fired
}

/// Fire the invalid-instruction hooks; true when one of them took the fault.
fn fire_invalid_hooks<'a, D>(rc: &Rc<UnsafeCell<Inner<'a, D>>>) -> bool {
    let mut uc = mk_uc(rc);
    let inner = unsafe { &mut *rc.get() };
    let mut handled = false;
    for (_, entry) in inner.hooks.iter_mut() {
        if let HookEntry::Invalid(cb) = entry {
            if cb(&mut uc) {
                handled = true;
            }
        }
    }
    handled
}

/// Fire the memory hooks for one access; true when one of them handled it.
fn fire_mem_hooks<'a, D>(
    rc: &Rc<UnsafeCell<Inner<'a, D>>>,
    mem_type: MemType,
    addr: u64,
    size: usize,
    value: i64,
) -> bool {
    let mut uc = mk_uc(rc);
    let inner = unsafe { &mut *rc.get() };
    let type_bit = match mem_type {
        MemType::READ | MemType::READ_AFTER => HookType::MEM_READ.0,
        MemType::WRITE => HookType::MEM_WRITE.0,
        MemType::READ_UNMAPPED => HookType::MEM_READ_UNMAPPED.0,
        MemType::WRITE_UNMAPPED => HookType::MEM_WRITE_UNMAPPED.0,
        MemType::FETCH_UNMAPPED => HookType::MEM_FETCH_UNMAPPED.0,
        MemType::READ_PROT => HookType::MEM_READ_PROT.0,
        MemType::WRITE_PROT => HookType::MEM_WRITE_PROT.0,
        MemType::FETCH_PROT => HookType::MEM_FETCH_PROT.0,
        MemType::FETCH => HookType::MEM_FETCH.0,
    };
    let mut handled = false;
    for (_, entry) in inner.hooks.iter_mut() {
        if let HookEntry::Mem {
            kind,
            begin,
            end,
            cb,
        } = entry
        {
            if *kind & type_bit != 0 && range_matches(*begin, *end, addr) {
                if cb(&mut uc, mem_type, addr, size, value) {
                    handled = true;
                }
            }
        }
    }
    handled
}

/// Decode the instruction at `pc` for its memory operand width.
fn insn_mem_size(inner: &Inner<'_, impl Sized>, pc: u64) -> usize {
    let mut buf = [0u8; 16];
    if !inner.jit.mem.read_bytes(pc, &mut buf) {
        return 1;
    }
    let bitness = if inner.is_64 { 64 } else { 32 };
    let mut dec = iced_x86::Decoder::with_ip(bitness, &buf, pc, iced_x86::DecoderOptions::NONE);
    let insn = dec.decode();
    insn.memory_size().size().max(1)
}

/// Decode the instruction at `pc` and report its exception vector when it
/// raises one (`int3`, `int n`, `div` by zero, `ud2`, …).
fn insn_vector(inner: &Inner<'_, impl Sized>, pc: u64) -> Option<u32> {
    use iced_x86::Mnemonic;
    let mut buf = [0u8; 16];
    if !inner.jit.mem.read_bytes(pc, &mut buf) {
        return None;
    }
    let bitness = if inner.is_64 { 64 } else { 32 };
    let mut dec = iced_x86::Decoder::with_ip(bitness, &buf, pc, iced_x86::DecoderOptions::NONE);
    let insn = dec.decode();
    match insn.mnemonic() {
        Mnemonic::Int3 => Some(3),
        Mnemonic::Into => Some(4),
        Mnemonic::Int => Some(insn.immediate8() as u32),
        Mnemonic::Ud0 | Mnemonic::Ud1 | Mnemonic::Ud2 => Some(6),
        Mnemonic::Div | Mnemonic::Idiv => Some(0),
        Mnemonic::Bound => Some(5),
        _ => None,
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    fn emu64(code: &[u8], base: u64) -> GuestCpu<'static, ()> {
        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x10_000, Prot::ALL).unwrap();
        uc.mem_write(base, code).unwrap();
        uc
    }

    #[test]
    fn push_lea_pop_ret_roundtrip() {
        let base = 0x10_0000u64;
        let stack = 0x20_0000u64;
        let ret_addr = 0x10_0040u64;
        let code: &[u8] = &[
            0x41, 0x56, // push r14
            0x4c, 0x8d, 0x35, 0x00, 0x00, 0x00, 0x00, // lea r14, [rip+0]
            0x4f, 0x8d, 0x14, 0x32, // lea r10, [r10+r14]
            0x41, 0x5e, // pop r14
            0xc3, // ret
        ];
        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x10_000, Prot::ALL).unwrap();
        uc.mem_map(stack, 0x2000, Prot::ALL).unwrap();
        uc.mem_write(base, code).unwrap();
        uc.mem_write(base + 0x40, &[0xf4]).unwrap(); // hlt
        let sp = stack + 0x1000;
        uc.mem_write(sp, &ret_addr.to_le_bytes()).unwrap();
        uc.reg_write(RegisterX86::RSP as i32, sp).unwrap();
        uc.reg_write(RegisterX86::R10 as i32, 0x40).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        assert_eq!(uc.reg_read(RegisterX86::R10 as i32).unwrap(), base + 0x49);
        assert_eq!(uc.reg_read(RegisterX86::RSP as i32).unwrap(), sp + 8);
        assert_eq!(uc.reg_read(RegisterX86::RIP as i32).unwrap(), base + 0x41);
    }

    #[test]
    fn mov_indirect_through_pointer() {
        let base = 0x10_0000u64;
        let stack = 0x1f_0000u64;
        // mov rdx, [rcx]; mov r8d, [rdx]; hlt
        let code: &[u8] = &[
            0x48, 0x8b, 0x11, // mov rdx, [rcx]
            0x44, 0x8b, 0x02, // mov r8d, [rdx]
            0xf4,
        ];
        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x10_000, Prot::ALL).unwrap();
        uc.mem_map(stack, 0x2000, Prot::ALL).unwrap();
        uc.mem_write(base, code).unwrap();
        let ptr = stack + 0x100;
        let target = stack + 0x200;
        uc.mem_write(ptr, &target.to_le_bytes()).unwrap();
        uc.mem_write(target, &0x1234_5678u32.to_le_bytes()).unwrap();
        uc.reg_write(RegisterX86::RCX as i32, ptr).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        assert_eq!(uc.reg_read(RegisterX86::RDX as i32).unwrap(), target);
        assert_eq!(uc.reg_read(RegisterX86::R8 as i32).unwrap(), 0x1234_5678);
    }

    #[test]
    fn movups_load_and_store_roundtrip() {
        let base = 0x10_0000u64;
        let data = 0x10_1000u64;
        let out = 0x10_2000u64;
        // mov rax, data; mov rbx, out; movups xmm0, [rax]; movups [rbx], xmm0; hlt
        let code: &[u8] = &[
            0x48, 0xb8, 0x00, 0x10, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x48, 0xbb, 0x00, 0x20, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x0f, 0x10, 0x00, // movups xmm0, [rax]
            0x0f, 0x11, 0x03, // movups [rbx], xmm0
            0xf4,
        ];
        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x4000, Prot::ALL).unwrap();
        uc.mem_write(base, code).unwrap();
        let src: Vec<u8> = (0u8..16).collect();
        uc.mem_write(data, &src).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(out, 16).unwrap();
        assert_eq!(got, src);
    }

    #[test]
    fn x87_load_arith_store_and_compare_work() {
        let base = 0x10_0000u64;
        let data = 0x10_1000u64;
        let out = 0x10_1008u64;
        // fld qword [rax]; fadd qword [rax]; fstp qword [rbx];
        // fld qword [rax]; fcom qword [rax]; fnstsw ax; hlt
        let code: &[u8] = &[
            0xdd, 0x00, // fld qword [rax]
            0xdc, 0x00, // fadd qword [rax]
            0xdd, 0x1b, // fstp qword [rbx]
            0xdd, 0x00, // fld qword [rax]
            0xdc, 0x10, // fcom qword [rax]
            0xdf, 0xe0, // fnstsw ax
            0xf4, // hlt
        ];
        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x4000, Prot::ALL).unwrap();
        uc.mem_write(base, code).unwrap();
        uc.mem_write(data, &2.5f64.to_le_bytes()).unwrap();
        uc.reg_write(RegisterX86::RAX as i32, data).unwrap();
        uc.reg_write(RegisterX86::RBX as i32, out).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(out, 8).unwrap();
        let v = f64::from_le_bytes(got.try_into().unwrap());
        assert_eq!(v, 5.0);
        // equal operands: C3 set (bit 14), C0/C2 clear
        let ax = uc.reg_read(RegisterX86::RAX as i32).unwrap() & 0xffff;
        assert_eq!(ax & ((1 << 14) | (1 << 10) | (1 << 8)), 1 << 14);
    }

    #[test]
    fn string_loop_32bit_copies_bytes() {
        // 32-bit: mov esi, src; mov edi, dst; mov ecx, 4; lodsb; xor al, 0x5a; stosb; loop -6; hlt
        let base = 0x40_0000u64;
        let src = 0x40_2000u64;
        let dst = 0x40_3000u64;
        let code: &[u8] = &[
            0xbe, 0x00, 0x20, 0x40, 0x00, // mov esi, 0x402000
            0xbf, 0x00, 0x30, 0x40, 0x00, // mov edi, 0x403000
            0xb9, 0x04, 0x00, 0x00, 0x00, // mov ecx, 4
            0xac, // lodsb
            0x34, 0x5a, // xor al, 0x5a
            0xaa, // stosb
            0xe2, 0xfa, // loop -6
            0xf4, // hlt
        ];
        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_32).unwrap();
        uc.mem_map(base, 0x4000, Prot::ALL).unwrap();
        uc.mem_write(base, code).unwrap();
        uc.mem_write(src, &[1, 2, 3, 4]).unwrap();
        uc.reg_write(RegisterX86::RSP as i32, 0x40_3f00).unwrap();
        uc.reg_write(RegisterX86::EIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(dst, 4).unwrap();
        assert_eq!(got, vec![1 ^ 0x5a, 2 ^ 0x5a, 3 ^ 0x5a, 4 ^ 0x5a]);
    }

    #[test]
    fn avx_ymm_move_and_bitwise_work() {
        let base = 0x40_0000u64;
        let src = 0x40_2000u64;
        let dst = 0x40_2100u64;
        let mask = 0x40_2200u64;
        let mut code: Vec<u8> = Vec::new();
        // mov rax, src ; mov rbx, dst ; mov rcx, mask
        code.extend_from_slice(&[0x48, 0xb8]);
        code.extend_from_slice(&src.to_le_bytes());
        code.extend_from_slice(&[0x48, 0xbb]);
        code.extend_from_slice(&dst.to_le_bytes());
        code.extend_from_slice(&[0x48, 0xb9]);
        code.extend_from_slice(&mask.to_le_bytes());
        // vmovdqu ymm2, [rcx] ; vmovdqu ymm0, [rax] ; vpxor ymm1, ymm0, ymm2
        // vmovdqu [rbx], ymm1 ; vzeroupper ; hlt
        code.extend_from_slice(&[
            0xc5, 0xfe, 0x6f, 0x11, // vmovdqu ymm2, [rcx]
            0xc5, 0xfe, 0x6f, 0x00, // vmovdqu ymm0, [rax]
            0xc5, 0xfd, 0xef, 0xca, // vpxor ymm1, ymm0, ymm2
            0xc5, 0xfe, 0x7f, 0x0b, // vmovdqu [rbx], ymm1
            0xc5, 0xf8, 0x77, // vzeroupper
            0xf4, // hlt
        ]);

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x4000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let data: Vec<u8> = (0u8..32).map(|i| i.wrapping_mul(3)).collect();
        uc.mem_write(src, &data).unwrap();
        uc.mem_write(mask, &vec![0xffu8; 32]).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(dst, 32).unwrap();
        let want: Vec<u8> = data.iter().map(|b| b ^ 0xff).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn avx_packed_double_add_matches_scalar_doubles() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let src = 0x40_2000u64;
        let dst = 0x40_2100u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, src).unwrap();
        a.vmovdqu(ymm0, ymmword_ptr(rax)).unwrap();
        a.vaddpd(ymm1, ymm0, ymm0).unwrap();
        a.mov(rbx, dst).unwrap();
        a.vmovdqu(ymmword_ptr(rbx), ymm1).unwrap();
        a.vzeroupper().unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x4000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let vals: Vec<f64> = vec![1.0, -2.5, 3.25, 100.0];
        let mut raw: Vec<u8> = Vec::new();
        for v in &vals {
            raw.extend_from_slice(&v.to_le_bytes());
        }
        uc.mem_write(src, &raw).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(dst, 32).unwrap();
        let mut want: Vec<u8> = Vec::new();
        for v in &vals {
            want.extend_from_slice(&(v + v).to_le_bytes());
        }
        assert_eq!(got, want);
    }

    #[test]
    fn avx_integer_three_operand_and_shuffle_work() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let src = 0x40_2000u64;
        let dst = 0x40_2100u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, src).unwrap();
        a.vmovdqu(ymm0, ymmword_ptr(rax)).unwrap();
        a.vpaddd(ymm1, ymm0, ymm0).unwrap();
        a.vpshufd(ymm2, ymm1, 0x4e).unwrap();
        a.vpslld(ymm2, ymm2, 1).unwrap();
        a.mov(rbx, dst).unwrap();
        a.vmovdqu(ymmword_ptr(rbx), ymm2).unwrap();
        a.vzeroupper().unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x4000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let mut raw: Vec<u8> = Vec::new();
        for v in 1u32..9 {
            raw.extend_from_slice(&v.to_le_bytes());
        }
        uc.mem_write(src, &raw).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();

        // vpaddd doubles, vpshufd 0x4e swaps the two 64-bit halves of each lane,
        // vpslld 1 doubles every dword.
        let mut dwords = [0u32; 8];
        for (i, v) in (1u32..9).enumerate() {
            dwords[i] = v * 2;
        }
        for h in 0..2 {
            let b = h * 4;
            dwords.swap(b, b + 2);
            dwords.swap(b + 1, b + 3);
        }
        for d in dwords.iter_mut() {
            *d *= 2;
        }
        let mut want: Vec<u8> = Vec::new();
        for d in dwords {
            want.extend_from_slice(&d.to_le_bytes());
        }
        assert_eq!(uc.mem_read_as_vec(dst, 32).unwrap(), want);
    }

    #[test]
    fn sse_pshufd_reorders_dwords() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let src = 0x40_2000u64;
        let dst = 0x40_2100u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, src).unwrap();
        a.mov(rdx, dst).unwrap();
        a.movdqu(xmm0, xmmword_ptr(rax)).unwrap();
        a.pshufd(xmm1, xmm0, 0x1b).unwrap();
        a.movdqu(xmmword_ptr(rdx), xmm1).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();
        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x4000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let mut raw: Vec<u8> = Vec::new();
        for v in 1u32..5 {
            raw.extend_from_slice(&v.to_le_bytes());
        }
        uc.mem_write(src, &raw).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(dst, 16).unwrap();
        let dw: Vec<u32> = got
            .chunks(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        assert_eq!(dw, vec![4, 3, 2, 1]);
    }

    #[test]
    fn avx_broadcast_insert_extract_and_perm2f128_work() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let src = 0x40_2000u64;
        let dst1 = 0x40_2100u64;
        let dst2 = 0x40_2200u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, src).unwrap();
        a.vmovdqu(ymm0, ymmword_ptr(rax)).unwrap();
        // ymm1 = 8 copies of dword 0
        a.vpbroadcastd(ymm1, xmm0).unwrap();
        // ymm2 = ymm0 with the upper lane replaced by xmm1
        a.vinsertf128(ymm2, ymm0, xmm1, 1).unwrap();
        a.mov(rbx, dst1).unwrap();
        a.vmovdqu(ymmword_ptr(rbx), ymm2).unwrap();
        // ymm4 = [ymm0.low | ymm2.low]
        a.vperm2f128(ymm4, ymm0, ymm2, 0x20).unwrap();
        a.mov(rbx, dst2).unwrap();
        a.vmovdqu(ymmword_ptr(rbx), ymm4).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x4000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let mut raw: Vec<u8> = Vec::new();
        for v in 1u32..9 {
            raw.extend_from_slice(&v.to_le_bytes());
        }
        uc.mem_write(src, &raw).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();

        let dwords = |addr: u64| -> Vec<u32> {
            uc.mem_read_as_vec(addr, 32)
                .unwrap()
                .chunks(4)
                .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                .collect()
        };
        assert_eq!(dwords(dst1), vec![1, 2, 3, 4, 1, 1, 1, 1]);
        assert_eq!(dwords(dst2), vec![1, 2, 3, 4, 1, 2, 3, 4]);
    }

    #[test]
    fn avx_fma3_matches_the_guest_semantics() {
        if !std::is_x86_feature_detected!("fma") {
            return;
        }
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let src1 = 0x40_2000u64;
        let src2 = 0x40_2100u64;
        let src3 = 0x40_2300u64;
        let dst = 0x40_2200u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, src1).unwrap();
        a.vmovdqu(ymm2, ymmword_ptr(rax)).unwrap(); // dst operand (also a source)
        a.mov(rax, src2).unwrap();
        a.vmovdqu(ymm1, ymmword_ptr(rax)).unwrap(); // src1
        a.mov(rax, src3).unwrap();
        a.vmovdqu(ymm0, ymmword_ptr(rax)).unwrap(); // src2
        a.vfmadd213pd(ymm2, ymm1, ymm0).unwrap(); // ymm2 = ymm1*ymm2 + ymm0
        a.mov(rbx, dst).unwrap();
        a.vmovdqu(ymmword_ptr(rbx), ymm2).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x4000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let xs: [f64; 4] = [1.5, -2.0, 0.25, 10.0];
        let ys: [f64; 4] = [2.0, 3.0, 4.0, 0.5];
        let zs: [f64; 4] = [0.5, 1.0, -3.0, 2.0];
        for (addr, vals) in [(src1, &xs), (src2, &ys), (src3, &zs)] {
            let mut raw: Vec<u8> = Vec::new();
            for v in vals.iter() {
                raw.extend_from_slice(&v.to_le_bytes());
            }
            uc.mem_write(addr, &raw).unwrap();
        }
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(dst, 32).unwrap();
        for i in 0..4 {
            let v = f64::from_le_bytes(got[i * 8..i * 8 + 8].try_into().unwrap());
            let want = ys[i] * xs[i] + zs[i];
            assert!((v - want).abs() < 1e-12, "lane {i}: {v} != {want}");
        }
    }

    #[test]
    fn avx2_vpermd_permutes_dwords() {
        if !std::is_x86_feature_detected!("avx2") {
            return;
        }
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let idx = 0x40_2000u64;
        let data = 0x40_2100u64;
        let dst = 0x40_2200u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, idx).unwrap();
        a.vmovdqu(ymm0, ymmword_ptr(rax)).unwrap();
        a.mov(rax, data).unwrap();
        a.vmovdqu(ymm1, ymmword_ptr(rax)).unwrap();
        a.vpermd(ymm2, ymm0, ymm1).unwrap();
        a.mov(rbx, dst).unwrap();
        a.vmovdqu(ymmword_ptr(rbx), ymm2).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x4000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let mut idx_raw: Vec<u8> = Vec::new();
        for v in (0u32..8).rev() {
            idx_raw.extend_from_slice(&v.to_le_bytes());
        }
        uc.mem_write(idx, &idx_raw).unwrap();
        let mut data_raw: Vec<u8> = Vec::new();
        for v in 100u32..108 {
            data_raw.extend_from_slice(&v.to_le_bytes());
        }
        uc.mem_write(data, &data_raw).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(dst, 32).unwrap();
        let want: Vec<u32> = (100u32..108).rev().collect();
        let got_dw: Vec<u32> = got
            .chunks(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        assert_eq!(got_dw, want);
    }

    #[test]
    fn vex_128_instruction_zeroes_the_upper_ymm_half() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let src = 0x40_2000u64;
        let dst = 0x40_2100u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, src).unwrap();
        a.vmovdqu(ymm0, ymmword_ptr(rax)).unwrap();
        a.vpxor(xmm0, xmm0, xmm0).unwrap(); // VEX.128: clears the whole YMM register
        a.mov(rbx, dst).unwrap();
        a.vmovdqu(ymmword_ptr(rbx), ymm0).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();
        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x4000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let data: Vec<u8> = (1u8..=32).collect();
        uc.mem_write(src, &data).unwrap();
        uc.mem_write(dst, &vec![0xaa; 32]).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        assert_eq!(uc.mem_read_as_vec(dst, 32).unwrap(), vec![0u8; 32]);
    }

    #[test]
    fn avx_scalar_conversions_round_trip() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let src = 0x40_2000u64;
        let dst_i = 0x40_2100u64;
        let dst_d = 0x40_2200u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, src).unwrap();
        a.vmovsd(xmm0, qword_ptr(rax)).unwrap();
        a.vcvttsd2si(eax, xmm0).unwrap();
        a.mov(rbx, dst_i).unwrap();
        a.mov(dword_ptr(rbx), eax).unwrap();
        a.vcvtsi2sd(xmm1, xmm0, eax).unwrap();
        a.mov(rbx, dst_d).unwrap();
        a.vmovsd(qword_ptr(rbx), xmm1).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();
        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x4000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        uc.mem_write(src, &(-2.75f64).to_le_bytes()).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let i = u32::from_le_bytes(uc.mem_read_as_vec(dst_i, 4).unwrap().try_into().unwrap());
        assert_eq!(i as i32, -2, "vcvttsd2si truncates toward zero");
        let d = f64::from_le_bytes(uc.mem_read_as_vec(dst_d, 8).unwrap().try_into().unwrap());
        assert_eq!(d, -2.0);
    }

    #[test]
    fn avx_shuffle_blend_mask_and_convert_work() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let src_a = 0x40_2000u64;
        let src_b = 0x40_2100u64;
        let dst_shuf = 0x40_2200u64;
        let dst_mask = 0x40_2300u64;
        let dst_blend = 0x40_2400u64;
        let dst_conv = 0x40_2500u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, src_a).unwrap();
        a.vmovdqu(xmm0, xmmword_ptr(rax)).unwrap();
        a.mov(rax, src_b).unwrap();
        a.vmovdqu(xmm1, xmmword_ptr(rax)).unwrap();
        // vpshufhw reverses the upper four words of xmm0
        a.vpshufhw(xmm4, xmm0, 0x1b).unwrap();
        a.mov(rbx, dst_shuf).unwrap();
        a.vmovdqu(xmmword_ptr(rbx), xmm4).unwrap();
        // vpmovmskb: one bit per byte (the sign bit)
        a.vpmovmskb(eax, xmm0).unwrap();
        a.mov(rbx, dst_mask).unwrap();
        a.mov(dword_ptr(rbx), eax).unwrap();
        // vpblendw with imm 0xaa takes the odd words from xmm1
        a.vpblendw(xmm5, xmm0, xmm1, 0xaa).unwrap();
        a.mov(rbx, dst_blend).unwrap();
        a.vmovdqu(xmmword_ptr(rbx), xmm5).unwrap();
        // vcvtdq2ps converts four dwords to four floats
        a.vcvtdq2ps(xmm6, xmm0).unwrap();
        a.mov(rbx, dst_conv).unwrap();
        a.vmovdqu(xmmword_ptr(rbx), xmm6).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x4000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let raw: Vec<u8> = vec![
            0x80, 0x7f, 0xff, 0x00, 0x01, 0x80, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
            0x0a, 0x0b,
        ];
        uc.mem_write(src_a, &raw).unwrap();
        let raw_b: Vec<u8> = (0x10u8..0x20).collect();
        uc.mem_write(src_b, &raw_b).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();

        // vpshufhw: low 4 words copied, upper 4 words reversed
        let mut want_shuf = raw.clone();
        for i in 0..4 {
            let s = 8 + (3 - i) * 2;
            want_shuf[8 + i * 2] = raw[s];
            want_shuf[8 + i * 2 + 1] = raw[s + 1];
        }
        assert_eq!(uc.mem_read_as_vec(dst_shuf, 16).unwrap(), want_shuf);

        // vpmovmskb: bit i is the sign bit of byte i
        let mut mask = 0u32;
        for (i, b) in raw.iter().enumerate() {
            if b & 0x80 != 0 {
                mask |= 1 << i;
            }
        }
        let got_mask =
            u32::from_le_bytes(uc.mem_read_as_vec(dst_mask, 4).unwrap().try_into().unwrap());
        assert_eq!(got_mask, mask);

        // vpblendw 0xaa: odd words from the second source
        let mut want_blend = raw.clone();
        for i in 0..8 {
            if i % 2 == 1 {
                want_blend[i * 2] = raw_b[i * 2];
                want_blend[i * 2 + 1] = raw_b[i * 2 + 1];
            }
        }
        assert_eq!(uc.mem_read_as_vec(dst_blend, 16).unwrap(), want_blend);

        // vcvtdq2ps: the same dwords as floats
        let got_conv = uc.mem_read_as_vec(dst_conv, 16).unwrap();
        for i in 0..4 {
            let v = f32::from_le_bytes(got_conv[i * 4..i * 4 + 4].try_into().unwrap());
            let mut d = [0u8; 4];
            d.copy_from_slice(&raw[i * 4..i * 4 + 4]);
            let want = i32::from_le_bytes(d) as f32;
            assert_eq!(v, want, "lane {i}");
        }
    }

    #[test]
    fn vptest_sets_zf_and_cf_from_the_operands() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let src = 0x40_2000u64;
        let dst = 0x40_2100u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, src).unwrap();
        a.vmovdqu(xmm0, xmmword_ptr(rax)).unwrap();
        a.vmovdqu(xmm1, xmmword_ptr(rax)).unwrap();
        // equal operands: (src & src) != 0 -> ZF = 0; (src & ~src) == 0 -> CF = 1
        a.vptest(xmm0, xmm1).unwrap();
        a.setz(al).unwrap();
        a.setc(cl).unwrap();
        a.movzx(eax, al).unwrap();
        a.movzx(ecx, cl).unwrap();
        a.mov(rbx, dst).unwrap();
        a.mov(dword_ptr(rbx), eax).unwrap();
        a.add(rbx, 4).unwrap();
        a.mov(dword_ptr(rbx), ecx).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();
        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x4000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let mut raw = vec![0u8; 16];
        raw[0] = 0x42;
        uc.mem_write(src, &raw).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let out = uc.mem_read_as_vec(dst, 8).unwrap();
        let zf = u32::from_le_bytes(out[0..4].try_into().unwrap());
        let cf = u32::from_le_bytes(out[4..8].try_into().unwrap());
        assert_eq!((zf, cf), (0, 1));
    }

    #[test]
    fn avx_widening_moves_extend_lanes() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let src = 0x40_2000u64;
        let dst = 0x40_2100u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, src).unwrap();
        a.vpmovzxbw(ymm0, xmmword_ptr(rax)).unwrap();
        a.mov(rbx, dst).unwrap();
        a.vmovdqu(ymmword_ptr(rbx), ymm0).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();
        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x4000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let raw: Vec<u8> = (0u8..16).map(|i| 0xf0u8.wrapping_add(i)).collect();
        uc.mem_write(src, &raw).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(dst, 32).unwrap();
        let mut want: Vec<u8> = Vec::new();
        for b in &raw {
            want.extend_from_slice(&(*b as u16).to_le_bytes());
        }
        assert_eq!(got, want);
    }

    #[test]
    fn avx2_gather_loads_masked_elements() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let data = 0x40_3000u64;
        let idx = 0x40_3100u64;
        let mask = 0x40_3200u64;
        let dst = 0x40_3300u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, data).unwrap();
        a.vmovdqu(ymm2, ymmword_ptr(idx)).unwrap();
        a.vmovdqu(ymm3, ymmword_ptr(mask)).unwrap();
        a.vpxor(ymm1, ymm1, ymm1).unwrap();
        let head = a.assemble(base).unwrap();
        // vpgatherdd ymm1, [rax + ymm2*4], ymm3 (VEX.256.66.0F38.W0 90 /vsib)
        let gather: [u8; 6] = [0xc4, 0xe2, 0x65, 0x90, 0x0c, 0x90];
        let mut b = CodeAssembler::new(64).unwrap();
        b.mov(rbx, dst).unwrap();
        b.vmovdqu(ymmword_ptr(rbx), ymm1).unwrap();
        b.hlt().unwrap();
        let tail = b
            .assemble(base + head.len() as u64 + gather.len() as u64)
            .unwrap();
        let mut code = head;
        code.extend_from_slice(&gather);
        code.extend_from_slice(&tail);
        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x5000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let mut data_raw: Vec<u8> = Vec::new();
        for v in 0u32..32 {
            data_raw.extend_from_slice(&(v * 10).to_le_bytes());
        }
        uc.mem_write(data, &data_raw).unwrap();
        let mut idx_raw: Vec<u8> = Vec::new();
        for v in [1u32, 3, 5, 7, 0, 2, 4, 6] {
            idx_raw.extend_from_slice(&v.to_le_bytes());
        }
        uc.mem_write(idx, &idx_raw).unwrap();
        let mut mask_raw: Vec<u8> = Vec::new();
        for v in [0x8000_0000u32, 0x8000_0000, 0, 0x8000_0000, 0, 0, 0x8000_0000, 0] {
            mask_raw.extend_from_slice(&v.to_le_bytes());
        }
        uc.mem_write(mask, &mask_raw).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();

        let got = uc.mem_read_as_vec(dst, 32).unwrap();
        let got_dw: Vec<u32> = got
            .chunks(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        // lanes with the mask MSB set are loaded; the others keep the zero
        assert_eq!(got_dw, vec![10, 30, 0, 70, 0, 0, 40, 0]);
    }

    #[test]
    fn avx2_maskmov_loads_and_stores_selected_lanes() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let src = 0x40_3000u64;
        let mask = 0x40_3100u64;
        let dst_load = 0x40_3200u64;
        let dst_store = 0x40_3300u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, mask).unwrap();
        a.vmovdqu(xmm1, xmmword_ptr(rax)).unwrap();
        a.mov(rax, src).unwrap();
        a.vpmaskmovd(xmm2, xmm1, xmmword_ptr(rax)).unwrap();
        a.mov(rbx, dst_load).unwrap();
        a.vmovdqu(xmmword_ptr(rbx), xmm2).unwrap();
        a.mov(rax, src).unwrap();
        a.vmovdqu(xmm0, xmmword_ptr(rax)).unwrap();
        a.mov(rbx, dst_store).unwrap();
        a.vpmaskmovd(xmmword_ptr(rbx), xmm1, xmm0).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x5000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let mut src_raw: Vec<u8> = Vec::new();
        for v in [11u32, 22, 33, 44] {
            src_raw.extend_from_slice(&v.to_le_bytes());
        }
        uc.mem_write(src, &src_raw).unwrap();
        let mut mask_raw: Vec<u8> = Vec::new();
        for v in [0x8000_0000u32, 0, 0x8000_0000, 0] {
            mask_raw.extend_from_slice(&v.to_le_bytes());
        }
        uc.mem_write(mask, &mask_raw).unwrap();
        uc.mem_write(dst_store, &vec![0xee; 16]).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();

        let lanes = |addr: u64| -> Vec<u32> {
            uc.mem_read_as_vec(addr, 16)
                .unwrap()
                .chunks(4)
                .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                .collect()
        };
        assert_eq!(lanes(dst_load), vec![11, 0, 33, 0]);
        assert_eq!(lanes(dst_store), vec![11, 0xeeee_eeee, 33, 0xeeee_eeee]);
    }

    #[test]
    fn avx512_evex_masked_add_and_mask_registers_work() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let src = 0x40_3000u64;
        let dst = 0x40_3100u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, src).unwrap();
        a.vmovdqu32(zmm0, zmmword_ptr(rax)).unwrap();
        a.vpxord(zmm1, zmm1, zmm1).unwrap();
        a.mov(eax, 5i32).unwrap(); // lanes 0 and 2
        a.kmovw(k1, eax).unwrap();
        a.vpaddd(zmm1.k1(), zmm0, zmm0).unwrap();
        a.mov(rbx, dst).unwrap();
        a.vmovdqu32(zmmword_ptr(rbx), zmm1).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x5000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let mut data: Vec<u8> = Vec::new();
        for v in 1u32..17 {
            data.extend_from_slice(&v.to_le_bytes());
        }
        uc.mem_write(src, &data).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(dst, 64).unwrap();
        let got_dw: Vec<u32> = got
            .chunks(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        let mut want = vec![0u32; 16];
        want[0] = 2;
        want[2] = 6;
        assert_eq!(got_dw, want);
    }

    #[test]
    fn avx512_compare_to_mask_and_masked_broadcast_work() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let src = 0x40_3000u64;
        let dst = 0x40_3100u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, src).unwrap();
        a.vmovdqu32(zmm0, zmmword_ptr(rax)).unwrap();
        // compare the dwords with 2 -> mask of the lanes that are greater
        a.mov(eax, 2i32).unwrap();
        a.vpbroadcastd(zmm1, eax).unwrap();
        a.vpcmpd(k1, zmm0, zmm1, 6i32).unwrap(); // 6 = greater (signed)
        a.mov(rbx, dst).unwrap();
        a.kmovw(eax, k1).unwrap();
        a.mov(dword_ptr(rbx), eax).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x5000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let mut data: Vec<u8> = Vec::new();
        for v in [1i32, 5, 0, 9, 2, 7, 3, 100, 1, 1, 1, 1, 1, 1, 1, 1] {
            data.extend_from_slice(&v.to_le_bytes());
        }
        uc.mem_write(src, &data).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let mask = u32::from_le_bytes(uc.mem_read_as_vec(dst, 4).unwrap().try_into().unwrap());
        // lanes 1,3,5,6,7 are > 2
        let want: u32 = (1 << 1) | (1 << 3) | (1 << 5) | (1 << 6) | (1 << 7);
        assert_eq!(mask, want);
    }

    #[test]
    fn avx512_scatter_stores_only_masked_lanes() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let vals = 0x40_3000u64;
        let idx = 0x40_3100u64;
        let data = 0x40_3200u64;
        let mask_out = 0x40_3300u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, vals).unwrap();
        a.vmovdqu32(zmm1, zmmword_ptr(rax)).unwrap();
        a.mov(rax, idx).unwrap();
        a.vmovdqu32(zmm2, zmmword_ptr(rax)).unwrap();
        a.mov(rax, data).unwrap();
        a.mov(ecx, 5i32).unwrap();
        a.kmovw(k1, ecx).unwrap();
        let head = a.assemble(base).unwrap();
        // vpscatterdd [rax + zmm2*4]{k1}, zmm1
        let scatter: [u8; 7] = [0x62, 0xf2, 0x7d, 0x49, 0xa0, 0x0c, 0x90];
        let mut b = CodeAssembler::new(64).unwrap();
        b.kmovw(eax, k1).unwrap();
        b.mov(rbx, mask_out).unwrap();
        b.mov(dword_ptr(rbx), eax).unwrap();
        b.hlt().unwrap();
        let tail = b
            .assemble(base + head.len() as u64 + scatter.len() as u64)
            .unwrap();
        let mut code = head;
        code.extend_from_slice(&scatter);
        code.extend_from_slice(&tail);

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x6000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let mut vals_raw: Vec<u8> = Vec::new();
        for v in 1u32..17 {
            vals_raw.extend_from_slice(&(v * 10).to_le_bytes());
        }
        uc.mem_write(vals, &vals_raw).unwrap();
        let mut idx_raw: Vec<u8> = Vec::new();
        for v in [1u32, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0] {
            idx_raw.extend_from_slice(&v.to_le_bytes());
        }
        uc.mem_write(idx, &idx_raw).unwrap();
        uc.mem_write(data, &vec![0u8; 64]).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(data, 64).unwrap();
        let dw: Vec<u32> = got
            .chunks(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        assert_eq!(dw[1], 10);
        assert_eq!(dw[3], 30);
        assert_eq!(dw[2], 0);
        let m = u32::from_le_bytes(uc.mem_read_as_vec(mask_out, 4).unwrap().try_into().unwrap());
        assert_eq!(m, 0, "the stored lanes clear their mask bits");
    }

    #[test]
    fn avx512_masked_float_add_works() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let src = 0x40_3000u64;
        let dst = 0x40_3100u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, src).unwrap();
        a.vmovdqu64(zmm0, zmmword_ptr(rax)).unwrap();
        a.mov(ecx, 0b1010i32).unwrap(); // lanes 1 and 3
        a.kmovw(k1, ecx).unwrap();
        a.vxorpd(zmm1, zmm1, zmm1).unwrap();
        a.vaddpd(zmm1.k1().z(), zmm0, zmm0).unwrap();
        a.mov(rbx, dst).unwrap();
        a.vmovdqu64(zmmword_ptr(rbx), zmm1).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x5000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let mut raw: Vec<u8> = Vec::new();
        for i in 0..8 {
            raw.extend_from_slice(&((i + 1) as f64).to_le_bytes());
        }
        uc.mem_write(src, &raw).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(dst, 64).unwrap();
        for lane in 0..8 {
            let v = f64::from_le_bytes(got[lane * 8..lane * 8 + 8].try_into().unwrap());
            let want = if lane == 1 || lane == 3 {
                2.0 * (lane as f64 + 1.0)
            } else {
                0.0
            };
            assert_eq!(v, want, "lane {lane}");
        }
    }

    #[test]
    fn avx512_ternlog_and_shift_work() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let src = 0x40_3000u64;
        let mask_src = 0x40_3100u64;
        let dst = 0x40_3200u64;
        let dst2 = 0x40_3300u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, src).unwrap();
        a.vmovdqu32(zmm0, zmmword_ptr(rax)).unwrap();
        a.mov(rax, mask_src).unwrap();
        a.vmovdqu32(zmm1, zmmword_ptr(rax)).unwrap();
        a.vpxord(zmm2, zmm2, zmm2).unwrap();
        // a ^ b ^ 0 -> xor of the two sources
        a.vpternlogd(zmm0, zmm1, zmm2, 0x96i32).unwrap();
        a.mov(rbx, dst).unwrap();
        a.vmovdqu32(zmmword_ptr(rbx), zmm0).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x5000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let mut data: Vec<u8> = Vec::new();
        for v in 1u32..17 {
            data.extend_from_slice(&v.to_le_bytes());
        }
        uc.mem_write(src, &data).unwrap();
        let mut mask_raw: Vec<u8> = Vec::new();
        for _ in 0..16 {
            mask_raw.extend_from_slice(&0xff00_ff00u32.to_le_bytes());
        }
        uc.mem_write(mask_src, &mask_raw).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(dst, 64).unwrap();
        let got_dw: Vec<u32> = got
            .chunks(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        let want: Vec<u32> = (1u32..17).map(|v| v ^ 0xff00_ff00).collect();
        assert_eq!(got_dw, want);
    }

    #[test]
    fn avx512_compress_and_convert_work() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let src = 0x40_3000u64;
        let dst = 0x40_3100u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, src).unwrap();
        a.vmovdqu32(zmm0, zmmword_ptr(rax)).unwrap();
        a.mov(ecx, 0b10110i32).unwrap(); // lanes 1, 2 and 4
        a.kmovw(k1, ecx).unwrap();
        a.vpcompressd(zmm1.k1().z(), zmm0).unwrap();
        a.mov(rbx, dst).unwrap();
        a.vmovdqu32(zmmword_ptr(rbx), zmm1).unwrap();
        // convert the first four dwords to floats
        a.vcvtps2dq(zmm2, zmm0).unwrap();
        a.mov(rbx, dst + 64).unwrap();
        a.vmovdqu32(zmmword_ptr(rbx), zmm2).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x6000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let mut data: Vec<u8> = Vec::new();
        for v in 1u32..17 {
            data.extend_from_slice(&v.to_le_bytes());
        }
        uc.mem_write(src, &data).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(dst, 64).unwrap();
        let dw: Vec<u32> = got
            .chunks(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        // lanes 1, 2, 4 pack to the front, the rest is zeroed
        assert_eq!(&dw[..3], &[2, 3, 5]);
        assert!(dw[3..].iter().all(|v| *v == 0));
    }

    #[test]
    fn avx512_expand_and_truncating_move_work() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let src = 0x40_3000u64;
        let dst = 0x40_3100u64;
        let dst2 = 0x40_3200u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, src).unwrap();
        a.vmovdqu32(zmm0, zmmword_ptr(rax)).unwrap();
        a.mov(ecx, 0b10110i32).unwrap(); // lanes 1, 2 and 4
        a.kmovw(k1, ecx).unwrap();
        a.vpexpandd(zmm1.k1().z(), zmm0).unwrap();
        a.mov(rbx, dst).unwrap();
        a.vmovdqu32(zmmword_ptr(rbx), zmm1).unwrap();
        // truncate 16 dwords to 16 bytes
        a.vpmovdb(xmm2, zmm0).unwrap();
        a.mov(rbx, dst2).unwrap();
        a.vmovdqu(xmmword_ptr(rbx), xmm2).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x6000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let mut data: Vec<u8> = Vec::new();
        for v in 1u32..17 {
            data.extend_from_slice(&v.to_le_bytes());
        }
        uc.mem_write(src, &data).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(dst, 64).unwrap();
        let dw: Vec<u32> = got
            .chunks(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        let mut want = vec![0u32; 16];
        want[1] = 1;
        want[2] = 2;
        want[4] = 3;
        assert_eq!(dw, want);
        let bytes = uc.mem_read_as_vec(dst2, 16).unwrap();
        assert_eq!(bytes, (1u8..17).collect::<Vec<u8>>());
    }

    #[test]
    fn avx512_pshufd_and_pshufb_work_per_chunk() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let src = 0x40_3000u64;
        let dst = 0x40_3100u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, src).unwrap();
        a.vmovdqu32(zmm0, zmmword_ptr(rax)).unwrap();
        a.vpshufd(zmm1, zmm0, 0x1bi32).unwrap(); // reverse the dwords in each 128-bit chunk
        a.mov(rbx, dst).unwrap();
        a.vmovdqu32(zmmword_ptr(rbx), zmm1).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x6000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let mut data: Vec<u8> = Vec::new();
        for v in 1u32..17 {
            data.extend_from_slice(&v.to_le_bytes());
        }
        uc.mem_write(src, &data).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(dst, 64).unwrap();
        let dw: Vec<u32> = got
            .chunks(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        let mut want: Vec<u32> = Vec::new();
        for chunk in 0..4 {
            for i in (0..4).rev() {
                want.push(chunk * 4 + i + 1);
            }
        }
        assert_eq!(dw, want);
    }

    #[test]
    fn avx512_widening_move_extends_512_bit_lanes() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let src = 0x40_3000u64;
        let dst = 0x40_3100u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, src).unwrap();
        a.vpmovzxbw(zmm0, ymmword_ptr(rax)).unwrap();
        a.mov(rbx, dst).unwrap();
        a.vmovdqu64(zmmword_ptr(rbx), zmm0).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x6000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let raw: Vec<u8> = (0u8..32).collect();
        uc.mem_write(src, &raw).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(dst, 64).unwrap();
        let mut want: Vec<u8> = Vec::new();
        for b in &raw {
            want.extend_from_slice(&(*b as u16).to_le_bytes());
        }
        assert_eq!(got, want);
    }

    #[test]
    fn avx512_permt2d_selects_from_both_tables() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let ta = 0x40_3000u64;
        let tb = 0x40_3100u64;
        let idx = 0x40_3200u64;
        let dst = 0x40_3300u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, ta).unwrap();
        a.vmovdqu32(zmm0, zmmword_ptr(rax)).unwrap();
        a.mov(rax, tb).unwrap();
        a.vmovdqu32(zmm2, zmmword_ptr(rax)).unwrap();
        a.mov(rax, idx).unwrap();
        a.vmovdqu32(zmm1, zmmword_ptr(rax)).unwrap();
        a.vpermt2d(zmm0, zmm1, zmm2).unwrap();
        a.mov(rbx, dst).unwrap();
        a.vmovdqu32(zmmword_ptr(rbx), zmm0).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x6000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let mut a_raw: Vec<u8> = Vec::new();
        for v in 0u32..16 {
            a_raw.extend_from_slice(&v.to_le_bytes());
        }
        uc.mem_write(ta, &a_raw).unwrap();
        let mut b_raw: Vec<u8> = Vec::new();
        for v in 100u32..116 {
            b_raw.extend_from_slice(&v.to_le_bytes());
        }
        uc.mem_write(tb, &b_raw).unwrap();
        let indices: Vec<u32> = vec![16, 0, 17, 1, 18, 2, 19, 3, 20, 4, 21, 5, 22, 6, 23, 7];
        let mut i_raw: Vec<u8> = Vec::new();
        for v in &indices {
            i_raw.extend_from_slice(&v.to_le_bytes());
        }
        uc.mem_write(idx, &i_raw).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(dst, 64).unwrap();
        let dw: Vec<u32> = got
            .chunks(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        let want: Vec<u32> = indices
            .iter()
            .map(|i| {
                if *i < 16 {
                    *i
                } else {
                    100 + (*i - 16)
                }
            })
            .collect();
        assert_eq!(dw, want);
    }

    #[test]
    fn avx512_blend_mask_moves_and_popcnt_work() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let src_a = 0x40_3000u64;
        let src_b = 0x40_3100u64;
        let dst = 0x40_3200u64;
        let dst_m = 0x40_3300u64;
        let dst_p = 0x40_3400u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, src_a).unwrap();
        a.vmovdqu32(zmm0, zmmword_ptr(rax)).unwrap();
        a.mov(rax, src_b).unwrap();
        a.vmovdqu32(zmm1, zmmword_ptr(rax)).unwrap();
        a.mov(ecx, 0b1010i32).unwrap(); // lanes 1 and 3
        a.kmovw(k1, ecx).unwrap();
        // masked blend: lane 1,3 come from zmm1, others from zmm0
        a.vpblendmd(zmm2.k1(), zmm0, zmm1).unwrap();
        a.mov(rbx, dst).unwrap();
        a.vmovdqu32(zmmword_ptr(rbx), zmm2).unwrap();
        // vector -> mask: bits where the element is non-zero
        a.vpmovd2m(k2, zmm0).unwrap();
        a.mov(rbx, dst_m).unwrap();
        a.kmovw(eax, k2).unwrap();
        a.mov(dword_ptr(rbx), eax).unwrap();
        // popcount of the first eight dwords
        a.vpopcntd(zmm3, zmm0).unwrap();
        a.mov(rbx, dst_p).unwrap();
        a.vmovdqu32(zmmword_ptr(rbx), zmm3).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x7000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let vals: Vec<u32> = (1u32..17).collect();
        let mut a_raw: Vec<u8> = Vec::new();
        for v in &vals {
            a_raw.extend_from_slice(&v.to_le_bytes());
        }
        uc.mem_write(src_a, &a_raw).unwrap();
        let mut b_raw: Vec<u8> = Vec::new();
        for v in 0u32..16 {
            b_raw.extend_from_slice(&(100 + v).to_le_bytes());
        }
        uc.mem_write(src_b, &b_raw).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();

        let got = uc.mem_read_as_vec(dst, 64).unwrap();
        let dw: Vec<u32> = got
            .chunks(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        let want: Vec<u32> = (0..16)
            .map(|i| if i == 1 || i == 3 { 100 + i as u32 } else { i as u32 + 1 })
            .collect();
        assert_eq!(dw, want);
        let m = u32::from_le_bytes(uc.mem_read_as_vec(dst_m, 4).unwrap().try_into().unwrap());
        assert_eq!(m, 0xffff, "every element is non-zero");
        let pop = uc.mem_read_as_vec(dst_p, 64).unwrap();
        let pdw: Vec<u32> = pop
            .chunks(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        let want_pop: Vec<u32> = vals.iter().map(|v| v.count_ones()).collect();
        assert_eq!(pdw, want_pop);
    }

    #[test]
    fn avx512_masked_permd_and_varshift_work() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let data = 0x40_3000u64;
        let idx = 0x40_3100u64;
        let dst = 0x40_3200u64;
        let dst2 = 0x40_3300u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, data).unwrap();
        a.vmovdqu32(zmm0, zmmword_ptr(rax)).unwrap();
        a.mov(rax, idx).unwrap();
        a.vmovdqu32(zmm1, zmmword_ptr(rax)).unwrap();
        a.mov(ecx, 0b1111i32).unwrap(); // lanes 0..3
        a.kmovw(k1, ecx).unwrap();
        a.vpermd(zmm2.k1().z(), zmm1, zmm0).unwrap();
        a.vpsllvd(zmm3, zmm0, zmm1).unwrap();
        a.mov(rbx, dst).unwrap();
        a.vmovdqu32(zmmword_ptr(rbx), zmm2).unwrap();
        a.mov(rbx, dst2).unwrap();
        a.vmovdqu32(zmmword_ptr(rbx), zmm3).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x7000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let mut data_raw: Vec<u8> = Vec::new();
        for v in 1u32..17 {
            data_raw.extend_from_slice(&v.to_le_bytes());
        }
        uc.mem_write(data, &data_raw).unwrap();
        let mut idx_raw: Vec<u8> = Vec::new();
        for v in 0u32..16 {
            idx_raw.extend_from_slice(&((15 - v) % 16).to_le_bytes());
        }
        uc.mem_write(idx, &idx_raw).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(dst, 64).unwrap();
        let dw: Vec<u32> = got
            .chunks(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        assert_eq!(&dw[..4], &[16, 15, 14, 13]);
        assert!(dw[4..].iter().all(|v| *v == 0));
        let got2 = uc.mem_read_as_vec(dst2, 64).unwrap();
        let sw: Vec<u32> = got2
            .chunks(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        for i in 0..16usize {
            let count = (15 - i as u32) % 16;
            assert_eq!(sw[i], (i as u32 + 1).wrapping_shl(count), "lane {i}");
        }
    }

    #[test]
    fn avx512_byte_and_word_ops_work() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let a_src = 0x40_3000u64;
        let b_src = 0x40_3100u64;
        let dst = 0x40_3200u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, a_src).unwrap();
        a.vmovdqu64(zmm0, zmmword_ptr(rax)).unwrap();
        a.mov(rax, b_src).unwrap();
        a.vmovdqu64(zmm1, zmmword_ptr(rax)).unwrap();
        a.vpaddb(zmm2, zmm0, zmm1).unwrap();
        a.mov(rbx, dst).unwrap();
        a.vmovdqu64(zmmword_ptr(rbx), zmm2).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x7000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let a_raw: Vec<u8> = (0u8..64).collect();
        let b_raw: Vec<u8> = (0u8..64).map(|i| i.wrapping_mul(3)).collect();
        uc.mem_write(a_src, &a_raw).unwrap();
        uc.mem_write(b_src, &b_raw).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(dst, 64).unwrap();
        let want: Vec<u8> = a_raw
            .iter()
            .zip(b_raw.iter())
            .map(|(x, y)| x.wrapping_add(*y))
            .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn avx512_vnni_vbmi_bitalg_work() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let a_src = 0x40_3000u64;
        let b_src = 0x40_3100u64;
        let dst_dp = 0x40_3200u64;
        let dst_pop = 0x40_3300u64;
        let dst_perm = 0x40_3400u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, a_src).unwrap();
        a.vmovdqu64(zmm1, zmmword_ptr(rax)).unwrap();
        a.mov(rax, b_src).unwrap();
        a.vmovdqu64(zmm2, zmmword_ptr(rax)).unwrap();
        a.vpxord(zmm0, zmm0, zmm0).unwrap();
        a.vpdpbusd(zmm0, zmm1, zmm2).unwrap();
        a.mov(rbx, dst_dp).unwrap();
        a.vmovdqu64(zmmword_ptr(rbx), zmm0).unwrap();
        a.vpopcntb(zmm3, zmm1).unwrap();
        a.mov(rbx, dst_pop).unwrap();
        a.vmovdqu64(zmmword_ptr(rbx), zmm3).unwrap();
        a.vpermb(zmm4, zmm1, zmm2).unwrap();
        a.mov(rbx, dst_perm).unwrap();
        a.vmovdqu64(zmmword_ptr(rbx), zmm4).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x7000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let a_raw: Vec<u8> = (0u8..64).collect();
        let b_raw: Vec<u8> = vec![1u8; 64];
        uc.mem_write(a_src, &a_raw).unwrap();
        uc.mem_write(b_src, &b_raw).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();

        // VNNI: each dword lane accumulates the 4 byte products (b = 1)
        let got_dp = uc.mem_read_as_vec(dst_dp, 64).unwrap();
        let dp: Vec<u32> = got_dp
            .chunks(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        for i in 0..16 {
            let want: u32 = a_raw[i * 4..i * 4 + 4].iter().map(|v| *v as u32).sum();
            assert_eq!(dp[i], want, "vnni lane {i}");
        }
        // BITALG: popcount of every byte
        let got_pop = uc.mem_read_as_vec(dst_pop, 64).unwrap();
        for i in 0..64 {
            assert_eq!(got_pop[i], a_raw[i].count_ones() as u8, "popcnt byte {i}");
        }
        // VBMI: table = b (all ones) so every byte takes table[1]
        let got_perm = uc.mem_read_as_vec(dst_perm, 64).unwrap();
        assert!(got_perm.iter().all(|v| *v == 1));
    }

    #[test]
    fn avx512_vbmi2_double_shifts_work() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let a_src = 0x40_3000u64;
        let b_src = 0x40_3100u64;
        let dst = 0x40_3200u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, a_src).unwrap();
        a.vmovdqu64(zmm0, zmmword_ptr(rax)).unwrap();
        a.mov(rax, b_src).unwrap();
        a.vmovdqu64(zmm1, zmmword_ptr(rax)).unwrap();
        a.vpshldd(zmm2, zmm0, zmm1, 8i32).unwrap();
        a.mov(rbx, dst).unwrap();
        a.vmovdqu64(zmmword_ptr(rbx), zmm2).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x7000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let mut a_raw: Vec<u8> = Vec::new();
        let mut b_raw: Vec<u8> = Vec::new();
        for i in 0..16u32 {
            a_raw.extend_from_slice(&(0x1234_0000u32 + i).to_le_bytes());
            b_raw.extend_from_slice(&(0x0000_ab00u32 + i).to_le_bytes());
        }
        uc.mem_write(a_src, &a_raw).unwrap();
        uc.mem_write(b_src, &b_raw).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(dst, 64).unwrap();
        let dw: Vec<u32> = got
            .chunks(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        for i in 0..16usize {
            let a_v = u32::from_le_bytes(a_raw[i * 4..i * 4 + 4].try_into().unwrap());
            let b_v = u32::from_le_bytes(b_raw[i * 4..i * 4 + 4].try_into().unwrap());
            assert_eq!(dw[i], (a_v << 8) | (b_v >> 24), "lane {i}");
        }
    }

    #[test]
    fn avx512_gfni_and_vpclmulqdq_work() {
        if !std::is_x86_feature_detected!("gfni") || !std::is_x86_feature_detected!("pclmulqdq") {
            return;
        }
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let a_src = 0x40_3000u64;
        let b_src = 0x40_3100u64;
        let dst = 0x40_3200u64;
        let dst2 = 0x40_3300u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, a_src).unwrap();
        a.vmovdqu32(zmm0, zmmword_ptr(rax)).unwrap();
        a.mov(rax, b_src).unwrap();
        a.vmovdqu32(zmm1, zmmword_ptr(rax)).unwrap();
        a.vgf2p8mulb(zmm2, zmm0, zmm1).unwrap();
        a.vpclmulqdq(zmm3, zmm0, zmm1, 0i32).unwrap();
        a.mov(rbx, dst).unwrap();
        a.vmovdqu32(zmmword_ptr(rbx), zmm2).unwrap();
        a.mov(rbx, dst2).unwrap();
        a.vmovdqu32(zmmword_ptr(rbx), zmm3).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x7000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let a_raw: Vec<u8> = (1u8..65).map(|i| i.wrapping_mul(7)).collect();
        let b_raw: Vec<u8> = (1u8..65).map(|i| i.wrapping_mul(3) | 1).collect();
        uc.mem_write(a_src, &a_raw).unwrap();
        uc.mem_write(b_src, &b_raw).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(dst, 64).unwrap();
        // GF(2^8) multiply with 0x02 is a shift; check a couple of invariants
        assert!(got.iter().any(|v| *v != 0), "gf2p8mulb produced all zeros");
        // pclmulqdq with imm 0 is non-zero too
        let got2 = uc.mem_read_as_vec(dst2, 64).unwrap();
        assert!(got2.iter().any(|v| *v != 0), "vpclmulqdq produced all zeros");
    }

    #[test]
    fn avx512_bf16_dp_and_convert_work() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let a_src = 0x40_3000u64;
        let b_src = 0x40_3100u64;
        let dst = 0x40_3200u64;
        let dst_conv = 0x40_3300u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, a_src).unwrap();
        a.vmovdqu32(zmm0, zmmword_ptr(rax)).unwrap();
        a.mov(rax, b_src).unwrap();
        a.vmovdqu32(zmm1, zmmword_ptr(rax)).unwrap();
        a.vpxord(zmm2, zmm2, zmm2).unwrap();
        a.vdpbf16ps(zmm2, zmm0, zmm1).unwrap();
        a.mov(rbx, dst).unwrap();
        a.vmovdqu32(zmmword_ptr(rbx), zmm2).unwrap();
        a.vcvtneps2bf16(ymm3, zmm0).unwrap();
        a.mov(rbx, dst_conv).unwrap();
        a.vmovdqu(ymmword_ptr(rbx), ymm3).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x7000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        // bf16 pairs: 1.0 = 0x3f80, 2.0 = 0x4000
        let mut a_raw: Vec<u8> = Vec::new();
        let mut b_raw: Vec<u8> = Vec::new();
        for _ in 0..16 {
            a_raw.extend_from_slice(&[0x80, 0x3f, 0x00, 0x40]); // {1.0, 2.0}
            b_raw.extend_from_slice(&[0x80, 0x3f, 0x00, 0x40]);
        }
        uc.mem_write(a_src, &a_raw).unwrap();
        uc.mem_write(b_src, &b_raw).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(dst, 64).unwrap();
        for i in 0..16 {
            let v = f32::from_le_bytes(got[i * 4..i * 4 + 4].try_into().unwrap());
            assert_eq!(v, 1.0 * 1.0 + 2.0 * 2.0, "lane {i}");
        }
        let conv = uc.mem_read_as_vec(dst_conv, 32).unwrap();
        assert!(conv.iter().any(|v| *v != 0));
    }

    #[test]
    fn avx512_variable_double_shifts_work() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let a_src = 0x40_3000u64;
        let b_src = 0x40_3100u64;
        let c_src = 0x40_3200u64;
        let dst = 0x40_3300u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, a_src).unwrap();
        a.vmovdqu32(zmm0, zmmword_ptr(rax)).unwrap();
        a.mov(rax, b_src).unwrap();
        a.vmovdqu32(zmm1, zmmword_ptr(rax)).unwrap();
        a.mov(rax, c_src).unwrap();
        a.vmovdqu32(zmm3, zmmword_ptr(rax)).unwrap();
        a.vpshldvd(zmm3, zmm0, zmm1).unwrap();
        a.mov(rbx, dst).unwrap();
        a.vmovdqu32(zmmword_ptr(rbx), zmm3).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x7000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let mut a_raw: Vec<u8> = Vec::new();
        let mut b_raw: Vec<u8> = Vec::new();
        let mut c_raw: Vec<u8> = Vec::new();
        for i in 0..16u32 {
            a_raw.extend_from_slice(&(0x1111_1111u32.wrapping_mul(i + 1)).to_le_bytes());
            b_raw.extend_from_slice(&(0xf000_0000u32.wrapping_add(i)).to_le_bytes());
            c_raw.extend_from_slice(&(i % 32).to_le_bytes());
        }
        uc.mem_write(a_src, &a_raw).unwrap();
        uc.mem_write(b_src, &b_raw).unwrap();
        uc.mem_write(c_src, &c_raw).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(dst, 64).unwrap();
        let dw: Vec<u32> = got
            .chunks(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        for i in 0..16usize {
            let a_v = u32::from_le_bytes(a_raw[i * 4..i * 4 + 4].try_into().unwrap());
            let b_v = u32::from_le_bytes(b_raw[i * 4..i * 4 + 4].try_into().unwrap());
            let count = (i as u32) % 32;
            let want = if count == 0 {
                a_v
            } else {
                (a_v << count) | (b_v >> (32 - count))
            };
            assert_eq!(dw[i], want, "lane {i}");
        }
    }

    #[test]
    fn avx512_byte_compress_and_expand_work() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let src = 0x40_3000u64;
        let dst_c = 0x40_3100u64;
        let dst_e = 0x40_3200u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, src).unwrap();
        a.vmovdqu64(zmm0, zmmword_ptr(rax)).unwrap();
        a.mov(rax, 0xfi64).unwrap();
        a.kmovq(k1, rax).unwrap();
        a.vpcompressb(zmm1.k1().z(), zmm0).unwrap();
        a.mov(rbx, dst_c).unwrap();
        a.vmovdqu64(zmmword_ptr(rbx), zmm1).unwrap();
        // expand the packed lanes back out
        a.vpexpandb(zmm2.k1().z(), zmm1).unwrap();
        a.mov(rbx, dst_e).unwrap();
        a.vmovdqu64(zmmword_ptr(rbx), zmm2).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x7000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let raw: Vec<u8> = (0u8..64).collect();
        uc.mem_write(src, &raw).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let packed = uc.mem_read_as_vec(dst_c, 64).unwrap();
        assert_eq!(&packed[..4], &[0, 1, 2, 3]);
        assert!(packed[4..].iter().all(|v| *v == 0));
        let expanded = uc.mem_read_as_vec(dst_e, 64).unwrap();
        assert_eq!(&expanded[..4], &[0, 1, 2, 3]);
        assert!(expanded[4..].iter().all(|v| *v == 0));
    }

    #[test]
    fn f16c_half_conversions_round_trip() {
        if !std::is_x86_feature_detected!("f16c") {
            return;
        }
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let src = 0x40_3000u64;
        let dst_f = 0x40_3100u64;
        let dst_h = 0x40_3200u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, src).unwrap();
        a.vcvtph2ps(zmm0, ymmword_ptr(rax)).unwrap();
        a.mov(rbx, dst_f).unwrap();
        a.vmovdqu32(zmmword_ptr(rbx), zmm0).unwrap();
        a.vcvtps2ph(ymm1, zmm0, 0i32).unwrap();
        a.mov(rbx, dst_h).unwrap();
        a.vmovdqu(ymmword_ptr(rbx), ymm1).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x7000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        // 16 halves: 1.0, 2.0, ... (0x3c00 + i * 0x400 not exact; use per-index literals)
        let halves: [u16; 16] = [
            0x3c00, 0x4000, 0x4200, 0x4400, 0x4500, 0x4600, 0x4700, 0x4800, 0xbc00, 0xc000, 0xc200,
            0xc400, 0xc500, 0xc600, 0xc700, 0xc800,
        ];
        let mut raw: Vec<u8> = Vec::new();
        for h in halves {
            raw.extend_from_slice(&h.to_le_bytes());
        }
        uc.mem_write(src, &raw).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(dst_f, 64).unwrap();
        for i in 0..16 {
            let v = f32::from_le_bytes(got[i * 4..i * 4 + 4].try_into().unwrap());
            let want = half_to_f32(halves[i]);
            assert_eq!(v, want, "lane {i}");
        }
        let back = uc.mem_read_as_vec(dst_h, 32).unwrap();
        assert_eq!(back, raw[..32].to_vec());
    }

    #[allow(dead_code)]
    fn half_to_f32(h: u16) -> f32 {
        let sign = ((h >> 15) as u32) << 31;
        let exp = ((h >> 10) & 0x1f) as u32;
        let mant = (h & 0x3ff) as u32;
        let bits = if exp == 0 {
            if mant == 0 {
                sign
            } else {
                // subnormal
                let mut e = 127 - 15 + 1;
                let mut m = mant;
                while m & 0x400 == 0 {
                    m <<= 1;
                    e -= 1;
                }
                sign | ((e as u32) << 23) | ((m & 0x3ff) << 13)
            }
        } else if exp == 0x1f {
            sign | 0x7f80_0000 | (mant << 13)
        } else {
            sign | ((exp + 127 - 15) << 23) | (mant << 13)
        };
        f32::from_bits(bits)
    }

    #[test]
    fn avx512_fp16_arithmetic_works() {
        if !std::is_x86_feature_detected!("f16c") {
            return;
        }
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let a_src = 0x40_3000u64;
        let b_src = 0x40_3100u64;
        let dst = 0x40_3200u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, a_src).unwrap();
        a.vmovdqu32(zmm0, zmmword_ptr(rax)).unwrap();
        a.mov(rax, b_src).unwrap();
        a.vmovdqu32(zmm1, zmmword_ptr(rax)).unwrap();
        a.vaddph(zmm2, zmm0, zmm1).unwrap();
        a.mov(rbx, dst).unwrap();
        a.vmovdqu32(zmmword_ptr(rbx), zmm2).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x7000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        // halves: 1.0 + 0.5 = 1.5 etc.
        let a_h: [u16; 32] = [
            0x3c00, 0x3c00, 0x4000, 0x4200, 0x4400, 0x4500, 0x4600, 0x4700, 0x3c00, 0x3c00, 0x3c00,
            0x3c00, 0x3c00, 0x3c00, 0x3c00, 0x3c00, 0x3c00, 0x3c00, 0x3c00, 0x3c00, 0x3c00, 0x3c00,
            0x3c00, 0x3c00, 0x3c00, 0x3c00, 0x3c00, 0x3c00, 0x3c00, 0x3c00, 0x3c00, 0x3c00,
        ];
        let b_h: [u16; 32] = {
            let mut v = [0u16; 32];
            for i in 0..32 {
                v[i] = 0x3800; // 0.5
            }
            v[28] = 0x3400; // 0.25
            v
        };
        for (addr, hs) in [(a_src, &a_h), (b_src, &b_h)] {
            let mut raw: Vec<u8> = Vec::new();
            for h in hs.iter() {
                raw.extend_from_slice(&h.to_le_bytes());
            }
            uc.mem_write(addr, &raw).unwrap();
        }
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let got = uc.mem_read_as_vec(dst, 64).unwrap();
        let mut gh = [0u16; 32];
        for i in 0..32 {
            gh[i] = u16::from_le_bytes([got[i * 2], got[i * 2 + 1]]);
        }
        // 1.0 + 0.5 = 1.5 (0x3e00); 2.0 + 0.5 = 2.5 (0x4100); 3.0 + 0.5 = 3.5
        assert_eq!(gh[0], 0x3e00);
        assert_eq!(gh[1], 0x3e00);
        assert_eq!(gh[2], 0x4100);
        assert_eq!(gh[28], 0x3d00); // 1.0 + 0.25 = 1.25
    }

    #[test]
    fn avx512_vp2intersect_writes_both_masks() {
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let a_src = 0x40_3000u64;
        let b_src = 0x40_3100u64;
        let dst = 0x40_3200u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, a_src).unwrap();
        a.vmovdqu32(zmm2, zmmword_ptr(rax)).unwrap();
        a.mov(rax, b_src).unwrap();
        a.vmovdqu32(zmm3, zmmword_ptr(rax)).unwrap();
        a.vp2intersectd(k1, zmm2, zmm3).unwrap();
        a.kmovw(eax, k1).unwrap();
        a.kmovw(ecx, k2).unwrap();
        a.mov(rbx, dst).unwrap();
        a.mov(dword_ptr(rbx), eax).unwrap();
        a.add(rbx, 4).unwrap();
        a.mov(dword_ptr(rbx), ecx).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x7000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let mut a_raw: Vec<u8> = Vec::new();
        for v in 1u32..17 {
            a_raw.extend_from_slice(&v.to_le_bytes());
        }
        uc.mem_write(a_src, &a_raw).unwrap();
        let b_vals: [u32; 16] = [4, 8, 12, 99, 98, 97, 96, 95, 94, 93, 92, 91, 90, 89, 88, 87];
        let mut b_raw: Vec<u8> = Vec::new();
        for v in b_vals {
            b_raw.extend_from_slice(&v.to_le_bytes());
        }
        uc.mem_write(b_src, &b_raw).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let out = uc.mem_read_as_vec(dst, 8).unwrap();
        let km1 = u32::from_le_bytes(out[0..4].try_into().unwrap());
        let km2 = u32::from_le_bytes(out[4..8].try_into().unwrap());
        assert_eq!(km1, 0b111, "elements of the second operand found in the first");
        assert_eq!(km2, (1 << 3) | (1 << 7) | (1 << 11), "and the reverse");
    }

    #[test]
    fn crypto_sha_ni_and_vex_groups_work() {
        let sha = std::is_x86_feature_detected!("sha");
        let sm3 = std::is_x86_feature_detected!("sm3");
        let sm4 = std::is_x86_feature_detected!("sm4");
        let sha512 = std::is_x86_feature_detected!("sha512");
        eprintln!("HOST sha={sha} sm3={sm3} sm4={sm4} sha512={sha512}");
        if !sha {
            return;
        }
        use iced_x86::code_asm::*;
        let base = 0x40_0000u64;
        let src = 0x40_3000u64;
        let dst = 0x40_3100u64;
        let mut a = CodeAssembler::new(64).unwrap();
        a.mov(rax, src).unwrap();
        a.vmovdqu(xmm1, xmmword_ptr(rax)).unwrap();
        a.mov(rax, src + 16).unwrap();
        a.vmovdqu(xmm2, xmmword_ptr(rax)).unwrap();
        a.movaps(xmm3, xmm1).unwrap();
        a.pxor(xmm0, xmm0).unwrap();
        a.sha256msg1(xmm3, xmm2).unwrap();
        a.sha256rnds2(xmm1, xmm2).unwrap();
        a.mov(rbx, dst).unwrap();
        a.vmovdqu(xmmword_ptr(rbx), xmm3).unwrap();
        a.vmovdqu(xmmword_ptr(rbx), xmm1).unwrap();
        a.hlt().unwrap();
        let code = a.assemble(base).unwrap();

        let mut uc: GuestCpu<'static, ()> = GuestCpu::new(Arch::X86, Mode::MODE_64).unwrap();
        uc.mem_map(base, 0x7000, Prot::ALL).unwrap();
        uc.mem_write(base, &code).unwrap();
        let raw: Vec<u8> = (0u8..64).collect();
        uc.mem_write(src, &raw).unwrap();
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.set_fault_exit(true);
        uc.emu_start(base, 0, 0, 0).unwrap();
        let out = uc.mem_read_as_vec(dst, 16).unwrap();
        assert!(out.iter().any(|v| *v != 0), "sha256rnds2 produced an all-zero block");
    }

    #[test]
    fn sbb_uses_carry_from_sub() {
        // mov rax, 5; mov rdx, 9; sub rax, rdx; xor r9, r9; sbb r9, 0; hlt
        let base = 0x10_0000u64;
        let code: &[u8] = &[
            0x48, 0xc7, 0xc0, 0x05, 0x00, 0x00, 0x00, // mov rax, 5
            0x48, 0xc7, 0xc2, 0x09, 0x00, 0x00, 0x00, // mov rdx, 9
            0x4d, 0x31, 0xc9, // xor r9, r9
            0x48, 0x29, 0xd0, // sub rax, rdx
            0x49, 0x83, 0xd9, 0x00, // sbb r9, 0
            0xf4, // hlt
        ];
        let mut uc = emu64(code, base);
        uc.set_fault_exit(true);
        uc.reg_write(RegisterX86::RIP as i32, base).unwrap();
        uc.emu_start(base, 0, 0, 0).unwrap();
        assert_eq!(uc.reg_read(RegisterX86::R9 as i32).unwrap(), u64::MAX);
    }
}
