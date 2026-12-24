//! Pure-Rust Unicorn-compatible shim backed by `remu64` (no Unicorn C library).
#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals, dead_code, unused_imports)]

pub mod sys;
#[macro_use]
pub mod unicorn_const;
pub use unicorn_const::*;

use std::cell::UnsafeCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};

use remu64::hooks::{HookAction, HookManager};
use remu64::memory::{MemoryTrait as _, OwnedMemory, Permission};
use remu64::{Engine, EngineMode, Register};

pub const API_MAJOR: u64 = 2;
pub const API_MINOR: u64 = 1;
pub const VERSION_MAJOR: u64 = 2;
pub const VERSION_MINOR: u64 = 1;
pub const VERSION_PATCH: u64 = 3;
pub const VERSION_EXTRA: u64 = 255;
pub const SECOND_SCALE: u64 = 1_000_000;
pub const MILLISECOND_SCALE: u64 = 1_000;

macro_rules! UC_CTL_READ { ($expr:expr) => { ControlType($expr.0 | ControlType::IO_READ.0) }; }
macro_rules! UC_CTL_WRITE { ($expr:expr) => { ControlType($expr.0 | ControlType::IO_WRITE.0) }; }
macro_rules! UC_CTL_READ_WRITE { ($expr:expr) => { ControlType($expr.0 | ControlType::IO_WRITE.0 | ControlType::IO_READ.0) }; }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UcHookId(pub u64);

type CodeCb<'a, D> = Box<dyn FnMut(&mut Unicorn<'a, D>, u64, u32) + 'a>;
type MemCb<'a, D> = Box<dyn FnMut(&mut Unicorn<'a, D>, MemType, u64, usize, i64) -> bool + 'a>;
type IntrCb<'a, D> = Box<dyn FnMut(&mut Unicorn<'a, D>, u32) + 'a>;
type InvalidCb<'a, D> = Box<dyn FnMut(&mut Unicorn<'a, D>) -> bool + 'a>;
type SysCb<'a, D> = Box<dyn FnMut(&mut Unicorn<'a, D>) + 'a>;

enum HookEntry<'a, D> {
    Code { begin: u64, end: u64, cb: CodeCb<'a, D> },
    Mem { kind: i32, begin: u64, end: u64, cb: MemCb<'a, D> },
    Intr(IntrCb<'a, D>),
    Invalid(InvalidCb<'a, D>),
    Sys { begin: u64, end: u64, cb: SysCb<'a, D> },
}

pub struct Inner<'a, D: 'a> {
    engine: Engine<OwnedMemory>,
    arch: Arch,
    mode: Mode,
    data: D,
    hooks: Vec<(UcHookId, HookEntry<'a, D>)>,
    next_id: u64,
    stopped: bool,
    extra_regs: HashMap<i32, u64>,
}

pub struct Unicorn<'a, D: 'a> {
    inner: Rc<UnsafeCell<Inner<'a, D>>>,
}

fn perm_from_prot(prot: Prot) -> Permission {
    let mut p = Permission::NONE;
    if prot.0 & Prot::READ.0 != 0 { p |= Permission::READ; }
    if prot.0 & Prot::WRITE.0 != 0 { p |= Permission::WRITE; }
    if prot.0 & Prot::EXEC.0 != 0 { p |= Permission::EXEC; }
    p
}

fn reg_of(id: i32) -> Option<Register> {
    use sys::RegisterX86 as R;
    Some(match id {
        x if x == R::RAX as i32 => Register::RAX,
        x if x == R::RBX as i32 => Register::RBX,
        x if x == R::RCX as i32 => Register::RCX,
        x if x == R::RDX as i32 => Register::RDX,
        x if x == R::RSI as i32 => Register::RSI,
        x if x == R::RDI as i32 => Register::RDI,
        x if x == R::RBP as i32 => Register::RBP,
        x if x == R::RSP as i32 => Register::RSP,
        x if x == R::R8 as i32 => Register::R8,
        x if x == R::R9 as i32 => Register::R9,
        x if x == R::R10 as i32 => Register::R10,
        x if x == R::R11 as i32 => Register::R11,
        x if x == R::R12 as i32 => Register::R12,
        x if x == R::R13 as i32 => Register::R13,
        x if x == R::R14 as i32 => Register::R14,
        x if x == R::R15 as i32 => Register::R15,
        x if x == R::RIP as i32 => Register::RIP,
        x if x == R::RFLAGS as i32 => Register::RFLAGS,
        x if x == R::EAX as i32 => Register::EAX,
        x if x == R::EBX as i32 => Register::EBX,
        x if x == R::ECX as i32 => Register::ECX,
        x if x == R::EDX as i32 => Register::EDX,
        x if x == R::ESI as i32 => Register::ESI,
        x if x == R::EDI as i32 => Register::EDI,
        x if x == R::EBP as i32 => Register::EBP,
        x if x == R::ESP as i32 => Register::ESP,
        x if x == R::EIP as i32 => Register::RIP,
        x if x == R::EFLAGS as i32 => Register::RFLAGS,
        x if x == R::AX as i32 => Register::AX,
        x if x == R::BX as i32 => Register::BX,
        x if x == R::CX as i32 => Register::CX,
        x if x == R::DX as i32 => Register::DX,
        x if x == R::SI as i32 => Register::SI,
        x if x == R::DI as i32 => Register::DI,
        x if x == R::BP as i32 => Register::BP,
        x if x == R::SP as i32 => Register::SP,
        x if x == R::AL as i32 => Register::AL,
        x if x == R::BL as i32 => Register::BL,
        x if x == R::CL as i32 => Register::CL,
        x if x == R::DL as i32 => Register::DL,
        x if x == R::AH as i32 => Register::AH,
        x if x == R::BH as i32 => Register::BH,
        x if x == R::CH as i32 => Register::CH,
        x if x == R::DH as i32 => Register::DH,
        _ => return None,
    })
}

impl<'a> Unicorn<'a, ()> {
    pub fn new(arch: Arch, mode: Mode) -> Result<Unicorn<'a, ()>, uc_error> {
        Self::new_with_data(arch, mode, ())
    }
}

impl<'a, D: 'a> Unicorn<'a, D> {
    pub fn new_with_data(arch: Arch, mode: Mode, data: D) -> Result<Unicorn<'a, D>, uc_error> {
        if arch != Arch::X86 {
            return Err(uc_error::ARCH);
        }
        let emode = if mode.0 & Mode::MODE_64.0 != 0 {
            EngineMode::Mode64
        } else if mode.0 & Mode::MODE_16.0 != 0 {
            EngineMode::Mode16
        } else {
            EngineMode::Mode32
        };
        let engine = Engine::new(emode);
        Ok(Unicorn {
            inner: Rc::new(UnsafeCell::new(Inner {
                engine, arch, mode, data, hooks: Vec::new(), next_id: 1, stopped: false, extra_regs: HashMap::new(),
            })),
        })
    }

    #[inline]
    fn inner_mut(&mut self) -> &mut Inner<'a, D> {
        unsafe { &mut *self.inner.get() }
    }
    #[inline]
    fn inner_ref(&self) -> &Inner<'a, D> {
        unsafe { &*self.inner.get() }
    }
    pub fn get_data(&self) -> &D { &self.inner_ref().data }
    pub fn get_data_mut(&mut self) -> &mut D { &mut self.inner_mut().data }
    pub fn get_arch(&self) -> Arch { self.inner_ref().arch }

    pub fn reg_read<T: Into<i32>>(&self, regid: T) -> Result<u64, uc_error> {
        let id = regid.into();
        if let Some(&v) = self.inner_ref().extra_regs.get(&id) { return Ok(v); }
        match reg_of(id) {
            Some(r) => Ok(self.inner_ref().engine.reg_read(r)),
            None => Ok(0),
        }
    }

    pub fn reg_write<T: Into<i32>>(&mut self, regid: T, value: u64) -> Result<(), uc_error> {
        let id = regid.into();
        match reg_of(id) {
            Some(r) => { self.inner_mut().engine.reg_write(r, value); Ok(()) }
            None => { self.inner_mut().extra_regs.insert(id, value); Ok(()) }
        }
    }

    pub fn reg_write_long<T: Into<i32>>(&self, regid: T, value: &[u8]) -> Result<(), uc_error> {
        let id = regid.into();
        let mut v = 0u64;
        for (i, b) in value.iter().take(8).enumerate() { v |= (*b as u64) << (i * 8); }
        unsafe { &mut *self.inner.get() }.extra_regs.insert(id, v);
        Ok(())
    }

    pub fn mem_map(&mut self, address: u64, size: u64, perms: Prot) -> Result<(), uc_error> {
        self.inner_mut().engine.memory.map(address, size as usize, perm_from_prot(perms)).map_err(|_| uc_error::MAP)
    }

    pub fn mem_unmap(&mut self, address: u64, size: u64) -> Result<(), uc_error> {
        self.inner_mut().engine.memory.unmap(address, size as usize).map_err(|_| uc_error::MAP)
    }

    pub fn mem_protect(&mut self, address: u64, size: u64, perms: Prot) -> Result<(), uc_error> {
        self.inner_mut().engine.memory.protect(address, size as usize, perm_from_prot(perms)).map_err(|_| uc_error::MAP)
    }

    pub fn mem_read(&self, address: u64, buf: &mut [u8]) -> Result<(), uc_error> {
        self.inner_ref().engine.memory.read(address, buf).map_err(|_| uc_error::READ_UNMAPPED)
    }

    pub fn mem_read_as_vec(&self, address: u64, size: usize) -> Result<Vec<u8>, uc_error> {
        let mut buf = vec![0u8; size];
        self.mem_read(address, &mut buf)?;
        Ok(buf)
    }

    pub fn mem_write(&mut self, address: u64, bytes: &[u8]) -> Result<(), uc_error> {
        self.inner_mut().engine.memory.write(address, bytes).map_err(|_| uc_error::WRITE_UNMAPPED)
    }

    pub fn mem_regions(&self) -> Result<Vec<MemRegion>, uc_error> {
        let inner = self.inner_ref();
        let mut out = Vec::new();
        for r in inner.engine.memory.regions() {
            out.push(MemRegion { begin: r.address, end: r.address + r.data.len() as u64, perms: r.permissions.bits() });
        }
        Ok(out)
    }

    pub fn emu_start(&mut self, begin: u64, until: u64, timeout: u64, count: usize) -> Result<(), uc_error> {
        let inner_rc = Rc::clone(&self.inner);
        let inner = self.inner_mut();
        inner.stopped = false;
        let mut runner = Runner { inner: Rc::clone(&inner_rc) };
        let res = inner.engine.emu_start_with_hooks(begin, until, timeout, count, &mut runner);
        match res {
            Ok(()) => Ok(()),
            Err(_) => Err(uc_error::EXCEPTION),
        }
    }

    pub fn emu_stop(&mut self) -> Result<(), uc_error> {
        self.inner_mut().stopped = true;
        Ok(())
    }

    pub fn ctl_remove_cache(&mut self, _address: u64, _end: u64) -> Result<(), uc_error> { Ok(()) }

    pub fn add_code_hook<F>(&mut self, begin: u64, end: u64, callback: F) -> Result<UcHookId, uc_error>
    where F: FnMut(&mut Unicorn<'a, D>, u64, u32) + 'a {
        self.push_hook(HookEntry::Code { begin, end, cb: Box::new(callback) })
    }
    pub fn add_block_hook<F>(&mut self, begin: u64, end: u64, callback: F) -> Result<UcHookId, uc_error>
    where F: FnMut(&mut Unicorn<'a, D>, u64, u32) + 'a {
        self.push_hook(HookEntry::Code { begin, end, cb: Box::new(callback) })
    }
    pub fn add_mem_hook<F>(&mut self, hook_type: HookType, begin: u64, end: u64, callback: F) -> Result<UcHookId, uc_error>
    where F: FnMut(&mut Unicorn<'a, D>, MemType, u64, usize, i64) -> bool + 'a {
        self.push_hook(HookEntry::Mem { kind: hook_type.0, begin, end, cb: Box::new(callback) })
    }
    pub fn add_intr_hook<F>(&mut self, callback: F) -> Result<UcHookId, uc_error>
    where F: FnMut(&mut Unicorn<'a, D>, u32) + 'a {
        self.push_hook(HookEntry::Intr(Box::new(callback)))
    }
    pub fn add_insn_invalid_hook<F>(&mut self, callback: F) -> Result<UcHookId, uc_error>
    where F: FnMut(&mut Unicorn<'a, D>) -> bool + 'a {
        self.push_hook(HookEntry::Invalid(Box::new(callback)))
    }
    pub fn add_insn_sys_hook<F>(&mut self, _insn_type: X86Insn, begin: u64, end: u64, callback: F) -> Result<UcHookId, uc_error>
    where F: FnMut(&mut Unicorn<'a, D>) + 'a {
        self.push_hook(HookEntry::Sys { begin, end, cb: Box::new(callback) })
    }
    fn push_hook(&mut self, entry: HookEntry<'a, D>) -> Result<UcHookId, uc_error> {
        let inner = self.inner_mut();
        let id = UcHookId(inner.next_id);
        inner.next_id += 1;
        inner.hooks.push((id, entry));
        Ok(id)
    }
    pub fn remove_hook(&mut self, hook_id: UcHookId) -> Result<(), uc_error> {
        self.inner_mut().hooks.retain(|(id, _)| *id != hook_id);
        Ok(())
    }
}

struct Runner<'a, D: 'a> {
    inner: Rc<UnsafeCell<Inner<'a, D>>>,
}

impl<'a, D: 'a> Runner<'a, D> {
    fn uc(&self) -> Unicorn<'a, D> {
        Unicorn { inner: Rc::clone(&self.inner) }
    }
}

impl<'a, D: 'a> HookManager<OwnedMemory> for Runner<'a, D> {
    fn on_pre_code(&mut self, _engine: &mut Engine<OwnedMemory>, _address: u64) -> remu64::Result<HookAction> {
        let inner = unsafe { &mut *self.inner.get() };
        if inner.stopped { Ok(HookAction::Stop) } else { Ok(HookAction::Continue) }
    }

    fn on_code(&mut self, _engine: &mut Engine<OwnedMemory>, address: u64, size: usize) -> remu64::Result<HookAction> {
        let mut uc = self.uc();
        let inner = unsafe { &mut *self.inner.get() };
        for (_, entry) in inner.hooks.iter_mut() {
            match entry {
                HookEntry::Code { begin, end, cb } => {
                    if (*begin == 0 || address >= *begin) && (*end == 0 || address <= *end) {
                        cb(&mut uc, address, size as u32);
                    }
                }
                HookEntry::Sys { begin, end, cb } => {
                    if (*begin == 0 || address >= *begin) && (*end == 0 || address <= *end) {
                        cb(&mut uc);
                    }
                }
                _ => {}
            }
        }
        if inner.stopped { Ok(HookAction::Stop) } else { Ok(HookAction::Continue) }
    }

    fn on_mem_fault(&mut self, _engine: &mut Engine<OwnedMemory>, address: u64, size: usize) -> remu64::Result<bool> {
        let mut uc = self.uc();
        let inner = unsafe { &mut *self.inner.get() };
        let mut handled = false;
        for (_, entry) in inner.hooks.iter_mut() {
            if let HookEntry::Mem { kind, begin, end, cb } = entry {
                if (*kind & HookType::MEM_READ_UNMAPPED.0 != 0 || *kind & HookType::MEM_WRITE_UNMAPPED.0 != 0) && ((*begin == 0 || address >= *begin) && (*end == 0 || address <= *end)) {
                    if cb(&mut uc, MemType::READ_UNMAPPED, address, size, 0) { handled = true; }
                }
            }
        }
        Ok(handled)
    }

    fn on_interrupt(&mut self, _engine: &mut Engine<OwnedMemory>, intno: u64, _size: usize) -> remu64::Result<()> {
        let mut uc = self.uc();
        let inner = unsafe { &mut *self.inner.get() };
        for (_, entry) in inner.hooks.iter_mut() {
            if let HookEntry::Intr(cb) = entry { cb(&mut uc, intno as u32); }
        }
        Ok(())
    }

    fn on_invalid(&mut self, _engine: &mut Engine<OwnedMemory>, _address: u64, _size: usize) -> remu64::Result<()> {
        let mut uc = self.uc();
        let inner = unsafe { &mut *self.inner.get() };
        for (_, entry) in inner.hooks.iter_mut() {
            if let HookEntry::Invalid(cb) = entry { let _ = cb(&mut uc); }
        }
        Ok(())
    }
}

// Minimal Context stub (Unicorn context save/restore not used in the port).
pub struct Context { _private: () }
impl Context {
    pub const fn is_initialized(&self) -> bool { true }
    pub fn reg_read<T: Into<i32>>(&self, _regid: T) -> Result<u64, uc_error> { Ok(0) }
    pub fn reg_write<T: Into<i32>>(&mut self, _regid: T, _value: u64) -> Result<(), uc_error> { Ok(()) }
}
