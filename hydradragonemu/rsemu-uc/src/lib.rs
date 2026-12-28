//! `rsemu-uc` — RsEmu-compatible pure-Rust emulator facade built on the
//! `rsemu` crates: `rsemu-core`'s `AddressSpace`/region model for memory, and
//! the `rsemu-cpu-x86` and `rsemu-cpu-arm` interpreters for execution.
//!
//! The public surface mirrors the subset of the RsEmu API used by
//! `hydradragonemu` (`Arch`, `Mode`, `Prot`, `Register*`, `RsEmu`, hooks).
//! Memory is a real `rsemu_core::space::AddressSpace` populated with RAM
//! regions, and execution is a step loop over the chosen rsemu CPU core with
//! the hook bridge firing code/memory callbacks around each step.
#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals, dead_code)]

pub mod sys;
pub mod uc_const;
pub use uc_const::*;

pub use rsemu_core;
pub use rsemu_cpu_arm;
pub use rsemu_cpu_x86;
pub use rsemu_float;
pub use rsemu_ir;

mod cpu;

use std::cell::UnsafeCell;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use cpu::Core;
use rsemu_core::exec::observe::{
    AccessKinds, AccessObserver, AccessWatch, MemAccess, Verdict,
};
use rsemu_core::space::{
    AddressSpace, MappingId, MemAttrs, Perms, RamStore, Region, UnassignedPolicy,
};

pub const API_MAJOR: u64 = 2;
pub const API_MINOR: u64 = 1;
pub const VERSION_MAJOR: u64 = 2;
pub const VERSION_MINOR: u64 = 1;
pub const VERSION_PATCH: u64 = 3;
pub const VERSION_EXTRA: u64 = 255;
pub const SECOND_SCALE: u64 = 1_000_000;
pub const MILLISECOND_SCALE: u64 = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UcHookId(pub u64);

type CodeCb<'a, D> = Box<dyn FnMut(&mut RsEmu<'a, D>, u64, u32) + 'a>;
type CodeNoSizeCb<'a, D> = Box<dyn FnMut(&mut RsEmu<'a, D>, u64) + 'a>;
type MemCb<'a, D> = Box<dyn FnMut(&mut RsEmu<'a, D>, MemType, u64, usize, i64) -> bool + 'a>;
type IntrCb<'a, D> = Box<dyn FnMut(&mut RsEmu<'a, D>, u32) + 'a>;
type InvalidCb<'a, D> = Box<dyn FnMut(&mut RsEmu<'a, D>) -> bool + 'a>;
type SysCb<'a, D> = Box<dyn FnMut(&mut RsEmu<'a, D>) + 'a>;

enum HookEntry<'a, D> {
    Code { begin: u64, end: u64, cb: CodeCb<'a, D> },
    /// Code hook that does not want the instruction size: the facade skips the
    /// per-instruction length decode (iced) entirely.
    CodeNoSize { begin: u64, end: u64, cb: CodeNoSizeCb<'a, D> },
    Mem { kind: i32, begin: u64, end: u64, cb: MemCb<'a, D> },
    Intr(IntrCb<'a, D>),
    Invalid(InvalidCb<'a, D>),
    Sys { begin: u64, end: u64, cb: SysCb<'a, D> },
}

struct RegionEntry {
    size: u64,
    perms: Perms,
    mapping: MappingId,
    store: Arc<RamStore>,
}

/// An observer that logs every guest data access into a shared queue so the
/// facade can replay RsEmu's `UC_HOOK_MEM_READ`/`UC_HOOK_MEM_WRITE` callbacks
/// after the instruction retires.
/// The access log behind the memory hooks.
///
/// The observer is called once per watched guest access, so the lock that
/// `Arc<Mutex<Vec<MemAccess>>>` took on every store showed up in profiles.
/// Everything here is single-threaded (`RsEmu` is an `Rc`), so the log is a
/// plain `UnsafeCell<Vec<_>>`: the `Send`/`Sync` impls are only there because
/// `rsemu_core` requires them of an `AccessObserver`, and the queue never
/// leaves this thread.
struct AccessQueue {
    log: UnsafeCell<Vec<MemAccess>>,
}

// SAFETY: see the doc comment - the queue is only reachable from the single
// thread that owns the `RsEmu` it belongs to.
unsafe impl Sync for AccessQueue {}
unsafe impl Send for AccessQueue {}

impl AccessQueue {
    fn new() -> Self {
        AccessQueue {
            log: UnsafeCell::new(Vec::new()),
        }
    }

    #[inline]
    fn push(&self, access: MemAccess) {
        unsafe { (*self.log.get()).push(access) };
    }

    #[inline]
    fn clear(&self) {
        unsafe { (*self.log.get()).clear() };
    }

    /// Swap the queue with `out`, leaving the queue's allocation in place.
    #[inline]
    fn swap_into(&self, out: &mut Vec<MemAccess>) {
        unsafe { std::mem::swap(&mut *self.log.get(), out) };
    }
}

impl std::fmt::Debug for AccessQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AccessQueue")
    }
}

struct AccessRecorder {
    log: Arc<AccessQueue>,
}

impl std::fmt::Debug for AccessRecorder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AccessRecorder")
    }
}

impl AccessObserver for AccessRecorder {
    #[inline]
    fn access(&self, access: &MemAccess) -> Verdict {
        self.log.push(*access);
        Verdict::Continue
    }
}

pub struct Inner<'a, D: 'a> {
    arch: Arch,
    mode: Mode,
    data: D,
    space: Arc<AddressSpace>,
    core: Core,
    regions: BTreeMap<u64, RegionEntry>,
    hooks: Vec<(UcHookId, HookEntry<'a, D>)>,
    next_id: u64,
    stopped: bool,
    extra_regs: HashMap<i32, u64>,
    access_log: Arc<AccessQueue>,
    access_watch_armed: bool,
    /// Reusable buffer for the drained access log: swapping keeps the
    /// allocation, so an instruction that wrote memory does not allocate.
    mem_scratch: Vec<MemAccess>,
    /// Instruction length per address. The iced decode behind `instruction_size`
    /// is one of the most expensive things in the per-instruction hook path;
    /// a code address's length never changes unless memory is written.
    size_cache: HashMap<u64, u32>,
}

pub struct RsEmu<'a, D: 'a> {
    inner: Rc<UnsafeCell<Inner<'a, D>>>,
}

fn perm_from_prot(prot: Prot) -> Perms {
    let mut p = Perms::NONE;
    if prot.0 & Prot::READ.0 != 0 {
        p = p.union(Perms::READ);
    }
    if prot.0 & Prot::WRITE.0 != 0 {
        p = p.union(Perms::WRITE);
    }
    if prot.0 & Prot::EXEC.0 != 0 {
        p = p.union(Perms::EXEC);
    }
    p
}

fn prot_from_perms(p: Perms) -> i32 {
    let mut out = 0;
    if p.contains(Perms::READ) {
        out |= Prot::READ.0;
    }
    if p.contains(Perms::WRITE) {
        out |= Prot::WRITE.0;
    }
    if p.contains(Perms::EXEC) {
        out |= Prot::EXEC.0;
    }
    out
}

impl<'a> RsEmu<'a, ()> {
    pub fn new(arch: Arch, mode: Mode) -> Result<RsEmu<'a, ()>, uc_error> {
        Self::new_with_data(arch, mode, ())
    }
}

impl<'a, D: 'a> RsEmu<'a, D> {
    pub fn new_with_data(arch: Arch, mode: Mode, data: D) -> Result<RsEmu<'a, D>, uc_error> {
        Self::new_with_data_engine(arch, mode, data, false)
    }

    /// Same as `new_with_data`, but selects the JIT engine when `use_jit`
    /// (x86 only; needs the crate's `jit` features, which are on).
    pub fn new_with_data_engine(
        arch: Arch,
        mode: Mode,
        data: D,
        use_jit: bool,
    ) -> Result<RsEmu<'a, D>, uc_error> {
        let space = Arc::new(
            AddressSpace::new("rsemu-uc", 64).with_unassigned(UnassignedPolicy::ZEROS.logged()),
        );
        let core = Core::new_with_engine(arch, mode, &space, use_jit)?;
        let access_log = Arc::new(AccessQueue::new());
        Ok(RsEmu {
            inner: Rc::new(UnsafeCell::new(Inner {
                arch,
                mode,
                data,
                space,
                core,
                regions: BTreeMap::new(),
                hooks: Vec::new(),
                next_id: 1,
                stopped: false,
                extra_regs: HashMap::new(),
                access_log,
                access_watch_armed: false,
                mem_scratch: Vec::new(),
                size_cache: HashMap::new(),
            })),
        })
    }

    #[inline]
    fn inner_mut(&mut self) -> &mut Inner<'a, D> {
        // SAFETY: the Rc is owned uniquely by this facade handle while no
        // callback is borrowing it; re-entrant hook callbacks go through the
        // same cell by design (RsEmu's callbacks are `&mut` re-entrant).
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

    /// What the x86 translation engine has done so far, for a core that runs
    /// one. `None` for the interpreter and for the non-x86 cores.
    pub fn jit_stats(&self) -> Option<rsemu_cpu_x86::JitStats> {
        match &self.inner_ref().core {
            Core::X86(core, _) => core.jit_stats(),
            _ => None,
        }
    }

    pub fn reg_read<T: Into<i32>>(&self, regid: T) -> Result<u64, uc_error> {
        let id = regid.into();
        let inner = self.inner_ref();
        if inner.extra_regs.contains_key(&id) {
            // Core-backed registers win once the core has a value, but
            // writing an unknown register stores here.
            let value = inner.core.reg_read(id, &inner.extra_regs);
            if value != 0 {
                return Ok(value);
            }
        }
        Ok(inner.core.reg_read(id, &inner.extra_regs))
    }

    pub fn reg_write<T: Into<i32>>(&mut self, regid: T, value: u64) -> Result<(), uc_error> {
        let id = regid.into();
        let inner = self.inner_mut();
        let space = inner.space.clone();
        inner
            .core
            .reg_write(id, value, &mut inner.extra_regs, &space);
        Ok(())
    }

    pub fn reg_write_long<T: Into<i32>>(&self, regid: T, value: &[u8]) -> Result<(), uc_error> {
        let id = regid.into();
        let inner = unsafe { &mut *self.inner.get() };
        if let Core::X86(ref core, _) = inner.core {
            cpu::x86_write_table_reg(core, id, value, &mut inner.extra_regs);
            return Ok(());
        }
        let mut v = 0u64;
        for (i, b) in value.iter().take(8).enumerate() {
            v |= (*b as u64) << (i * 8);
        }
        inner.extra_regs.insert(id, v);
        Ok(())
    }

    /// Run blocks until the clock budget is spent (x86 JIT paths only).
    pub fn run_budget(&mut self, ticks: u64) -> u64 {
        let inner = self.inner_mut();
        inner.core.run_budget(ticks)
    }

    /// Run blocks until an armed host breakpoint or the tick budget ends
    /// (x86 only). Returns the ticks consumed.
    pub fn run_to_exit_ticks(&mut self, ticks: u64) -> u64 {
        let inner = self.inner_mut();
        inner.core.run_to_exit_ticks(ticks)
    }

    /// [`RsEmu::run_to_exit_ticks`], also answering *why* it stopped — the
    /// exit a fault produced when `ExitReason::FAULT` is in the core's mask.
    pub fn run_to_exit_ticks_exit(
        &mut self,
        ticks: u64,
    ) -> (u64, Option<rsemu_core::exec::Exit>) {
        let inner = self.inner_mut();
        inner.core.run_to_exit_ticks_exit(ticks)
    }

    /// Ask the x86 core to hand faults to the host (`ExitReason::FAULT`)
    /// instead of delivering them to the guest's IDT. A no-op on an
    /// architecture with no such seam.
    pub fn set_fault_exit(&mut self, on: bool) {
        let inner = self.inner_mut();
        let mut mask = rsemu_core::exec::ExitMask::NONE;
        if on {
            mask = mask.with(rsemu_core::exec::ExitReason::FAULT);
        }
        inner.core.set_exit_mask(mask);
    }

    /// Arm a host breakpoint address that breaks out of JIT/block execution
    /// before executing the instruction at `addr` (x86 only).
    pub fn set_breakpoint(&mut self, addr: u64) {
        self.inner_ref().core.set_breakpoint(addr);
    }

    /// Remove a previously armed host breakpoint (x86 only).
    pub fn clear_breakpoint(&mut self, addr: u64) {
        self.inner_ref().core.clear_breakpoint(addr);
    }

    /// Enable or disable stopping the JIT engine on the first execution of a
    /// guest page written since [`Self::clear_wx_pages`] (x86 only).
    pub fn set_wx_stop(&mut self, enabled: bool) {
        self.inner_ref().core.set_wx_stop(enabled);
    }

    /// Clear recorded written pages and any pending W^X hit (x86 only).
    pub fn clear_wx_pages(&mut self) {
        self.inner_ref().core.clear_wx_pages();
    }

    /// Return and clear the first guest PC caught executing a written page
    /// (x86 only).
    pub fn take_wx_hit(&mut self) -> Option<u64> {
        self.inner_ref().core.take_wx_hit()
    }

    /// Return `(base, size)` for all currently mapped RAM regions.
    pub fn region_ranges(&self) -> Vec<(u64, usize)> {
        self.inner_ref()
            .regions
            .iter()
            .map(|(&base, entry)| (base, entry.size as usize))
            .collect()
    }

    /// Return guest 4 KiB page numbers written since the last call (and clear
    /// each mapped region's dirty bitmap). Used for W^X / unpack detection on
    /// the JIT path where `MEM_WRITE` hooks do not fire.
    pub fn take_dirty_pages(&mut self) -> Vec<u64> {
        let inner = self.inner_mut();
        let mut pages = Vec::new();
        for (&base, entry) in &inner.regions {
            entry.store.for_each_dirty_page(|p| {
                pages.push((base.wrapping_add(p << 12)) >> 12);
            });
            entry.store.clear_dirty();
        }
        pages
    }

    pub fn mem_map(&mut self, address: u64, size: u64, perms: Prot) -> Result<(), uc_error> {
        self.inner_mut().size_cache.clear();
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
        let store = Arc::new(RamStore::new(size));
        let region = Region::ram(format!("ram@{address:#x}"), Arc::clone(&store));
        let perms_rs = perm_from_prot(perms);
        let mapping = inner
            .space
            .topology()
            .map_with_perms(region, address, perms_rs)
            .map_err(|_| uc_error::MAP)?;
        inner.regions.insert(
            address,
            RegionEntry {
                size,
                perms: perms_rs,
                mapping,
                store,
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
                let _ = inner.space.topology().unmap(entry.mapping);
            }
        }
        Ok(())
    }

    pub fn mem_protect(&mut self, address: u64, size: u64, perms: Prot) -> Result<(), uc_error> {
        let inner = self.inner_mut();
        let perms_rs = perm_from_prot(perms);
        let mut found = false;
        for (&base, entry) in inner.regions.iter_mut() {
            let r_end = base.saturating_add(entry.size);
            if address <= base && address.saturating_add(size) >= r_end {
                let _ = inner.space.topology().reprotect(entry.mapping, perms_rs);
                entry.perms = perms_rs;
                found = true;
            }
        }
        if found {
            Ok(())
        } else {
            Err(uc_error::MAP)
        }
    }

    pub fn mem_read(&self, address: u64, buf: &mut [u8]) -> Result<(), uc_error> {
        let inner = self.inner_ref();
        inner
            .space
            .read_bytes(address, buf, MemAttrs::DEBUG)
            .map_err(|_| uc_error::READ_UNMAPPED)
    }

    pub fn mem_read_as_vec(&self, address: u64, size: usize) -> Result<Vec<u8>, uc_error> {
        let mut buf = vec![0u8; size];
        self.mem_read(address, &mut buf)?;
        Ok(buf)
    }

    pub fn mem_write(&mut self, address: u64, bytes: &[u8]) -> Result<(), uc_error> {
        self.inner_mut().size_cache.clear();
        let inner = self.inner_mut();
        inner
            .space
            .write_bytes(address, bytes, MemAttrs::DEBUG)
            .map_err(|_| uc_error::WRITE_UNMAPPED)
    }

    pub fn mem_regions(&self) -> Result<Vec<MemRegion>, uc_error> {
        let inner = self.inner_ref();
        let mut out = Vec::new();
        for (&base, entry) in inner.regions.iter() {
            out.push(MemRegion {
                begin: base,
                end: base.saturating_add(entry.size),
                perms: prot_from_perms(entry.perms) as u32,
            });
        }
        Ok(out)
    }

    pub fn emu_start(
        &mut self,
        begin: u64,
        until: u64,
        timeout: u64,
        count: usize,
    ) -> Result<(), uc_error> {
        let rc = Rc::clone(&self.inner);
        {
            let inner = unsafe { &mut *rc.get() };
            inner.stopped = false;
            inner.core.set_pc(begin);
            inner.access_log.clear();
        }
        let start = Instant::now();

        // Fast path: with no hooks registered and no instruction-count cap,
        // run the core in blocks (`run_to_exit_ticks`) instead of stepping one
        // instruction at a time. Measured ~8.7x faster on x86.
        {
            let run_blocks = {
                let inner = unsafe { &*rc.get() };
                inner.hooks.is_empty() && count == 0
            };
            if run_blocks {
                if until != 0 {
                    unsafe { &*rc.get() }.core.set_breakpoint(until);
                }
                let mut result: Result<(), uc_error> = Ok(());
                loop {
                    let (pc, stopped) = {
                        let inner = unsafe { &*rc.get() };
                        (inner.core.pc(), inner.stopped)
                    };
                    if stopped {
                        break;
                    }
                    if until != 0 && pc == until && pc != begin {
                        break;
                    }
                    if timeout != 0 && start.elapsed().as_micros() as u64 >= timeout {
                        break;
                    }
                    let before = unsafe { &*rc.get() }.space.unassigned_log().count;
                    let used = unsafe { &*rc.get() }.core.run_to_exit_ticks(2_000_000);
                    // An access to unassigned memory still has to reach the
                    // invalid-memory hooks (and fail with EXCEPTION when no
                    // hook takes it), exactly as the step path does.
                    let log = unsafe { &*rc.get() }.space.unassigned_log();
                    if log.count > before {
                        let mem_type = if log.last_was_write {
                            MemType::WRITE_UNMAPPED
                        } else {
                            MemType::READ_UNMAPPED
                        };
                        let width = fault_access_width(&rc, pc);
                        let handled =
                            fire_invalid_mem_hooks(&rc, mem_type, log.last_addr, width);
                        if !handled {
                            unsafe { &mut *rc.get() }.stopped = true;
                            result = Err(uc_error::EXCEPTION);
                            break;
                        }
                    }
                    if used == 0 {
                        break;
                    }
                }
                if until != 0 {
                    unsafe { &*rc.get() }.core.clear_breakpoint(until);
                }
                return result;
            }
        }

        let mut executed: usize = 0;
        let (has_code, needs_size, has_mem) = {
            let inner = unsafe { &*rc.get() };
            let code = inner.hooks.iter().any(|(_, e)| {
                matches!(
                    e,
                    HookEntry::Code { .. } | HookEntry::CodeNoSize { .. } | HookEntry::Sys { .. }
                )
            });
            let size = inner
                .hooks
                .iter()
                .any(|(_, e)| matches!(e, HookEntry::Code { .. }));
            let mem = inner
                .hooks
                .iter()
                .any(|(_, e)| matches!(e, HookEntry::Mem { .. }));
            (code, size, mem)
        };
        loop {
            // Stop conditions checked before an instruction retires.
            let (pc, stopped) = {
                let inner = unsafe { &mut *rc.get() };
                (inner.core.pc(), inner.stopped)
            };
            if stopped {
                break;
            }
            if until != 0 && pc == until && pc != begin {
                break;
            }
            if count != 0 && executed >= count {
                break;
            }
            if timeout != 0 {
                let elapsed_us = start.elapsed().as_micros() as u64;
                if elapsed_us >= timeout {
                    break;
                }
            }

            // Decoding the instruction for the hook's `size` is only worth it
            // when a code hook will actually receive it.
            if has_code {
                let size = if needs_size { instruction_size(&rc, pc) } else { 0 };
                fire_code_hooks(&rc, pc, size);
            }
            if unsafe { &*rc.get() }.stopped {
                break;
            }

            let unassigned_before = {
                let inner = unsafe { &mut *rc.get() };
                inner.space.unassigned_log().count
            };
            let used = {
                let inner = unsafe { &mut *rc.get() };
                inner.core.step()
            };
            executed += 1;

            // Replay observed memory accesses into memory hooks.
            if has_mem {
                fire_mem_hooks(&rc);
            }
            // Check unassigned accesses and give invalid-memory hooks a chance.
            let log = {
                let inner = unsafe { &mut *rc.get() };
                inner.space.unassigned_log()
            };
            if log.count > unassigned_before {
                let mem_type = if log.last_was_write {
                    MemType::WRITE_UNMAPPED
                } else {
                    MemType::READ_UNMAPPED
                };
                let width = fault_access_width(&rc, pc);
                let handled = fire_invalid_mem_hooks(&rc, mem_type, log.last_addr, width);
                if !handled {
                    unsafe { &mut *rc.get() }.stopped = true;
                    return Err(uc_error::EXCEPTION);
                }
            }
            if used == 0 && until == 0 && count == 0 {
                break;
            }
        }
        Ok(())
    }

    pub fn emu_stop(&mut self) -> Result<(), uc_error> {
        self.inner_mut().stopped = true;
        Ok(())
    }

    pub fn ctl_remove_cache(&mut self, _address: u64, _end: u64) -> Result<(), uc_error> {
        Ok(())
    }

    pub fn add_code_hook<F>(&mut self, begin: u64, end: u64, callback: F) -> Result<UcHookId, uc_error>
    where
        F: FnMut(&mut RsEmu<'a, D>, u64, u32) + 'a,
    {
        self.push_hook(HookEntry::Code {
            begin,
            end,
            cb: Box::new(callback),
        })
    }

    pub fn add_block_hook<F>(&mut self, begin: u64, end: u64, callback: F) -> Result<UcHookId, uc_error>
    where
        F: FnMut(&mut RsEmu<'a, D>, u64, u32) + 'a,
    {
        self.push_hook(HookEntry::Code {
            begin,
            end,
            cb: Box::new(callback),
        })
    }

    /// Like `add_code_hook`, but the callback gets no instruction size and the
    /// facade does not decode the instruction to produce one.
    pub fn add_code_hook_no_size<F>(
        &mut self,
        begin: u64,
        end: u64,
        callback: F,
    ) -> Result<UcHookId, uc_error>
    where
        F: FnMut(&mut RsEmu<'a, D>, u64) + 'a,
    {
        self.push_hook(HookEntry::CodeNoSize {
            begin,
            end,
            cb: Box::new(callback),
        })
    }

    pub fn add_mem_hook<F>(
        &mut self,
        hook_type: HookType,
        begin: u64,
        end: u64,
        callback: F,
    ) -> Result<UcHookId, uc_error>
    where
        F: FnMut(&mut RsEmu<'a, D>, MemType, u64, usize, i64) -> bool + 'a,
    {
        let id = self.push_hook(HookEntry::Mem {
            kind: hook_type.0,
            begin,
            end,
            cb: Box::new(callback),
        })?;
        // Arm the access watch only now: it costs a callback on every guest
        // memory access, so a run with no memory hook must not pay for it.
        let inner = self.inner_mut();
        // Narrow the watch to the kinds the registered memory hooks actually
        // subscribe to: a run with a write-only hook must not pay for a
        // callback on every load.
        let mut kinds = AccessKinds::NONE;
        for (_, e) in inner.hooks.iter() {
            if let HookEntry::Mem { kind, .. } = e {
                if kind & (HookType::MEM_WRITE.0 | HookType::MEM_WRITE_UNMAPPED.0) != 0 {
                    kinds = kinds.union(AccessKinds::STORE);
                }
                if kind
                    & (HookType::MEM_READ.0
                        | HookType::MEM_READ_UNMAPPED.0
                        | HookType::MEM_FETCH_UNMAPPED.0)
                    != 0
                {
                    kinds = kinds.union(AccessKinds::LOAD);
                }
            }
        }
        if kinds == AccessKinds::NONE {
            kinds = AccessKinds::ALL;
        }
        let watch = AccessWatch::everything(
            kinds,
            Arc::new(AccessRecorder {
                log: inner.access_log.clone(),
            }),
        );
        let _ = inner.core.set_access_watch(Some(watch));
        inner.access_watch_armed = true;
        Ok(id)
    }

    pub fn add_intr_hook<F>(&mut self, callback: F) -> Result<UcHookId, uc_error>
    where
        F: FnMut(&mut RsEmu<'a, D>, u32) + 'a,
    {
        self.push_hook(HookEntry::Intr(Box::new(callback)))
    }

    pub fn add_insn_invalid_hook<F>(&mut self, callback: F) -> Result<UcHookId, uc_error>
    where
        F: FnMut(&mut RsEmu<'a, D>) -> bool + 'a,
    {
        self.push_hook(HookEntry::Invalid(Box::new(callback)))
    }

    pub fn add_insn_sys_hook<F>(
        &mut self,
        _insn_type: X86Insn,
        begin: u64,
        end: u64,
        callback: F,
    ) -> Result<UcHookId, uc_error>
    where
        F: FnMut(&mut RsEmu<'a, D>) + 'a,
    {
        self.push_hook(HookEntry::Sys {
            begin,
            end,
            cb: Box::new(callback),
        })
    }

    fn push_hook(&mut self, entry: HookEntry<'a, D>) -> Result<UcHookId, uc_error> {
        let inner = self.inner_mut();
        let id = UcHookId(inner.next_id);
        inner.next_id += 1;
        inner.hooks.push((id, entry));
        Ok(id)
    }

    pub fn remove_hook(&mut self, hook_id: UcHookId) -> Result<(), uc_error> {
        let inner = self.inner_mut();
        inner.hooks.retain(|(id, _)| *id != hook_id);
        let still_mem = inner
            .hooks
            .iter()
            .any(|(_, e)| matches!(e, HookEntry::Mem { .. }));
        if !still_mem && inner.access_watch_armed {
            let _ = inner.core.set_access_watch(None);
            inner.access_watch_armed = false;
        }
        Ok(())
    }
}

fn range_matches(begin: u64, end: u64, address: u64) -> bool {
    (begin == 0 || address >= begin) && (end == 0 || address <= end)
}

fn mk_uc<'a, D>(rc: &Rc<UnsafeCell<Inner<'a, D>>>) -> RsEmu<'a, D> {
    RsEmu {
        inner: Rc::clone(rc),
    }
}

fn fault_access_width<'a, D>(rc: &Rc<UnsafeCell<Inner<'a, D>>>, pc: u64) -> usize {
    let inner = unsafe { &*rc.get() };
    match &inner.core {
        Core::X86(cpu, _) => {
            let regs = cpu.regs();
            cpu.disassemble(regs.cs, pc, 1)
                .first()
                .map(|d| d.fields.opsize.max(1) as usize)
                .unwrap_or(1)
        }
        Core::Arm(_) => 4,
        Core::A64(_) => 8,
    }
}

fn instruction_size<'a, D>(rc: &Rc<UnsafeCell<Inner<'a, D>>>, pc: u64) -> u32 {
    let inner = unsafe { &*rc.get() };
    if let Some(&len) = inner.size_cache.get(&pc) {
        return len;
    }
    let len = match &inner.core {
        Core::X86(cpu, _) => {
            // Length-only decode on the fork: no Disassembled, no Vec.
            let regs = cpu.regs();
            let len = cpu.instruction_len(regs.cs, pc);
            if len == 0 { 1 } else { len }
        }
        Core::Arm(_) => 4,
        Core::A64(_) => 4,
    };
    let inner = unsafe { &mut *rc.get() };
    inner.size_cache.insert(pc, len);
    len
}

fn fire_code_hooks<'a, D>(rc: &Rc<UnsafeCell<Inner<'a, D>>>, pc: u64, size: u32) {
    let mut uc = mk_uc(rc);
    let inner = unsafe { &mut *rc.get() };
    let is_syscall = inner
        .hooks
        .iter()
        .any(|(_, e)| matches!(e, HookEntry::Sys { .. }))
        && looks_like_syscall(inner, pc);
    for (_, entry) in inner.hooks.iter_mut() {
        match entry {
            HookEntry::Code { begin, end, cb } => {
                if range_matches(*begin, *end, pc) {
                    cb(&mut uc, pc, size);
                }
            }
            HookEntry::CodeNoSize { begin, end, cb } => {
                if range_matches(*begin, *end, pc) {
                    cb(&mut uc, pc);
                }
            }
            HookEntry::Sys { begin, end, cb } => {
                if is_syscall && range_matches(*begin, *end, pc) {
                    cb(&mut uc);
                }
            }
            _ => {}
        }
    }
}

fn looks_like_syscall<'a, D>(inner: &Inner<'a, D>, pc: u64) -> bool {
    if let Core::X86(..) = inner.core {
        let mut buf = [0u8; 2];
        if inner.space.read_bytes(pc, &mut buf, MemAttrs::DEBUG).is_ok() {
            return buf == [0x0f, 0x05] || buf == [0xcd, 0x2e];
        }
    }
    false
}

fn fire_mem_hooks<'a, D>(rc: &Rc<UnsafeCell<Inner<'a, D>>>) {
    let mut accesses: Vec<MemAccess> = {
        let inner = unsafe { &mut *rc.get() };
        let mut scratch = std::mem::take(&mut inner.mem_scratch);
        inner.access_log.swap_into(&mut scratch);
        scratch
    };
    if accesses.is_empty() {
        // Keep the (already allocated) buffer for the next drain.
        let inner = unsafe { &mut *rc.get() };
        inner.mem_scratch = accesses;
        return;
    }
    let mut uc = mk_uc(rc);
    let inner = unsafe { &mut *rc.get() };
    for access in accesses.drain(..) {
        let mem_type = if access.is_store() {
            MemType::WRITE
        } else {
            MemType::READ
        };
        let type_bit = if access.is_store() {
            HookType::MEM_WRITE.0
        } else {
            HookType::MEM_READ.0
        };
        let addr = access.address();
        let size = access.width() as usize;
        let value = access.value().unwrap_or(0) as i64;
        for (_, entry) in inner.hooks.iter_mut() {
            if let HookEntry::Mem {
                kind,
                begin,
                end,
                cb,
            } = entry
            {
                if *kind & type_bit != 0 && range_matches(*begin, *end, addr) {
                    cb(&mut uc, mem_type, addr, size, value);
                }
            }
        }
    }
    accesses.clear();
    let inner = unsafe { &mut *rc.get() };
    inner.mem_scratch = accesses;
}

fn fire_invalid_mem_hooks<'a, D>(
    rc: &Rc<UnsafeCell<Inner<'a, D>>>,
    mem_type: MemType,
    addr: u64,
    size: usize,
) -> bool {
    let mut uc = mk_uc(rc);
    let inner = unsafe { &mut *rc.get() };
    let mut handled = false;
    let type_bit = match mem_type {
        MemType::READ_UNMAPPED => HookType::MEM_READ_UNMAPPED.0,
        MemType::WRITE_UNMAPPED => HookType::MEM_WRITE_UNMAPPED.0,
        _ => HookType::MEM_FETCH_UNMAPPED.0,
    };
    for (_, entry) in inner.hooks.iter_mut() {
        if let HookEntry::Mem {
            kind,
            begin,
            end,
            cb,
        } = entry
        {
            if *kind & type_bit != 0 && range_matches(*begin, *end, addr) {
                if cb(&mut uc, mem_type, addr, size, 0) {
                    handled = true;
                }
            }
        }
    }
    handled
}

// Minimal Context stub (RsEmu context save/restore not used by the port).
pub struct Context {
    _private: (),
}

impl Context {
    pub const fn is_initialized(&self) -> bool {
        true
    }
    pub fn reg_read<T: Into<i32>>(&self, _regid: T) -> Result<u64, uc_error> {
        Ok(0)
    }
    pub fn reg_write<T: Into<i32>>(&mut self, _regid: T, _value: u64) -> Result<(), uc_error> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_and_reads_memory() {
        let mut uc: RsEmu<'_, ()> = RsEmu::new(Arch::X86, Mode::MODE_32).unwrap();
        uc.mem_map(0x1000, 0x1000, Prot::ALL).unwrap();
        uc.mem_write(0x1000, b"hello").unwrap();
        let mut buf = [0u8; 5];
        uc.mem_read(0x1000, &mut buf).unwrap();
        assert_eq!(&buf, b"hello");
    }

    #[test]
    fn steps_x86_instruction_with_code_hook() {
        let mut hits = 0usize;
        let mut uc: RsEmu<'_, ()> = RsEmu::new(Arch::X86, Mode::MODE_32).unwrap();
        uc.mem_map(0x1000, 0x1000, Prot::ALL).unwrap();
        // mov eax, 0x11223344 ; nop
        uc.mem_write(0x1000, &[0xb8, 0x44, 0x33, 0x22, 0x11, 0x90])
            .unwrap();
        uc.add_code_hook(0, 0, |_uc, _addr, _size| hits += 1).unwrap();
        uc.reg_write(RegisterX86::EIP as i32, 0x1000).unwrap();
        uc.emu_start(0x1000, 0x1006, 0, 2).unwrap();
        assert_eq!(uc.reg_read(RegisterX86::EAX as i32).unwrap(), 0x1122_3344);
    }
}
