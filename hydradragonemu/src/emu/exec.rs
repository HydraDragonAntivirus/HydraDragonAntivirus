//! Hook registry and the two run loops of the `emu` facade: `emu_start`
//! (per-hook, the interpreted path the engine uses by default) and
//! `run_to_exit_ticks_exit` (block-chained fast path, no hooks).

use std::rc::Rc;
use std::time::Instant;

use hydradragonjit::ExitReason;

use super::exit::{Access as ExitAccess, Exit as CoreExit, ExitReason as UcExitReason};
use super::*;

impl<'a, D: 'a> GuestCpu<'a, D> {
    // ----------------------------------------------------------- breakpoints

    pub fn set_breakpoint(&mut self, addr: u64) {
        self.inner_mut().jit.add_breakpoint(addr);
    }

    pub fn clear_breakpoint(&mut self, addr: u64) {
        self.inner_mut().jit.remove_breakpoint(addr);
    }

    pub fn set_wx_stop(&mut self, enabled: bool) {
        self.inner_mut().jit.state.wx_stop = u32::from(enabled);
    }

    pub fn clear_wx_pages(&mut self) {
        self.inner_mut().jit.mem.clear_written();
    }

    pub fn take_wx_hit(&mut self) -> Option<u64> {
        let st = &mut self.inner_mut().jit.state;
        let hit = (st.wx_hit != 0).then_some(st.wx_hit);
        st.wx_hit = 0;
        hit
    }

    /// Ask for guest faults to come back as `ExitReason::FAULT` instead of
    /// stopping (there is no guest IDT in this emulator).
    pub fn set_fault_exit(&mut self, on: bool) {
        self.inner_mut().fault_exit = on;
    }

    /// Guest page numbers written since the last call.
    pub fn take_dirty_pages(&mut self) -> Vec<u64> {
        self.inner_mut()
            .jit
            .mem
            .take_pending_sync()
            .into_iter()
            .map(|p| p >> 12)
            .collect()
    }

    pub fn ctl_remove_cache(&mut self, _address: u64, _end: u64) -> Result<(), uc_error> {
        self.inner_mut().jit.flush();
        Ok(())
    }

    // ---------------------------------------------------------- hook registry

    pub fn add_code_hook<F>(
        &mut self,
        begin: u64,
        end: u64,
        callback: F,
    ) -> Result<UcHookId, uc_error>
    where
        F: FnMut(&mut GuestCpu<'a, D>, u64, u32) + 'a,
    {
        self.push_hook(HookEntry::Code {
            begin,
            end,
            cb: Box::new(callback),
        })
    }

    pub fn add_block_hook<F>(
        &mut self,
        begin: u64,
        end: u64,
        callback: F,
    ) -> Result<UcHookId, uc_error>
    where
        F: FnMut(&mut GuestCpu<'a, D>, u64, u32) + 'a,
    {
        self.push_hook(HookEntry::Block {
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
        F: FnMut(&mut GuestCpu<'a, D>, MemType, u64, usize, i64) -> bool + 'a,
    {
        self.push_hook(HookEntry::Mem {
            kind: hook_type.0,
            begin,
            end,
            cb: Box::new(callback),
        })
    }

    pub fn add_intr_hook<F>(&mut self, callback: F) -> Result<UcHookId, uc_error>
    where
        F: FnMut(&mut GuestCpu<'a, D>, u32) + 'a,
    {
        self.push_hook(HookEntry::Intr(Box::new(callback)))
    }

    pub fn add_insn_invalid_hook<F>(&mut self, callback: F) -> Result<UcHookId, uc_error>
    where
        F: FnMut(&mut GuestCpu<'a, D>) -> bool + 'a,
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
        F: FnMut(&mut GuestCpu<'a, D>) + 'a,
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
        Ok(())
    }

    pub fn emu_stop(&mut self) -> Result<(), uc_error> {
        self.inner_mut().stopped = true;
        Ok(())
    }

    // ------------------------------------------------------------- run loops

    /// Run blocks until the tick budget ends, a breakpoint is hit, or a fault
    /// is reported (`set_fault_exit`). Hooks are *not* fired: this is the
    /// block-chained path, exactly like GuestCpu's JIT loop. (A block hook here
    /// would run the unpacker's per-block logic as well and changed the result
    /// of 54 of 179 benchmark files: the delay-loop skip needs its own counter,
    /// not this hook.)
    pub fn run_to_exit_ticks_exit(&mut self, ticks: u64) -> (u64, Option<CoreExit>) {
        let inner = self.inner_mut();
        inner.sync_hooks(false);
        let before = inner.jit.state.insn_count;
        let trap_flag = inner.jit.state.rflags & 0x100 != 0;
        let exit = inner.jit.run(ticks.max(1));
        let used = inner.jit.state.insn_count - before;
        let pc = inner.jit.state.rip;
        let fault_addr = inner.jit.state.fault_addr;
        match exit {
            ExitReason::UnmappedRead | ExitReason::UnmappedWrite | ExitReason::UnmappedFetch => {
                if !inner.fault_exit {
                    return (used, None);
                }
                let access = match exit {
                    ExitReason::UnmappedWrite => ExitAccess::Write,
                    ExitReason::UnmappedFetch => ExitAccess::Execute,
                    _ => ExitAccess::Read,
                };
                (
                    used,
                    Some(CoreExit {
                        reason: UcExitReason::Fault,
                        detail: 14,
                        access,
                        address: fault_addr,
                        pc,
                    }),
                )
            }
            ExitReason::Unsupported | ExitReason::Fault => {
                if !inner.fault_exit {
                    return (used, None);
                }
                let vector = if trap_flag || inner.jit.state.rflags & 0x100 != 0 {
                    1
                } else {
                    insn_vector(inner, pc).unwrap_or(6)
                };
                (
                    used,
                    Some(CoreExit {
                        reason: UcExitReason::Fault,
                        detail: u64::from(vector),
                        access: ExitAccess::Read,
                        address: 0,
                        pc,
                    }),
                )
            }
            ExitReason::HotLoop => (
                used,
                Some(CoreExit {
                    reason: UcExitReason::HotLoop,
                    detail: 0,
                    access: ExitAccess::Read,
                    address: fault_addr,
                    pc,
                }),
            ),
            _ => (used, None),
        }
    }

    /// Blocks until the tick budget is spent, returning the ticks consumed.
    pub fn run_budget(&mut self, ticks: u64) -> u64 {
        self.run_to_exit_ticks_exit(ticks).0
    }

    /// [`Self::run_budget`] under the name the older callers used.
    pub fn run_to_exit_ticks(&mut self, ticks: u64) -> u64 {
        self.run_to_exit_ticks_exit(ticks).0
    }

    /// Run from `begin` until `until` (0 = no end address), `timeout`
    /// microseconds (0 = none) or `count` instructions (0 = none), firing the
    /// registered hooks on the way.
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
            inner.jit.clear_breakpoints();
            if until != 0 {
                inner.jit.add_breakpoint(until);
            }
            inner.jit.state.rip = begin;
            if !inner.is_64 {
                inner.jit.state.rip &= 0xffff_ffff;
            }
            inner.sync_hooks(true);
            inner.jit.state.fault_addr = 0;
        }
        let start_insns = unsafe { &*rc.get() }.jit.state.insn_count;
        let start = Instant::now();
        let mut result: Result<(), uc_error> = Ok(());

        loop {
            let (stopped, pc) = {
                let inner = unsafe { &*rc.get() };
                (inner.stopped, inner.jit.state.rip)
            };
            if stopped {
                break;
            }
            if until != 0 && pc == until && pc != begin {
                break;
            }
            if count != 0 {
                let done = unsafe { &*rc.get() }.jit.state.insn_count - start_insns;
                if done >= count as u64 {
                    break;
                }
            }
            if timeout != 0 && start.elapsed().as_micros() as u64 >= timeout {
                break;
            }

            let budget = if count != 0 {
                let done = unsafe { &*rc.get() }.jit.state.insn_count - start_insns;
                ((count as u64).saturating_sub(done)).min(2_000_000).max(1)
            } else {
                2_000_000
            };
            let exit = {
                let inner = unsafe { &mut *rc.get() };
                inner.jit.run(budget)
            };
            match exit {
                // HotLoop is the unpacker's own signal (run_to_exit_ticks_exit);
                // this loop just keeps going.
                ExitReason::Budget | ExitReason::None | ExitReason::HotLoop => continue,
                ExitReason::Breakpoint => break,
                ExitReason::Halted | ExitReason::ApiStub => break,
                ExitReason::WxHit => break,
                ExitReason::CodeHook => {
                    let inner = unsafe { &mut *rc.get() };
                    let hook_pc = inner.jit.state.fault_addr;
                    let size = inner.code_hook_size(hook_pc);
                    fire_code_hooks(&rc, hook_pc, size);
                    let inner = unsafe { &mut *rc.get() };
                    inner.jit.set_hook_skip(hook_pc);
                }
                ExitReason::BlockHook => {
                    let inner = unsafe { &mut *rc.get() };
                    let hook_pc = inner.jit.state.fault_addr;
                    let size = inner.jit.state.block_bytes;
                    fire_block_hooks(&rc, hook_pc, size);
                    let inner = unsafe { &mut *rc.get() };
                    inner.jit.set_hook_skip(hook_pc);
                }
                ExitReason::MemWriteHook => {
                    let inner = unsafe { &mut *rc.get() };
                    let addr = inner.jit.state.fault_addr;
                    let pc = inner.jit.state.rip;
                    let (value, size) = match inner.store_shape.get(&pc).copied() {
                        Some(Some(shape)) => super::store_value::shape_value(inner, pc, &shape)
                            .unwrap_or((0, insn_mem_size(inner, pc))),
                        Some(None) => super::store_value::write_value(inner, pc)
                            .unwrap_or((0, insn_mem_size(inner, pc))),
                        None => {
                            let shape = super::store_value::compile_shape(inner, pc);
                            inner.store_shape.insert(pc, shape);
                            match shape {
                                Some(shape) => super::store_value::shape_value(inner, pc, &shape)
                                    .unwrap_or((0, insn_mem_size(inner, pc))),
                                None => super::store_value::write_value(inner, pc)
                                    .unwrap_or((0, insn_mem_size(inner, pc))),
                            }
                        }
                    };
                    // The callbacks' return value is not a stop request here:
                    // the engine's own write hooks answer `true` and the memory
                    // breakpoints are checked for stopping from the block hook.
                    let _ = fire_mem_hooks(&rc, MemType::WRITE, addr, size, value);
                    let inner = unsafe { &mut *rc.get() };
                    inner.jit.state.memhook_skip_addr = addr;
                    // Resume inside the block: the block hook for this entry has
                    // already fired, so it must not fire again for the same pc.
                    let pc = inner.jit.state.rip;
                    inner.jit.set_hook_skip(pc);
                }
                ExitReason::UnmappedRead | ExitReason::UnmappedWrite | ExitReason::UnmappedFetch => {
                    let inner = unsafe { &*rc.get() };
                    let addr = inner.jit.state.fault_addr;
                    let mapped = inner.jit.mem.region_of(addr).is_some();
                    let (mem_type, prot_type) = match exit {
                        ExitReason::UnmappedWrite => (MemType::WRITE_UNMAPPED, MemType::WRITE_PROT),
                        ExitReason::UnmappedFetch => {
                            (MemType::FETCH_UNMAPPED, MemType::FETCH_PROT)
                        }
                        _ => (MemType::READ_UNMAPPED, MemType::READ_PROT),
                    };
                    let width = {
                        let inner = unsafe { &*rc.get() };
                        insn_mem_size(inner, inner.jit.state.rip)
                    };
                    let first = if mapped { prot_type } else { mem_type };
                    let mut handled = fire_mem_hooks(&rc, first, addr, width, 0);
                    if !handled && mapped {
                        handled = fire_mem_hooks(&rc, mem_type, addr, width, 0);
                    }
                    if !handled {
                        unsafe { &mut *rc.get() }.stopped = true;
                        result = Err(uc_error::EXCEPTION);
                        break;
                    }
                    // The hook mapped or unprotected the page: retry the same
                    // instruction (its rip is unchanged) after clearing the
                    // stale TLB entries the JIT keeps for it.
                    let inner = unsafe { &mut *rc.get() };
                    inner.jit.flush();
                    let pc = inner.jit.state.rip;
                    inner.jit.set_hook_skip(pc);
                }
                ExitReason::Unsupported | ExitReason::Fault => {
                    // A `syscall` / `int 0x2e` stub, and x87, both reach here:
                    // the JIT emits neither, so the instruction is looked at
                    // only when it actually stops the run.
                    if exit == ExitReason::Unsupported {
                        let inner = unsafe { &mut *rc.get() };
                        let pc = inner.jit.state.rip;
                        let mut b = [0u8; 2];
                        let is_syscall = inner.jit.mem.read_bytes(pc, &mut b)
                            && ((b[0] == 0x0f && b[1] == 0x05) || (b[0] == 0xcd && b[1] == 0x2e));
                        if is_syscall && inner.has_sys_hook(pc) {
                            fire_sys_hooks(&rc, pc);
                            let inner = unsafe { &mut *rc.get() };
                            inner.jit.state.rip = pc + 2;
                            if inner.stopped {
                                break;
                            }
                            continue;
                        }
                        if let Some(next) = super::x87::try_exec(inner, pc) {
                            inner.jit.state.rip = next;
                            continue;
                        }
                    }
                    let inner = unsafe { &*rc.get() };
                    let pc = inner.jit.state.rip;
                    let vector = insn_vector(inner, pc);
                    let has_intr = inner.has_intr_hook();
                    let has_invalid = inner.has_invalid_hook();
                    if has_intr && let Some(v) = vector {
                        fire_intr_hooks(&rc, v);
                        let inner = unsafe { &mut *rc.get() };
                        if !inner.stopped {
                            // The run resumes at the instruction after the
                            // trapping one when the hook did not stop it.
                            let len = insn_len(&inner, pc);
                            inner.jit.state.rip = pc.wrapping_add(len);
                        }
                        continue;
                    }
                    let handled = if has_invalid {
                        fire_invalid_hooks(&rc)
                    } else {
                        false
                    };
                    if handled {
                        continue;
                    }
                    unsafe { &mut *rc.get() }.stopped = true;
                    result = Err(uc_error::EXCEPTION);
                    break;
                }
            }
        }

        {
            let inner = unsafe { &mut *rc.get() };
            if until != 0 {
                inner.jit.clear_breakpoints();
            }
        }
        result
    }
}


impl<'a, D: 'a> Inner<'a, D> {
    /// Length of the instruction at a hooked address: decoded once, then
    /// served from a cache (the trace hook fires for every instruction).
    fn code_hook_size(&mut self, pc: u64) -> u32 {
        if let Some(len) = self.hook_len.get(&pc) {
            return *len;
        }
        let len = insn_len(self, pc) as u32;
        self.hook_len.insert(pc, len);
        len
    }
}

/// Instruction-shaped hooks handled before the JIT sees the instruction:
/// `syscall` (the host answers it) and instructions that raise a guest
/// exception (handed to the interrupt hook). Returns the next pc when the
/// instruction was consumed.
fn insn_len(inner: &Inner<'_, impl Sized>, pc: u64) -> u64 {
    use iced_x86::Instruction;
    let mut buf = [0u8; 16];
    if !inner.jit.mem.read_bytes(pc, &mut buf) {
        return 1;
    }
    let bitness = if inner.is_64 { 64 } else { 32 };
    let mut dec = iced_x86::Decoder::with_ip(bitness, &buf, pc, iced_x86::DecoderOptions::NONE);
    let insn: Instruction = dec.decode();
    let len = insn.len().max(1) as u64;
    len
}
