//! Hook registry and the two run loops of the `emu` facade: `emu_start`
//! (per-hook, the interpreted path the engine uses by default) and
//! `run_to_exit_ticks_exit` (block-chained fast path, no hooks).

use std::cell::UnsafeCell;
use std::rc::Rc;
use std::time::Instant;

use hydradragonjit::ExitReason;

use super::rsemu_core::exec::{Access as ExitAccess, Exit as CoreExit, ExitReason as UcExitReason};
use super::*;

impl<'a, D: 'a> RsEmu<'a, D> {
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
        F: FnMut(&mut RsEmu<'a, D>, u64, u32) + 'a,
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
        F: FnMut(&mut RsEmu<'a, D>, u64, u32) + 'a,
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
        F: FnMut(&mut RsEmu<'a, D>, MemType, u64, usize, i64) -> bool + 'a,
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
        Ok(())
    }

    pub fn emu_stop(&mut self) -> Result<(), uc_error> {
        self.inner_mut().stopped = true;
        Ok(())
    }

    // ------------------------------------------------------------- run loops

    /// Run blocks until the tick budget ends, a breakpoint is hit, or a fault
    /// is reported (`set_fault_exit`). Hooks are *not* fired: this is the
    /// block-chained path, exactly like RsEmu's JIT loop.
    pub fn run_to_exit_ticks_exit(&mut self, ticks: u64) -> (u64, Option<CoreExit>) {
        let inner = self.inner_mut();
        inner.sync_hooks(false);
        let before = inner.jit.state.insn_count;
        let before_rip = inner.jit.state.rip;
        let trap_flag = inner.jit.state.rflags & 0x100 != 0;
        let exit = inner.jit.run(ticks.max(1));
        if std::env::var_os("EMU_DEBUG").is_some() {
            eprintln!("[emu-ticks] run from {:#x} rcx={:#x} rdx={:#x} -> exit={:?} rip={:#x}", before_rip, inner.jit.state.regs[1], inner.jit.state.regs[2], exit, inner.jit.state.rip);
        }
        let used = inner.jit.state.insn_count - before;
        if std::env::var_os("EMU_DEBUG").is_some() {
            let mut buf = [0u8; 8];
            let rcx = inner.jit.state.regs[1];
            let ok = inner.jit.mem.read_bytes(rcx, &mut buf);
            eprintln!("[emu-ticks] exit={:?} used={} rip={:#x} fault={:#x} n={} rcx={:#x} rdx={:#x} rsp={:#x} [rcx]={:#x} ok={}", exit, used, inner.jit.state.rip, inner.jit.state.fault_addr, inner.jit.state.insn_count, rcx, inner.jit.state.regs[2], inner.jit.state.regs[4], u64::from_le_bytes(buf), ok);
            if used == 0 {
                let page = rcx & !0xfff;
                let slot = ((page >> 12) as usize) & (hydradragonjit::mem::TLB_ENTRIES - 1);
                let e = inner.jit.mem.read_tlb[slot];
                eprintln!("    tlb slot={} tag={:#x} delta={:#x} expect_page={:#x}", slot, e.guest_page, e.host_delta, page);
                let rip = inner.jit.state.rip;
                let mut c = [0u8; 16];
                if inner.jit.mem.read_bytes(rip, &mut c) {
                    use iced_x86::Formatter;
                    let mut dec = iced_x86::Decoder::with_ip(64, &c, rip, iced_x86::DecoderOptions::NONE);
                    let ins = dec.decode();
                    let mut fmt = iced_x86::IntelFormatter::new();
                    let mut out = String::new();
                    fmt.format(&ins, &mut out);
                    eprintln!("    at {rip:#x}: {out} | bytes {:02x?}", &c[..ins.len()]);
                }
                let mut prev = inner.jit.state.rip;
                for _ in 0..3 {
                    let mut c = [0u8; 16];
                    if inner.jit.mem.read_bytes(prev, &mut c) {
                        use iced_x86::Formatter;
                        let mut dec = iced_x86::Decoder::with_ip(64, &c, prev, iced_x86::DecoderOptions::NONE);
                        let ins = dec.decode();
                        let mut fmt = iced_x86::IntelFormatter::new();
                        let mut out = String::new();
                        fmt.format(&ins, &mut out);
                        eprintln!("    prev {prev:#x}: {out} | {:02x?}", &c[..ins.len()]);
                    }
                    break;
                }
            }
        }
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
                let vector = if trap_flag {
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
            _ => (used, None),
        }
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
            if std::env::var_os("EMU_DEBUG").is_some() {
                let inner = unsafe { &*rc.get() };
                eprintln!(
                    "[emu] loop pc={:#x} stopped={} until={:#x} done={} elapsed_us={}",
                    pc,
                    stopped,
                    until,
                    inner.jit.state.insn_count - start_insns,
                    start.elapsed().as_micros()
                );
            }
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

            // Instruction-shaped hooks that the JIT cannot express: a syscall
            // stub, or an instruction that raises a guest exception.
            if let Some(next) = instruction_hook_step(&rc, pc) {
                let inner = unsafe { &mut *rc.get() };
                inner.jit.state.rip = next;
                if inner.stopped {
                    break;
                }
                continue;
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
            if std::env::var_os("EMU_DEBUG").is_some() {
                eprintln!("[emu] exit={:?} pc={:#x} rip={:#x} n={}", exit, unsafe { &*rc.get() }.jit.state.fault_addr, unsafe { &*rc.get() }.jit.state.rip, unsafe { &*rc.get() }.jit.state.insn_count);
            }
            match exit {
                ExitReason::Budget | ExitReason::None => continue,
                ExitReason::Breakpoint => break,
                ExitReason::Halted | ExitReason::ApiStub => break,
                ExitReason::WxHit => break,
                ExitReason::CodeHook => {
                    let inner = unsafe { &mut *rc.get() };
                    let hook_pc = inner.jit.state.fault_addr;
                    let size = insn_len(inner, hook_pc) as u32;
                    drop(inner);
                    fire_code_hooks(&rc, hook_pc, size);
                    let inner = unsafe { &mut *rc.get() };
                    inner.jit.set_hook_skip(hook_pc);
                }
                ExitReason::BlockHook => {
                    let inner = unsafe { &mut *rc.get() };
                    let hook_pc = inner.jit.state.fault_addr;
                    let size = inner.jit.state.block_bytes;
                    if std::env::var_os("EMU_DEBUG").is_some() {
                        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        eprintln!("[emu] #{} blockhook pc={:#x} size={} rip={:#x}", n, hook_pc, size, inner.jit.state.rip);
                        if std::env::var_os("EMU_DEBUG_CODE").is_some() {
                            let mut b = vec![0u8; size as usize];
                            if inner.jit.mem.read_bytes(hook_pc, &mut b) {
                                let mut dec = iced_x86::Decoder::with_ip(
                                    if inner.is_64 { 64 } else { 32 },
                                    &b,
                                    hook_pc,
                                    iced_x86::DecoderOptions::NONE,
                                );
                                use iced_x86::Formatter;
                                let mut fmt = iced_x86::IntelFormatter::new();
                                while dec.can_decode() {
                                    let insn = dec.decode();
                                    let mut out = String::new();
                                    fmt.format(&insn, &mut out);
                                    eprintln!("    {:#x}: {out}", insn.ip());
                                }
                            }
                        }
                    }
                    drop(inner);
                    fire_block_hooks(&rc, hook_pc, size);
                    let inner = unsafe { &mut *rc.get() };
                    inner.jit.set_hook_skip(hook_pc);
                }
                ExitReason::MemWriteHook => {
                    let inner = unsafe { &*rc.get() };
                    let addr = inner.jit.state.fault_addr;
                    let size = insn_mem_size(inner, inner.jit.state.rip);
                    drop(inner);
                    // The callbacks' return value is not a stop request here:
                    // the engine's own write hooks answer `true` and the memory
                    // breakpoints are checked for stopping from the block hook.
                    let _ = fire_mem_hooks(&rc, MemType::WRITE, addr, size, 0);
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
                    drop(inner);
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
                    // First chance: the instruction the JIT does not emit may
                    // still be one the slow-path executor implements.
                    if exit == ExitReason::Unsupported {
                        let inner = unsafe { &mut *rc.get() };
                        let pc = inner.jit.state.rip;
                        if let Some(step) = super::slow::try_exec(inner, pc) {
                            let inner = unsafe { &mut *rc.get() };
                            inner.jit.state.rip = step.next_pc;
                            continue;
                        }
                    }
                    let inner = unsafe { &*rc.get() };
                    if std::env::var_os("EMU_DEBUG").is_some() {
                        eprintln!("[emu] unsupported/fault at {:#x}: {}", inner.jit.state.rip, disasm_at(inner, inner.jit.state.rip));
                    }
                    let pc = inner.jit.state.rip;
                    let vector = insn_vector(inner, pc);
                    let has_intr = inner.has_intr_hook();
                    let has_invalid = inner.has_invalid_hook();
                    drop(inner);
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

/// Instruction-shaped hooks handled before the JIT sees the instruction:
/// `syscall` (the host answers it) and instructions that raise a guest
/// exception (handed to the interrupt hook). Returns the next pc when the
/// instruction was consumed.
fn instruction_hook_step<'a, D>(rc: &Rc<UnsafeCell<Inner<'a, D>>>, pc: u64) -> Option<u64> {
    let mut buf = [0u8; 4];
    {
        let inner = unsafe { &*rc.get() };
        if !inner.has_sys_hook(pc) && !inner.has_intr_hook() {
            return None;
        }
        if !inner.jit.mem.read_bytes(pc, &mut buf) {
            return None;
        }
    }
    let is_syscall = (buf[0] == 0x0f && buf[1] == 0x05) || (buf[0] == 0xcd && buf[1] == 0x2e);
    if is_syscall {
        let inner = unsafe { &*rc.get() };
        if inner.has_sys_hook(pc) {
            drop(inner);
            fire_sys_hooks(rc, pc);
            return Some(pc + 2);
        }
        return None;
    }
    // An instruction that raises an exception the JIT has no vector for.
    let (vector, len) = {
        let inner = unsafe { &*rc.get() };
        if !inner.has_intr_hook() {
            return None;
        }
        let Some(vector) = insn_vector(inner, pc) else {
            return None;
        };
        (vector, insn_len(inner, pc))
    };
    match vector {
        // #DE, #BR: the fault is pushed as the instruction's own address.
        0 | 5 => {
            fire_intr_hooks(rc, vector);
            Some(pc)
        }
        // #BP, #OF, #UD and `int n` push the address past the instruction.
        _ => {
            {
                let inner = unsafe { &mut *rc.get() };
                inner.jit.state.rip = pc + len;
            }
            fire_intr_hooks(rc, vector);
            Some(pc + len)
        }
    }
}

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

fn disasm_at(inner: &Inner<'_, impl Sized>, pc: u64) -> String {
    let mut buf = [0u8; 16];
    if !inner.jit.mem.read_bytes(pc, &mut buf) {
        return "<unmapped>".into();
    }
    let bitness = if inner.is_64 { 64 } else { 32 };
    let mut dec = iced_x86::Decoder::with_ip(bitness, &buf, pc, iced_x86::DecoderOptions::NONE);
    let insn = dec.decode();
    let mut fmt = iced_x86::IntelFormatter::new();
    let mut out = String::new();
    {
        use iced_x86::Formatter;
        fmt.format(&insn, &mut out);
    }
    format!("{out} ({:?})", insn.mnemonic())
}
