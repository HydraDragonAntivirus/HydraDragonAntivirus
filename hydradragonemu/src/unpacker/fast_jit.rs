//! Hybrid burst runner: keeps a persistent `hydradragonjit::JitEngine` per
//! `UnpackerEngine` run so straight-line / loop user-mode code runs at native
//! JIT speed (zero cycle accounting, inline soft-TLB, direct block chaining)
//! and hands back to `rsemu` only for API stubs, SEH, or rare instructions.


use hydradragonjit::{ExitReason, JitEngine};
use crate::emu::{RegisterX86, RsEmu};

pub struct BurstResult {
    pub insns: u64,
    pub written_pages: Vec<u64>,
    pub wx_hit: Option<u64>,
    pub exit: ExitReason,
}

/// The hybrid burst runner is retired: `RsEmu`/`JitEngine` now *is* the JIT, so
/// there is no interpreter to hand back to and no second engine's memory to
/// keep in sync (that mirror is what lost the SEH scratch writes).
pub fn enabled() -> bool {
    false
}

const X86_REGS: [RegisterX86; 8] = [
    RegisterX86::EAX,
    RegisterX86::ECX,
    RegisterX86::EDX,
    RegisterX86::EBX,
    RegisterX86::ESP,
    RegisterX86::EBP,
    RegisterX86::ESI,
    RegisterX86::EDI,
];

const X64_REGS: [RegisterX86; 16] = [
    RegisterX86::RAX,
    RegisterX86::RCX,
    RegisterX86::RDX,
    RegisterX86::RBX,
    RegisterX86::RSP,
    RegisterX86::RBP,
    RegisterX86::RSI,
    RegisterX86::RDI,
    RegisterX86::R8,
    RegisterX86::R9,
    RegisterX86::R10,
    RegisterX86::R11,
    RegisterX86::R12,
    RegisterX86::R13,
    RegisterX86::R14,
    RegisterX86::R15,
];

pub struct FastJitSession {
    eng: JitEngine,
    is_64: bool,
    api_lo: u64,
    api_hi: u64,
    /// Tracks whether `uc` is currently synchronized with `eng`.
    uc_dirty: bool,
}

impl FastJitSession {
    /// Snapshot `uc` into a new persistent `FastJitSession`, excluding the
    /// synthetic API stub / sentinel window so jumps/calls into stubs exit
    /// cleanly via `ExitReason::UnmappedFetch`.
    pub fn new<D>(uc: &RsEmu<'_, D>, is_64: bool, api_lo: u64, wx_stop: bool) -> Option<Self> {
        let mut eng = JitEngine::new(is_64).ok()?;
        eng.mem.wx_enabled = true;
        eng.state.wx_stop = u32::from(wx_stop);

        let api_hi = api_lo.saturating_add(0x10_0000);
        let mut buf = Vec::new();
        for (base, size) in uc.region_ranges() {
            let end = base.saturating_add(size as u64);
            if size == 0 || size > 64 * 1024 * 1024 {
                continue;
            }
            if base < api_hi && end > api_lo {
                continue;
            }
            if eng.mem.map(base, size).is_err() {
                continue;
            }
            buf.resize(size, 0);
            if uc.mem_read(base, &mut buf).is_ok() {
                eng.mem.write_bytes(base, &buf);
            }
        }

        Some(Self {
            eng,
            is_64,
            api_lo,
            api_hi,
            uc_dirty: false,
        })
    }

    #[inline]
    pub fn set_wx_stop(&mut self, enabled: bool) {
        self.eng.state.wx_stop = u32::from(enabled);
    }

    pub fn set_breakpoints(&mut self, bps: &[u64]) {
        self.eng.clear_breakpoints();
        for &bp in bps {
            self.eng.add_breakpoint(bp);
        }
    }

    /// Pull registers and any pages written by `rsemu` into `self.eng`.
    pub fn sync_from_uc<D>(&mut self, uc: &mut RsEmu<'_, D>, dirty_pages: &[u64]) {
        let pc_reg = if self.is_64 {
            RegisterX86::RIP as i32
        } else {
            RegisterX86::EIP as i32
        };
        if !dirty_pages.is_empty() {
            let mut page_buf = [0u8; 0x1000];
            let mut hit_code = false;
            for &pfn in dirty_pages {
                let page = pfn << 12;
                if page >= self.api_lo && page < self.api_hi {
                    continue;
                }
                if self.eng.has_code_on_page(page) {
                    hit_code = true;
                }
                if uc.mem_read(page, &mut page_buf).is_ok() {
                    if !self.eng.mem.write_bytes(page, &page_buf)
                        && self.eng.mem.map(page, 0x1000).is_ok()
                    {
                        self.eng.mem.write_bytes(page, &page_buf);
                    }
                    self.eng.mem.mark_written(page);
                }
            }
            if hit_code {
                self.eng.flush();
            }
        }
        if self.is_64 {
            for (i, &r) in X64_REGS.iter().enumerate() {
                self.eng.state.regs[i] = uc.reg_read(r as i32).unwrap_or(0);
            }
            self.eng.state.rflags = uc.reg_read(RegisterX86::RFLAGS as i32).unwrap_or(0x202);
        } else {
            for (i, &r) in X86_REGS.iter().enumerate() {
                self.eng.state.regs[i] = uc.reg_read(r as i32).unwrap_or(0) & 0xffff_ffff;
            }
            self.eng.state.rflags = uc.reg_read(RegisterX86::EFLAGS as i32).unwrap_or(0x202);
        }
        self.eng.state.fs_base = uc.reg_read(RegisterX86::FS_BASE as i32).unwrap_or(0);
        self.eng.state.gs_base = uc.reg_read(RegisterX86::GS_BASE as i32).unwrap_or(0);
        self.eng.state.rip = uc.reg_read(pc_reg).unwrap_or(0);
        self.uc_dirty = false;
    }

    /// Push registers and dirty pages modified by `fast_jit` back to `uc`.
    pub fn sync_to_uc<D>(&mut self, uc: &mut RsEmu<'_, D>) {
        if !self.uc_dirty {
            return;
        }
        let pc_reg = if self.is_64 {
            RegisterX86::RIP as i32
        } else {
            RegisterX86::EIP as i32
        };
        let mut page_buf = [0u8; 0x1000];
        for page in self.eng.mem.take_pending_sync() {
            if self.eng.mem.read_bytes(page, &mut page_buf) {
                let _ = uc.mem_write(page, &page_buf);
            }
        }
        if self.is_64 {
            for (i, &r) in X64_REGS.iter().enumerate() {
                let _ = uc.reg_write(r as i32, self.eng.state.regs[i]);
            }
            let _ = uc.reg_write(RegisterX86::RFLAGS as i32, self.eng.state.rflags);
        } else {
            for (i, &r) in X86_REGS.iter().enumerate() {
                let _ = uc.reg_write(r as i32, self.eng.state.regs[i] & 0xffff_ffff);
            }
            let _ = uc.reg_write(RegisterX86::EFLAGS as i32, self.eng.state.rflags);
        }
        let _ = uc.reg_write(pc_reg, self.eng.state.rip);
        let _ = uc.take_dirty_pages();
        self.uc_dirty = false;
    }

    /// Run a burst of up to `budget` guest instructions inside `self.eng`.
    pub fn run_burst(&mut self, budget: u64) -> Option<BurstResult> {
        let pc = self.eng.state.rip;
        if budget == 0 || (pc >= self.api_lo && pc < self.api_hi) {
            return None;
        }
        let before = self.eng.state.insn_count;
        self.eng.state.wx_hit = 0;
        let exit = self.eng.run(budget);
        let insns = self.eng.state.insn_count.saturating_sub(before);
        if insns > 0 {
            self.uc_dirty = true;
        }
        let written_pages: Vec<u64> = self
            .eng
            .mem
            .written_pages()
            .iter()
            .map(|p| p >> 12)
            .collect();
        Some(BurstResult {
            insns,
            written_pages,
            wx_hit: (self.eng.state.wx_hit != 0).then_some(self.eng.state.wx_hit),
            exit,
        })
    }

    #[inline]
    pub fn rip(&self) -> u64 {
        self.eng.state.rip
    }

    #[inline]
    pub fn emu_mut(&mut self) -> &mut JitEngine {
        &mut self.eng
    }

    #[inline]
    pub fn mark_uc_dirty(&mut self) {
        self.uc_dirty = true;
    }
}
