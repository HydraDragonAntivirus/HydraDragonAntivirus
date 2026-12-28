//! CPU backends for `rsemu-uc`: `rsemu-cpu-x86` and `rsemu-cpu-arm`.
//!
//! Each backend owns a core attached to the shared `rsemu_core::space::AddressSpace`
//! that the RsEmu facade builds its memory on, and exposes the tiny surface the
//! facade needs: `pc`, `set_pc`, `step`, register read/write, and access-watch
//! attachment.

use std::sync::Arc;

use rsemu_core::exec::observe::AccessWatch;
use rsemu_core::exec::ExitingCore;
use rsemu_core::space::{AddressSpace, MemAttrs, Region};

use rsemu_cpu_arm::a64::{Config as A64Config, Cpu as A64Cpu};
use rsemu_cpu_arm::aprofile::{Arm, Config as ArmConfig};
use rsemu_cpu_x86::{Config as X86Config, Reg as X86Reg, X86};

use crate::sys::{Arch, Mode, RegisterARM, RegisterARM64, RegisterX86};

/// A physical (identity) region reserved for the x86-64 page tables.
const X64_PT_BASE: u64 = 0x0000_00F0_0000_0000;

pub enum Core {
    X86(Arc<X86>, Mode),
    Arm(Arc<Arm>),
    A64(Arc<A64Cpu>),
}

impl Core {
    pub fn new(arch: Arch, mode: Mode, space: &Arc<AddressSpace>) -> Result<Core, crate::uc_error> {
        Core::new_with_engine(arch, mode, space, false)
    }

    /// Run blocks until the clock budget is spent (x86 only; other cores
    /// return 0). Only meaningful when the core was built with `use_jit`.
    pub fn run_budget(&self, ticks: u64) -> u64 {
        match self {
            Core::X86(cpu, _) => cpu.run_budget(ticks),
            _ => 0,
        }
    }

    /// Run until an armed host breakpoint or the tick budget ends, whichever
    /// comes first. Returns the ticks consumed (x86 only).
    pub fn run_to_exit_ticks(&self, ticks: u64) -> u64 {
        match self {
            Core::X86(cpu, _) => cpu.run_to_exit_ticks(ticks).consumed.ticks,
            _ => 0,
        }
    }

    /// [`Core::run_to_exit_ticks`], with the exit that stopped it — what a host
    /// that routes faults (`ExitReason::FAULT`) needs.
    pub fn run_to_exit_ticks_exit(&self, ticks: u64) -> (u64, Option<rsemu_core::exec::Exit>) {
        match self {
            Core::X86(cpu, _) => {
                let run = cpu.run_to_exit_ticks(ticks);
                (run.consumed.ticks, run.exit)
            }
            _ => (0, None),
        }
    }

    /// The exit mask of an x86 core, or `None` where the architecture has no
    /// such seam.
    pub fn set_exit_mask(&self, mask: rsemu_core::exec::ExitMask) {
        if let Core::X86(cpu, _) = self {
            cpu.set_exit_mask(mask);
        }
    }

    pub fn set_breakpoint(&self, addr: u64) {
        if let Core::X86(cpu, _) = self {
            cpu.add_breakpoint(addr);
        }
    }

    pub fn clear_breakpoint(&self, addr: u64) {
        if let Core::X86(cpu, _) = self {
            cpu.remove_breakpoint(addr);
        }
    }

    pub fn set_wx_stop(&self, enabled: bool) {
        if let Core::X86(cpu, _) = self {
            cpu.set_wx_stop(enabled);
        }
    }

    pub fn clear_wx_pages(&self) {
        if let Core::X86(cpu, _) = self {
            cpu.clear_wx_pages();
        }
    }

    pub fn take_wx_hit(&self) -> Option<u64> {
        if let Core::X86(cpu, _) = self {
            cpu.take_wx_hit()
        } else {
            None
        }
    }

    pub fn new_with_engine(
        arch: Arch,
        mode: Mode,
        space: &Arc<AddressSpace>,
        use_jit: bool,
    ) -> Result<Core, crate::uc_error> {
        match arch {
            Arch::X86 => {
                let is64 = mode.0 & Mode::MODE_64.0 != 0;
                let is16 = mode.0 & Mode::MODE_16.0 != 0;
                let cfg = if is64 {
                    X86Config::X86_64
                } else if is16 {
                    X86Config::I8086
                } else {
                    // A 32-bit part with SSE2: modern MSVC/Delphi binaries
                    // reach for `movq xmm0, ..` in their startup code, and an
                    // 80486 profile faults on the first one.
                    X86Config::I686_SSE2
                };
                let cpu = if use_jit {
                    X86::new(cfg).with_engine(rsemu_cpu_x86::Engine::JitHost)
                } else {
                    X86::new(cfg)
                };
                cpu.attach_space(space.clone());
                // A new core owes a reset sequence; take it before the host
                // writes its own state (see X86::complete_reset).
                cpu.complete_reset();
                if is64 {
                    setup_x86_64(&cpu, space)?;
                } else if !is16 {
                    setup_x86_protected(&cpu, gpr32_code());
                }
                Ok(Core::X86(Arc::new(cpu), mode))
            }
            Arch::ARM => {
                let cpu = Arm::new(ArmConfig::CORTEX_A9);
                cpu.attach_space(space.clone());
                Ok(Core::Arm(Arc::new(cpu)))
            }
            Arch::ARM64 => {
                let cpu = A64Cpu::new(A64Config::default());
                cpu.attach_space(space.clone());
                Ok(Core::A64(Arc::new(cpu)))
            }
            _ => Err(crate::uc_error::ARCH),
        }
    }

    pub fn arch(&self) -> Arch {
        match self {
            Core::X86(..) => Arch::X86,
            Core::Arm(..) => Arch::ARM,
            Core::A64(..) => Arch::ARM64,
        }
    }

    pub fn pc(&self) -> u64 {
        match self {
            Core::X86(cpu, _) => cpu.reg(X86Reg::Rip),
            Core::Arm(cpu) => cpu.pc() as u64,
            Core::A64(cpu) => cpu.pc(),
        }
    }

    pub fn set_pc(&self, pc: u64) {
        match self {
            Core::X86(cpu, mode) => {
                let reg = if mode.0 & Mode::MODE_64.0 != 0 {
                    X86Reg::Rip
                } else if mode.0 & Mode::MODE_16.0 != 0 {
                    X86Reg::Ip
                } else {
                    X86Reg::Eip
                };
                cpu.set_reg(reg, pc);
            }
            Core::Arm(cpu) => cpu.set_pc(pc as u32),
            Core::A64(cpu) => cpu.set_pc(pc),
        }
    }

    /// Execute one guest instruction and return the cycles it charged.
    pub fn step(&self) -> u64 {
        match self {
            Core::X86(cpu, _) => cpu.step(),
            Core::Arm(cpu) => cpu.step(),
            Core::A64(cpu) => cpu.step(),
        }
    }

    /// Ticks consumed by the most recent `step` for a core that reports them.
    pub fn cycles(&self) -> u64 {
        match self {
            Core::X86(cpu, _) => cpu.cycles(),
            Core::Arm(cpu) => cpu.cycles(),
            Core::A64(_) => 1,
        }
    }

    pub fn set_access_watch(&self, watch: Option<AccessWatch>) -> bool {
        match self {
            Core::X86(cpu, _) => cpu.set_access_watch(watch),
            Core::Arm(cpu) => cpu.set_access_watch(watch),
            Core::A64(cpu) => cpu.set_access_watch(watch),
        }
    }

    pub fn reg_read(&self, id: i32, extra: &std::collections::HashMap<i32, u64>) -> u64 {
        match self {
            Core::X86(cpu, mode) => x86_reg_read(cpu, mode.0, id, extra),
            Core::Arm(cpu) => arm_reg_read(cpu, id, extra),
            Core::A64(cpu) => a64_reg_read(cpu, id, extra),
        }
    }

    pub fn reg_write(
        &self,
        id: i32,
        value: u64,
        extra: &mut std::collections::HashMap<i32, u64>,
        space: &Arc<AddressSpace>,
    ) {
        match self {
            Core::X86(cpu, mode) => x86_reg_write(cpu, mode.0, id, value, extra, space),
            Core::Arm(cpu) => arm_reg_write(cpu, id, value, extra),
            Core::A64(cpu) => a64_reg_write(cpu, id, value, extra),
        }
    }
}

fn gpr32_code() -> u32 {
    use rsemu_cpu_x86::prot::ar;
    ar::PRESENT | ar::S | ar::CODE | ar::RW | ar::DB
}

fn gpr32_data() -> u32 {
    use rsemu_cpu_x86::prot::ar;
    ar::PRESENT | ar::S | ar::RW | ar::DB
}

fn code64_rights() -> u32 {
    use rsemu_cpu_x86::prot::ar;
    ar::PRESENT | ar::S | ar::CODE | ar::RW | ar::L
}

/// Put a 32-bit core in flat protected mode (`CS`/data bases 0, 4 GiB limits).
fn setup_x86_protected(cpu: &X86, code_rights: u32) {
    use rsemu_cpu_x86::isa::seg;
    use rsemu_cpu_x86::prot::{cr0, cr4, SegReg, Sys};
    let mut sys = Sys::reset();
    sys.cr0 |= cr0::PE;
    // What Windows sets before it runs any user code: the XMM state is
    // handled by FXSAVE/FXRSTOR (`OSFXSR`) and SIMD exceptions go to #XF
    // (`OSXMMEXCPT`). Without them every SSE instruction is #UD.
    sys.cr4 |= cr4::OSFXSR | cr4::OSXMMEXCPT;
    sys.segs[usize::from(seg::CS)] = SegReg {
        selector: 0x08,
        base: 0,
        limit: 0xffff_ffff,
        ar: code_rights,
    };
    for index in [seg::DS, seg::ES, seg::SS, seg::FS, seg::GS] {
        sys.segs[usize::from(index)] = SegReg {
            selector: 0x10,
            base: 0,
            limit: 0xffff_ffff,
            ar: gpr32_data(),
        };
    }
    cpu.set_sys(sys);
    let mut regs = cpu.regs();
    regs.cs = 0x08;
    regs.ss = 0x10;
    regs.ds = 0x10;
    regs.es = 0x10;
    regs.fs = 0x10;
    regs.gs = 0x10;
    cpu.set_regs(regs);
}

/// Put a 64-bit core in long mode with an identity page map covering the low
/// 64 GiB, using 1 GiB pages in a private physical region.
fn setup_x86_64(cpu: &X86, space: &Arc<AddressSpace>) -> Result<(), crate::uc_error> {
    use rsemu_core::space::{Perms, RamStore};
    use rsemu_cpu_x86::isa::seg;
    use rsemu_cpu_x86::prot::{cr0, SegReg, Sys};

    let tables = light_page_tables();
    let store = Arc::new(RamStore::new(tables.len() as u64));
    // Populate the hidden page-table region byte by byte.
    for (i, b) in tables.iter().enumerate() {
        let _ = store.write_u8(i as u64, *b);
    }
    let region = Region::ram("x64-page-tables", store);
    space
        .topology()
        .map_with_perms(region, X64_PT_BASE, Perms::RW)
        .map_err(|_| crate::uc_error::MAP)?;

    let mut sys = Sys::reset();
    // CR4.PAE, EFER.LME, CR0.PE|PG — and the two SIMD bits Windows sets, or
    // every SSE instruction in a 64-bit process is #UD.
    sys.cr4 |= 1 << 5;
    sys.cr4 |= rsemu_cpu_x86::prot::cr4::OSFXSR | rsemu_cpu_x86::prot::cr4::OSXMMEXCPT;
    sys.efer |= (1 << 8) | (1 << 10);
    sys.cr0 |= cr0::PE | cr0::PG;
    sys.cr3 = X64_PT_BASE;
    sys.segs[usize::from(seg::CS)] = SegReg {
        selector: 0x08,
        base: 0,
        limit: 0xffff_ffff,
        ar: code64_rights(),
    };
    for index in [seg::DS, seg::ES, seg::SS, seg::FS, seg::GS] {
        sys.segs[usize::from(index)] = SegReg {
            selector: 0x10,
            base: 0,
            limit: 0xffff_ffff,
            ar: gpr32_data(),
        };
    }
    sys.fs_base = 0;
    sys.gs_base = 0;
    cpu.set_sys(sys);
    let mut regs = cpu.regs();
    regs.cs = 0x08;
    regs.ss = 0x10;
    regs.ds = 0x10;
    regs.es = 0x10;
    regs.fs = 0x10;
    regs.gs = 0x10;
    cpu.set_regs(regs);
    Ok(())
}

/// Build a three-level identity map: PML4 -> PDPT (4) -> PD (4), each PD
/// entry a 1 GiB page. Covers linear 0..64 GiB.
fn light_page_tables() -> Vec<u8> {
    // 256 PML4 entries, each with its own PDPT of 512 1 GiB identity pages:
    // covers the whole 128 TiB lower canonical range with ~1 MiB of tables.
    const PML4_ENTRIES: usize = 256;
    const TABLE: usize = 0x1000;
    let mut mem = vec![0u8; TABLE + PML4_ENTRIES * TABLE];
    let put = |mem: &mut Vec<u8>, off: usize, v: u64| {
        mem[off..off + 8].copy_from_slice(&v.to_le_bytes());
    };
    for k in 0..PML4_ENTRIES {
        let pdpt = X64_PT_BASE + TABLE as u64 + k as u64 * TABLE as u64;
        put(&mut mem, k * 8, pdpt | 0x03);
        for j in 0..512u64 {
            let phys = ((k as u64) * 512 + j) << 30;
            put(
                &mut mem,
                TABLE + k * TABLE + j as usize * 8,
                phys | 0x83,
            );
        }
    }
    mem
}

fn as_x86_reg(id: i32) -> Option<X86Reg> {
    use RegisterX86 as R;
    Some(match id {
        x if x == R::RAX as i32 => X86Reg::Rax,
        x if x == R::RBX as i32 => X86Reg::Rbx,
        x if x == R::RCX as i32 => X86Reg::Rcx,
        x if x == R::RDX as i32 => X86Reg::Rdx,
        x if x == R::RSI as i32 => X86Reg::Rsi,
        x if x == R::RDI as i32 => X86Reg::Rdi,
        x if x == R::RBP as i32 => X86Reg::Rbp,
        x if x == R::RSP as i32 => X86Reg::Rsp,
        x if x == R::R8 as i32 => X86Reg::R8,
        x if x == R::R9 as i32 => X86Reg::R9,
        x if x == R::R10 as i32 => X86Reg::R10,
        x if x == R::R11 as i32 => X86Reg::R11,
        x if x == R::R12 as i32 => X86Reg::R12,
        x if x == R::R13 as i32 => X86Reg::R13,
        x if x == R::R14 as i32 => X86Reg::R14,
        x if x == R::R15 as i32 => X86Reg::R15,
        x if x == R::RIP as i32 => X86Reg::Rip,
        x if x == R::RFLAGS as i32 => X86Reg::Eflags,
        x if x == R::EAX as i32 => X86Reg::Eax,
        x if x == R::EBX as i32 => X86Reg::Ebx,
        x if x == R::ECX as i32 => X86Reg::Ecx,
        x if x == R::EDX as i32 => X86Reg::Edx,
        x if x == R::ESI as i32 => X86Reg::Esi,
        x if x == R::EDI as i32 => X86Reg::Edi,
        x if x == R::EBP as i32 => X86Reg::Ebp,
        x if x == R::ESP as i32 => X86Reg::Esp,
        x if x == R::EIP as i32 => X86Reg::Eip,
        x if x == R::EFLAGS as i32 => X86Reg::Eflags,
        x if x == R::AX as i32 => X86Reg::Ax,
        x if x == R::BX as i32 => X86Reg::Bx,
        x if x == R::CX as i32 => X86Reg::Cx,
        x if x == R::DX as i32 => X86Reg::Dx,
        x if x == R::SI as i32 => X86Reg::Si,
        x if x == R::DI as i32 => X86Reg::Di,
        x if x == R::BP as i32 => X86Reg::Bp,
        x if x == R::SP as i32 => X86Reg::Sp,
        x if x == R::IP as i32 => X86Reg::Ip,
        x if x == R::CS as i32 => X86Reg::Cs,
        x if x == R::DS as i32 => X86Reg::Ds,
        x if x == R::ES as i32 => X86Reg::Es,
        x if x == R::FS as i32 => X86Reg::Fs,
        x if x == R::GS as i32 => X86Reg::Gs,
        x if x == R::SS as i32 => X86Reg::Ss,
        _ => return None,
    })
}

fn x86_reg_read(
    cpu: &X86,
    _mode: i32,
    id: i32,
    extra: &std::collections::HashMap<i32, u64>,
) -> u64 {
    use RegisterX86 as R;
    if id == R::CR0 as i32 {
        return cpu.sys().cr0 as u64;
    }
    if id == R::CR2 as i32 {
        return cpu.sys().cr2;
    }
    if id == R::CR3 as i32 {
        return cpu.sys().cr3;
    }
    if id == R::CR4 as i32 {
        return cpu.sys().cr4;
    }
    if id == R::FS_BASE as i32 {
        return cpu.sys().fs_base;
    }
    if id == R::GS_BASE as i32 {
        return cpu.sys().gs_base;
    }
    if let Some(reg) = as_x86_reg(id) {
        return cpu.reg(reg);
    }
    *extra.get(&id).unwrap_or(&0)
}

fn read_u64(space: &AddressSpace, addr: u64) -> u64 {
    let mut buf = [0u8; 8];
    let _ = space.read_bytes(addr, &mut buf, MemAttrs::DEBUG);
    u64::from_le_bytes(buf)
}

fn x86_load_segment(cpu: &X86, id: i32, selector: u16, space: &AddressSpace) {
    use rsemu_cpu_x86::isa::seg;
    use rsemu_cpu_x86::prot::{ar, SegReg};
    let index = match id {
        x if x == RegisterX86::ES as i32 => seg::ES,
        x if x == RegisterX86::CS as i32 => seg::CS,
        x if x == RegisterX86::SS as i32 => seg::SS,
        x if x == RegisterX86::DS as i32 => seg::DS,
        x if x == RegisterX86::FS as i32 => seg::FS,
        x if x == RegisterX86::GS as i32 => seg::GS,
        _ => return,
    };
    let sys = cpu.sys();
    let mut regs = cpu.regs();
    match index {
        seg::CS => regs.cs = selector,
        seg::SS => regs.ss = selector,
        seg::DS => regs.ds = selector,
        seg::ES => regs.es = selector,
        seg::FS => regs.fs = selector,
        seg::GS => regs.gs = selector,
        _ => {}
    }
    cpu.set_regs(regs);
    if !sys.protected() || selector == 0 {
        if !sys.protected() {
            let entry = SegReg {
                selector,
                base: u64::from(selector) << 4,
                limit: 0xffff,
                ar: if index == seg::CS {
                    ar::REAL_CODE
                } else {
                    ar::REAL_DATA
                },
            };
            let mut sys = sys;
            sys.segs[usize::from(index)] = entry;
            cpu.set_sys(sys);
        }
        return;
    }
    let desc_addr = sys.gdtr.base + u64::from(selector & !3) & !7;
    let lo = read_u64(space, desc_addr) as u32;
    let hi = read_u64(space, desc_addr + 4) as u32;
    let raw = rsemu_cpu_x86::prot::RawDesc { low: lo, high: hi, upper: 0 };
    let entry = raw.to_seg(selector);
    let mut sys = sys;
    sys.segs[usize::from(index)] = entry;
    cpu.set_sys(sys);
}

fn x86_reg_write(
    cpu: &X86,
    _mode: i32,
    id: i32,
    value: u64,
    extra: &mut std::collections::HashMap<i32, u64>,
    space: &AddressSpace,
) {
    use RegisterX86 as R;
    if id == R::CR0 as i32 {
        let mut sys = cpu.sys();
        let was = sys.cr0;
        sys.cr0 = value as u32;
        cpu.set_sys(sys);
        // Entering protected mode: reload the segment caches from the GDT the
        // host already installed.
        if was & 1 == 0 && value & 1 != 0 {
            let mut regs = cpu.regs();
            for id in [
                R::CS as i32,
                R::SS as i32,
                R::DS as i32,
                R::ES as i32,
                R::FS as i32,
                R::GS as i32,
            ] {
                let sel = match id {
                    x if x == R::SS as i32 => 0x10,
                    x if x == R::DS as i32 => 0x10,
                    x if x == R::ES as i32 => 0x10,
                    x if x == R::FS as i32 => 0x10,
                    x if x == R::GS as i32 => 0x10,
                    _ => 0x08,
                };
                x86_load_segment(cpu, id, sel, space);
            }
            let _ = &mut regs;
        }
        return;
    }
    if id == R::CR3 as i32 {
        let mut sys = cpu.sys();
        sys.cr3 = value;
        cpu.set_sys(sys);
        return;
    }
    if id == R::CR4 as i32 {
        let mut sys = cpu.sys();
        sys.cr4 = value;
        cpu.set_sys(sys);
        return;
    }
    if id == R::FS_BASE as i32 {
        let mut sys = cpu.sys();
        sys.fs_base = value;
        cpu.set_sys(sys);
        return;
    }
    if id == R::GS_BASE as i32 {
        let mut sys = cpu.sys();
        sys.gs_base = value;
        cpu.set_sys(sys);
        return;
    }
    if id == R::CS as i32
        || id == R::SS as i32
        || id == R::DS as i32
        || id == R::ES as i32
        || id == R::FS as i32
        || id == R::GS as i32
    {
        x86_load_segment(cpu, id, value as u16, space);
        return;
    }
    if let Some(reg) = as_x86_reg(id) {
        cpu.set_reg(reg, value);
        return;
    }
    extra.insert(id, value);
}

/// GDTR/IDTR writes arrive as a `uc_x86_mmr` byte slice from the RsEmu API.
pub fn x86_write_table_reg(
    cpu: &X86,
    id: i32,
    bytes: &[u8],
    extra: &mut std::collections::HashMap<i32, u64>,
) {
    use RegisterX86 as R;
    if bytes.len() >= std::mem::size_of::<crate::sys::uc_x86_mmr>() {
        let mut mmr = crate::sys::uc_x86_mmr {
            selector: 0,
            base: 0,
            limit: 0,
            flags: 0,
        };
        // SAFETY: both sides are plain repr(C) POD of the same size; bytes
        // comes from the caller's `uc_x86_mmr`.
        unsafe {
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                (&mut mmr as *mut crate::sys::uc_x86_mmr).cast::<u8>(),
                std::mem::size_of::<crate::sys::uc_x86_mmr>(),
            );
        }
        if id == R::GDTR as i32 {
            let mut sys = cpu.sys();
            sys.gdtr.base = mmr.base;
            sys.gdtr.limit = mmr.limit;
            cpu.set_sys(sys);
            return;
        }
        if id == R::IDTR as i32 {
            let mut sys = cpu.sys();
            sys.idtr.base = mmr.base;
            sys.idtr.limit = mmr.limit;
            cpu.set_sys(sys);
            return;
        }
    }
    let mut v = 0u64;
    for (i, b) in bytes.iter().take(8).enumerate() {
        v |= (*b as u64) << (i * 8);
    }
    extra.insert(id, v);
}

fn arm_reg_read(cpu: &Arm, id: i32, extra: &std::collections::HashMap<i32, u64>) -> u64 {
    use RegisterARM as R;
    if id == R::PC as i32 {
        return cpu.pc() as u64;
    }
    if id == R::SP as i32 {
        return cpu.reg(13) as u64;
    }
    if id == R::LR as i32 {
        return cpu.reg(14) as u64;
    }
    if id == R::CPSR as i32 || id == R::APSR as i32 {
        return cpu.cpsr() as u64;
    }
    if id >= R::R0 as i32 && id <= R::R12 as i32 {
        return cpu.reg((id - R::R0 as i32) as u8) as u64;
    }
    *extra.get(&id).unwrap_or(&0)
}

fn arm_reg_write(
    cpu: &Arm,
    id: i32,
    value: u64,
    extra: &mut std::collections::HashMap<i32, u64>,
) {
    use RegisterARM as R;
    if id == R::PC as i32 {
        cpu.set_pc(value as u32);
        return;
    }
    if id == R::SP as i32 {
        cpu.set_reg(13, value as u32);
        return;
    }
    if id == R::LR as i32 {
        cpu.set_reg(14, value as u32);
        return;
    }
    if id == R::CPSR as i32 || id == R::APSR as i32 {
        cpu.set_cpsr(value as u32);
        return;
    }
    if id >= R::R0 as i32 && id <= R::R12 as i32 {
        cpu.set_reg((id - R::R0 as i32) as u8, value as u32);
        return;
    }
    extra.insert(id, value);
}

fn a64_reg_read(cpu: &A64Cpu, id: i32, extra: &std::collections::HashMap<i32, u64>) -> u64 {
    use RegisterARM64 as R;
    if id == R::PC as i32 {
        return cpu.pc();
    }
    if id == R::SP as i32 {
        return cpu.sp();
    }
    if id == R::X29 as i32 {
        return cpu.x(29);
    }
    if id == R::X30 as i32 {
        return cpu.x(30);
    }
    if id >= R::X0 as i32 && id <= R::X30 as i32 {
        return cpu.x((id - R::X0 as i32) as u32);
    }
    *extra.get(&id).unwrap_or(&0)
}

fn a64_reg_write(
    cpu: &A64Cpu,
    id: i32,
    value: u64,
    extra: &mut std::collections::HashMap<i32, u64>,
) {
    use RegisterARM64 as R;
    if id == R::PC as i32 {
        cpu.set_pc(value);
        return;
    }
    if id == R::SP as i32 {
        cpu.set_sp(value);
        return;
    }
    if id == R::X29 as i32 {
        cpu.set_x(29, value);
        return;
    }
    if id == R::X30 as i32 {
        cpu.set_x(30, value);
        return;
    }
    if id >= R::X0 as i32 && id <= R::X30 as i32 {
        cpu.set_x((id - R::X0 as i32) as u32, value);
        return;
    }
    extra.insert(id, value);
}
