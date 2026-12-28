//! Engine-agnostic guest CPU/memory interface for `UnpackerEngine`,
//! `api_stub`, and SEH dispatch — decoupling them from a concrete engine so
//! `hydradragonjit::JitEngine` can replace it incrementally.

use hydradragonjit::JitEngine;

/// Register identifiers shared across `GuestEmu` backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestReg {
    Rax,
    Rcx,
    Rdx,
    Rbx,
    Rsp,
    Rbp,
    Rsi,
    Rdi,
    R8,
    R9,
    R10,
    R11,
    R12,
    R13,
    R14,
    R15,
    Rip,
    Rflags,
    FsBase,
    GsBase,
    Eax,
    Ecx,
    Edx,
    Ebx,
    Esp,
    Ebp,
    Esi,
    Edi,
    Eip,
    Eflags,
}

/// Minimal trait required by API stubs, SEH/VEH handlers, and memory helpers.
pub trait GuestEmu {
    fn reg_read(&self, reg: GuestReg) -> Result<u64, ()>;
    fn reg_write(&mut self, reg: GuestReg, value: u64) -> Result<(), ()>;
    fn mem_read(&self, addr: u64, buf: &mut [u8]) -> Result<(), ()>;
    fn mem_write(&mut self, addr: u64, bytes: &[u8]) -> Result<(), ()>;
    fn mem_map(&mut self, addr: u64, size: u64) -> Result<(), ()>;
    fn mem_unmap(&mut self, addr: u64, size: u64) -> Result<(), ()>;

    /// Adjust page protection on an already-mapped region. Default no-op for
    /// flat user-mode engines without per-page protection bits.
    fn mem_protect(&mut self, _addr: u64, _size: u64) -> Result<(), ()> {
        Ok(())
    }

    fn mem_read_vec(&self, addr: u64, size: usize) -> Result<Vec<u8>, ()> {
        let mut buf = vec![0u8; size];
        self.mem_read(addr, &mut buf)?;
        Ok(buf)
    }

    /// Read the current instruction pointer (RIP/EIP on x86, PC on ARM/ARM64).
    fn instruction_pointer(&self, is_64: bool) -> Result<u64, ()> {
        self.reg_read(if is_64 { GuestReg::Rip } else { GuestReg::Eip })
    }
}

impl GuestEmu for JitEngine {
    #[inline]
    fn reg_read(&self, reg: GuestReg) -> Result<u64, ()> {
        Ok(match reg {
            GuestReg::Rax => self.state.regs[0],
            GuestReg::Rcx => self.state.regs[1],
            GuestReg::Rdx => self.state.regs[2],
            GuestReg::Rbx => self.state.regs[3],
            GuestReg::Rsp => self.state.regs[4],
            GuestReg::Rbp => self.state.regs[5],
            GuestReg::Rsi => self.state.regs[6],
            GuestReg::Rdi => self.state.regs[7],
            GuestReg::R8 => self.state.regs[8],
            GuestReg::R9 => self.state.regs[9],
            GuestReg::R10 => self.state.regs[10],
            GuestReg::R11 => self.state.regs[11],
            GuestReg::R12 => self.state.regs[12],
            GuestReg::R13 => self.state.regs[13],
            GuestReg::R14 => self.state.regs[14],
            GuestReg::R15 => self.state.regs[15],
            GuestReg::Rip => self.state.rip,
            GuestReg::Rflags => self.state.rflags,
            GuestReg::FsBase => self.state.fs_base,
            GuestReg::GsBase => self.state.gs_base,
            GuestReg::Eax => self.state.regs[0] & 0xffff_ffff,
            GuestReg::Ecx => self.state.regs[1] & 0xffff_ffff,
            GuestReg::Edx => self.state.regs[2] & 0xffff_ffff,
            GuestReg::Ebx => self.state.regs[3] & 0xffff_ffff,
            GuestReg::Esp => self.state.regs[4] & 0xffff_ffff,
            GuestReg::Ebp => self.state.regs[5] & 0xffff_ffff,
            GuestReg::Esi => self.state.regs[6] & 0xffff_ffff,
            GuestReg::Edi => self.state.regs[7] & 0xffff_ffff,
            GuestReg::Eip => self.state.rip & 0xffff_ffff,
            GuestReg::Eflags => self.state.rflags & 0xffff_ffff,
        })
    }

    #[inline]
    fn reg_write(&mut self, reg: GuestReg, value: u64) -> Result<(), ()> {
        match reg {
            GuestReg::Rax => self.state.regs[0] = value,
            GuestReg::Rcx => self.state.regs[1] = value,
            GuestReg::Rdx => self.state.regs[2] = value,
            GuestReg::Rbx => self.state.regs[3] = value,
            GuestReg::Rsp => self.state.regs[4] = value,
            GuestReg::Rbp => self.state.regs[5] = value,
            GuestReg::Rsi => self.state.regs[6] = value,
            GuestReg::Rdi => self.state.regs[7] = value,
            GuestReg::R8 => self.state.regs[8] = value,
            GuestReg::R9 => self.state.regs[9] = value,
            GuestReg::R10 => self.state.regs[10] = value,
            GuestReg::R11 => self.state.regs[11] = value,
            GuestReg::R12 => self.state.regs[12] = value,
            GuestReg::R13 => self.state.regs[13] = value,
            GuestReg::R14 => self.state.regs[14] = value,
            GuestReg::R15 => self.state.regs[15] = value,
            GuestReg::Rip => self.state.rip = value,
            GuestReg::Rflags => self.state.rflags = value,
            GuestReg::FsBase => self.state.fs_base = value,
            GuestReg::GsBase => self.state.gs_base = value,
            GuestReg::Eax => self.state.regs[0] = value & 0xffff_ffff,
            GuestReg::Ecx => self.state.regs[1] = value & 0xffff_ffff,
            GuestReg::Edx => self.state.regs[2] = value & 0xffff_ffff,
            GuestReg::Ebx => self.state.regs[3] = value & 0xffff_ffff,
            GuestReg::Esp => self.state.regs[4] = value & 0xffff_ffff,
            GuestReg::Ebp => self.state.regs[5] = value & 0xffff_ffff,
            GuestReg::Esi => self.state.regs[6] = value & 0xffff_ffff,
            GuestReg::Edi => self.state.regs[7] = value & 0xffff_ffff,
            GuestReg::Eip => self.state.rip = value & 0xffff_ffff,
            GuestReg::Eflags => self.state.rflags = value & 0xffff_ffff,
        }
        Ok(())
    }

    #[inline]
    fn mem_read(&self, addr: u64, buf: &mut [u8]) -> Result<(), ()> {
        if self.mem.read_bytes(addr, buf) {
            Ok(())
        } else {
            Err(())
        }
    }

    #[inline]
    fn mem_write(&mut self, addr: u64, bytes: &[u8]) -> Result<(), ()> {
        if self.mem.write_bytes(addr, bytes) {
            Ok(())
        } else {
            Err(())
        }
    }

    #[inline]
    fn mem_map(&mut self, addr: u64, size: u64) -> Result<(), ()> {
        self.mem.map(addr, size as usize).map_err(|_| ())
    }

    #[inline]
    fn mem_unmap(&mut self, addr: u64, size: u64) -> Result<(), ()> {
        if self.mem.unmap(addr, size as usize) {
            Ok(())
        } else {
            Err(())
        }
    }
}

impl GuestEmu for crate::emu::GuestCpu<'_, ()> {
    #[inline]
    fn reg_read(&self, reg: GuestReg) -> Result<u64, ()> {
        use crate::emu::RegisterX86 as R;
        let id = match reg {
            GuestReg::Rax | GuestReg::Eax => R::RAX,
            GuestReg::Rcx | GuestReg::Ecx => R::RCX,
            GuestReg::Rdx | GuestReg::Edx => R::RDX,
            GuestReg::Rbx | GuestReg::Ebx => R::RBX,
            GuestReg::Rsp | GuestReg::Esp => R::RSP,
            GuestReg::Rbp | GuestReg::Ebp => R::RBP,
            GuestReg::Rsi | GuestReg::Esi => R::RSI,
            GuestReg::Rdi | GuestReg::Edi => R::RDI,
            GuestReg::R8 => R::R8,
            GuestReg::R9 => R::R9,
            GuestReg::R10 => R::R10,
            GuestReg::R11 => R::R11,
            GuestReg::R12 => R::R12,
            GuestReg::R13 => R::R13,
            GuestReg::R14 => R::R14,
            GuestReg::R15 => R::R15,
            GuestReg::Rip => R::RIP,
            GuestReg::Eip => R::EIP,
            GuestReg::Rflags => R::RFLAGS,
            GuestReg::Eflags => R::EFLAGS,
            GuestReg::FsBase => R::FS_BASE,
            GuestReg::GsBase => R::GS_BASE,
        };
        let v = self.reg_read(id).map_err(|_| ())?;
        Ok(match reg {
            GuestReg::Eax
            | GuestReg::Ecx
            | GuestReg::Edx
            | GuestReg::Ebx
            | GuestReg::Esp
            | GuestReg::Ebp
            | GuestReg::Esi
            | GuestReg::Edi
            | GuestReg::Eip
            | GuestReg::Eflags => v & 0xffff_ffff,
            _ => v,
        })
    }

    #[inline]
    fn reg_write(&mut self, reg: GuestReg, value: u64) -> Result<(), ()> {
        use crate::emu::RegisterX86 as R;
        let id = match reg {
            GuestReg::Rax => R::RAX,
            GuestReg::Eax => R::EAX,
            GuestReg::Rcx => R::RCX,
            GuestReg::Ecx => R::ECX,
            GuestReg::Rdx => R::RDX,
            GuestReg::Edx => R::EDX,
            GuestReg::Rbx => R::RBX,
            GuestReg::Ebx => R::EBX,
            GuestReg::Rsp => R::RSP,
            GuestReg::Esp => R::ESP,
            GuestReg::Rbp => R::RBP,
            GuestReg::Ebp => R::EBP,
            GuestReg::Rsi => R::RSI,
            GuestReg::Esi => R::ESI,
            GuestReg::Rdi => R::RDI,
            GuestReg::Edi => R::EDI,
            GuestReg::R8 => R::R8,
            GuestReg::R9 => R::R9,
            GuestReg::R10 => R::R10,
            GuestReg::R11 => R::R11,
            GuestReg::R12 => R::R12,
            GuestReg::R13 => R::R13,
            GuestReg::R14 => R::R14,
            GuestReg::R15 => R::R15,
            GuestReg::Rip => R::RIP,
            GuestReg::Eip => R::EIP,
            GuestReg::Rflags => R::RFLAGS,
            GuestReg::Eflags => R::EFLAGS,
            GuestReg::FsBase => R::FS_BASE,
            GuestReg::GsBase => R::GS_BASE,
        };
        self.reg_write(id, value).map_err(|_| ())
    }

    #[inline]
    fn mem_read(&self, addr: u64, buf: &mut [u8]) -> Result<(), ()> {
        crate::emu::GuestCpu::mem_read(self, addr, buf).map_err(|_| ())
    }

    #[inline]
    fn mem_write(&mut self, addr: u64, bytes: &[u8]) -> Result<(), ()> {
        crate::emu::GuestCpu::mem_write(self, addr, bytes).map_err(|_| ())
    }

    #[inline]
    fn mem_map(&mut self, addr: u64, size: u64) -> Result<(), ()> {
        crate::emu::GuestCpu::mem_map(self, addr, size, crate::emu::Prot::ALL).map_err(|_| ())
    }

    #[inline]
    fn mem_unmap(&mut self, addr: u64, size: u64) -> Result<(), ()> {
        crate::emu::GuestCpu::mem_unmap(self, addr, size).map_err(|_| ())
    }

    #[inline]
    fn mem_protect(&mut self, addr: u64, size: u64) -> Result<(), ()> {
        crate::emu::GuestCpu::mem_protect(self, addr, size, crate::emu::Prot::ALL).map_err(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_emu_jit_roundtrip_regs_and_mem() {
        let mut emu = JitEngine::new(true).unwrap();
        GuestEmu::mem_map(&mut emu, 0x10_0000, 0x2000).unwrap();
        GuestEmu::reg_write(&mut emu, GuestReg::Rax, 0x1122_3344_5566_7788).unwrap();
        assert_eq!(
            GuestEmu::reg_read(&emu, GuestReg::Rax).unwrap(),
            0x1122_3344_5566_7788
        );
        GuestEmu::reg_write(&mut emu, GuestReg::Eax, 0xdead_beef).unwrap();
        assert_eq!(GuestEmu::reg_read(&emu, GuestReg::Rax).unwrap(), 0xdead_beef);
        GuestEmu::mem_write(&mut emu, 0x10_0100, b"TEST").unwrap();
        assert_eq!(GuestEmu::mem_read_vec(&emu, 0x10_0100, 4).unwrap(), b"TEST");
        GuestEmu::mem_unmap(&mut emu, 0x10_0000, 0x2000).unwrap();
        assert!(GuestEmu::mem_read_vec(&emu, 0x10_0100, 4).is_err());
    }
}
