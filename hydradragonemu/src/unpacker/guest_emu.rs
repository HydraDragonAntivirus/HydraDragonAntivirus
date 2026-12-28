//! Engine-agnostic guest CPU/memory interface for `UnpackerEngine`,
//! `api_stub`, and SEH dispatch — decoupling them from `rsemu_uc::RsEmu` so
//! `hydradragonjit::JitEngine` can replace it incrementally.

use hydradragonjit::JitEngine;
use rsemu_uc::uc_const::Prot;
use rsemu_uc::{RegisterX86, RsEmu};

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

impl GuestReg {
    #[inline]
    fn to_rsemu(self) -> i32 {
        match self {
            GuestReg::Rax => RegisterX86::RAX as i32,
            GuestReg::Rcx => RegisterX86::RCX as i32,
            GuestReg::Rdx => RegisterX86::RDX as i32,
            GuestReg::Rbx => RegisterX86::RBX as i32,
            GuestReg::Rsp => RegisterX86::RSP as i32,
            GuestReg::Rbp => RegisterX86::RBP as i32,
            GuestReg::Rsi => RegisterX86::RSI as i32,
            GuestReg::Rdi => RegisterX86::RDI as i32,
            GuestReg::R8 => RegisterX86::R8 as i32,
            GuestReg::R9 => RegisterX86::R9 as i32,
            GuestReg::R10 => RegisterX86::R10 as i32,
            GuestReg::R11 => RegisterX86::R11 as i32,
            GuestReg::R12 => RegisterX86::R12 as i32,
            GuestReg::R13 => RegisterX86::R13 as i32,
            GuestReg::R14 => RegisterX86::R14 as i32,
            GuestReg::R15 => RegisterX86::R15 as i32,
            GuestReg::Rip => RegisterX86::RIP as i32,
            GuestReg::Rflags => RegisterX86::RFLAGS as i32,
            GuestReg::FsBase => RegisterX86::FS_BASE as i32,
            GuestReg::GsBase => RegisterX86::GS_BASE as i32,
            GuestReg::Eax => RegisterX86::EAX as i32,
            GuestReg::Ecx => RegisterX86::ECX as i32,
            GuestReg::Edx => RegisterX86::EDX as i32,
            GuestReg::Ebx => RegisterX86::EBX as i32,
            GuestReg::Esp => RegisterX86::ESP as i32,
            GuestReg::Ebp => RegisterX86::EBP as i32,
            GuestReg::Esi => RegisterX86::ESI as i32,
            GuestReg::Edi => RegisterX86::EDI as i32,
            GuestReg::Eip => RegisterX86::EIP as i32,
            GuestReg::Eflags => RegisterX86::EFLAGS as i32,
        }
    }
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

impl<D> GuestEmu for RsEmu<'_, D> {
    #[inline]
    fn reg_read(&self, reg: GuestReg) -> Result<u64, ()> {
        RsEmu::reg_read(self, reg.to_rsemu()).map_err(|_| ())
    }

    #[inline]
    fn reg_write(&mut self, reg: GuestReg, value: u64) -> Result<(), ()> {
        RsEmu::reg_write(self, reg.to_rsemu(), value).map_err(|_| ())
    }

    #[inline]
    fn mem_read(&self, addr: u64, buf: &mut [u8]) -> Result<(), ()> {
        RsEmu::mem_read(self, addr, buf).map_err(|_| ())
    }

    #[inline]
    fn mem_write(&mut self, addr: u64, bytes: &[u8]) -> Result<(), ()> {
        RsEmu::mem_write(self, addr, bytes).map_err(|_| ())
    }

    #[inline]
    fn mem_map(&mut self, addr: u64, size: u64) -> Result<(), ()> {
        RsEmu::mem_map(self, addr, size, Prot::ALL).map_err(|_| ())
    }

    #[inline]
    fn mem_unmap(&mut self, addr: u64, size: u64) -> Result<(), ()> {
        RsEmu::mem_unmap(self, addr, size).map_err(|_| ())
    }

    #[inline]
    fn mem_protect(&mut self, addr: u64, size: u64) -> Result<(), ()> {
        RsEmu::mem_protect(self, addr, size, Prot::ALL).map_err(|_| ())
    }

    #[inline]
    fn instruction_pointer(&self, is_64: bool) -> Result<u64, ()> {
        match self.get_arch() {
            rsemu_uc::uc_const::Arch::X86 => {
                GuestEmu::reg_read(self, if is_64 { GuestReg::Rip } else { GuestReg::Eip })
            }
            rsemu_uc::uc_const::Arch::ARM => {
                RsEmu::reg_read(self, rsemu_uc::RegisterARM::PC).map_err(|_| ())
            }
            rsemu_uc::uc_const::Arch::ARM64 => {
                RsEmu::reg_read(self, rsemu_uc::RegisterARM64::PC).map_err(|_| ())
            }
            _ => Err(()),
        }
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
