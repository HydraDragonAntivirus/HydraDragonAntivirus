//! AArch64 (ARM64) support.
//!
//! The decoding and the interpreter core live in the `hydradragonarm` crate
//! (built on Vector 35's `exarmo-aarch64` decoder). This module is the facade
//! the rest of the emulator talks to: mapping memory, loading code, running,
//! and reading/writing registers by name.

pub use hydradragonarm::{Arm64, Memory, Perm, Stop, SyscallOutcome};

/// A small AArch64 guest: code + data memory and the CPU.
pub struct ArmGuest {
    pub cpu: Arm64,
    /// Bytes the guest wrote with `write` syscalls.
    pub output: Vec<u8>,
    syscall_count: usize,
}

impl ArmGuest {
    /// Creates a guest with `entry` as the initial PC and a 64 KiB RWX region
    /// at `base` (the usual "load the image here" layout).
    pub fn new(base: u64, size: usize, entry: u64) -> Self {
        let mem = Memory::new(base, size);
        Self {
            cpu: Arm64::new(entry, mem),
            output: Vec::new(),
            syscall_count: 0,
        }
    }

    /// Maps another region (page aligned).
    pub fn map(&mut self, base: u64, size: usize, perm: Perm) {
        self.cpu.mem.map(base, size, perm);
    }

    pub fn write(&mut self, addr: u64, bytes: &[u8]) {
        for (i, b) in bytes.iter().enumerate() {
            self.cpu.mem.write(addr + i as u64, 1, *b as u64);
        }
    }

    pub fn read(&self, addr: u64, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| self.cpu.mem.read(addr + i as u64, 1).unwrap_or(0) as u8)
            .collect()
    }

    /// Runs until `ret`, an unhandled syscall or an error. `svc` calls are
    /// dispatched through the small Linux AArch64 table in `hydradragonarm`.
    pub fn run(&mut self, max_steps: usize) -> Stop {
        loop {
            match self.cpu.run(max_steps) {
                Stop::Svc(n) => {
                    self.syscall_count += 1;
                    match self.cpu.handle_syscall(n, &mut self.output, &[]) {
                        SyscallOutcome::Exit(_) => return Stop::Ret,
                        SyscallOutcome::Unhandled(other) => return Stop::Svc(other),
                        _ => {}
                    }
                }
                other => return other,
            }
        }
    }

    pub fn syscalls(&self) -> usize {
        self.syscall_count
    }

    /// Reads a register by name (`x0`..`x30`, `sp`, `pc`, `nzcv`, `v0`..`v31`).
    pub fn reg(&self, name: &str) -> Option<u64> {
        match name {
            "sp" => Some(self.cpu.sp),
            "pc" => Some(self.cpu.pc),
            "nzcv" => Some(self.cpu.nzcv as u64),
            _ => {
                if let Some(rest) = name.strip_prefix('x') {
                    let n: usize = rest.parse().ok()?;
                    return if n < 31 { Some(self.cpu.x[n]) } else { None };
                }
                if let Some(rest) = name.strip_prefix('v') {
                    let n: usize = rest.parse().ok()?;
                    return if n < 32 { Some(self.cpu.v[n][0]) } else { None };
                }
                None
            }
        }
    }

    pub fn set_reg(&mut self, name: &str, value: u64) -> bool {
        match name {
            "sp" => self.cpu.sp = value,
            "pc" => self.cpu.pc = value,
            "nzcv" => self.cpu.nzcv = (value & 0xf) as u32,
            _ => {
                if let Some(rest) = name.strip_prefix('x') {
                    if let Ok(n) = rest.parse::<usize>() {
                        if n < 31 {
                            self.cpu.x[n] = value;
                            return true;
                        }
                    }
                    return false;
                }
                if let Some(rest) = name.strip_prefix('v') {
                    if let Ok(n) = rest.parse::<usize>() {
                        if n < 32 {
                            self.cpu.v[n][0] = value;
                            return true;
                        }
                    }
                    return false;
                }
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aarch64_program_runs() {
        // movz x0, #10; movz x1, #32; add x0, x0, x1; ret
        let code: [u32; 4] = [0xd280_0140, 0xd280_0401, 0x8b01_0000, 0xd65f_03c0];
        let mut guest = ArmGuest::new(0x1000, 0x1000, 0x1000);
        let mut raw = Vec::new();
        for w in code {
            raw.extend_from_slice(&w.to_le_bytes());
        }
        guest.write(0x1000, &raw);
        assert_eq!(guest.run(100), Stop::Ret);
        assert_eq!(guest.reg("x0"), Some(42));
    }

    #[test]
    fn aarch64_write_syscall_reaches_the_output() {
        // movz x8,#64 ; movz x0,#1 ; movz x1,#0x2000 ; movz x2,#2 ; svc #0 ;
        // movz x8,#93 ; movz x0,#0 ; svc #0
        let code = [
            0xd280_0808u32,
            0xd280_0020,
            0xd284_0001,
            0xd280_0042,
            0xd400_0001,
            0xd280_0ba8,
            0xd280_0000,
            0xd400_0001,
        ];
        let mut guest = ArmGuest::new(0x1000, 0x1000, 0x1000);
        guest.map(0x2000, 0x1000, Perm::RW);
        let mut raw = Vec::new();
        for w in code {
            raw.extend_from_slice(&w.to_le_bytes());
        }
        guest.write(0x1000, &raw);
        guest.write(0x2000, b"hi");
        assert_eq!(guest.run(200), Stop::Ret);
        assert_eq!(guest.output, b"hi");
        assert_eq!(guest.syscalls(), 2);
    }
}
