//! AArch64 (ARM64) support.
//!
//! The decoding and the interpreter core live in the `hydradragonarm` crate
//! (built on Vector 35's `exarmo-aarch64` decoder). This module is the place
//! where the rest of the emulator will hook into it.

pub use hydradragonarm::{Arm64, Memory, Stop};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aarch64_program_runs() {
        // movz x0, #10; movz x1, #32; add x0, x0, x1; ret
        let code: [u32; 4] = [0xd280_0140, 0xd280_0401, 0x8b01_0000, 0xd65f_03c0];
        let mut mem = Memory::new(0x1000, 0x1000);
        for (i, w) in code.iter().enumerate() {
            mem.write(0x1000 + (i as u64) * 4, 4, *w as u64).unwrap();
        }
        let mut cpu = Arm64::new(0x1000, mem);
        assert_eq!(cpu.run(100), Stop::Ret);
        assert_eq!(cpu.x[0], 42);
    }
}
