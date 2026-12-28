//! Guest CPU state shared directly between Rust and generated x86-64 code.

pub const REG_RAX: usize = 0;
pub const REG_RCX: usize = 1;
pub const REG_RDX: usize = 2;
pub const REG_RBX: usize = 3;
pub const REG_RSP: usize = 4;
pub const REG_RBP: usize = 5;
pub const REG_RSI: usize = 6;
pub const REG_RDI: usize = 7;

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitReason {
    None = 0,
    Budget = 1,
    UnmappedRead = 2,
    UnmappedWrite = 3,
    UnmappedFetch = 4,
    WxHit = 5,
    Unsupported = 6,
    Fault = 7,
    ApiStub = 8,
    Halted = 9,
    Breakpoint = 10,
}

#[repr(C)]
pub struct CpuState {
    /// Architectural GPRs in x86 encoding order (RAX..R15).
    pub regs: [u64; 16],
    /// Next guest instruction pointer.
    pub rip: u64,
    /// Guest architectural RFLAGS.
    pub rflags: u64,
    /// Segment bases used for TEB/PEB accesses in Windows user mode.
    pub fs_base: u64,
    pub gs_base: u64,
    /// Retired guest instruction count.
    pub insn_count: u64,
    /// Maximum guest instruction budget for the current run.
    pub insn_limit: u64,
    /// Address of a faulting/unmapped memory access or unsupported instruction.
    pub fault_addr: u64,
    /// First PC caught executing a written page (0 if none).
    pub wx_hit: u64,
    /// Exit reason returned to the Rust dispatch loop.
    pub exit: u32,
    /// Non-zero when executing 64-bit guest code (PE32+), 0 for 32-bit (PE32).
    pub is_64: u32,
    /// Non-zero when W^X checking is active.
    pub wx_stop: u32,
    /// Reserved padding for 8-byte alignment.
    pub _pad: u32,
    /// XMM0..XMM15 (16 × 128-bit registers, little-endian `[lo, hi]`).
    pub xmm: [[u64; 2]; 16],
}

impl CpuState {
    pub fn new(is_64: bool) -> Self {
        Self {
            regs: [0; 16],
            rip: 0,
            rflags: 0x202, // IF | reserved bit 1
            fs_base: 0,
            gs_base: 0,
            insn_count: 0,
            insn_limit: 0,
            fault_addr: 0,
            wx_hit: 0,
            exit: ExitReason::None as u32,
            is_64: u32::from(is_64),
            wx_stop: 0,
            _pad: 0,
            xmm: [[0; 2]; 16],
        }
    }

    #[inline]
    pub fn exit_reason(&self) -> ExitReason {
        match self.exit {
            1 => ExitReason::Budget,
            2 => ExitReason::UnmappedRead,
            3 => ExitReason::UnmappedWrite,
            4 => ExitReason::UnmappedFetch,
            5 => ExitReason::WxHit,
            6 => ExitReason::Unsupported,
            7 => ExitReason::Fault,
            8 => ExitReason::ApiStub,
            9 => ExitReason::Halted,
            10 => ExitReason::Breakpoint,
            _ => ExitReason::None,
        }
    }
}

// Byte offsets into `CpuState` used directly by generated code.
pub const OFF_REGS: i32 = 0;
pub const OFF_RIP: i32 = 16 * 8;
pub const OFF_RFLAGS: i32 = OFF_RIP + 8;
pub const OFF_FS_BASE: i32 = OFF_RFLAGS + 8;
pub const OFF_GS_BASE: i32 = OFF_FS_BASE + 8;
pub const OFF_INSN_COUNT: i32 = OFF_GS_BASE + 8;
pub const OFF_INSN_LIMIT: i32 = OFF_INSN_COUNT + 8;
pub const OFF_FAULT_ADDR: i32 = OFF_INSN_LIMIT + 8;
pub const OFF_WX_HIT: i32 = OFF_FAULT_ADDR + 8;
pub const OFF_EXIT: i32 = OFF_WX_HIT + 8;
pub const OFF_XMM: i32 = OFF_EXIT + 16;
