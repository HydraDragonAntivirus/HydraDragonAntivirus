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
    /// A code hook is armed for `fault_addr`; the host fires it and resumes.
    CodeHook = 11,
    /// A block hook is armed; the host fires it for `fault_addr` with
    /// `block_bytes` and resumes.
    BlockHook = 12,
    /// A memory-write hook is armed; `fault_addr` is the guest address the
    /// instruction about to execute writes to. The store has not happened yet.
    MemWriteHook = 13,
    /// A block ran 2048 times: the caller checks whether it is a delay loop it
    /// can skip (`fault_addr` is the block address).
    HotLoop = 14,
}

/// The generated code addresses the XMM slots with aligned SSE instructions
/// (e.g. `cmpeqps xmm0, [r12+XMM_OFF]`), so the whole state must be 16-byte
/// aligned: with the 8-byte alignment `repr(C)` gives it, the store/load lived
/// at a 8-mod-16 address and faulted (#GP -> access violation).
#[repr(C, align(16))]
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
    /// Byte length of the block just entered (block hooks only).
    pub block_bytes: u32,
    /// Reserved padding.
    pub _pad2: u32,
    /// Guest address whose memory-write hook has already fired this run: the
    /// next store to it is reported once and then re-executed with the skip
    /// armed so the instruction can actually retire.
    pub memhook_skip_addr: u64,
    /// Block-entry counter for the hot-loop exit (incremented by every block).
    pub hot_count: u64,
    /// XMM0..XMM15 (16 × 128-bit registers, little-endian `[lo, hi]`).
    pub xmm: [[u64; 2]; 16],
    /// x87 register stack, kept as `f64` bit patterns (rare instructions are
    /// executed by the emulator facade, which owns this area).
    pub x87: [u64; 8],
    /// Index of ST(0) inside `x87`.
    pub x87_top: u32,
    /// x87 control word.
    pub x87_cw: u32,
    /// x87 status word.
    pub x87_sw: u32,
    /// MXCSR (SSE control/status).
    pub mxcsr: u32,
    /// The upper 128 bits of YMM0..YMM15 (the low half is `xmm`).
    pub ymm_hi: [[u64; 2]; 16],
    /// Bits 511:256 of ZMM0..ZMM15.
    pub zmm_hi: [[u64; 4]; 16],
    /// Opmask registers k0..k7.
    pub k: [u64; 8],
    /// 512-bit scratch area for instructions that must keep a copy of the
    /// destination (two-table permutes).
    pub scratch: [u64; 16],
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
            block_bytes: 0,
            _pad2: 0,
            memhook_skip_addr: u64::MAX,
            hot_count: 0,
            xmm: [[0; 2]; 16],
            x87: [0; 8],
            x87_top: 0,
            x87_cw: 0x037f,
            x87_sw: 0,
            mxcsr: 0x1f80,
            ymm_hi: [[0; 2]; 16],
            zmm_hi: [[0; 4]; 16],
            k: [0; 8],
            scratch: [0; 16],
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
            11 => ExitReason::CodeHook,
            12 => ExitReason::BlockHook,
            13 => ExitReason::MemWriteHook,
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
pub const OFF_BLOCK_BYTES: i32 = OFF_EXIT + 16;
pub const OFF_MEMHOOK_SKIP: i32 = OFF_BLOCK_BYTES + 8;
pub const OFF_HOT: i32 = OFF_MEMHOOK_SKIP + 8;
pub const OFF_XMM: i32 = OFF_HOT + 8;
/// The x87 register stack follows the XMM file (16 × 16 bytes).
pub const OFF_X87: i32 = OFF_XMM + 16 * 16;
pub const OFF_X87_TOP: i32 = OFF_X87 + 8 * 8;
pub const OFF_X87_CW: i32 = OFF_X87_TOP + 4;
pub const OFF_X87_SW: i32 = OFF_X87_CW + 4;
pub const OFF_MXCSR: i32 = OFF_X87_SW + 4;
/// Upper halves of the YMM registers, aligned to 8 bytes.
pub const OFF_YMM_HI: i32 = (OFF_MXCSR + 4 + 7) & !7;
/// Bits 511:256 of the ZMM registers.
pub const OFF_ZMM_HI: i32 = OFF_YMM_HI + 16 * 16;
/// Opmask registers k0..k7.
pub const OFF_K: i32 = OFF_ZMM_HI + 16 * 32;
/// Scratch area used by the two-table permutes.
pub const OFF_SCRATCH: i32 = OFF_K + 8 * 8;

// The generated code addresses `CpuState` by these constants; a layout change
// must fail the build, not corrupt a register.
const _: () = assert!(std::mem::offset_of!(CpuState, exit) as i32 == OFF_EXIT);
const _: () = assert!(std::mem::offset_of!(CpuState, block_bytes) as i32 == OFF_BLOCK_BYTES);
const _: () = assert!(std::mem::offset_of!(CpuState, memhook_skip_addr) as i32 == OFF_MEMHOOK_SKIP);
const _: () = assert!(std::mem::offset_of!(CpuState, hot_count) as i32 == OFF_HOT);
const _: () = assert!(std::mem::offset_of!(CpuState, xmm) as i32 == OFF_XMM);
const _: () = assert!(std::mem::offset_of!(CpuState, x87) as i32 == OFF_X87);
const _: () = assert!(std::mem::offset_of!(CpuState, x87_top) as i32 == OFF_X87_TOP);
const _: () = assert!(std::mem::offset_of!(CpuState, x87_cw) as i32 == OFF_X87_CW);
const _: () = assert!(std::mem::offset_of!(CpuState, x87_sw) as i32 == OFF_X87_SW);
const _: () = assert!(std::mem::offset_of!(CpuState, ymm_hi) as i32 == OFF_YMM_HI);
const _: () = assert!(std::mem::offset_of!(CpuState, zmm_hi) as i32 == OFF_ZMM_HI);
const _: () = assert!(std::mem::offset_of!(CpuState, k) as i32 == OFF_K);
const _: () = assert!(std::mem::offset_of!(CpuState, scratch) as i32 == OFF_SCRATCH);
