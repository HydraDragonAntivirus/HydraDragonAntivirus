//! The guest-processor constant surface used by the emulator facade.
//!
//! This is the small, hand-written subset of the HydraDragonEmu API shape the crate
//! actually uses: architectures, modes, memory permissions, register ids, hook
//! kinds, memory access kinds, syscall ids and the error codes.

#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]

/// Guest architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    ARM = 1,
    ARM64 = 2,
    X86 = 4,
}

/// Guest execution mode bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mode(pub i32);

impl Mode {
    pub const MODE_16: Mode = Mode(1 << 1);
    pub const MODE_32: Mode = Mode(1 << 2);
    pub const MODE_64: Mode = Mode(1 << 3);
    pub const THUMB: Mode = Mode(1 << 4);
    pub const LITTLE_ENDIAN: Mode = Mode(0);
}

/// Page permission bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prot(pub i32);

impl Prot {
    pub const NONE: Prot = Prot(0);
    pub const READ: Prot = Prot(1);
    pub const WRITE: Prot = Prot(2);
    pub const EXEC: Prot = Prot(4);
    pub const ALL: Prot = Prot(7);
}

impl core::ops::BitOr for Prot {
    type Output = Prot;
    #[inline]
    fn bitor(self, other: Prot) -> Prot {
        Prot(self.0 | other.0)
    }
}

impl core::ops::BitOrAssign for Prot {
    #[inline]
    fn bitor_assign(&mut self, other: Prot) {
        self.0 |= other.0;
    }
}

/// Memory access kinds a hook is told about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum MemType {
    READ = 16,
    WRITE = 17,
    FETCH = 18,
    READ_UNMAPPED = 19,
    WRITE_UNMAPPED = 20,
    FETCH_UNMAPPED = 21,
    WRITE_PROT = 22,
    READ_PROT = 23,
    FETCH_PROT = 24,
    READ_AFTER = 25,
}

/// Hook kinds (a bit mask).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookType(pub i32);

impl HookType {
    pub const MEM_READ: HookType = HookType(1 << 10);
    pub const MEM_WRITE: HookType = HookType(1 << 11);
    pub const MEM_FETCH: HookType = HookType(1 << 12);
    pub const MEM_READ_UNMAPPED: HookType = HookType(1 << 13);
    pub const MEM_WRITE_UNMAPPED: HookType = HookType(1 << 14);
    pub const MEM_FETCH_UNMAPPED: HookType = HookType(1 << 15);
    pub const MEM_READ_PROT: HookType = HookType(1 << 16);
    pub const MEM_WRITE_PROT: HookType = HookType(1 << 17);
    pub const MEM_FETCH_PROT: HookType = HookType(1 << 18);
    pub const MEM_ALL: HookType = HookType(
        Self::MEM_READ.0
            | Self::MEM_WRITE.0
            | Self::MEM_FETCH.0
            | Self::MEM_READ_UNMAPPED.0
            | Self::MEM_WRITE_UNMAPPED.0
            | Self::MEM_FETCH_UNMAPPED.0
            | Self::MEM_READ_PROT.0
            | Self::MEM_WRITE_PROT.0
            | Self::MEM_FETCH_PROT.0,
    );
    pub const MEM_INVALID: HookType = HookType(
        Self::MEM_READ_UNMAPPED.0
            | Self::MEM_WRITE_UNMAPPED.0
            | Self::MEM_FETCH_UNMAPPED.0
            | Self::MEM_READ_PROT.0
            | Self::MEM_WRITE_PROT.0
            | Self::MEM_FETCH_PROT.0,
    );
}

impl core::ops::BitOr for HookType {
    type Output = HookType;
    #[inline]
    fn bitor(self, other: HookType) -> HookType {
        HookType(self.0 | other.0)
    }
}

/// The instruction a syscall hook is armed for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X86Insn {
    SYSCALL = 0,
}

/// x86 register ids (`GuestCpu::reg_read` / `reg_write`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterX86 {
    AH = 1,
    AL,
    AX,
    BH,
    BL,
    BP,
    BPL,
    BX,
    CH,
    CL,
    CS,
    CX,
    DH,
    DI,
    DIL,
    DL,
    DS,
    DX,
    EAX,
    EBP,
    EBX,
    ECX,
    EDI,
    EDX,
    EFLAGS,
    EIP,
    RFLAGS,
    ES,
    ESI,
    ESP,
    FS,
    GS,
    IP,
    RAX,
    RBP,
    RBX,
    RCX,
    RDI,
    RDX,
    RIP,
    RSI,
    RSP,
    SI,
    SIL,
    SP,
    SPL,
    SS,
    CR0,
    CR2,
    CR3,
    CR4,
    CR8,
    R8,
    R9,
    R10,
    R11,
    R12,
    R13,
    R14,
    R15,
    R8D,
    R9D,
    R10D,
    R11D,
    R12D,
    R13D,
    R14D,
    R15D,
    FS_BASE,
    GS_BASE,
    GDTR,
    IDTR,
}

/// ARM (32-bit) register ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterARM {
    R0 = 1,
    R1,
    R2,
    R3,
    R4,
    R5,
    R6,
    R7,
    R8,
    R9,
    R10,
    R11,
    R12,
    SP,
    LR,
    PC,
}

/// AArch64 register ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterARM64 {
    X0 = 1,
    X1,
    X2,
    X3,
    X4,
    X5,
    X6,
    X7,
    X8,
    X9,
    X10,
    X11,
    X12,
    X13,
    X14,
    X15,
    X16,
    X17,
    X18,
    X19,
    X20,
    X21,
    X22,
    X23,
    X24,
    X25,
    X26,
    X27,
    X28,
    X29,
    X30,
    SP,
    PC,
}

impl From<RegisterX86> for i32 {
    fn from(value: RegisterX86) -> Self {
        value as i32
    }
}

impl From<RegisterARM> for i32 {
    fn from(value: RegisterARM) -> Self {
        value as i32
    }
}

impl From<RegisterARM64> for i32 {
    fn from(value: RegisterARM64) -> Self {
        value as i32
    }
}

/// Error codes of the facade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum uc_error {
    OK = 0,
    NOMEM = 1,
    ARCH = 2,
    MODE = 4,
    READ_UNMAPPED = 6,
    WRITE_UNMAPPED = 7,
    FETCH_UNMAPPED = 8,
    MAP = 11,
    WRITE_PROT = 12,
    READ_PROT = 13,
    FETCH_PROT = 14,
    ARG = 15,
    EXCEPTION = 21,
}

impl uc_error {
    /// Runs `op` only when this is `OK`.
    pub fn and_then<U, F: FnOnce() -> Result<U, Self>>(self, op: F) -> Result<U, Self> {
        if self == Self::OK { op() } else { Err(self) }
    }
}

impl core::fmt::Display for uc_error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl core::error::Error for uc_error {}

/// A descriptor-table register write (GDTR/IDTR) arrives in this shape.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct uc_x86_mmr {
    pub selector: u16,
    pub base: u64,
    pub limit: u32,
    pub flags: u32,
}

/// `(begin, end, perms)` of a mapped region.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemRegion {
    pub begin: u64,
    pub end: u64,
    pub perms: u32,
}

pub const SECOND_SCALE: u64 = 1_000_000;
pub const MILLISECOND_SCALE: u64 = 1_000;
