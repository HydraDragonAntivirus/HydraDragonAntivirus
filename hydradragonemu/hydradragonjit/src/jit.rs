//! Fast user-mode x86/x86-64 JIT compiler and direct block-chaining runner.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

/// Minimal fast non-cryptographic hasher for `u64` guest PCs.
#[derive(Default)]
struct FxHasher(u64);

impl Hasher for FxHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0.rotate_left(5) ^ b as u64).wrapping_mul(0x517cc1b727220a95);
        }
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x517cc1b727220a95);
    }
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

type FastMap<K, V> = HashMap<K, V, BuildHasherDefault<FxHasher>>;

use iced_x86::{Decoder, DecoderOptions, EncodingKind, Instruction, Mnemonic, OpKind, Register};

use crate::emit::CodeBuf;
use crate::mem::{MemSpace, PAGE_MASK, PAGE_SIZE};
use crate::mem::PROT_EXEC;
use crate::state::{
    CpuState, ExitReason, OFF_EXIT, OFF_FAULT_ADDR, OFF_FS_BASE, OFF_GS_BASE, OFF_INSN_COUNT,
    OFF_K, OFF_SCRATCH, OFF_YMM_HI, OFF_ZMM_HI,
    OFF_INSN_LIMIT, OFF_MEMHOOK_SKIP, OFF_REGS, OFF_RFLAGS, OFF_RIP, OFF_X87, OFF_X87_CW,
    OFF_X87_SW, OFF_X87_TOP, OFF_XMM, REG_RSP,
};

const CODE_BUF_SIZE: usize = 32 * 1024 * 1024; // 32 MiB RWX cache
const MAX_BLOCK_INSNS: usize = 64;

type TrampolineFn = unsafe extern "C" fn(*mut CpuState, *mut u8, *mut u8, *const u8);

/// Maps an iced-x86 GPR to `(reg_index 0..15, byte_width 1/2/4/8, high_byte)`.
fn map_gpr(reg: Register) -> Option<(u8, u8, bool)> {
    use Register::*;
    Some(match reg {
        AL => (0, 1, false),
        CL => (1, 1, false),
        DL => (2, 1, false),
        BL => (3, 1, false),
        AH => (0, 1, true),
        CH => (1, 1, true),
        DH => (2, 1, true),
        BH => (3, 1, true),
        SPL => (4, 1, false),
        BPL => (5, 1, false),
        SIL => (6, 1, false),
        DIL => (7, 1, false),
        R8L => (8, 1, false),
        R9L => (9, 1, false),
        R10L => (10, 1, false),
        R11L => (11, 1, false),
        R12L => (12, 1, false),
        R13L => (13, 1, false),
        R14L => (14, 1, false),
        R15L => (15, 1, false),

        AX => (0, 2, false),
        CX => (1, 2, false),
        DX => (2, 2, false),
        BX => (3, 2, false),
        SP => (4, 2, false),
        BP => (5, 2, false),
        SI => (6, 2, false),
        DI => (7, 2, false),
        R8W => (8, 2, false),
        R9W => (9, 2, false),
        R10W => (10, 2, false),
        R11W => (11, 2, false),
        R12W => (12, 2, false),
        R13W => (13, 2, false),
        R14W => (14, 2, false),
        R15W => (15, 2, false),

        EAX => (0, 4, false),
        ECX => (1, 4, false),
        EDX => (2, 4, false),
        EBX => (3, 4, false),
        ESP => (4, 4, false),
        EBP => (5, 4, false),
        ESI => (6, 4, false),
        EDI => (7, 4, false),
        R8D => (8, 4, false),
        R9D => (9, 4, false),
        R10D => (10, 4, false),
        R11D => (11, 4, false),
        R12D => (12, 4, false),
        R13D => (13, 4, false),
        R14D => (14, 4, false),
        R15D => (15, 4, false),

        RAX => (0, 8, false),
        RCX => (1, 8, false),
        RDX => (2, 8, false),
        RBX => (3, 8, false),
        RSP => (4, 8, false),
        RBP => (5, 8, false),
        RSI => (6, 8, false),
        RDI => (7, 8, false),
        R8 => (8, 8, false),
        R9 => (9, 8, false),
        R10 => (10, 8, false),
        R11 => (11, 8, false),
        R12 => (12, 8, false),
        R13 => (13, 8, false),
        R14 => (14, 8, false),
        R15 => (15, 8, false),
        _ => return Option::None,
    })
}

/// True when the register is the 256-bit (YMM) form.
fn is_ymm(reg: Register) -> bool {
    use Register::*;
    matches!(
        reg,
        YMM0 | YMM1 | YMM2 | YMM3 | YMM4 | YMM5 | YMM6 | YMM7 | YMM8 | YMM9 | YMM10 | YMM11
            | YMM12 | YMM13 | YMM14 | YMM15
    )
}

/// Byte offset of the 128-bit `half` (0 = low/XMM, 1 = upper YMM) of register `x`.
fn xmm_off(x: u8, half: i32) -> i32 {
    if half == 0 {
        OFF_XMM + (x as i32) * 16
    } else {
        OFF_YMM_HI + (x as i32) * 16
    }
}

/// Maps an iced-x86 XMM/YMM register to its index `0..15`.
fn map_xmm(reg: Register) -> Option<u8> {
    use Register::*;
    Some(match reg {
        ZMM0 => 0,
        ZMM1 => 1,
        ZMM2 => 2,
        ZMM3 => 3,
        ZMM4 => 4,
        ZMM5 => 5,
        ZMM6 => 6,
        ZMM7 => 7,
        ZMM8 => 8,
        ZMM9 => 9,
        ZMM10 => 10,
        ZMM11 => 11,
        ZMM12 => 12,
        ZMM13 => 13,
        ZMM14 => 14,
        ZMM15 => 15,
        YMM0 => 0,
        YMM1 => 1,
        YMM2 => 2,
        YMM3 => 3,
        YMM4 => 4,
        YMM5 => 5,
        YMM6 => 6,
        YMM7 => 7,
        YMM8 => 8,
        YMM9 => 9,
        YMM10 => 10,
        YMM11 => 11,
        YMM12 => 12,
        YMM13 => 13,
        YMM14 => 14,
        YMM15 => 15,
        XMM0 => 0,
        XMM1 => 1,
        XMM2 => 2,
        XMM3 => 3,
        XMM4 => 4,
        XMM5 => 5,
        XMM6 => 6,
        XMM7 => 7,
        XMM8 => 8,
        XMM9 => 9,
        XMM10 => 10,
        XMM11 => 11,
        XMM12 => 12,
        XMM13 => 13,
        XMM14 => 14,
        XMM15 => 15,
        _ => return Option::None,
    })
}

fn jcc_code(m: Mnemonic) -> Option<u8> {
    use Mnemonic::*;
    Some(match m {
        Jo => 0x0,
        Jno => 0x1,
        Jb => 0x2,
        Jae => 0x3,
        Je => 0x4,
        Jne => 0x5,
        Jbe => 0x6,
        Ja => 0x7,
        Js => 0x8,
        Jns => 0x9,
        Jp => 0xa,
        Jnp => 0xb,
        Jl => 0xc,
        Jge => 0xd,
        Jle => 0xe,
        Jg => 0xf,
        _ => return Option::None,
    })
}

fn alu_op_code(m: Mnemonic) -> Option<(u8, u8)> {
    // Returns (reg_reg_opcode, imm_modrm_ext)
    use Mnemonic::*;
    Some(match m {
        Add => (0x01, 0),
        Or => (0x09, 1),
        And => (0x21, 4),
        Sub => (0x29, 5),
        Xor => (0x31, 6),
        Cmp => (0x39, 7),
        _ => return Option::None,
    })
}

/// True when `insn` unconditionally writes all 6 arithmetic flags
/// (OF, SF, ZF, AF, PF, CF) without reading any flag or accessing memory.
#[inline]
fn insn_clobbers_arith_flags_no_mem(insn: &Instruction) -> bool {
    use Mnemonic::*;
    if insn.has_rep_prefix() || insn.has_repe_prefix() || insn.has_repne_prefix() {
        return false;
    }
    if !matches!(insn.mnemonic(), Add | Or | And | Sub | Xor | Cmp | Test) {
        return false;
    }
    insn.op0_kind() == OpKind::Register
        && insn.op1_kind() != OpKind::Memory
        && !is_special_reg(insn.op0_register())
        && !is_special_reg(insn.op1_register())
}

/// True when `insn` neither reads nor writes architectural flags (safe to
/// defer `popfq` across it when flags are known dead later in the block).
#[inline]
fn insn_ignores_flags_simple(insn: &Instruction) -> bool {
    use Mnemonic::*;
    matches!(insn.mnemonic(), Mov | Lea | Nop | Fnop)
        && !is_special_reg(insn.op0_register())
        && !is_special_reg(insn.op1_register())
}

/// Information about a patchable direct branch exit at the end of a block.
struct ChainSite {
    /// Byte offset of the `jmp rel32` displacement inside `CodeBuf`.
    slot_off: usize,
    /// Guest target PC for this exit.
    target_pc: u64,
}

struct CompiledBlock {
    entry: *const u8,
    /// Alternate entry used by direct block-to-block chains when the block's
    /// first instruction overwrites all arithmetic flags (`OF,SF,ZF,AF,PF,CF`)
    /// without reading any flags: skips the expensive `popfq` reload since host
    /// `DF` is already live from the predecessor block.
    chain_entry: *const u8,
    exits: Vec<ChainSite>,
    /// Byte length of the guest instructions in this block.
    bytes: u32,
}

enum ColdStub {
    /// Block-entry budget exhausted.
    Budget { slot_off: usize, pc: u64 },
    /// TLB miss (read or write).
    TlbMiss {
        slot_off: usize,
        addr_reg: u8,
        reason: ExitReason,
        cur_ip: u64,
        retired: usize,
    },
    /// Memory-write hook report (only when `mem_write_hook` is enabled).
    MemWriteHook {
        slot_off: usize,
        cur_ip: u64,
        retired: usize,
    },
}

pub struct JitEngine {
    pub state: CpuState,
    pub mem: MemSpace,
    code: CodeBuf,
    trampoline: TrampolineFn,
    epilogue_ptr: *const u8,
    blocks: FastMap<u64, CompiledBlock>,
    /// Out-of-line cold stubs accumulated while compiling the current block.
    cold_stubs: Vec<ColdStub>,
    /// True during `compile_block` when the current instruction's arithmetic
    /// flags are dead (overwritten by a later reg/imm ALU op before any reader).
    skip_flag_restore: bool,
    /// True when `[r12 + OFF_RFLAGS]` already holds the live guest flags
    /// across a consecutive run of flag-dead memory MOVs.
    flags_already_saved: bool,
    /// 4 KiB-aligned guest pages that have at least one compiled block.
    code_pages: std::collections::BTreeSet<u64>,
    /// Optional execution breakpoints (zero overhead when empty).
    breakpoints: std::collections::BTreeSet<u64>,
    /// Address ranges with a per-instruction code hook. A block never covers an
    /// instruction inside one, so the hook fires at the block entry landing on
    /// it (zero overhead when empty).
    pub code_hook_ranges: Vec<(u64, u64)>,
    /// Report every basic-block entry (block hooks).
    pub block_hook: bool,
    /// Report every guest store before it happens (memory write hooks).
    pub mem_write_hook: bool,
    /// Code/block hook PC already reported for the block about to run: consumed
    /// once so the hooked instruction can actually execute.
    hook_skip_pc: u64,
    /// Largest number of guest instructions one block may hold. 1 while the
    /// guest trap flag is set, so every instruction traps (single-step).
    insn_cap: usize,
    /// Tracks how many blocks were compiled and executed.
    pub compiled_blocks: u64,
    pub executed_entries: u64,
}

impl JitEngine {
    pub fn new(is_64: bool) -> Result<Self, &'static str> {
        let mut code = CodeBuf::with_capacity(CODE_BUF_SIZE)?;
        let (tramp_ptr, epilogue_ptr) = emit_trampoline(&mut code);
        let trampoline: TrampolineFn = unsafe { std::mem::transmute(tramp_ptr) };
        Ok(Self {
            state: CpuState::new(is_64),
            mem: MemSpace::new(),
            code,
            trampoline,
            epilogue_ptr,
            blocks: FastMap::default(),
            cold_stubs: Vec::new(),
            skip_flag_restore: false,
            flags_already_saved: false,
            code_pages: std::collections::BTreeSet::new(),
            breakpoints: std::collections::BTreeSet::new(),
            code_hook_ranges: Vec::new(),
            block_hook: false,
            mem_write_hook: false,
            hook_skip_pc: u64::MAX,
            insn_cap: MAX_BLOCK_INSNS,
            compiled_blocks: 0,
            executed_entries: 0,
        })
    }

    /// Install the hook shape: code-hook ranges, block hooks, memory write
    /// hooks. Changing any of them recompiles every block.
    pub fn set_hooks(&mut self, code_ranges: Vec<(u64, u64)>, block_hook: bool, mem_write: bool) {
        let mut ranges = code_ranges;
        for r in ranges.iter_mut() {
            if r.1 == 0 {
                r.1 = u64::MAX;
            }
        }
        let same = self.code_hook_ranges == ranges
            && self.block_hook == block_hook
            && self.mem_write_hook == mem_write;
        if !same {
            self.code_hook_ranges = ranges;
            self.block_hook = block_hook;
            self.mem_write_hook = mem_write;
            if !self.blocks.is_empty() {
                self.flush();
            }
        }
    }

    /// True when `pc` falls inside a registered code-hook range.
    #[inline]
    pub fn has_code_hook_at(&self, pc: u64) -> bool {
        self.code_hook_ranges
            .iter()
            .any(|&(lo, hi)| pc >= lo && pc <= hi)
    }

    /// Tell the engine the hook at `pc` has been reported, so the next run
    /// executes past it instead of reporting it again.
    #[inline]
    pub fn set_hook_skip(&mut self, pc: u64) {
        self.hook_skip_pc = pc;
    }

    pub fn add_breakpoint(&mut self, addr: u64) {
        if self.breakpoints.insert(addr) && !self.blocks.is_empty() {
            self.flush();
        }
    }

    pub fn remove_breakpoint(&mut self, addr: u64) {
        if self.breakpoints.remove(&addr) && !self.blocks.is_empty() {
            self.flush();
        }
    }

    pub fn clear_breakpoints(&mut self) {
        if !self.breakpoints.is_empty() {
            self.breakpoints.clear();
            if !self.blocks.is_empty() {
                self.flush();
            }
        }
    }

    #[inline]
    pub fn has_code_on_page(&self, page: u64) -> bool {
        self.code_pages.contains(&(page & !PAGE_MASK))
    }

    pub fn flush(&mut self) {
        self.blocks.clear();
        self.code_pages.clear();
        let (tramp_ptr, epilogue_ptr) = {
            self.code.clear();
            emit_trampoline(&mut self.code)
        };
        self.trampoline = unsafe { std::mem::transmute(tramp_ptr) };
        self.epilogue_ptr = epilogue_ptr;
    }

    /// Run until `budget` guest instructions execute, W^X triggers, a fault /
    /// unmapped access occurs, or an unsupported instruction is reached.
    pub fn run(&mut self, budget: u64) -> ExitReason {
        // The guest trap flag: every instruction traps (#DB), so a block may
        // only hold one instruction and the run answers with a fault.
        let single_step = self.state.rflags & 0x100 != 0;
        let want_cap = if single_step { 1 } else { MAX_BLOCK_INSNS };
        if self.insn_cap != want_cap {
            self.insn_cap = want_cap;
            self.flush();
        }
        let start_insns = self.state.insn_count;
        self.state.insn_limit = start_insns.saturating_add(budget);
        self.state.exit = ExitReason::None as u32;
        self.state.fault_addr = 0;
        let mut last_refill_insns = self.state.insn_count;
        let mut last_refill_pc = u64::MAX;
        let mut refill_streak = 0u32;

        loop {
            if self.state.insn_count >= self.state.insn_limit {
                return ExitReason::Budget;
            }
            let pc = self.state.rip;

            // Block-entry breakpoint check (zero overhead when empty).
            if !self.breakpoints.is_empty() && self.breakpoints.contains(&pc) {
                self.state.fault_addr = pc;
                self.state.exit = ExitReason::Breakpoint as u32;
                return ExitReason::Breakpoint;
            }

            // Block-entry W^X check (flat user mode).
            if self.state.wx_stop != 0 && self.mem.is_written(pc) {
                if self.state.wx_hit == 0 {
                    self.state.wx_hit = pc;
                }
                self.state.exit = ExitReason::WxHit as u32;
                return ExitReason::WxHit;
            }

            // Hook exits: a code hook armed for this instruction, or a block
            // hook. The host reports the hook and resumes with `set_hook_skip`.
            if self.hook_skip_pc == pc {
                self.hook_skip_pc = u64::MAX;
            } else if self.has_code_hook_at(pc) {
                self.state.fault_addr = pc;
                self.state.exit = ExitReason::CodeHook as u32;
                return ExitReason::CodeHook;
            } else if self.block_hook {
                let bytes = match self.blocks.get(&pc) {
                    Some(b) => b.bytes,
                    None => match self.compile_block(pc) {
                        Some(b) => {
                            let bytes = b.bytes;
                            self.blocks.insert(pc, b);
                            self.compiled_blocks += 1;
                            bytes
                        }
                        None => return self.state.exit_reason(),
                    },
                };
                self.state.block_bytes = bytes;
                self.state.fault_addr = pc;
                self.state.exit = ExitReason::BlockHook as u32;
                return ExitReason::BlockHook;
            }

            let entry = match self.blocks.get(&pc) {
                Some(b) => b.entry,
                None => match self.compile_block(pc) {
                    Some(b) => {
                        let e = b.entry;
                        self.blocks.insert(pc, b);
                        self.compiled_blocks += 1;
                        // Patch any already-compiled blocks targeting `pc`?
                        // (Lazy patching happens on next hit below.)
                        e
                    }
                    None => return self.state.exit_reason(),
                },
            };

            self.executed_entries += 1;
            self.state.exit = ExitReason::None as u32;
            unsafe {
                (self.trampoline)(
                    &mut self.state,
                    self.mem.read_tlb.as_mut_ptr() as *mut u8,
                    self.mem.write_tlb.as_mut_ptr() as *mut u8,
                    entry,
                );
            }

            if single_step {
                // One instruction retired: deliver the single-step trap.
                self.state.fault_addr = self.state.rip;
                self.state.exit = ExitReason::Fault as u32;
                return ExitReason::Fault;
            }
            match self.state.exit_reason() {
                ExitReason::None => {
                    // Normal block exit: lazily chain predecessors if `rip` is cached.
                    let next_pc = self.state.rip;
                    // A hook armed at the next instruction has to fire before it
                    // runs, so do not chain past it — loop back to the entry
                    // check instead.
                    if self.block_hook || self.has_code_hook_at(next_pc) {
                        continue;
                    }
                    if !self.breakpoints.is_empty() && self.breakpoints.contains(&next_pc) {
                        self.state.fault_addr = next_pc;
                        self.state.exit = ExitReason::Breakpoint as u32;
                        return ExitReason::Breakpoint;
                    }
                    if self.state.wx_stop != 0 && self.mem.is_written(next_pc) {
                        if self.state.wx_hit == 0 {
                            self.state.wx_hit = next_pc;
                        }
                        self.state.exit = ExitReason::WxHit as u32;
                        return ExitReason::WxHit;
                    }
                    // Try to compile next_pc and patch exit slot in `pc`!
                    let target_entry = match self.blocks.get(&next_pc) {
                        Some(b) => b.chain_entry,
                        None => match self.compile_block(next_pc) {
                            Some(nb) => {
                                let e = nb.chain_entry;
                                self.blocks.insert(next_pc, nb);
                                self.compiled_blocks += 1;
                                e
                            }
                            None => return self.state.exit_reason(),
                        },
                    };
                    if let Some(src_block) = self.blocks.get_mut(&pc) {
                        for site in &src_block.exits {
                            if site.target_pc == next_pc {
                                unsafe {
                                    self.code.patch_rel32_ptr(site.slot_off, target_entry);
                                }
                            }
                        }
                    }
                }
                ExitReason::UnmappedRead => {
                    let addr = self.state.fault_addr;
                    if self.mem.fill_read_tlb(addr).is_none() {
                        return ExitReason::UnmappedRead;
                    }
                    // Guard against direct-mapped TLB thrashing inside one instruction
                    // (e.g. two operands aliasing the same TLB slot) spinning forever.
                    if self.state.insn_count == last_refill_insns && self.state.rip == last_refill_pc {
                        refill_streak += 1;
                        if refill_streak >= 64 {
                            self.state.exit = ExitReason::Budget as u32;
                            return ExitReason::Budget;
                        }
                    } else {
                        last_refill_insns = self.state.insn_count;
                        last_refill_pc = self.state.rip;
                        refill_streak = 1;
                    }
                    // Retry the block now that TLB is filled!
                }
                ExitReason::UnmappedWrite => {
                    let addr = self.state.fault_addr;
                    if self.mem.fill_write_tlb(addr).is_none() {
                        return ExitReason::UnmappedWrite;
                    }
                    if self.state.insn_count == last_refill_insns && self.state.rip == last_refill_pc {
                        refill_streak += 1;
                        if refill_streak >= 64 {
                            self.state.exit = ExitReason::Budget as u32;
                            return ExitReason::Budget;
                        }
                    } else {
                        last_refill_insns = self.state.insn_count;
                        last_refill_pc = self.state.rip;
                        refill_streak = 1;
                    }
                    // If W^X is active, a newly-written page might be our own
                    // block — check on next block entry.
                }
                other => return other,
            }
        }
    }

    /// VEX.128 destinations zero bits 255:128 of the register.
    fn emit_zero_ymm_hi(&mut self, x: u8) {
        self.code.store_m64_imm32(CodeBuf::R12, xmm_off(x, 1), 0);
        self.code
            .store_m64_imm32(CodeBuf::R12, xmm_off(x, 1) + 8, 0);
    }

    /// `imul rax, rcx`
    fn emit_imul_rax_rcx(&mut self) {
        self.code.u8(0x48);
        self.code.u8(0x0f);
        self.code.u8(0xaf);
        self.code.u8(0xc1);
    }

    /// Zeroes `bytes` of the 512-bit register slot of `x` (dword-wise).
    fn emit_zero_vec(&mut self, x: u8, bytes: i32) {
        let mut off = 0;
        while off < bytes {
            self.code
                .store_m32_imm32(CodeBuf::R12, zmm_byte_off(x, off), 0);
            off += 4;
        }
    }

    /// Loads the full 256-bit guest register `x` into host `ymm{reg}`.
    fn emit_load_ymm(&mut self, reg: u8, x: u8) {
        self.code
            .sse_mem_op(Some(0xf3), &[0x0f, 0x6f], reg, CodeBuf::R12, xmm_off(x, 0));
        self.code
            .vex3_mem(3, 1, false, true, 0x18, reg, reg, CodeBuf::R12, xmm_off(x, 1));
        self.code.u8(0x01); // vinsertf128 ymm{reg}, ymm{reg}, [hi], 1
    }

    /// Loads 256 bits from a guest pointer (already TLB-checked) into `ymm{reg}`.
    fn emit_load_ymm_ptr(&mut self, reg: u8, ptr: u8) {
        self.code
            .sse_mem_op(Some(0xf3), &[0x0f, 0x6f], reg, ptr, 0);
        self.code
            .vex3_mem(3, 1, false, true, 0x18, reg, reg, ptr, 16);
        self.code.u8(0x01);
    }

    /// Stores host `ymm{reg}` back into guest register `x`.
    fn emit_store_ymm(&mut self, reg: u8, x: u8) {
        self.code
            .sse_mem_op(Some(0xf3), &[0x0f, 0x7f], reg, CodeBuf::R12, xmm_off(x, 0));
        self.code
            .vex3_mem(3, 1, false, true, 0x19, reg, 0, CodeBuf::R12, xmm_off(x, 1));
        self.code.u8(0x01); // vextractf128 [hi], ymm{reg}, 1
    }

    fn compile_block(&mut self, start_pc: u64) -> Option<CompiledBlock> {
        // The fetch window is the rest of the mapped region (capped): an
        // instruction starting on the last byte of a page continues into the
        // next one, and cutting the window at the page boundary made its first
        // bytes decode as invalid — a bogus #UD the guest's SEH dispatched.
        let mut fetch_buf = [0u8; MAX_BLOCK_INSNS * 15 + 15];
        let max_bytes = fetch_buf.len();
        if self.mem.perms_of(start_pc) & PROT_EXEC == 0 {
            self.state.fault_addr = start_pc;
            self.state.exit = ExitReason::UnmappedFetch as u32;
            return None;
        }
        let fetch_len = {
            let Some(bytes) = self.mem.slice_from(start_pc) else {
                self.state.fault_addr = start_pc;
                self.state.exit = ExitReason::UnmappedFetch as u32;
                return None;
            };
            let n = bytes.len().min(max_bytes);
            fetch_buf[..n].copy_from_slice(&bytes[..n]);
            n
        };
        if self.code.remaining() < 64 * 1024 {
            // Simple reset if 32 MiB cache fills up.
            self.flush();
        }
        self.code.align(16);
        let entry = self.code.cursor();
        let is_64 = self.state.is_64 != 0;
        let bitness = if is_64 { 64 } else { 32 };
        let mut decoder =
            Decoder::with_ip(bitness, &fetch_buf[..fetch_len], start_pc, DecoderOptions::NONE);

        self.cold_stubs.clear();
        self.skip_flag_restore = false;
        self.flags_already_saved = false;

        let start_page = start_pc & !PAGE_MASK;
        let max_page_bytes = PAGE_SIZE - (start_pc & PAGE_MASK) as usize;

        // Pre-decode the block so we can run a tiny backward flag-liveness pass
        // (eliminates expensive `popfq` reloads at block entry and after MOVs).
        let mut decoded: Vec<Instruction> = Vec::with_capacity(16);
        let mut tmp_insn = Instruction::default();
        while decoded.len() < self.insn_cap && decoder.can_decode() {
            let cur_ip = decoder.ip();
            if (cur_ip - start_pc) as usize >= max_page_bytes {
                break;
            }
            if !decoded.is_empty()
                && !self.breakpoints.is_empty()
                && self.breakpoints.contains(&cur_ip)
            {
                break;
            }
            if !decoded.is_empty() && self.has_code_hook_at(cur_ip) {
                break;
            }
            decoder.decode_out(&mut tmp_insn);
            if tmp_insn.is_invalid() {
                if decoded.is_empty() {
                    self.state.fault_addr = cur_ip;
                    self.state.exit = ExitReason::Fault as u32;
                    return None;
                }
                break;
            }
            let next_ip = tmp_insn.next_ip();
            let stop = matches!(
                tmp_insn.flow_control(),
                iced_x86::FlowControl::UnconditionalBranch
                    | iced_x86::FlowControl::IndirectBranch
                    | iced_x86::FlowControl::ConditionalBranch
                    | iced_x86::FlowControl::Return
                    | iced_x86::FlowControl::Call
                    | iced_x86::FlowControl::IndirectCall
                    | iced_x86::FlowControl::Interrupt
                    | iced_x86::FlowControl::XbeginXabortXend
                    | iced_x86::FlowControl::Exception
            );
            decoded.push(tmp_insn);
            if stop || (next_ip & !PAGE_MASK) != start_page {
                break;
            }
        }

        // Compute `flags_dead_after[i]`: true when all 6 arithmetic flags
        // (OF, SF, ZF, AF, PF, CF) are unconditionally overwritten by a later
        // reg/imm ALU op before any instruction reads flags or exits the block.
        let mut flags_dead_after = vec![false; decoded.len()];
        let mut dead = false;
        for i in (0..decoded.len()).rev() {
            flags_dead_after[i] = dead;
            let ins = &decoded[i];
            if insn_clobbers_arith_flags_no_mem(ins) {
                dead = true;
            } else if !insn_ignores_flags_simple(ins) {
                dead = false;
            }
        }
        let skip_entry_popfq = decoded
            .first()
            .is_some_and(insn_clobbers_arith_flags_no_mem);

        // Emit block-entry budget check (cold exit placed out-of-line at block end):
        //   mov rax, [r12 + OFF_INSN_COUNT]
        //   cmp rax, [r12 + OFF_INSN_LIMIT]
        //   jae cold_budget
        self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_INSN_COUNT);
        self.code.rex_cmp_mem(CodeBuf::RAX, CodeBuf::R12, OFF_INSN_LIMIT);
        let budget_slot = self.code.jcc_rel32_slot(0x3); // jae
        self.cold_stubs.push(ColdStub::Budget {
            slot_off: budget_slot,
            pc: start_pc,
        });

        // Load guest RFLAGS into host RFLAGS (never leak guest TF into host!).
        self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_RFLAGS);
        self.code.alu_r64_imm32(4, CodeBuf::RAX, !0x100i32);
        self.code.load_flags(CodeBuf::RAX);

        let body_off = self.code.len();
        let chain_entry = if skip_entry_popfq {
            // Alternate entry for direct block chains: skips `load_flags` (popfq)
            // because host DF is live from the predecessor and insn[0] immediately
            // overwrites OF, SF, ZF, AF, PF, CF.
            let jmp_over = self.code.jmp_rel32_slot();
            self.code.align(16);
            let ce = self.code.cursor();
            self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_INSN_COUNT);
            self.code.rex_cmp_mem(CodeBuf::RAX, CodeBuf::R12, OFF_INSN_LIMIT);
            let ce_budget = self.code.jcc_rel32_slot(0x3); // jae
            self.cold_stubs.push(ColdStub::Budget {
                slot_off: ce_budget,
                pc: start_pc,
            });
            let ce_jmp = self.code.jmp_rel32_slot();
            self.code.patch_rel32(ce_jmp, self.code.len());
            let after_ce = self.code.len();
            self.code.patch_rel32(jmp_over, after_ce);
            let _ = body_off;
            ce
        } else {
            entry
        };

        let mut count = 0usize;
        let mut exits = Vec::new();
        let mut terminated = false;
        let mut last_ip = start_pc;
        let mut fall_pc = start_pc;
        for (idx, insn) in decoded.iter().enumerate() {
            let cur_ip = insn.ip();
            let next_ip = insn.next_ip();
            self.skip_flag_restore = flags_dead_after[idx];
            match self.emit_insn(insn, is_64, count, start_pc, &mut exits) {
                EmitResult::Continue => {
                    if !insn_ignores_flags_simple(insn) {
                        self.flags_already_saved = false;
                    }
                    count += 1;
                    fall_pc = next_ip;
                }
                EmitResult::Terminated => {
                    self.flags_already_saved = false;
                    count += 1;
                    terminated = true;
                    last_ip = next_ip;
                    fall_pc = next_ip;
                    break;
                }
                EmitResult::Unsupported => {
                    self.flags_already_saved = false;
                    if count == 0 {
                        self.state.fault_addr = cur_ip;
                        self.state.exit = ExitReason::Unsupported as u32;
                        return None;
                    }
                    // Stop right before the unsupported instruction so the
                    // already-emitted prefix executes at native speed!
                    self.emit_count_add(count as i32);
                    self.emit_save_flags();
                    self.emit_store_rip(cur_ip);
                    self.emit_jmp_epilogue();
                    terminated = true;
                    fall_pc = cur_ip;
                    break;
                }
            }
            last_ip = next_ip;
        }
        self.skip_flag_restore = false;
        self.flags_already_saved = false;

        let bytes = last_ip.saturating_sub(start_pc) as u32;

        if !terminated {
            self.emit_count_add(count as i32);
            self.emit_save_flags();
            self.emit_store_rip(fall_pc);
            let slot = self.code.jmp_rel32_slot();
            unsafe {
                self.code.patch_rel32_ptr(slot, self.epilogue_ptr);
            }
            exits.push(ChainSite {
                slot_off: slot,
                target_pc: fall_pc,
            });
        }

        // Emit all out-of-line cold stubs after the hot block body so every
        // hit path stays straight-line with dense I-cache packing.
        self.emit_cold_stubs();

        self.code_pages.insert(start_pc & !PAGE_MASK);
        Some(CompiledBlock {
            entry,
            chain_entry,
            exits,
            bytes,
        })
    }

    /// Advance the retired-instruction counter. Must not disturb the guest
    /// flags, which live in the host RFLAGS at this point: an `add` here would
    /// clobber them before `emit_save_flags` runs, so the count is added with
    /// `lea`.
    /// `add dst, src` (or any alu op with base opcode `op`) at the given width.
    fn emit_alu_host(&mut self, op: u8, width: usize, dst: u8, src: u8) {
        if width == 8 {
            self.code.u8(0x48);
        } else if width == 2 {
            self.code.u8(0x66);
        }
        if width == 1 {
            self.code.u8(op - 1);
        } else {
            self.code.u8(op);
        }
        self.code.u8(0xc0 | ((src & 7) << 3) | (dst & 7));
    }

    /// `cmp a, b` at the given width (both in low host registers).
    fn emit_cmp_host(&mut self, width: usize, a: u8, b: u8) {
        if width == 8 {
            self.code.u8(0x48);
        } else if width == 2 {
            self.code.u8(0x66);
        }
        if width == 1 {
            self.code.u8(0x38);
        } else {
            self.code.u8(0x39);
        }
        self.code.u8(0xc0 | ((b & 7) << 3) | (a & 7));
    }

    /// `cmovcc dst, src` on 64-bit host registers, using the live host flags.
    fn emit_cmov_host(&mut self, cc: u8, dst: u8, src: u8) {
        let rex = 0x48
            | if dst >= 8 { 4 } else { 0 }
            | if src >= 8 { 1 } else { 0 };
        self.code.u8(rex);
        self.code.u8(0x0f);
        self.code.u8(0x40 | cc);
        self.code.u8(0xc0 | ((dst & 7) << 3) | (src & 7));
    }


    /// Address of `ST(i)` into `dst`, using `idx_tmp` as scratch. The stack is
    /// `x87[8]` in `CpuState` with `ST(0)` at `x87_top`.
    fn emit_x87_slot(&mut self, i: u32, dst: u8, idx_tmp: u8) {
        self.code.load_r32(idx_tmp, CodeBuf::R12, OFF_X87_TOP);
        if i != 0 {
            self.code.alu_r32_imm32(0, idx_tmp, i as i32); // add
        }
        self.code.alu_r32_imm8(4, idx_tmp, 7); // and 7
        self.code.lea_r64_idx8(dst, CodeBuf::R12, idx_tmp, OFF_X87);
    }

    /// Pushes an `f64` constant: `top = (top - 1) & 7; x87[top] = bits`.
    fn emit_x87_push_const(&mut self, v: f64) {
        self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, OFF_X87_TOP);
        self.code.alu_r32_imm8(5, CodeBuf::RAX, 1); // sub eax, 1
        self.code.alu_r32_imm8(4, CodeBuf::RAX, 7); // and eax, 7
        self.code.store_r32(CodeBuf::R12, OFF_X87_TOP, CodeBuf::RAX);
        self.code.lea_r64_idx8(CodeBuf::RDX, CodeBuf::R12, CodeBuf::RAX, OFF_X87);
        self.code.mov_r64_imm64(CodeBuf::RCX, v.to_bits());
        self.code.store_r64(CodeBuf::RDX, 0, CodeBuf::RCX);
    }

    /// `top = (top +/- 1) & 7`.
    fn emit_x87_adjust_top(&mut self, down: bool) {
        self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, OFF_X87_TOP);
        if down {
            self.code.alu_r32_imm8(5, CodeBuf::RAX, 1); // sub
        } else {
            self.code.alu_r32_imm8(0, CodeBuf::RAX, 1); // add
        }
        self.code.alu_r32_imm8(4, CodeBuf::RAX, 7); // and 7
        self.code.store_r32(CodeBuf::R12, OFF_X87_TOP, CodeBuf::RAX);
    }

    fn emit_count_add(&mut self, n: i32) {
        if n > 0 {
            self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_INSN_COUNT);
            self.code.lea_r64_disp32(CodeBuf::R10, CodeBuf::R10, n);
            self.code.store_r64(CodeBuf::R12, OFF_INSN_COUNT, CodeBuf::R10);
        }
    }

    fn emit_save_flags(&mut self) {
        self.code.save_flags(CodeBuf::R10);
        self.code.store_r64(CodeBuf::R12, OFF_RFLAGS, CodeBuf::R10);
    }

    fn emit_store_rip(&mut self, pc: u64) {
        if pc <= i32::MAX as u64 {
            self.code.store_m64_imm32(CodeBuf::R12, OFF_RIP, pc as i32);
        } else {
            self.code.mov_r64_imm64(CodeBuf::R10, pc);
            self.code.store_r64(CodeBuf::R12, OFF_RIP, CodeBuf::R10);
        }
    }

    fn emit_jmp_epilogue(&mut self) {
        let slot = self.code.jmp_rel32_slot();
        unsafe {
            self.code.patch_rel32_ptr(slot, self.epilogue_ptr);
        }
    }

    fn emit_exit_imm(&mut self, pc: u64, reason: ExitReason) {
        self.code.store_m32_imm32(CodeBuf::R12, OFF_EXIT, reason as u32);
        self.emit_store_rip(pc);
        self.emit_jmp_epilogue();
    }

    fn emit_cold_stubs(&mut self) {
        let stubs = std::mem::take(&mut self.cold_stubs);
        for stub in stubs {
            let pos = self.code.len();
            match stub {
                ColdStub::Budget { slot_off, pc } => {
                    self.code.patch_rel32(slot_off, pos);
                    self.emit_exit_imm(pc, ExitReason::Budget);
                }
                ColdStub::TlbMiss {
                    slot_off,
                    addr_reg,
                    reason,
                    cur_ip,
                    retired,
                } => {
                    self.code.patch_rel32(slot_off, pos);
                    self.code.store_r64(CodeBuf::R12, OFF_FAULT_ADDR, addr_reg);
                    self.code.store_m32_imm32(CodeBuf::R12, OFF_EXIT, reason as u32);
                    // Restart block at cur_ip after Rust fills TLB.
                    self.emit_count_add(retired as i32);
                    self.emit_store_rip(cur_ip);
                    self.emit_jmp_epilogue();
                }
                ColdStub::MemWriteHook {
                    slot_off,
                    cur_ip,
                    retired,
                } => {
                    self.code.patch_rel32(slot_off, pos);
                    self.code.store_r64(CodeBuf::R12, OFF_FAULT_ADDR, CodeBuf::R15);
                    self.code.store_m32_imm32(
                        CodeBuf::R12,
                        OFF_EXIT,
                        ExitReason::MemWriteHook as u32,
                    );
                    self.emit_count_add(retired as i32);
                    self.emit_store_rip(cur_ip);
                    self.emit_jmp_epilogue();
                }
            }
        }
    }

    fn emit_tlb_addr_check(&mut self, addr_reg: u8, is_write: bool, cur_ip: u64, retired: usize) -> u8 {
        // Scratch: r8 (index), r9 (page tag). Result: `addr_reg` becomes host pointer.
        let tlb_reg = if is_write { CodeBuf::R14 } else { CodeBuf::R13 };
        let reason = if is_write {
            ExitReason::UnmappedWrite
        } else {
            ExitReason::UnmappedRead
        };
        // Keep the guest store address for the memory-write hook check, which
        // runs once the TLB translation has succeeded (so a TLB refill retry
        // cannot report the same store twice).
        if is_write && self.mem_write_hook {
            self.code.mov_r64_r64(CodeBuf::R15, addr_reg);
        }
        // `(addr >> 12 & 4095) << 4` == `(addr >> 8) & 0xfff0`.
        // Compute index (r8) and page tag (r9) in parallel.
        self.code.mov_r64_r64(CodeBuf::R8, addr_reg);
        self.code.mov_r64_r64(CodeBuf::R9, addr_reg);
        self.code.shr_r64_imm8(CodeBuf::R8, 8);
        self.code.alu_r32_imm32(4, CodeBuf::R8, 0xfff0); // and r8d, 0xfff0
        self.code.alu_r64_imm32(4, CodeBuf::R9, -4096); // and r9, !0xfff
        self.code.cmp_r64_mem_idx(CodeBuf::R9, tlb_reg, CodeBuf::R8);
        let miss = self.code.jcc_rel32_slot(0x5); // jne cold_miss
        self.cold_stubs.push(ColdStub::TlbMiss {
            slot_off: miss,
            addr_reg,
            reason,
            cur_ip,
            retired,
        });
        // Hit path falls straight through (zero taken jumps!):
        self.code.add_r64_mem_idx8(addr_reg, tlb_reg, CodeBuf::R8);

        if is_write && self.mem_write_hook {
            // Report the store before it happens, unless this is the re-run of
            // an instruction whose store was just reported (`memhook_skip_addr`).
            self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_MEMHOOK_SKIP);
            self.code.cmp_r64_r64(CodeBuf::R10, CodeBuf::R15);
            let report = self.code.jcc_rel32_slot(0x5); // jne cold_report
            self.cold_stubs.push(ColdStub::MemWriteHook {
                slot_off: report,
                cur_ip,
                retired,
            });
            // Already reported for this store: consume the skip and write.
            self.code.mov_r64_imm64(CodeBuf::R10, u64::MAX);
            self.code.store_r64(CodeBuf::R12, OFF_MEMHOOK_SKIP, CodeBuf::R10);
        }
        addr_reg
    }

    fn emit_effective_addr(&mut self, insn: &Instruction, is_64: bool, dst: u8) -> bool {
        let base = insn.memory_base();
        let index = insn.memory_index();
        let scale = insn.memory_index_scale();
        let disp = insn.memory_displacement64();
        let seg = insn.segment_prefix();

        let mut started = false;
        if base != Register::None {
            if base == Register::RIP || base == Register::EIP {
                // iced already resolved the RIP-relative displacement into an
                // absolute address (it knows the instruction's IP).
                let target = disp;
                self.code.mov_r64_imm64(dst, target);
                return true;
            }
            let Some((bi, bw, _)) = map_gpr(base) else {
                return false;
            };
            if bw == 8 {
                self.code.load_r64(dst, CodeBuf::R12, OFF_REGS + (bi as i32) * 8);
            } else {
                self.code.load_r32(dst, CodeBuf::R12, OFF_REGS + (bi as i32) * 8);
            }
            started = true;
        }
        if index != Register::None {
            let Some((ii, iw, _)) = map_gpr(index) else {
                return false;
            };
            let tmp = if dst == CodeBuf::RCX {
                CodeBuf::RDX
            } else {
                CodeBuf::RCX
            };
            if iw == 8 {
                self.code.load_r64(tmp, CodeBuf::R12, OFF_REGS + (ii as i32) * 8);
            } else {
                self.code.load_r32(tmp, CodeBuf::R12, OFF_REGS + (ii as i32) * 8);
            }
            let shift = match scale {
                1 => 0,
                2 => 1,
                4 => 2,
                8 => 3,
                _ => return false,
            };
            if shift > 0 {
                self.code.shl_r64_imm8(tmp, shift);
            }
            if started {
                self.code.alu_r64_r64(0x01, dst, tmp); // add dst, tmp
            } else {
                self.code.mov_r64_r64(dst, tmp);
                started = true;
            }
        }
        if disp != 0 || !started {
            if started {
                if disp as i32 as u64 == disp || disp as i64 as i32 as i64 == disp as i64 {
                    self.code.alu_r64_imm32(0, dst, disp as i32);
                } else {
                    let tmp = if dst == CodeBuf::RCX {
                        CodeBuf::RDX
                    } else {
                        CodeBuf::RCX
                    };
                    self.code.mov_r64_imm64(tmp, disp);
                    self.code.alu_r64_r64(0x01, dst, tmp);
                }
            } else {
                self.code.mov_r64_imm64(dst, disp);
            }
        }
        if !is_64 {
            // Zero-extend 32-bit effective address.
            self.code.mov_r32_r32_zext(dst, dst);
        }
        match seg {
            Register::FS => {
                self.code.load_r64(CodeBuf::R8, CodeBuf::R12, OFF_FS_BASE);
                self.code.alu_r64_r64(0x01, dst, CodeBuf::R8);
            }
            Register::GS => {
                self.code.load_r64(CodeBuf::R8, CodeBuf::R12, OFF_GS_BASE);
                self.code.alu_r64_r64(0x01, dst, CodeBuf::R8);
            }
            _ => {}
        }
        true
    }

    fn emit_load_reg(&mut self, dst: u8, reg: Register) -> bool {
        let Some((idx, width, high)) = map_gpr(reg) else {
            return false;
        };
        let off = OFF_REGS + (idx as i32) * 8 + if high { 1 } else { 0 };
        match width {
            8 => self.code.load_r64(dst, CodeBuf::R12, off),
            4 => self.code.load_r32(dst, CodeBuf::R12, off),
            2 => self.code.load_u16_zext(dst, CodeBuf::R12, off),
            1 => self.code.load_u8_zext(dst, CodeBuf::R12, off),
            _ => return false,
        }
        true
    }

    fn emit_store_reg(&mut self, reg: Register, src: u8) -> bool {
        let Some((idx, width, high)) = map_gpr(reg) else {
            return false;
        };
        let off = OFF_REGS + (idx as i32) * 8 + if high { 1 } else { 0 };
        match width {
            8 => self.code.store_r64(CodeBuf::R12, off, src),
            4 => {
                // Zero-extend to 64-bit architectural slot.
                self.code.mov_r32_r32_zext(src, src);
                self.code.store_r64(CodeBuf::R12, off, src);
            }
            2 => self.code.store_u16(CodeBuf::R12, off, src),
            1 => self.code.store_u8(CodeBuf::R12, off, src),
            _ => return false,
        }
        true
    }

    fn emit_insn(
        &mut self,
        insn: &Instruction,
        is_64: bool,
        retired: usize,
        _block_start: u64,
        exits: &mut Vec<ChainSite>,
    ) -> EmitResult {
        let m = insn.mnemonic();
        let cur_ip = insn.ip();
        let next_ip = insn.next_ip();

        match m {
            Mnemonic::Nop | Mnemonic::Fnop => EmitResult::Continue,

            // MOV with a segment or control/debug register (flat user mode):
            // segment reads give the flat selectors, control registers read as 0
            // and writes to them are no-ops.
            Mnemonic::Mov
                if is_special_reg(insn.op0_register()) || is_special_reg(insn.op1_register()) =>
            {
                if is_special_reg(insn.op0_register()) {
                    // mov seg/cr, r|m: nothing to do in flat mode
                    return EmitResult::Continue;
                }
                let src = insn.op1_register();
                let value: u32 = match src {
                    Register::ES | Register::CS | Register::SS | Register::DS
                    | Register::FS | Register::GS => {
                        if src == Register::CS {
                            0x08
                        } else {
                            0x10
                        }
                    }
                    _ => 0,
                };
                self.code.mov_r32_imm32(CodeBuf::RAX, value);
                if insn.op0_kind() == OpKind::Memory {
                    self.emit_save_flags();
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                    match insn.memory_size().size() {
                        2 => self.code.store_u16(ptr, 0, CodeBuf::RAX),
                        1 => self.code.store_u8(ptr, 0, CodeBuf::RAX),
                        _ => self.code.store_r32(ptr, 0, CodeBuf::RAX),
                    }
                } else if !self.emit_store_reg(insn.op0_register(), CodeBuf::RAX) {
                    return EmitResult::Unsupported;
                }
                EmitResult::Continue
            }

            // MOV r, imm
            Mnemonic::Mov if insn.op0_kind() == OpKind::Register && is_imm_kind(insn.op1_kind()) => {
                let imm = insn.immediate(1);
                let Some((idx, width, high)) = map_gpr(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let off = OFF_REGS + (idx as i32) * 8 + if high { 1 } else { 0 };
                match width {
                    8 => {
                        self.code.mov_r64_imm64(CodeBuf::RAX, imm);
                        self.code.store_r64(CodeBuf::R12, off, CodeBuf::RAX);
                    }
                    4 => {
                        self.code.store_m64_imm32_zext(CodeBuf::R12, off, imm as u32);
                    }
                    2 => {
                        self.code.mov_r32_imm32(CodeBuf::RAX, imm as u32);
                        self.code.store_u16(CodeBuf::R12, off, CodeBuf::RAX);
                    }
                    1 => {
                        self.code.mov_r32_imm32(CodeBuf::RAX, imm as u32);
                        self.code.store_u8(CodeBuf::R12, off, CodeBuf::RAX);
                    }
                    _ => return EmitResult::Unsupported,
                }
                EmitResult::Continue
            }

            // MOV r, r
            Mnemonic::Mov if insn.op0_kind() == OpKind::Register && insn.op1_kind() == OpKind::Register => {
                if !self.emit_load_reg(CodeBuf::RAX, insn.op1_register()) {
                    return EmitResult::Unsupported;
                }
                if !self.emit_store_reg(insn.op0_register(), CodeBuf::RAX) {
                    return EmitResult::Unsupported;
                }
                EmitResult::Continue
            }

            // MOV r, [mem]
            Mnemonic::Mov if insn.op0_kind() == OpKind::Register && insn.op1_kind() == OpKind::Memory => {
                let Some((_, width, _)) = map_gpr(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                if !self.skip_flag_restore || !self.flags_already_saved {
                    self.emit_save_flags();
                    if self.skip_flag_restore {
                        self.flags_already_saved = true;
                    }
                }
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let ptr_reg = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                match width {
                    8 => self.code.load_r64(CodeBuf::RAX, ptr_reg, 0),
                    4 => self.code.load_r32(CodeBuf::RAX, ptr_reg, 0),
                    2 => self.code.load_u16_zext(CodeBuf::RAX, ptr_reg, 0),
                    1 => self.code.load_u8_zext(CodeBuf::RAX, ptr_reg, 0),
                    _ => return EmitResult::Unsupported,
                }
                if !self.emit_store_reg(insn.op0_register(), CodeBuf::RAX) {
                    return EmitResult::Unsupported;
                }
                if !self.skip_flag_restore {
                    self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                    self.code.load_flags(CodeBuf::R10);
                }
                EmitResult::Continue
            }

            // MOV [mem], r
            Mnemonic::Mov if insn.op0_kind() == OpKind::Memory && insn.op1_kind() == OpKind::Register => {
                let Some((_, width, _)) = map_gpr(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                if !self.skip_flag_restore || !self.flags_already_saved {
                    self.emit_save_flags();
                    if self.skip_flag_restore {
                        self.flags_already_saved = true;
                    }
                }
                if !self.emit_load_reg(CodeBuf::RAX, insn.op1_register()) {
                    return EmitResult::Unsupported;
                }
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let ptr_reg = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                match width {
                    8 => self.code.store_r64(ptr_reg, 0, CodeBuf::RAX),
                    4 => self.code.store_r32(ptr_reg, 0, CodeBuf::RAX),
                    2 => self.code.store_u16(ptr_reg, 0, CodeBuf::RAX),
                    1 => self.code.store_u8(ptr_reg, 0, CodeBuf::RAX),
                    _ => return EmitResult::Unsupported,
                }
                if !self.skip_flag_restore {
                    self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                    self.code.load_flags(CodeBuf::R10);
                }
                EmitResult::Continue
            }

            // MOV [mem], imm
            Mnemonic::Mov if insn.op0_kind() == OpKind::Memory && is_imm_kind(insn.op1_kind()) => {
                let width = insn.memory_size().size();
                let imm = insn.immediate(1);
                if !self.skip_flag_restore || !self.flags_already_saved {
                    self.emit_save_flags();
                    if self.skip_flag_restore {
                        self.flags_already_saved = true;
                    }
                }
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let ptr_reg = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                match width {
                    8 => {
                        self.code.mov_r64_imm64(CodeBuf::RAX, imm);
                        self.code.store_r64(ptr_reg, 0, CodeBuf::RAX);
                    }
                    4 => self.code.store_m32_imm32(ptr_reg, 0, imm as u32),
                    2 => {
                        self.code.mov_r32_imm32(CodeBuf::RAX, imm as u32);
                        self.code.store_u16(ptr_reg, 0, CodeBuf::RAX);
                    }
                    1 => {
                        self.code.mov_r32_imm32(CodeBuf::RAX, imm as u32);
                        self.code.store_u8(ptr_reg, 0, CodeBuf::RAX);
                    }
                    _ => return EmitResult::Unsupported,
                }
                if !self.skip_flag_restore {
                    self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                    self.code.load_flags(CodeBuf::R10);
                }
                EmitResult::Continue
            }

            // LEA r, [mem]
            Mnemonic::Lea if insn.op0_kind() == OpKind::Register && insn.op1_kind() == OpKind::Memory => {
                // Preserve flags across LEA (LEA does not modify flags!).
                self.emit_save_flags();
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RAX) {
                    return EmitResult::Unsupported;
                }
                if !self.emit_store_reg(insn.op0_register(), CodeBuf::RAX) {
                    return EmitResult::Unsupported;
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // ALU r, r (add/or/and/sub/xor/cmp)
            _ if alu_op_code(m).is_some()
                && insn.op0_kind() == OpKind::Register
                && insn.op1_kind() == OpKind::Register =>
            {
                let (op, _) = alu_op_code(m).unwrap();
                let Some((_, width, _)) = map_gpr(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register())
                    || !self.emit_load_reg(CodeBuf::RCX, insn.op1_register())
                {
                    return EmitResult::Unsupported;
                }
                match width {
                    8 => self.code.alu_r64_r64(op, CodeBuf::RAX, CodeBuf::RCX),
                    4 => self.code.alu_r32_r32(op, CodeBuf::RAX, CodeBuf::RCX),
                    2 => {
                        self.code.u8(0x66);
                        self.code.alu_r32_r32(op, CodeBuf::RAX, CodeBuf::RCX);
                    }
                    _ => {
                        // byte form: the opcode is one below the word form
                        self.code.u8(op - 1);
                        self.code.u8(0xc0 | (CodeBuf::RCX << 3) | CodeBuf::RAX);
                    }
                }
                if m != Mnemonic::Cmp {
                    self.emit_store_reg(insn.op0_register(), CodeBuf::RAX);
                }
                EmitResult::Continue
            }

            // ADC / SBB r, r (1, 2, 4, 8 bytes): the guest CF is an input, so the
            // guest RFLAGS go into the CPU flags first and the result stays there.
            Mnemonic::Adc | Mnemonic::Sbb
                if insn.op0_kind() == OpKind::Register && insn.op1_kind() == OpKind::Register =>
            {
                let Some((_, width, _)) = map_gpr(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                if !matches!(width, 1 | 2 | 4 | 8) {
                    return EmitResult::Unsupported;
                }
                if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register())
                    || !self.emit_load_reg(CodeBuf::RCX, insn.op1_register())
                {
                    return EmitResult::Unsupported;
                }
                // No flag clobber happened between the previous instruction and
                // this one (only movs), so the CPU flags already are the guest
                // CF/OF the adc/sbb has to read -- reloading OFF_RFLAGS here
                // would feed it stale flags.
                match width {
                    8 => self.code.u8(0x48),
                    2 => self.code.u8(0x66),
                    _ => {}
                }
                let op = match (m, width) {
                    (Mnemonic::Adc, 1) => 0x10,
                    (Mnemonic::Adc, _) => 0x11,
                    (_, 1) => 0x18,
                    _ => 0x19,
                };
                self.code.u8(op);
                self.code.u8(0xc0 | (CodeBuf::RCX << 3) | CodeBuf::RAX);
                self.emit_store_reg(insn.op0_register(), CodeBuf::RAX);
                EmitResult::Continue
            }

            // ALU r, imm (1, 2, 4, 8 bytes)
            _ if alu_op_code(m).is_some()
                && insn.op0_kind() == OpKind::Register
                && is_imm_kind(insn.op1_kind()) =>
            {
                let (_, ext) = alu_op_code(m).unwrap();
                let Some((_, width, _)) = map_gpr(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let imm = insn.immediate(1) as i64;
                if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register()) {
                    return EmitResult::Unsupported;
                }
                match width {
                    8 => self.code.alu_r64_imm32(ext, CodeBuf::RAX, imm as i32),
                    4 => self.code.alu_r32_imm32(ext, CodeBuf::RAX, imm as i32),
                    2 => {
                        self.code.u8(0x66);
                        self.code.u8(0x81);
                        self.code.u8(0xc0 | (ext << 3) | CodeBuf::RAX);
                        self.code.bytes(&(imm as u16).to_le_bytes());
                    }
                    1 => {
                        self.code.u8(0x80);
                        self.code.u8(0xc0 | (ext << 3) | CodeBuf::RAX);
                        self.code.u8(imm as u8);
                    }
                    _ => return EmitResult::Unsupported,
                }
                if m != Mnemonic::Cmp {
                    self.emit_store_reg(insn.op0_register(), CodeBuf::RAX);
                }
                EmitResult::Continue
            }

            // TEST r, r (1, 2, 4, 8 bytes)
            Mnemonic::Test
                if insn.op0_kind() == OpKind::Register && insn.op1_kind() == OpKind::Register =>
            {
                let Some((_, width, _)) = map_gpr(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register())
                    || !self.emit_load_reg(CodeBuf::RCX, insn.op1_register())
                {
                    return EmitResult::Unsupported;
                }
                match width {
                    8 => self.code.test_r64_r64(CodeBuf::RAX, CodeBuf::RCX),
                    4 => self.code.test_r32_r32(CodeBuf::RAX, CodeBuf::RCX),
                    2 => {
                        self.code.u8(0x66);
                        self.code.test_r32_r32(CodeBuf::RAX, CodeBuf::RCX);
                    }
                    1 => {
                        self.code.u8(0x84);
                        self.code.u8(0xc0 | (CodeBuf::RCX << 3) | CodeBuf::RAX);
                    }
                    _ => return EmitResult::Unsupported,
                }
                EmitResult::Continue
            }

            // TEST r/m, r (the CRT tests a config flag in memory against a register)
            Mnemonic::Test
                if insn.op0_kind() == OpKind::Memory
                    && insn.op1_kind() == OpKind::Register =>
            {
                let Some((_, width, _)) = map_gpr(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                if !matches!(width, 1 | 2 | 4 | 8) {
                    return EmitResult::Unsupported;
                }
                self.emit_save_flags();
                if !self.emit_load_reg(CodeBuf::RAX, insn.op1_register()) {
                    return EmitResult::Unsupported;
                }
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                match width {
                    8 => self.code.load_r64(CodeBuf::RCX, ptr, 0),
                    4 => self.code.load_r32(CodeBuf::RCX, ptr, 0),
                    2 => self.code.load_u16_zext(CodeBuf::RCX, ptr, 0),
                    _ => self.code.load_u8_zext(CodeBuf::RCX, ptr, 0),
                }
                match width {
                    8 => self.code.test_r64_r64(CodeBuf::RAX, CodeBuf::RCX),
                    4 => self.code.test_r32_r32(CodeBuf::RAX, CodeBuf::RCX),
                    2 => {
                        self.code.u8(0x66);
                        self.code.test_r32_r32(CodeBuf::RAX, CodeBuf::RCX);
                    }
                    _ => {
                        self.code.u8(0x84);
                        self.code.u8(0xc0 | (CodeBuf::RAX << 3) | CodeBuf::RCX);
                    }
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // PUSH r / PUSH imm
            Mnemonic::Push if insn.op0_kind() == OpKind::Register || is_imm_kind(insn.op0_kind()) => {
                let step = if is_64 { 8 } else { 4 };
                self.emit_save_flags();
                if insn.op0_kind() == OpKind::Register {
                    if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register()) {
                        return EmitResult::Unsupported;
                    }
                } else {
                    self.code.mov_r64_imm64(CodeBuf::RAX, insn.immediate(0));
                }
                let sp_off = OFF_REGS + (REG_RSP as i32) * 8;
                self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, sp_off);
                self.code.alu_r64_imm32(5, CodeBuf::RCX, step); // sub rsp, step
                if !is_64 {
                    self.code.mov_r32_r32_zext(CodeBuf::RCX, CodeBuf::RCX);
                }
                self.code.mov_r64_r64(CodeBuf::RDX, CodeBuf::RCX);
                let ptr_reg = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                if is_64 {
                    self.code.store_r64(ptr_reg, 0, CodeBuf::RAX);
                } else {
                    self.code.store_r32(ptr_reg, 0, CodeBuf::RAX);
                }
                self.code.store_r64(CodeBuf::R12, sp_off, CodeBuf::RDX);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // POP r (or segment register in flat user mode: advance stack)
            Mnemonic::Pop if insn.op0_kind() == OpKind::Register => {
                let reg = insn.op0_register();
                let is_seg = matches!(
                    reg,
                    Register::ES
                        | Register::CS
                        | Register::SS
                        | Register::DS
                        | Register::FS
                        | Register::GS
                );
                let step = if is_64 { 8 } else { 4 };
                self.emit_save_flags();
                let sp_off = OFF_REGS + (REG_RSP as i32) * 8;
                self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, sp_off);
                self.code.mov_r64_r64(CodeBuf::RDX, CodeBuf::RCX);
                self.code.alu_r64_imm32(0, CodeBuf::RDX, step); // add rsp, step
                if !is_64 {
                    self.code.mov_r32_r32_zext(CodeBuf::RDX, CodeBuf::RDX);
                }
                let ptr_reg = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                if is_seg {
                    self.code.store_r64(CodeBuf::R12, sp_off, CodeBuf::RDX);
                } else {
                    if is_64 {
                        self.code.load_r64(CodeBuf::RAX, ptr_reg, 0);
                    } else {
                        self.code.load_r32(CodeBuf::RAX, ptr_reg, 0);
                    }
                    self.code.store_r64(CodeBuf::R12, sp_off, CodeBuf::RDX);
                    if !self.emit_store_reg(reg, CodeBuf::RAX) {
                        return EmitResult::Unsupported;
                    }
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // ALU r, [mem]
            _ if alu_op_code(m).is_some()
                && insn.op0_kind() == OpKind::Register
                && insn.op1_kind() == OpKind::Memory =>
            {
                let (op, _) = alu_op_code(m).unwrap();
                let Some((_, width, _)) = map_gpr(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                self.emit_save_flags();
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let ptr_reg = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                match width {
                    8 => self.code.load_r64(CodeBuf::RDX, ptr_reg, 0),
                    4 => self.code.load_r32(CodeBuf::RDX, ptr_reg, 0),
                    2 => self.code.load_u16_zext(CodeBuf::RDX, ptr_reg, 0),
                    _ => self.code.load_u8_zext(CodeBuf::RDX, ptr_reg, 0),
                }
                if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register()) {
                    return EmitResult::Unsupported;
                }
                match width {
                    8 => self.code.alu_r64_r64(op, CodeBuf::RAX, CodeBuf::RDX),
                    4 => self.code.alu_r32_r32(op, CodeBuf::RAX, CodeBuf::RDX),
                    2 => {
                        self.code.u8(0x66);
                        self.code.alu_r32_r32(op, CodeBuf::RAX, CodeBuf::RDX);
                    }
                    _ => {
                        self.code.u8(op - 1);
                        self.code.u8(0xc0 | (CodeBuf::RDX << 3) | CodeBuf::RAX);
                    }
                }
                if m != Mnemonic::Cmp {
                    self.emit_store_reg(insn.op0_register(), CodeBuf::RAX);
                }
                EmitResult::Continue
            }

            // ALU [mem], r (1, 2, 4, 8 bytes)
            _ if alu_op_code(m).is_some()
                && insn.op0_kind() == OpKind::Memory
                && insn.op1_kind() == OpKind::Register =>
            {
                let (op, _) = alu_op_code(m).unwrap();
                let Some((_, width, _)) = map_gpr(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                self.emit_save_flags();
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let ptr_reg = self.emit_tlb_addr_check(CodeBuf::RCX, m != Mnemonic::Cmp, cur_ip, retired);
                match width {
                    8 => self.code.load_r64(CodeBuf::RAX, ptr_reg, 0),
                    4 => self.code.load_r32(CodeBuf::RAX, ptr_reg, 0),
                    2 => self.code.load_u16_zext(CodeBuf::RAX, ptr_reg, 0),
                    1 => self.code.load_u8_zext(CodeBuf::RAX, ptr_reg, 0),
                    _ => return EmitResult::Unsupported,
                }
                if !self.emit_load_reg(CodeBuf::RDX, insn.op1_register()) {
                    return EmitResult::Unsupported;
                }
                match width {
                    8 => self.code.alu_r64_r64(op, CodeBuf::RAX, CodeBuf::RDX),
                    4 => self.code.alu_r32_r32(op, CodeBuf::RAX, CodeBuf::RDX),
                    2 => {
                        self.code.u8(0x66);
                        self.code.alu_r32_r32(op, CodeBuf::RAX, CodeBuf::RDX);
                    }
                    1 => {
                        // byte ALU opcode is word_op - 1 (0x00, 0x08, 0x20, 0x28, 0x30, 0x38)
                        self.code.u8(op - 1);
                        self.code.u8(0xc0 | (CodeBuf::RDX << 3) | CodeBuf::RAX);
                    }
                    _ => return EmitResult::Unsupported,
                }
                if m != Mnemonic::Cmp {
                    match width {
                        8 => self.code.store_r64(ptr_reg, 0, CodeBuf::RAX),
                        4 => self.code.store_r32(ptr_reg, 0, CodeBuf::RAX),
                        2 => self.code.store_u16(ptr_reg, 0, CodeBuf::RAX),
                        1 => self.code.store_u8(ptr_reg, 0, CodeBuf::RAX),
                        _ => unreachable!(),
                    }
                }
                EmitResult::Continue
            }

            // ALU [mem], imm (1, 2, 4, 8 bytes)
            _ if alu_op_code(m).is_some()
                && insn.op0_kind() == OpKind::Memory
                && is_imm_kind(insn.op1_kind()) =>
            {
                let (_, ext) = alu_op_code(m).unwrap();
                let width = insn.memory_size().size();
                if !matches!(width, 1 | 2 | 4 | 8) {
                    return EmitResult::Unsupported;
                }
                let imm = insn.immediate(1) as i64;
                self.emit_save_flags();
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let ptr_reg = self.emit_tlb_addr_check(CodeBuf::RCX, m != Mnemonic::Cmp, cur_ip, retired);
                match width {
                    8 => {
                        self.code.load_r64(CodeBuf::RAX, ptr_reg, 0);
                        self.code.alu_r64_imm32(ext, CodeBuf::RAX, imm as i32);
                    }
                    4 => {
                        self.code.load_r32(CodeBuf::RAX, ptr_reg, 0);
                        self.code.alu_r32_imm32(ext, CodeBuf::RAX, imm as i32);
                    }
                    2 => {
                        self.code.load_u16_zext(CodeBuf::RAX, ptr_reg, 0);
                        self.code.u8(0x66);
                        self.code.u8(0x81);
                        self.code.u8(0xc0 | (ext << 3) | CodeBuf::RAX);
                        self.code.bytes(&(imm as u16).to_le_bytes());
                    }
                    1 => {
                        self.code.load_u8_zext(CodeBuf::RAX, ptr_reg, 0);
                        self.code.u8(0x80);
                        self.code.u8(0xc0 | (ext << 3) | CodeBuf::RAX);
                        self.code.u8(imm as u8);
                    }
                    _ => unreachable!(),
                }
                if m != Mnemonic::Cmp {
                    match width {
                        8 => self.code.store_r64(ptr_reg, 0, CodeBuf::RAX),
                        4 => self.code.store_r32(ptr_reg, 0, CodeBuf::RAX),
                        2 => self.code.store_u16(ptr_reg, 0, CodeBuf::RAX),
                        1 => self.code.store_u8(ptr_reg, 0, CodeBuf::RAX),
                        _ => unreachable!(),
                    }
                }
                EmitResult::Continue
            }

            // SHL / SHR / SAR r, imm8 (1, 2, 4, 8 bytes)
            Mnemonic::Shl | Mnemonic::Sal | Mnemonic::Shr | Mnemonic::Sar
                if insn.op0_kind() == OpKind::Register && is_imm_kind(insn.op1_kind()) =>
            {
                let Some((_, width, _)) = map_gpr(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let count = (insn.immediate(1) as u8) & if width == 8 { 63 } else { 31 };
                if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register()) {
                    return EmitResult::Unsupported;
                }
                let ext = match m {
                    Mnemonic::Shl | Mnemonic::Sal => 0xe0,
                    Mnemonic::Shr => 0xe8,
                    _ => 0xf8,
                };
                match width {
                    8 => {
                        self.code.u8(0x48);
                        self.code.u8(0xc1);
                        self.code.u8(ext | CodeBuf::RAX);
                        self.code.u8(count);
                    }
                    4 => {
                        self.code.u8(0xc1);
                        self.code.u8(ext | CodeBuf::RAX);
                        self.code.u8(count);
                    }
                    2 => {
                        self.code.u8(0x66);
                        self.code.u8(0xc1);
                        self.code.u8(ext | CodeBuf::RAX);
                        self.code.u8(count);
                    }
                    1 => {
                        self.code.u8(0xc0);
                        self.code.u8(ext | CodeBuf::RAX);
                        self.code.u8(count);
                    }
                    _ => return EmitResult::Unsupported,
                }
                self.emit_save_flags();
                self.emit_store_reg(insn.op0_register(), CodeBuf::RAX);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // SHL / SHR / SAR r, cl (1, 2, 4, 8 bytes)
            Mnemonic::Shl | Mnemonic::Sal | Mnemonic::Shr | Mnemonic::Sar
                if insn.op0_kind() == OpKind::Register && insn.op1_kind() == OpKind::Register =>
            {
                let Some((_, width, _)) = map_gpr(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register()) {
                    return EmitResult::Unsupported;
                }
                self.code.load_u8_zext(CodeBuf::RCX, CodeBuf::R12, OFF_REGS + 8); // CL
                let ext = match m {
                    Mnemonic::Shl | Mnemonic::Sal => 0xe0,
                    Mnemonic::Shr => 0xe8,
                    _ => 0xf8,
                };
                match width {
                    8 => {
                        self.code.u8(0x48);
                        self.code.u8(0xd3);
                        self.code.u8(ext | CodeBuf::RAX);
                    }
                    4 => {
                        self.code.u8(0xd3);
                        self.code.u8(ext | CodeBuf::RAX);
                    }
                    2 => {
                        self.code.u8(0x66);
                        self.code.u8(0xd3);
                        self.code.u8(ext | CodeBuf::RAX);
                    }
                    1 => {
                        self.code.u8(0xd2);
                        self.code.u8(ext | CodeBuf::RAX);
                    }
                    _ => return EmitResult::Unsupported,
                }
                self.emit_save_flags();
                self.emit_store_reg(insn.op0_register(), CodeBuf::RAX);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // XCHG r, r
            Mnemonic::Xchg
                if insn.op0_kind() == OpKind::Register && insn.op1_kind() == OpKind::Register =>
            {
                let Some((_, width, _)) = map_gpr(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                if width != 4 && width != 8 && width != 2 && width != 1 {
                    return EmitResult::Unsupported;
                }
                if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register())
                    || !self.emit_load_reg(CodeBuf::RCX, insn.op1_register())
                {
                    return EmitResult::Unsupported;
                }
                self.emit_store_reg(insn.op0_register(), CodeBuf::RCX);
                self.emit_store_reg(insn.op1_register(), CodeBuf::RAX);
                EmitResult::Continue
            }

            // POP [mem]
            Mnemonic::Pop if insn.op0_kind() == OpKind::Memory => {
                let step = if is_64 { 8 } else { 4 };
                self.emit_save_flags();
                let sp_off = OFF_REGS + (REG_RSP as i32) * 8;
                self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, sp_off);
                self.code.mov_r64_r64(CodeBuf::RDX, CodeBuf::RCX);
                self.code.alu_r64_imm32(0, CodeBuf::RDX, step);
                if !is_64 {
                    self.code.mov_r32_r32_zext(CodeBuf::RDX, CodeBuf::RDX);
                }
                let src_ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                if is_64 {
                    self.code.load_r64(CodeBuf::RAX, src_ptr, 0);
                } else {
                    self.code.load_r32(CodeBuf::RAX, src_ptr, 0);
                }
                // Update RSP before evaluating [mem] (Intel SDM POP m semantics).
                self.code.store_r64(CodeBuf::R12, sp_off, CodeBuf::RDX);
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let dst_ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                if is_64 {
                    self.code.store_r64(dst_ptr, 0, CodeBuf::RAX);
                } else {
                    self.code.store_r32(dst_ptr, 0, CodeBuf::RAX);
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // MOVZX r, r/mem
            Mnemonic::Movzx if insn.op0_kind() == OpKind::Register => {
                let Some((_, dst_w, _)) = map_gpr(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                if dst_w < 2 {
                    return EmitResult::Unsupported;
                }
                if insn.op1_kind() == OpKind::Register {
                    let Some((_, src_w, _)) = map_gpr(insn.op1_register()) else {
                        return EmitResult::Unsupported;
                    };
                    if !self.emit_load_reg(CodeBuf::RAX, insn.op1_register()) {
                        return EmitResult::Unsupported;
                    }
                    match src_w {
                        1 => {
                            self.code.u8(0x0f);
                            self.code.u8(0xb6);
                            self.code.u8(0xc0); // movzx eax, al
                        }
                        2 => {
                            self.code.u8(0x0f);
                            self.code.u8(0xb7);
                            self.code.u8(0xc0); // movzx eax, ax
                        }
                        _ => return EmitResult::Unsupported,
                    }
                } else if insn.op1_kind() == OpKind::Memory {
                    let src_w = insn.memory_size().size();
                    self.emit_save_flags();
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr_reg = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    match src_w {
                        1 => self.code.load_u8_zext(CodeBuf::RAX, ptr_reg, 0),
                        2 => self.code.load_u16_zext(CodeBuf::RAX, ptr_reg, 0),
                        _ => return EmitResult::Unsupported,
                    }
                    self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                    self.code.load_flags(CodeBuf::R10);
                } else {
                    return EmitResult::Unsupported;
                }
                self.emit_store_reg(insn.op0_register(), CodeBuf::RAX);
                EmitResult::Continue
            }

            // ADC / SBB r, r
            Mnemonic::Adc | Mnemonic::Sbb
                if insn.op0_kind() == OpKind::Register && insn.op1_kind() == OpKind::Register =>
            {
                let Some((_, width, _)) = map_gpr(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                if width != 4 && width != 8 {
                    return EmitResult::Unsupported;
                }
                let op = if m == Mnemonic::Adc { 0x11 } else { 0x19 };
                if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register())
                    || !self.emit_load_reg(CodeBuf::RCX, insn.op1_register())
                {
                    return EmitResult::Unsupported;
                }
                if width == 8 {
                    self.code.alu_r64_r64(op, CodeBuf::RAX, CodeBuf::RCX);
                } else {
                    self.code.alu_r32_r32(op, CodeBuf::RAX, CodeBuf::RCX);
                }
                self.emit_save_flags();
                self.emit_store_reg(insn.op0_register(), CodeBuf::RAX);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }


            // DIV r (unsigned 32/64-bit)
            Mnemonic::Div if insn.op0_kind() == OpKind::Register => {
                let Some((_, width, _)) = map_gpr(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                if width != 4 && width != 8 {
                    return EmitResult::Unsupported;
                }
                if !self.emit_load_reg(CodeBuf::RCX, insn.op0_register()) {
                    return EmitResult::Unsupported;
                }
                // Guard div-by-zero cleanly -> ExitReason::Fault
                self.code.test_r64_r64(CodeBuf::RCX, CodeBuf::RCX);
                let ok = self.code.jcc_rel32_slot(0x5); // jne ok
                self.emit_count_add(retired as i32);
                self.emit_exit_imm(cur_ip, ExitReason::Fault);
                let ok_pos = self.code.len();
                self.code.patch_rel32(ok, ok_pos);
                self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_REGS + 0); // EAX/RAX
                self.code.load_r64(CodeBuf::RDX, CodeBuf::R12, OFF_REGS + 16); // EDX/RDX
                if width == 8 {
                    self.code.u8(0x48);
                    self.code.u8(0xf7);
                    self.code.u8(0xf1); // div rcx
                    self.code.store_r64(CodeBuf::R12, OFF_REGS + 0, CodeBuf::RAX);
                    self.code.store_r64(CodeBuf::R12, OFF_REGS + 16, CodeBuf::RDX);
                } else {
                    self.code.u8(0xf7);
                    self.code.u8(0xf1); // div ecx
                    self.code.mov_r32_r32_zext(CodeBuf::RAX, CodeBuf::RAX);
                    self.code.mov_r32_r32_zext(CodeBuf::RDX, CodeBuf::RDX);
                    self.code.store_r64(CodeBuf::R12, OFF_REGS + 0, CodeBuf::RAX);
                    self.code.store_r64(CodeBuf::R12, OFF_REGS + 16, CodeBuf::RDX);
                }
                EmitResult::Continue
            }

            // POPFD / POPFQ
            Mnemonic::Popfd | Mnemonic::Popfq => {
                let step = if is_64 { 8 } else { 4 };
                let sp_off = OFF_REGS + (REG_RSP as i32) * 8;
                self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, sp_off);
                self.code.mov_r64_r64(CodeBuf::RDX, CodeBuf::RCX);
                self.code.alu_r64_imm32(0, CodeBuf::RDX, step);
                if !is_64 {
                    self.code.mov_r32_r32_zext(CodeBuf::RDX, CodeBuf::RDX);
                }
                let ptr_reg = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                if is_64 {
                    self.code.load_r64(CodeBuf::RAX, ptr_reg, 0);
                } else {
                    self.code.load_r32(CodeBuf::RAX, ptr_reg, 0);
                }
                self.code.store_r64(CodeBuf::R12, sp_off, CodeBuf::RDX);
                // Keep bit 1 set and the arithmetic + system flags (including
                // TF, which the runner turns into single-step traps); mask out
                // the high flags that would disturb the host CPU.
                self.code.alu_r64_imm32(4, CodeBuf::RAX, 0x0000_0fd5);
                self.code.alu_r64_imm32(1, CodeBuf::RAX, 0x2);
                self.code.store_r64(CodeBuf::R12, OFF_RFLAGS, CodeBuf::RAX);
                // The trap flag stays in the guest flags for the runner to
                // single-step on, but must not reach the host CPU.
                // A `popf` that raises TF traps right after itself: exit before
                // the host flags are reloaded (the exit path does not need them).
                self.code.mov_r64_r64(CodeBuf::RDX, CodeBuf::RAX);
                self.code.alu_r64_imm32(4, CodeBuf::RDX, 0x100);
                self.code.alu_r64_imm32(4, CodeBuf::RAX, !0x100);
                self.code.test_r64_r64(CodeBuf::RDX, CodeBuf::RDX);
                let no_trap = self.code.jcc_rel32_slot(0x4); // je
                self.code.store_m32_imm32(
                    CodeBuf::R12,
                    OFF_EXIT,
                    ExitReason::Fault as u32,
                );
                self.emit_count_add((retired + 1) as i32);
                self.emit_store_rip(next_ip);
                self.emit_jmp_epilogue();
                let no_trap_pos = self.code.len();
                self.code.patch_rel32(no_trap, no_trap_pos);
                self.code.load_flags(CodeBuf::RAX);
                EmitResult::Continue
            }

            // BT r, r/imm
            Mnemonic::Bt if insn.op0_kind() == OpKind::Register => {
                let Some((_, width, _)) = map_gpr(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                if !matches!(width, 2 | 4 | 8) {
                    return EmitResult::Unsupported;
                }
                if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register()) {
                    return EmitResult::Unsupported;
                }
                if insn.op1_kind() == OpKind::Register {
                    if !self.emit_load_reg(CodeBuf::RCX, insn.op1_register()) {
                        return EmitResult::Unsupported;
                    }
                    match width {
                        8 => self.code.u8(0x48),
                        // 16-bit form: `bt ax, cx`
                        2 => self.code.u8(0x66),
                        _ => {}
                    }
                    self.code.u8(0x0f);
                    self.code.u8(0xa3);
                    self.code.u8(0xc8); // bt eax, ecx
                } else if is_imm_kind(insn.op1_kind()) {
                    let bit = insn.immediate(1) as u8;
                    match width {
                        8 => self.code.u8(0x48),
                        2 => self.code.u8(0x66),
                        _ => {}
                    }
                    self.code.u8(0x0f);
                    self.code.u8(0xba);
                    self.code.u8(0xe0); // bt eax, imm8
                    self.code.u8(bit);
                } else {
                    return EmitResult::Unsupported;
                }
                EmitResult::Continue
            }

            // XORPS / PXOR xmm, xmm
            Mnemonic::Xorps | Mnemonic::Pxor
                if insn.op0_kind() == OpKind::Register && insn.op1_kind() == OpKind::Register =>
            {
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let d_off = OFF_XMM + (d as i32) * 16;
                let s_off = OFF_XMM + (s as i32) * 16;
                if d == s {
                    self.code.store_m64_imm32(CodeBuf::R12, d_off, 0);
                    self.code.store_m64_imm32(CodeBuf::R12, d_off + 8, 0);
                } else {
                    self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, d_off);
                    self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, s_off);
                    self.code.alu_r64_r64(0x31, CodeBuf::RAX, CodeBuf::RCX);
                    self.code.store_r64(CodeBuf::R12, d_off, CodeBuf::RAX);
                    self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, d_off + 8);
                    self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, s_off + 8);
                    self.code.alu_r64_r64(0x31, CodeBuf::RAX, CodeBuf::RCX);
                    self.code.store_r64(CodeBuf::R12, d_off + 8, CodeBuf::RAX);
                }
                EmitResult::Continue
            }

            // MOVD xmm, r32 or MOVD r32, xmm
            Mnemonic::Movd
                if insn.op0_kind() == OpKind::Register && insn.op1_kind() == OpKind::Register =>
            {
                if let Some(x) = map_xmm(insn.op0_register()) {
                    if !self.emit_load_reg(CodeBuf::RAX, insn.op1_register()) {
                        return EmitResult::Unsupported;
                    }
                    let x_off = OFF_XMM + (x as i32) * 16;
                    self.code.store_r64(CodeBuf::R12, x_off, CodeBuf::RAX);
                    self.code.store_m64_imm32(CodeBuf::R12, x_off + 8, 0);
                    EmitResult::Continue
                } else if let Some(x) = map_xmm(insn.op1_register()) {
                    let x_off = OFF_XMM + (x as i32) * 16;
                    self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, x_off);
                    if !self.emit_store_reg(insn.op0_register(), CodeBuf::RAX) {
                        return EmitResult::Unsupported;
                    }
                    EmitResult::Continue
                } else {
                    EmitResult::Unsupported
                }
            }

            // STOSB / STOSW / STOSD (single or REP, assumes DF=0)
            Mnemonic::Stosb | Mnemonic::Stosw | Mnemonic::Stosd | Mnemonic::Stosq
                if !insn.has_repne_prefix() && is_string_dest(insn.op0_kind()) =>
            {
                let width = match m {
                    Mnemonic::Stosq => 8,
                    Mnemonic::Stosd => 4,
                    Mnemonic::Stosw => 2,
                    _ => 1,
                };
                self.emit_save_flags();
                if insn.has_rep_prefix() {
                    // One iteration per loop step inside the block: check ECX == 0 first.
                    self.code.load_r64(CodeBuf::R11, CodeBuf::R12, OFF_REGS + 8); // ECX/RCX
                    if !is_64 {
                        self.code.mov_r32_r32_zext(CodeBuf::R11, CodeBuf::R11);
                    }
                    let loop_top = self.code.len();
                    self.code.test_r64_r64(CodeBuf::R11, CodeBuf::R11);
                    let done = self.code.jcc_rel32_slot(0x4); // je done
                    self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, OFF_REGS + 7 * 8); // RDI
                    if !is_64 {
                        self.code.mov_r32_r32_zext(CodeBuf::RCX, CodeBuf::RCX);
                    }
                    self.code.mov_r64_r64(CodeBuf::RDX, CodeBuf::RCX);
                    self.code.alu_r64_imm32(0, CodeBuf::RDX, width);
                    if !is_64 {
                        self.code.mov_r32_r32_zext(CodeBuf::RDX, CodeBuf::RDX);
                    }
                    let ptr_reg = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                    if width == 8 {
                        self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_REGS);
                    } else {
                        self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, OFF_REGS);
                    }
                    match width {
                        8 => self.code.store_r64(ptr_reg, 0, CodeBuf::RAX),
                        4 => self.code.store_r32(ptr_reg, 0, CodeBuf::RAX),
                        2 => self.code.store_u16(ptr_reg, 0, CodeBuf::RAX),
                        _ => self.code.store_u8(ptr_reg, 0, CodeBuf::RAX),
                    }
                    self.code.store_r64(CodeBuf::R12, OFF_REGS + 7 * 8, CodeBuf::RDX);
                    self.code.alu_r64_imm32(5, CodeBuf::R11, 1);
                    self.code.store_r64(CodeBuf::R12, OFF_REGS + 8, CodeBuf::R11);
                    let back = self.code.jmp_rel32_slot();
                    self.code.patch_rel32(back, loop_top);
                    let done_pos = self.code.len();
                    self.code.patch_rel32(done, done_pos);
                } else {
                    self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, OFF_REGS + 7 * 8);
                    if !is_64 {
                        self.code.mov_r32_r32_zext(CodeBuf::RCX, CodeBuf::RCX);
                    }
                    self.code.mov_r64_r64(CodeBuf::RDX, CodeBuf::RCX);
                    self.code.alu_r64_imm32(0, CodeBuf::RDX, width);
                    if !is_64 {
                        self.code.mov_r32_r32_zext(CodeBuf::RDX, CodeBuf::RDX);
                    }
                    let ptr_reg = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                    if width == 8 {
                        self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_REGS);
                    } else {
                        self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, OFF_REGS);
                    }
                    match width {
                        8 => self.code.store_r64(ptr_reg, 0, CodeBuf::RAX),
                        4 => self.code.store_r32(ptr_reg, 0, CodeBuf::RAX),
                        2 => self.code.store_u16(ptr_reg, 0, CodeBuf::RAX),
                        _ => self.code.store_u8(ptr_reg, 0, CodeBuf::RAX),
                    }
                    self.code.store_r64(CodeBuf::R12, OFF_REGS + 7 * 8, CodeBuf::RDX);
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // MOVSB / MOVSD (single or REP, assumes DF=0)
            Mnemonic::Movsb | Mnemonic::Movsd | Mnemonic::Movsq
                if !insn.has_repne_prefix() && is_string_dest(insn.op0_kind()) =>
            {
                let width = match m {
                    Mnemonic::Movsq => 8,
                    Mnemonic::Movsd => 4,
                    _ => 1,
                };
                self.emit_save_flags();
                let loop_top = if insn.has_rep_prefix() {
                    self.code.load_r64(CodeBuf::R11, CodeBuf::R12, OFF_REGS + 8);
                    if !is_64 {
                        self.code.mov_r32_r32_zext(CodeBuf::R11, CodeBuf::R11);
                    }
                    let top = self.code.len();
                    self.code.test_r64_r64(CodeBuf::R11, CodeBuf::R11);
                    Some((top, self.code.jcc_rel32_slot(0x4)))
                } else {
                    None
                };
                // Load [RSI]
                self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, OFF_REGS + 6 * 8);
                if !is_64 {
                    self.code.mov_r32_r32_zext(CodeBuf::RCX, CodeBuf::RCX);
                }
                let src_ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                match width {
                    8 => self.code.load_r64(CodeBuf::RAX, src_ptr, 0),
                    4 => self.code.load_r32(CodeBuf::RAX, src_ptr, 0),
                    2 => self.code.load_u16_zext(CodeBuf::RAX, src_ptr, 0),
                    _ => self.code.load_u8_zext(CodeBuf::RAX, src_ptr, 0),
                }
                // Store [RDI]
                self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, OFF_REGS + 7 * 8);
                if !is_64 {
                    self.code.mov_r32_r32_zext(CodeBuf::RCX, CodeBuf::RCX);
                }
                let dst_ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                match width {
                    8 => self.code.store_r64(dst_ptr, 0, CodeBuf::RAX),
                    4 => self.code.store_r32(dst_ptr, 0, CodeBuf::RAX),
                    2 => self.code.store_u16(dst_ptr, 0, CodeBuf::RAX),
                    _ => self.code.store_u8(dst_ptr, 0, CodeBuf::RAX),
                }
                // Advance RSI and RDI
                self.code.load_r64(CodeBuf::RDX, CodeBuf::R12, OFF_REGS + 6 * 8);
                self.code.alu_r64_imm32(0, CodeBuf::RDX, width);
                if !is_64 {
                    self.code.mov_r32_r32_zext(CodeBuf::RDX, CodeBuf::RDX);
                }
                self.code.store_r64(CodeBuf::R12, OFF_REGS + 6 * 8, CodeBuf::RDX);
                self.code.load_r64(CodeBuf::RDX, CodeBuf::R12, OFF_REGS + 7 * 8);
                self.code.alu_r64_imm32(0, CodeBuf::RDX, width);
                if !is_64 {
                    self.code.mov_r32_r32_zext(CodeBuf::RDX, CodeBuf::RDX);
                }
                self.code.store_r64(CodeBuf::R12, OFF_REGS + 7 * 8, CodeBuf::RDX);
                if let Some((top, done_slot)) = loop_top {
                    self.code.alu_r64_imm32(5, CodeBuf::R11, 1);
                    self.code.store_r64(CodeBuf::R12, OFF_REGS + 8, CodeBuf::R11);
                    let back = self.code.jmp_rel32_slot();
                    self.code.patch_rel32(back, top);
                    let done_pos = self.code.len();
                    self.code.patch_rel32(done_slot, done_pos);
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // SCASB / SCASW / SCASD / SCASQ (single or REP/REPNE, assumes DF=0)
            Mnemonic::Scasb | Mnemonic::Scasd | Mnemonic::Scasw | Mnemonic::Scasq => {
                let width = match m {
                    Mnemonic::Scasq => 8,
                    Mnemonic::Scasd => 4,
                    Mnemonic::Scasw => 2,
                    _ => 1,
                };
                let repeat = insn.has_rep_prefix() || insn.has_repne_prefix();
                let stop_on_zero = insn.has_repne_prefix();
                self.emit_save_flags();
                let mut loop_top = None;
                let mut done_slot = None;
                if repeat {
                    self.code.load_r64(CodeBuf::R11, CodeBuf::R12, OFF_REGS + 8);
                    if !is_64 {
                        self.code.mov_r32_r32_zext(CodeBuf::R11, CodeBuf::R11);
                    }
                    let top = self.code.len();
                    self.code.test_r64_r64(CodeBuf::R11, CodeBuf::R11);
                    done_slot = Some(self.code.jcc_rel32_slot(0x4)); // je done
                    loop_top = Some(top);
                }
                self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, OFF_REGS + 7 * 8);
                if !is_64 {
                    self.code.mov_r32_r32_zext(CodeBuf::RCX, CodeBuf::RCX);
                }
                self.code.mov_r64_r64(CodeBuf::RDX, CodeBuf::RCX);
                self.code.alu_r64_imm32(0, CodeBuf::RDX, width);
                if !is_64 {
                    self.code.mov_r32_r32_zext(CodeBuf::RDX, CodeBuf::RDX);
                }
                let ptr_reg = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                match width {
                    8 => self.code.load_r64(CodeBuf::RCX, ptr_reg, 0),
                    4 => self.code.load_r32(CodeBuf::RCX, ptr_reg, 0),
                    2 => self.code.load_u16_zext(CodeBuf::RCX, ptr_reg, 0),
                    _ => self.code.load_u8_zext(CodeBuf::RCX, ptr_reg, 0),
                }
                match width {
                    8 => {
                        self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_REGS);
                        self.code.alu_r64_r64(0x39, CodeBuf::RAX, CodeBuf::RCX);
                    }
                    4 => {
                        self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, OFF_REGS);
                        self.code.alu_r32_r32(0x39, CodeBuf::RAX, CodeBuf::RCX);
                    }
                    2 => {
                        self.code.load_u16_zext(CodeBuf::RAX, CodeBuf::R12, OFF_REGS);
                        self.code.u8(0x66);
                        self.code.alu_r32_r32(0x39, CodeBuf::RAX, CodeBuf::RCX);
                    }
                    _ => {
                        self.code.load_u8_zext(CodeBuf::RAX, CodeBuf::R12, OFF_REGS);
                        self.code.u8(0x38);
                        self.code.u8(0xc0 | (CodeBuf::RCX << 3) | CodeBuf::RAX);
                    }
                }
                self.code.store_r64(CodeBuf::R12, OFF_REGS + 7 * 8, CodeBuf::RDX);
                if let (Some(top), Some(done)) = (loop_top, done_slot) {
                    // the compare flags drive the loop condition
                    let stop = self.code.jcc_rel32_slot(if stop_on_zero { 0x4 } else { 0x5 });
                    self.code.alu_r64_imm32(5, CodeBuf::R11, 1);
                    self.code.store_r64(CodeBuf::R12, OFF_REGS + 8, CodeBuf::R11);
                    let back = self.code.jmp_rel32_slot();
                    self.code.patch_rel32(back, top);
                    let stop_pos = self.code.len();
                    self.code.patch_rel32(stop, stop_pos);
                    let done_pos = self.code.len();
                    self.code.patch_rel32(done, done_pos);
                    self.emit_save_flags();
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // PUSH [mem]
            Mnemonic::Push if insn.op0_kind() == OpKind::Memory => {
                let step = if is_64 { 8 } else { 4 };
                self.emit_save_flags();
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let src_ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                if is_64 {
                    self.code.load_r64(CodeBuf::RAX, src_ptr, 0);
                } else {
                    self.code.load_r32(CodeBuf::RAX, src_ptr, 0);
                }
                let sp_off = OFF_REGS + (REG_RSP as i32) * 8;
                self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, sp_off);
                self.code.alu_r64_imm32(5, CodeBuf::RCX, step);
                if !is_64 {
                    self.code.mov_r32_r32_zext(CodeBuf::RCX, CodeBuf::RCX);
                }
                self.code.mov_r64_r64(CodeBuf::RDX, CodeBuf::RCX);
                let dst_ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                if is_64 {
                    self.code.store_r64(dst_ptr, 0, CodeBuf::RAX);
                } else {
                    self.code.store_r32(dst_ptr, 0, CodeBuf::RAX);
                }
                self.code.store_r64(CodeBuf::R12, sp_off, CodeBuf::RDX);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // PUSHAD (32-bit: push EAX, ECX, EDX, EBX, orig ESP, EBP, ESI, EDI)
            Mnemonic::Pushad if !is_64 => {
                self.emit_save_flags();
                let sp_off = OFF_REGS + (REG_RSP as i32) * 8;
                // Check stack space for 32 bytes at [esp - 32] (single TLB check when in same page!)
                self.code.load_r64(CodeBuf::R11, CodeBuf::R12, sp_off); // orig esp
                self.code.mov_r64_r64(CodeBuf::RCX, CodeBuf::R11);
                self.code.alu_r64_imm32(5, CodeBuf::RCX, 32);
                self.code.mov_r32_r32_zext(CodeBuf::RCX, CodeBuf::RCX);
                self.code.mov_r64_r64(CodeBuf::RDX, CodeBuf::RCX); // new esp
                // Push in order: EAX(+28), ECX(+24), EDX(+20), EBX(+16), origESP(+12), EBP(+8), ESI(+4), EDI(+0)
                let order: [(i32, i32); 8] = [
                    (0, 28),
                    (1, 24),
                    (2, 20),
                    (3, 16),
                    (-1, 12), // orig esp in R11
                    (5, 8),
                    (6, 4),
                    (7, 0),
                ];
                let ptr_reg = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                for (reg_i, disp) in order {
                    if reg_i < 0 {
                        self.code.store_r32(ptr_reg, disp, CodeBuf::R11);
                    } else {
                        self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, OFF_REGS + reg_i * 8);
                        self.code.store_r32(ptr_reg, disp, CodeBuf::RAX);
                    }
                }
                self.code.store_r64(CodeBuf::R12, sp_off, CodeBuf::RDX);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // PUSHFD / PUSHFQ
            Mnemonic::Pushfd | Mnemonic::Pushfq => {
                let step = if is_64 { 8 } else { 4 };
                self.emit_save_flags();
                self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_RFLAGS);
                let sp_off = OFF_REGS + (REG_RSP as i32) * 8;
                self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, sp_off);
                self.code.alu_r64_imm32(5, CodeBuf::RCX, step);
                if !is_64 {
                    self.code.mov_r32_r32_zext(CodeBuf::RCX, CodeBuf::RCX);
                }
                self.code.mov_r64_r64(CodeBuf::RDX, CodeBuf::RCX);
                let ptr_reg = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                if is_64 {
                    self.code.store_r64(ptr_reg, 0, CodeBuf::RAX);
                } else {
                    self.code.store_r32(ptr_reg, 0, CodeBuf::RAX);
                }
                self.code.store_r64(CodeBuf::R12, sp_off, CodeBuf::RDX);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // JMP [mem]
            Mnemonic::Jmp if insn.op0_kind() == OpKind::Memory => {
                self.emit_save_flags();
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let ptr_reg = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                if is_64 {
                    self.code.load_r64(CodeBuf::RAX, ptr_reg, 0);
                } else {
                    self.code.load_r32(CodeBuf::RAX, ptr_reg, 0);
                }
                self.emit_count_add((retired + 1) as i32);
                self.code.store_r64(CodeBuf::R12, OFF_RIP, CodeBuf::RAX);
                self.emit_jmp_epilogue();
                EmitResult::Terminated
            }

            // CALL [mem]
            Mnemonic::Call if insn.op0_kind() == OpKind::Memory => {
                let step = if is_64 { 8 } else { 4 };
                self.emit_save_flags();
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let src_ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                if is_64 {
                    self.code.load_r64(CodeBuf::R11, src_ptr, 0);
                } else {
                    self.code.load_r32(CodeBuf::R11, src_ptr, 0);
                }
                let sp_off = OFF_REGS + (REG_RSP as i32) * 8;
                self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, sp_off);
                self.code.alu_r64_imm32(5, CodeBuf::RCX, step);
                if !is_64 {
                    self.code.mov_r32_r32_zext(CodeBuf::RCX, CodeBuf::RCX);
                }
                self.code.mov_r64_r64(CodeBuf::RDX, CodeBuf::RCX);
                let dst_ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                self.code.mov_r64_imm64(CodeBuf::RAX, next_ip);
                if is_64 {
                    self.code.store_r64(dst_ptr, 0, CodeBuf::RAX);
                } else {
                    self.code.store_r32(dst_ptr, 0, CodeBuf::RAX);
                }
                self.code.store_r64(CodeBuf::R12, sp_off, CodeBuf::RDX);
                self.emit_count_add((retired + 1) as i32);
                self.code.store_r64(CodeBuf::R12, OFF_RIP, CodeBuf::R11);
                self.emit_jmp_epilogue();
                EmitResult::Terminated
            }

            // JMP rel
            Mnemonic::Jmp if insn.is_jmp_short_or_near() => {
                let target = insn.near_branch_target();
                self.emit_count_add((retired + 1) as i32);
                self.emit_save_flags();
                self.emit_store_rip(target);
                let slot = self.code.jmp_rel32_slot();
                unsafe {
                    self.code.patch_rel32_ptr(slot, self.epilogue_ptr);
                }
                exits.push(ChainSite {
                    slot_off: slot,
                    target_pc: target,
                });
                EmitResult::Terminated
            }

            // POPAD (32-bit: pop EDI, ESI, EBP, skip, EBX, EDX, ECX, EAX)
            Mnemonic::Popad if !is_64 => {
                self.emit_save_flags();
                let sp_off = OFF_REGS + (REG_RSP as i32) * 8;
                self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, sp_off);
                self.code.mov_r64_r64(CodeBuf::RDX, CodeBuf::RCX);
                self.code.alu_r64_imm32(0, CodeBuf::RDX, 32);
                self.code.mov_r32_r32_zext(CodeBuf::RDX, CodeBuf::RDX);
                let ptr_reg = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                let order: [(i32, i32); 7] = [
                    (7, 0),  // EDI
                    (6, 4),  // ESI
                    (5, 8),  // EBP
                    (3, 16), // EBX
                    (2, 20), // EDX
                    (1, 24), // ECX
                    (0, 28), // EAX
                ];
                for (reg_i, disp) in order {
                    self.code.load_r32(CodeBuf::RAX, ptr_reg, disp);
                    self.code.store_r64(CodeBuf::R12, OFF_REGS + reg_i * 8, CodeBuf::RAX);
                }
                self.code.store_r64(CodeBuf::R12, sp_off, CodeBuf::RDX);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // JMP r
            Mnemonic::Jmp if insn.op0_kind() == OpKind::Register => {
                if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register()) {
                    return EmitResult::Unsupported;
                }
                self.emit_count_add((retired + 1) as i32);
                self.emit_save_flags();
                self.code.store_r64(CodeBuf::R12, OFF_RIP, CodeBuf::RAX);
                self.emit_jmp_epilogue();
                EmitResult::Terminated
            }

            // Jcc rel
            _ if jcc_code(m).is_some() => {
                let cc = jcc_code(m).unwrap();
                let target = insn.near_branch_target();
                let taken = self.code.jcc_rel32_slot(cc);

                // Not-taken path:
                self.emit_count_add((retired + 1) as i32);
                self.emit_save_flags();
                self.emit_store_rip(next_ip);
                let nt_slot = self.code.jmp_rel32_slot();
                unsafe {
                    self.code.patch_rel32_ptr(nt_slot, self.epilogue_ptr);
                }
                exits.push(ChainSite {
                    slot_off: nt_slot,
                    target_pc: next_ip,
                });

                // Taken path:
                let t_pos = self.code.len();
                self.code.patch_rel32(taken, t_pos);
                self.emit_count_add((retired + 1) as i32);
                self.emit_save_flags();
                self.emit_store_rip(target);
                let t_slot = self.code.jmp_rel32_slot();
                unsafe {
                    self.code.patch_rel32_ptr(t_slot, self.epilogue_ptr);
                }
                exits.push(ChainSite {
                    slot_off: t_slot,
                    target_pc: target,
                });
                EmitResult::Terminated
            }

            // CALL rel
            Mnemonic::Call if insn.is_call_near() => {
                let target = insn.near_branch_target();
                let step = if is_64 { 8 } else { 4 };
                self.emit_save_flags();
                let sp_off = OFF_REGS + (REG_RSP as i32) * 8;
                self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, sp_off);
                self.code.alu_r64_imm32(5, CodeBuf::RCX, step);
                if !is_64 {
                    self.code.mov_r32_r32_zext(CodeBuf::RCX, CodeBuf::RCX);
                }
                self.code.mov_r64_r64(CodeBuf::RDX, CodeBuf::RCX);
                let ptr_reg = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                self.code.mov_r64_imm64(CodeBuf::RAX, next_ip);
                if is_64 {
                    self.code.store_r64(ptr_reg, 0, CodeBuf::RAX);
                } else {
                    self.code.store_r32(ptr_reg, 0, CodeBuf::RAX);
                }
                self.code.store_r64(CodeBuf::R12, sp_off, CodeBuf::RDX);
                self.emit_count_add((retired + 1) as i32);
                self.emit_store_rip(target);
                let slot = self.code.jmp_rel32_slot();
                unsafe {
                    self.code.patch_rel32_ptr(slot, self.epilogue_ptr);
                }
                exits.push(ChainSite {
                    slot_off: slot,
                    target_pc: target,
                });
                EmitResult::Terminated
            }

            // RET / RET imm16
            Mnemonic::Ret => {
                let step = if is_64 { 8 } else { 4 };
                let extra = if insn.op_count() == 1 && is_imm_kind(insn.op0_kind()) {
                    insn.immediate(0) as i32
                } else {
                    0
                };
                self.emit_save_flags();
                let sp_off = OFF_REGS + (REG_RSP as i32) * 8;
                self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, sp_off);
                self.code.mov_r64_r64(CodeBuf::RDX, CodeBuf::RCX);
                self.code.alu_r64_imm32(0, CodeBuf::RDX, step + extra);
                if !is_64 {
                    self.code.mov_r32_r32_zext(CodeBuf::RDX, CodeBuf::RDX);
                }
                let ptr_reg = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                if is_64 {
                    self.code.load_r64(CodeBuf::RAX, ptr_reg, 0);
                } else {
                    self.code.load_r32(CodeBuf::RAX, ptr_reg, 0);
                }
                self.code.store_r64(CodeBuf::R12, sp_off, CodeBuf::RDX);
                self.emit_count_add((retired + 1) as i32);
                self.code.store_r64(CodeBuf::R12, OFF_RIP, CodeBuf::RAX);
                self.emit_jmp_epilogue();
                EmitResult::Terminated
            }


            // CMC / CLC / STC / CLD / STD
            Mnemonic::Cmc => {
                self.code.u8(0xf5);
                EmitResult::Continue
            }
            Mnemonic::Clc => {
                self.code.u8(0xf8);
                EmitResult::Continue
            }
            Mnemonic::Stc => {
                self.code.u8(0xf9);
                EmitResult::Continue
            }
            Mnemonic::Cld => {
                self.code.u8(0xfc);
                EmitResult::Continue
            }
            Mnemonic::Std => {
                self.code.u8(0xfd);
                EmitResult::Continue
            }

            // CDQ / CQO (sign-extend EAX->EDX:EAX or RAX->RDX:RAX)
            Mnemonic::Cdq => {
                self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, OFF_REGS);
                self.code.u8(0x99);
                self.code.mov_r32_r32_zext(CodeBuf::RDX, CodeBuf::RDX);
                self.code.store_r64(CodeBuf::R12, OFF_REGS + 16, CodeBuf::RDX);
                EmitResult::Continue
            }
            Mnemonic::Cqo if is_64 => {
                self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_REGS);
                self.code.u8(0x48);
                self.code.u8(0x99);
                self.code.store_r64(CodeBuf::R12, OFF_REGS + 16, CodeBuf::RDX);
                EmitResult::Continue
            }

            // LOOP rel
            Mnemonic::Loop => {
                let target = insn.near_branch_target();
                // Preserve flags across dec ecx!
                self.emit_save_flags();
                if is_64 {
                    self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, OFF_REGS + 8);
                    self.code.alu_r64_imm32(5, CodeBuf::RCX, 1);
                    self.code.store_r64(CodeBuf::R12, OFF_REGS + 8, CodeBuf::RCX);
                    self.code.test_r64_r64(CodeBuf::RCX, CodeBuf::RCX);
                } else {
                    self.code.load_r32(CodeBuf::RCX, CodeBuf::R12, OFF_REGS + 8);
                    self.code.alu_r32_imm32(5, CodeBuf::RCX, 1);
                    self.code.mov_r32_r32_zext(CodeBuf::RCX, CodeBuf::RCX);
                    self.code.store_r64(CodeBuf::R12, OFF_REGS + 8, CodeBuf::RCX);
                    self.code.test_r32_r32(CodeBuf::RCX, CodeBuf::RCX);
                }
                let taken = self.code.jcc_rel32_slot(0x5); // jne taken

                // Not-taken path:
                self.emit_count_add((retired + 1) as i32);
                self.emit_store_rip(next_ip);
                let nt_slot = self.code.jmp_rel32_slot();
                unsafe {
                    self.code.patch_rel32_ptr(nt_slot, self.epilogue_ptr);
                }
                exits.push(ChainSite {
                    slot_off: nt_slot,
                    target_pc: next_ip,
                });

                // Taken path:
                let t_pos = self.code.len();
                self.code.patch_rel32(taken, t_pos);
                self.emit_count_add((retired + 1) as i32);
                self.emit_store_rip(target);
                let t_slot = self.code.jmp_rel32_slot();
                unsafe {
                    self.code.patch_rel32_ptr(t_slot, self.epilogue_ptr);
                }
                exits.push(ChainSite {
                    slot_off: t_slot,
                    target_pc: target,
                });
                EmitResult::Terminated
            }

            // TEST r/m, imm
            Mnemonic::Test
                if is_imm_kind(insn.op1_kind())
                    && (insn.op0_kind() == OpKind::Register
                        || insn.op0_kind() == OpKind::Memory) =>
            {
                let width = if insn.op0_kind() == OpKind::Memory {
                    insn.memory_size().size()
                } else {
                    match map_gpr(insn.op0_register()) {
                        Some((_, w, _)) => w as usize,
                        None => return EmitResult::Unsupported,
                    }
                };
                let imm = insn.immediate(1);
                self.emit_save_flags();
                if insn.op0_kind() == OpKind::Memory {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    match width {
                        8 => self.code.load_r64(CodeBuf::RAX, ptr, 0),
                        4 => self.code.load_r32(CodeBuf::RAX, ptr, 0),
                        2 => self.code.load_u16_zext(CodeBuf::RAX, ptr, 0),
                        1 => self.code.load_u8_zext(CodeBuf::RAX, ptr, 0),
                        _ => return EmitResult::Unsupported,
                    }
                } else if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register()) {
                    return EmitResult::Unsupported;
                }
                match width {
                    8 => self.code.alu_r64_imm32(4, CodeBuf::RAX, imm as i32),
                    4 => self.code.alu_r32_imm32(4, CodeBuf::RAX, imm as i32),
                    2 => {
                        self.code.u8(0x66);
                        self.code.u8(0xa9); // test ax, imm16
                        self.code.bytes(&(imm as u16).to_le_bytes());
                    }
                    1 => {
                        self.code.u8(0xa8); // test al, imm8
                        self.code.u8(imm as u8);
                    }
                    _ => return EmitResult::Unsupported,
                }
                self.emit_save_flags();
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // ADC / SBB r, imm | r, r (all widths)
            Mnemonic::Adc | Mnemonic::Sbb if insn.op0_kind() == OpKind::Register => {
                let ext: u8 = if m == Mnemonic::Adc { 2 } else { 3 };
                let Some((_, width, _)) = map_gpr(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                self.emit_save_flags();
                if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register()) {
                    return EmitResult::Unsupported;
                }
                if insn.op1_kind() == OpKind::Memory {
                    // `adc/sbb r, [mem]`: the operand is loaded before the flags
                    // are reloaded, since the address computation clobbers them
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    match width {
                        8 => self.code.load_r64(CodeBuf::RDX, ptr, 0),
                        4 => self.code.load_r32(CodeBuf::RDX, ptr, 0),
                        2 => self.code.load_u16_zext(CodeBuf::RDX, ptr, 0),
                        _ => self.code.load_u8_zext(CodeBuf::RDX, ptr, 0),
                    }
                    self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                    self.code.load_flags(CodeBuf::R10);
                    if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register()) {
                        return EmitResult::Unsupported;
                    }
                    let op = if m == Mnemonic::Adc { 0x11 } else { 0x19 };
                    match width {
                        8 => self.code.alu_r64_r64(op, CodeBuf::RAX, CodeBuf::RDX),
                        4 => self.code.alu_r32_r32(op, CodeBuf::RAX, CodeBuf::RDX),
                        2 => {
                            self.code.u8(0x66);
                            self.code.alu_r32_r32(op, CodeBuf::RAX, CodeBuf::RDX);
                        }
                        _ => {
                            self.code.u8(op - 1);
                            self.code.u8(0xc0 | (CodeBuf::RDX << 3) | CodeBuf::RAX);
                        }
                    }
                    self.emit_save_flags();
                    self.emit_store_reg(insn.op0_register(), CodeBuf::RAX);
                    self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                    self.code.load_flags(CodeBuf::R10);
                    return EmitResult::Continue;
                }
                if insn.op1_kind() == OpKind::Register {
                    if !self.emit_load_reg(CodeBuf::RCX, insn.op1_register()) {
                        return EmitResult::Unsupported;
                    }
                    let op = if m == Mnemonic::Adc { 0x11 } else { 0x19 };
                    match width {
                        8 => self.code.alu_r64_r64(op, CodeBuf::RAX, CodeBuf::RCX),
                        4 => self.code.alu_r32_r32(op, CodeBuf::RAX, CodeBuf::RCX),
                        2 => {
                            self.code.u8(0x66);
                            self.code.alu_r32_r32(op, CodeBuf::RAX, CodeBuf::RCX);
                        }
                        _ => {
                            self.code.u8(op - 1);
                            self.code.u8(0xc0 | (CodeBuf::RCX << 3) | CodeBuf::RAX);
                        }
                    }
                } else if is_imm_kind(insn.op1_kind()) {
                    let imm = insn.immediate(1) as i64;
                    match width {
                        8 => self.code.alu_r64_imm32(ext, CodeBuf::RAX, imm as i32),
                        4 => self.code.alu_r32_imm32(ext, CodeBuf::RAX, imm as i32),
                        2 => {
                            self.code.u8(0x66);
                            self.code.u8(0x81);
                            self.code.u8(0xc0 | (ext << 3) | CodeBuf::RAX);
                            self.code.bytes(&(imm as u16).to_le_bytes());
                        }
                        _ => {
                            self.code.u8(0x80);
                            self.code.u8(0xc0 | (ext << 3) | CodeBuf::RAX);
                            self.code.u8(imm as u8);
                        }
                    }
                } else {
                    return EmitResult::Unsupported;
                }
                self.emit_save_flags();
                self.emit_store_reg(insn.op0_register(), CodeBuf::RAX);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // CBW / CWDE / CDQE (implicit AX/EAX/RAX operands)
            Mnemonic::Cbw => {
                self.code.load_u16_zext(CodeBuf::RAX, CodeBuf::R12, OFF_REGS);
                self.code.u8(0x66);
                self.code.u8(0x98); // cbw
                self.code.store_u16(CodeBuf::R12, OFF_REGS, CodeBuf::RAX);
                EmitResult::Continue
            }
            Mnemonic::Cwde => {
                self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, OFF_REGS);
                self.code.u8(0x98); // cwde
                self.code.store_r64(CodeBuf::R12, OFF_REGS, CodeBuf::RAX);
                EmitResult::Continue
            }
            Mnemonic::Cdqe => {
                self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_REGS);
                self.code.u8(0x48);
                self.code.u8(0x98); // cdqe
                self.code.store_r64(CodeBuf::R12, OFF_REGS, CodeBuf::RAX);
                EmitResult::Continue
            }

            // BSWAP r
            Mnemonic::Bswap if insn.op0_kind() == OpKind::Register => {
                let Some((_, width, _)) = map_gpr(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                if width != 4 && width != 8 {
                    return EmitResult::Unsupported;
                }
                if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register()) {
                    return EmitResult::Unsupported;
                }
                if width == 8 {
                    self.code.u8(0x48);
                }
                self.code.u8(0x0f);
                self.code.u8(0xc8 | CodeBuf::RAX); // bswap eax/rax
                self.emit_store_reg(insn.op0_register(), CodeBuf::RAX);
                EmitResult::Continue
            }

            // SETcc r/m8
            _ if setcc_of(m).is_some() => {
                let cc = setcc_of(m).unwrap();
                self.emit_save_flags();
                self.code.u8(0x0f);
                self.code.u8(0x90 | cc);
                self.code.u8(0xc0); // setcc al
                if insn.op0_kind() == OpKind::Memory {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                    self.code.store_u8(ptr, 0, CodeBuf::RAX);
                } else if insn.op0_kind() == OpKind::Register {
                    if !self.emit_store_reg(insn.op0_register(), CodeBuf::RAX) {
                        return EmitResult::Unsupported;
                    }
                } else {
                    return EmitResult::Unsupported;
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // CMOVcc r, r/m (32 and 64 bit)
            _ if cmovcc_of(m).is_some()
                && insn.op0_kind() == OpKind::Register =>
            {
                let cc = cmovcc_of(m).unwrap();
                let Some((_, width, _)) = map_gpr(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                if width != 2 && width != 4 && width != 8 {
                    return EmitResult::Unsupported;
                }
                self.emit_save_flags();
                if insn.op1_kind() == OpKind::Register {
                    if !self.emit_load_reg(CodeBuf::RCX, insn.op1_register()) {
                        return EmitResult::Unsupported;
                    }
                } else if insn.op1_kind() == OpKind::Memory {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    match width {
                        8 => self.code.load_r64(CodeBuf::RCX, ptr, 0),
                        4 => self.code.load_r32(CodeBuf::RCX, ptr, 0),
                        _ => self.code.load_u16_zext(CodeBuf::RCX, ptr, 0),
                    }
                } else {
                    return EmitResult::Unsupported;
                }
                if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register()) {
                    return EmitResult::Unsupported;
                }
                if width == 8 {
                    self.code.u8(0x48);
                } else if width == 2 {
                    self.code.u8(0x66);
                }
                self.code.u8(0x0f);
                self.code.u8(0x40 | cc);
                self.code.u8(0xc1); // cmovcc rax/eax/ax, rcx
                self.emit_store_reg(insn.op0_register(), CodeBuf::RAX);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // ROL / ROR r, imm8|cl
            Mnemonic::Rol | Mnemonic::Ror
                if insn.op0_kind() == OpKind::Register
                    && (is_imm_kind(insn.op1_kind())
                        || insn.op1_kind() == OpKind::Register) =>
            {
                let Some((_, width, _)) = map_gpr(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                self.emit_save_flags();
                if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register()) {
                    return EmitResult::Unsupported;
                }
                let ext: u8 = if m == Mnemonic::Rol { 0 } else { 1 };
                let by_cl = insn.op1_kind() == OpKind::Register;
                if by_cl {
                    self.code.load_u8_zext(CodeBuf::RCX, CodeBuf::R12, OFF_REGS + 8);
                }
                if width == 8 {
                    self.code.u8(0x48);
                } else if width == 2 {
                    self.code.u8(0x66);
                }
                match (width, by_cl) {
                    (1, true) | (2, true) | (4, true) | (8, true) => {
                        self.code.u8(0xd3);
                        self.code.u8(0xc0 | (ext << 3) | CodeBuf::RAX);
                    }
                    (1, false) => {
                        self.code.u8(0xc0);
                        self.code.u8(0xc0 | (ext << 3) | CodeBuf::RAX);
                        self.code.u8(insn.immediate(1) as u8);
                    }
                    _ => {
                        self.code.u8(0xc1);
                        self.code.u8(0xc0 | (ext << 3) | CodeBuf::RAX);
                        self.code.u8(insn.immediate(1) as u8);
                    }
                }
                self.emit_save_flags();
                self.emit_store_reg(insn.op0_register(), CodeBuf::RAX);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // MUL r (32/64-bit)
            Mnemonic::Mul if insn.op0_kind() == OpKind::Register => {
                let Some((_, width, _)) = map_gpr(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                if width != 4 && width != 8 {
                    return EmitResult::Unsupported;
                }
                if !self.emit_load_reg(CodeBuf::RCX, insn.op0_register()) {
                    return EmitResult::Unsupported;
                }
                self.emit_save_flags();
                self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_REGS);
                if width == 8 {
                    self.code.u8(0x48);
                    self.code.u8(0xf7);
                    self.code.u8(0xe1); // mul rcx
                    self.code.store_r64(CodeBuf::R12, OFF_REGS, CodeBuf::RAX);
                    self.code.store_r64(CodeBuf::R12, OFF_REGS + 16, CodeBuf::RDX);
                } else {
                    self.code.u8(0xf7);
                    self.code.u8(0xe1); // mul ecx
                    self.code.mov_r32_r32_zext(CodeBuf::RAX, CodeBuf::RAX);
                    self.code.mov_r32_r32_zext(CodeBuf::RDX, CodeBuf::RDX);
                    self.code.store_r64(CodeBuf::R12, OFF_REGS, CodeBuf::RAX);
                    self.code.store_r64(CodeBuf::R12, OFF_REGS + 16, CodeBuf::RDX);
                }
                self.emit_save_flags();
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // XCHG [mem], r
            Mnemonic::Xchg
                if insn.op0_kind() == OpKind::Memory && insn.op1_kind() == OpKind::Register =>
            {
                let Some((_, width, _)) = map_gpr(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                self.emit_save_flags();
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                match width {
                    8 => self.code.load_r64(CodeBuf::RAX, ptr, 0),
                    4 => self.code.load_r32(CodeBuf::RAX, ptr, 0),
                    2 => self.code.load_u16_zext(CodeBuf::RAX, ptr, 0),
                    1 => self.code.load_u8_zext(CodeBuf::RAX, ptr, 0),
                    _ => return EmitResult::Unsupported,
                }
                if !self.emit_load_reg(CodeBuf::RDX, insn.op1_register()) {
                    return EmitResult::Unsupported;
                }
                match width {
                    8 => self.code.store_r64(ptr, 0, CodeBuf::RDX),
                    4 => self.code.store_r32(ptr, 0, CodeBuf::RDX),
                    2 => self.code.store_u16(ptr, 0, CodeBuf::RDX),
                    _ => self.code.store_u8(ptr, 0, CodeBuf::RDX),
                }
                self.emit_store_reg(insn.op1_register(), CodeBuf::RAX);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // MOVSX / MOVSXD r, r/m
            Mnemonic::Movsx | Mnemonic::Movsxd if insn.op0_kind() == OpKind::Register => {
                let Some((_, dst_w, _)) = map_gpr(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                if dst_w < 2 {
                    return EmitResult::Unsupported;
                }
                let src_w = if insn.op1_kind() == OpKind::Memory {
                    insn.memory_size().size()
                } else {
                    match map_gpr(insn.op1_register()) {
                        Some((_, w, _)) => w as usize,
                        None => return EmitResult::Unsupported,
                    }
                };
                if src_w >= dst_w as usize {
                    return EmitResult::Unsupported;
                }
                self.emit_save_flags();
                if insn.op1_kind() == OpKind::Memory {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    match src_w {
                        1 => self.code.load_u8_zext(CodeBuf::RAX, ptr, 0),
                        2 => self.code.load_u16_zext(CodeBuf::RAX, ptr, 0),
                        4 => self.code.load_r32(CodeBuf::RAX, ptr, 0),
                        _ => return EmitResult::Unsupported,
                    }
                } else if !self.emit_load_reg(CodeBuf::RAX, insn.op1_register()) {
                    return EmitResult::Unsupported;
                }
                match (src_w, dst_w) {
                    (1, 8) => {
                        self.code.u8(0x48);
                        self.code.u8(0x0f);
                        self.code.u8(0xbe);
                        self.code.u8(0xc0); // movsx rax, al
                    }
                    (1, _) => {
                        self.code.u8(0x0f);
                        self.code.u8(0xbe);
                        self.code.u8(0xc0); // movsx eax, al
                    }
                    (2, 8) => {
                        self.code.u8(0x48);
                        self.code.u8(0x0f);
                        self.code.u8(0xbf);
                        self.code.u8(0xc0); // movsx rax, ax
                    }
                    (2, _) => {
                        self.code.u8(0x0f);
                        self.code.u8(0xbf);
                        self.code.u8(0xc0); // movsx eax, ax
                    }
                    (4, 8) => {
                        self.code.u8(0x48);
                        self.code.u8(0x63);
                        self.code.u8(0xc0); // movsxd rax, eax
                    }
                    _ => return EmitResult::Unsupported,
                }
                self.emit_store_reg(insn.op0_register(), CodeBuf::RAX);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // INC / DEC r/m (1, 2, 4, 8 bytes); preserves CF
            Mnemonic::Inc | Mnemonic::Dec
                if insn.op0_kind() == OpKind::Memory
                    || insn.op0_kind() == OpKind::Register =>
            {
                let width = if insn.op0_kind() == OpKind::Memory {
                    insn.memory_size().size()
                } else {
                    match map_gpr(insn.op0_register()) {
                        Some((_, w, _)) => w as usize,
                        None => return EmitResult::Unsupported,
                    }
                };
                if !matches!(width, 1 | 2 | 4 | 8) {
                    return EmitResult::Unsupported;
                }
                let ext: u8 = if m == Mnemonic::Inc { 0 } else { 1 };
                let ptr_slot = if insn.op0_kind() == OpKind::Memory {
                    self.emit_save_flags();
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                    match width {
                        8 => self.code.load_r64(CodeBuf::RAX, ptr, 0),
                        4 => self.code.load_r32(CodeBuf::RAX, ptr, 0),
                        2 => self.code.load_u16_zext(CodeBuf::RAX, ptr, 0),
                        _ => self.code.load_u8_zext(CodeBuf::RAX, ptr, 0),
                    }
                    Some(ptr)
                } else {
                    if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register()) {
                        return EmitResult::Unsupported;
                    }
                    None
                };
                // INC/DEC keep the carry flag of the instruction *before* them,
                // and the address computation clobbered the host flags: reload
                // the guest flags the entry of this arm saved.
                if ptr_slot.is_some() {
                    self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                    self.code.load_flags(CodeBuf::R10);
                }
                if width == 8 {
                    self.code.u8(0x48);
                } else if width == 2 {
                    self.code.u8(0x66);
                }
                self.code.u8(if width == 1 { 0xfe } else { 0xff });
                self.code.u8(0xc0 | (ext << 3) | CodeBuf::RAX);
                self.emit_save_flags();
                match ptr_slot {
                    Some(ptr) => match width {
                        8 => self.code.store_r64(ptr, 0, CodeBuf::RAX),
                        4 => self.code.store_r32(ptr, 0, CodeBuf::RAX),
                        2 => self.code.store_u16(ptr, 0, CodeBuf::RAX),
                        _ => self.code.store_u8(ptr, 0, CodeBuf::RAX),
                    },
                    None => {
                        self.emit_store_reg(insn.op0_register(), CodeBuf::RAX);
                    }
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // NEG / NOT r/m (1, 2, 4, 8 bytes)
            Mnemonic::Neg | Mnemonic::Not
                if insn.op0_kind() == OpKind::Memory
                    || insn.op0_kind() == OpKind::Register =>
            {
                let width = if insn.op0_kind() == OpKind::Memory {
                    insn.memory_size().size()
                } else {
                    match map_gpr(insn.op0_register()) {
                        Some((_, w, _)) => w as usize,
                        None => return EmitResult::Unsupported,
                    }
                };
                if !matches!(width, 1 | 2 | 4 | 8) {
                    return EmitResult::Unsupported;
                }
                let ext: u8 = if m == Mnemonic::Neg { 3 } else { 2 };
                let ptr_slot = if insn.op0_kind() == OpKind::Memory {
                    self.emit_save_flags();
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                    match width {
                        8 => self.code.load_r64(CodeBuf::RAX, ptr, 0),
                        4 => self.code.load_r32(CodeBuf::RAX, ptr, 0),
                        2 => self.code.load_u16_zext(CodeBuf::RAX, ptr, 0),
                        _ => self.code.load_u8_zext(CodeBuf::RAX, ptr, 0),
                    }
                    Some(ptr)
                } else {
                    if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register()) {
                        return EmitResult::Unsupported;
                    }
                    None
                };
                if width == 8 {
                    self.code.u8(0x48);
                } else if width == 2 {
                    self.code.u8(0x66);
                }
                self.code.u8(if width == 1 { 0xf6 } else { 0xf7 });
                self.code.u8(0xc0 | (ext << 3) | CodeBuf::RAX);
                if m == Mnemonic::Neg {
                    self.emit_save_flags();
                }
                match ptr_slot {
                    Some(ptr) => match width {
                        8 => self.code.store_r64(ptr, 0, CodeBuf::RAX),
                        4 => self.code.store_r32(ptr, 0, CodeBuf::RAX),
                        2 => self.code.store_u16(ptr, 0, CodeBuf::RAX),
                        _ => self.code.store_u8(ptr, 0, CodeBuf::RAX),
                    },
                    None => {
                        self.emit_store_reg(insn.op0_register(), CodeBuf::RAX);
                    }
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // IMUL r, r/m  and  IMUL r, r/m, imm  (32/64-bit)
            Mnemonic::Imul
                if insn.op0_kind() == OpKind::Register
                    && (insn.op1_kind() == OpKind::Register
                        || insn.op1_kind() == OpKind::Memory)
                    && (insn.op_count() == 2
                        || (insn.op_count() == 3 && is_imm_kind(insn.op2_kind()))) =>
            {
                let Some((_, width, _)) = map_gpr(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                if width != 4 && width != 8 {
                    return EmitResult::Unsupported;
                }
                let three_op = insn.op_count() == 3;
                self.emit_save_flags();
                if insn.op1_kind() == OpKind::Memory {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    if width == 8 {
                        self.code.load_r64(CodeBuf::RDX, ptr, 0);
                    } else {
                        self.code.load_r32(CodeBuf::RDX, ptr, 0);
                    }
                } else if !self.emit_load_reg(CodeBuf::RDX, insn.op1_register()) {
                    return EmitResult::Unsupported;
                }
                if !three_op && !self.emit_load_reg(CodeBuf::RAX, insn.op0_register()) {
                    return EmitResult::Unsupported;
                }
                // Preserve the flags saved at entry across the operand loads.
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                if width == 8 {
                    self.code.u8(0x48);
                }
                if three_op {
                    self.code.u8(0x69); // imul rax/eax, rdx, imm32
                    self.code.u8(0xc0 | (CodeBuf::RAX << 3) | CodeBuf::RDX);
                    self.code.i32(insn.immediate(2) as i32);
                } else {
                    self.code.u8(0x0f);
                    self.code.u8(0xaf); // imul rax/eax, rdx
                    self.code.u8(0xc0 | (CodeBuf::RAX << 3) | CodeBuf::RDX);
                }
                self.emit_save_flags();
                // Storing the result may clobber host flags, but IMUL's CF/OF
                // must remain live for a following SETO/JO in the same block.
                self.code.mov_r64_r64(CodeBuf::R9, CodeBuf::RAX);
                self.emit_store_reg(insn.op0_register(), CodeBuf::R9);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // SSE 16-byte moves between an XMM register and memory
            Mnemonic::Movups | Mnemonic::Movdqu | Mnemonic::Movaps | Mnemonic::Movdqa
                if insn.op0_kind() == OpKind::Memory || insn.op1_kind() == OpKind::Memory =>
            {
                // op0 memory -> store (xmm, [mem] is the load direction and back)
                let (x, load) = if insn.op0_kind() == OpKind::Memory {
                    (map_xmm(insn.op1_register()), false)
                } else {
                    (map_xmm(insn.op0_register()), true)
                };
                let Some(x) = x else {
                    return EmitResult::Unsupported;
                };
                let x_off = OFF_XMM + (x as i32) * 16;
                // An SSE move leaves the flags alone, but the TLB check clobbers
                // them: keep the guest RFLAGS across it, as MOV does.
                self.emit_save_flags();
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, !load, cur_ip, retired);
                if load {
                    self.code.load_r64(CodeBuf::RAX, ptr, 0);
                    self.code.store_r64(CodeBuf::R12, x_off, CodeBuf::RAX);
                    self.code.load_r64(CodeBuf::RAX, ptr, 8);
                    self.code.store_r64(CodeBuf::R12, x_off + 8, CodeBuf::RAX);
                } else {
                    self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, x_off);
                    self.code.store_r64(ptr, 0, CodeBuf::RAX);
                    self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, x_off + 8);
                    self.code.store_r64(ptr, 8, CodeBuf::RAX);
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // XADD r/m, r (1, 2, 4, 8 bytes)
            Mnemonic::Xadd
                if (insn.op0_kind() == OpKind::Register
                    || insn.op0_kind() == OpKind::Memory)
                    && insn.op1_kind() == OpKind::Register =>
            {
                let width = if insn.op0_kind() == OpKind::Memory {
                    insn.memory_size().size()
                } else {
                    match map_gpr(insn.op0_register()) {
                        Some((_, w, _)) => w as usize,
                        None => return EmitResult::Unsupported,
                    }
                };
                if !matches!(width, 1 | 2 | 4 | 8) {
                    return EmitResult::Unsupported;
                }
                let ptr_slot = if insn.op0_kind() == OpKind::Memory {
                    self.emit_save_flags();
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                    match width {
                        8 => self.code.load_r64(CodeBuf::RAX, ptr, 0),
                        4 => self.code.load_r32(CodeBuf::RAX, ptr, 0),
                        2 => self.code.load_u16_zext(CodeBuf::RAX, ptr, 0),
                        _ => self.code.load_u8_zext(CodeBuf::RAX, ptr, 0),
                    }
                    Some(ptr)
                } else {
                    if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register()) {
                        return EmitResult::Unsupported;
                    }
                    None
                };
                if !self.emit_load_reg(CodeBuf::RDX, insn.op1_register()) {
                    return EmitResult::Unsupported;
                }
                // old destination -> R8 (RCX may hold the memory pointer),
                // then sum -> RAX with the add's flags.
                self.code.mov_r64_r64(CodeBuf::R8, CodeBuf::RAX);
                self.emit_alu_host(0x01, width, CodeBuf::RAX, CodeBuf::RDX);
                self.emit_save_flags();
                // the source register takes the old value first, so a register
                // that is both operands ends up holding the sum
                self.emit_store_reg(insn.op1_register(), CodeBuf::R8);
                match ptr_slot {
                    Some(ptr) => match width {
                        8 => self.code.store_r64(ptr, 0, CodeBuf::RAX),
                        4 => self.code.store_r32(ptr, 0, CodeBuf::RAX),
                        2 => self.code.store_u16(ptr, 0, CodeBuf::RAX),
                        _ => self.code.store_u8(ptr, 0, CodeBuf::RAX),
                    },
                    None => {
                        self.emit_store_reg(insn.op0_register(), CodeBuf::RAX);
                    }
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // CMPXCHG r/m, r (1, 2, 4, 8 bytes)
            Mnemonic::Cmpxchg
                if (insn.op0_kind() == OpKind::Register
                    || insn.op0_kind() == OpKind::Memory)
                    && insn.op1_kind() == OpKind::Register =>
            {
                let width = if insn.op0_kind() == OpKind::Memory {
                    insn.memory_size().size()
                } else {
                    match map_gpr(insn.op0_register()) {
                        Some((_, w, _)) => w as usize,
                        None => return EmitResult::Unsupported,
                    }
                };
                if !matches!(width, 1 | 2 | 4 | 8) {
                    return EmitResult::Unsupported;
                }
                let ptr_slot = if insn.op0_kind() == OpKind::Memory {
                    self.emit_save_flags();
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                    // keep the pointer in RCX; the destination value goes to R9
                    match width {
                        8 => self.code.load_r64(CodeBuf::R9, ptr, 0),
                        4 => self.code.load_r32(CodeBuf::R9, ptr, 0),
                        2 => self.code.load_u16_zext(CodeBuf::R9, ptr, 0),
                        _ => self.code.load_u8_zext(CodeBuf::R9, ptr, 0),
                    }
                    Some(ptr)
                } else {
                    if !self.emit_load_reg(CodeBuf::R9, insn.op0_register()) {
                        return EmitResult::Unsupported;
                    }
                    None
                };
                if !self.emit_load_reg(CodeBuf::RDX, insn.op1_register()) {
                    return EmitResult::Unsupported;
                }
                // the accumulator
                match width {
                    8 => self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_REGS),
                    4 => self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, OFF_REGS),
                    2 => self.code.load_u16_zext(CodeBuf::RAX, CodeBuf::R12, OFF_REGS),
                    _ => self.code.load_u8_zext(CodeBuf::RAX, CodeBuf::R12, OFF_REGS),
                }
                self.emit_cmp_host(width, CodeBuf::RAX, CodeBuf::R9);
                // r8 = equal ? src : dest ; r11 = equal ? acc : dest
                self.code.mov_r64_r64(CodeBuf::R8, CodeBuf::R9);
                self.emit_cmov_host(0x4, CodeBuf::R8, CodeBuf::RDX);
                self.code.mov_r64_r64(CodeBuf::R11, CodeBuf::RAX);
                self.emit_cmov_host(0x5, CodeBuf::R11, CodeBuf::R9);
                self.emit_save_flags();
                match ptr_slot {
                    Some(ptr) => match width {
                        8 => self.code.store_r64(ptr, 0, CodeBuf::R8),
                        4 => self.code.store_r32(ptr, 0, CodeBuf::R8),
                        2 => self.code.store_u16(ptr, 0, CodeBuf::R8),
                        _ => self.code.store_u8(ptr, 0, CodeBuf::R8),
                    },
                    None => {
                        self.emit_store_reg(insn.op0_register(), CodeBuf::R8);
                    }
                }
                match width {
                    8 => self.code.store_r64(CodeBuf::R12, OFF_REGS, CodeBuf::R11),
                    4 => {
                        self.code.mov_r32_r32_zext(CodeBuf::R11, CodeBuf::R11);
                        self.code.store_r64(CodeBuf::R12, OFF_REGS, CodeBuf::R11);
                    }
                    2 => self.code.store_u16(CodeBuf::R12, OFF_REGS, CodeBuf::R11),
                    _ => self.code.store_u8(CodeBuf::R12, OFF_REGS, CodeBuf::R11),
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // SHLD / SHRD r/m, r, imm8|cl (2, 4, 8 bytes)
            Mnemonic::Shld | Mnemonic::Shrd
                if insn.op1_kind() == OpKind::Register
                    && (is_imm_kind(insn.op2_kind())
                        || insn.op2_kind() == OpKind::Register) =>
            {
                let width = if insn.op0_kind() == OpKind::Memory {
                    insn.memory_size().size()
                } else if insn.op0_kind() == OpKind::Register {
                    match map_gpr(insn.op0_register()) {
                        Some((_, w, _)) => w as usize,
                        None => return EmitResult::Unsupported,
                    }
                } else {
                    return EmitResult::Unsupported;
                };
                if !matches!(width, 2 | 4 | 8) {
                    return EmitResult::Unsupported;
                }
                let base: u8 = if m == Mnemonic::Shld { 0xa4 } else { 0xac };
                let by_cl = insn.op2_kind() == OpKind::Register;
                let mut ptr_slot = None;
                if insn.op0_kind() == OpKind::Memory {
                    self.emit_save_flags();
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                    match width {
                        8 => self.code.load_r64(CodeBuf::RAX, ptr, 0),
                        4 => self.code.load_r32(CodeBuf::RAX, ptr, 0),
                        _ => self.code.load_u16_zext(CodeBuf::RAX, ptr, 0),
                    }
                    // keep the pointer out of RCX: the count lives in CL
                    self.code.mov_r64_r64(CodeBuf::R8, ptr);
                    ptr_slot = Some(CodeBuf::R8);
                } else if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register()) {
                    return EmitResult::Unsupported;
                }
                if !self.emit_load_reg(CodeBuf::RDX, insn.op1_register()) {
                    return EmitResult::Unsupported;
                }
                if by_cl {
                    self.code.load_u8_zext(CodeBuf::RCX, CodeBuf::R12, OFF_REGS + 8);
                }
                if width == 8 {
                    self.code.u8(0x48);
                } else if width == 2 {
                    self.code.u8(0x66);
                }
                self.code.u8(0x0f);
                if by_cl {
                    self.code.u8(base + 1);
                    self.code.u8(0xc0 | (CodeBuf::RDX << 3) | CodeBuf::RAX);
                } else {
                    self.code.u8(base);
                    self.code.u8(0xc0 | (CodeBuf::RDX << 3) | CodeBuf::RAX);
                    self.code.u8(insn.immediate(2) as u8);
                }
                self.emit_save_flags();
                match ptr_slot {
                    Some(ptr) => match width {
                        8 => self.code.store_r64(ptr, 0, CodeBuf::RAX),
                        4 => self.code.store_r32(ptr, 0, CodeBuf::RAX),
                        _ => self.code.store_u16(ptr, 0, CodeBuf::RAX),
                    },
                    None => {
                        self.emit_store_reg(insn.op0_register(), CodeBuf::RAX);
                    }
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // MUL r/m and IMUL r/m (one-operand forms, 1/2/4/8 bytes)
            Mnemonic::Mul | Mnemonic::Imul
                if insn.op_count() == 1
                    && (insn.op0_kind() == OpKind::Register
                        || insn.op0_kind() == OpKind::Memory) =>
            {
                let width = if insn.op0_kind() == OpKind::Memory {
                    insn.memory_size().size()
                } else {
                    match map_gpr(insn.op0_register()) {
                        Some((_, w, _)) => w as usize,
                        None => return EmitResult::Unsupported,
                    }
                };
                if !matches!(width, 1 | 2 | 4 | 8) {
                    return EmitResult::Unsupported;
                }
                self.emit_save_flags();
                if insn.op0_kind() == OpKind::Memory {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    match width {
                        8 => self.code.load_r64(CodeBuf::RCX, ptr, 0),
                        4 => self.code.load_r32(CodeBuf::RCX, ptr, 0),
                        2 => self.code.load_u16_zext(CodeBuf::RCX, ptr, 0),
                        _ => self.code.load_u8_zext(CodeBuf::RCX, ptr, 0),
                    }
                } else if !self.emit_load_reg(CodeBuf::RCX, insn.op0_register()) {
                    return EmitResult::Unsupported;
                }
                match width {
                    8 => self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_REGS),
                    4 => self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, OFF_REGS),
                    2 => self.code.load_u16_zext(CodeBuf::RAX, CodeBuf::R12, OFF_REGS),
                    _ => self.code.load_u8_zext(CodeBuf::RAX, CodeBuf::R12, OFF_REGS),
                }
                if width == 8 {
                    self.code.u8(0x48);
                } else if width == 2 {
                    self.code.u8(0x66);
                }
                self.code.u8(if width == 1 { 0xf6 } else { 0xf7 });
                let ext: u8 = if m == Mnemonic::Mul { 4 } else { 5 };
                self.code.u8(0xc0 | (ext << 3) | CodeBuf::RCX);
                self.emit_save_flags();
                match width {
                    8 => {
                        self.code.store_r64(CodeBuf::R12, OFF_REGS, CodeBuf::RAX);
                        self.code.store_r64(CodeBuf::R12, OFF_REGS + 16, CodeBuf::RDX);
                    }
                    4 => {
                        self.code.mov_r32_r32_zext(CodeBuf::RAX, CodeBuf::RAX);
                        self.code.mov_r32_r32_zext(CodeBuf::RDX, CodeBuf::RDX);
                        self.code.store_r64(CodeBuf::R12, OFF_REGS, CodeBuf::RAX);
                        self.code.store_r64(CodeBuf::R12, OFF_REGS + 16, CodeBuf::RDX);
                    }
                    2 => {
                        self.code.store_u16(CodeBuf::R12, OFF_REGS, CodeBuf::RAX);
                        self.code.store_u16(CodeBuf::R12, OFF_REGS + 16, CodeBuf::RDX);
                    }
                    _ => {
                        self.code.store_u16(CodeBuf::R12, OFF_REGS, CodeBuf::RAX);
                    }
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // RCL / RCR r, imm8|cl
            Mnemonic::Rcl | Mnemonic::Rcr
                if insn.op0_kind() == OpKind::Register
                    && (is_imm_kind(insn.op1_kind())
                        || insn.op1_kind() == OpKind::Register) =>
            {
                let Some((_, width, _)) = map_gpr(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                self.emit_save_flags();
                if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register()) {
                    return EmitResult::Unsupported;
                }
                let ext: u8 = if m == Mnemonic::Rcl { 2 } else { 3 };
                let by_cl = insn.op1_kind() == OpKind::Register;
                if by_cl {
                    self.code.load_u8_zext(CodeBuf::RCX, CodeBuf::R12, OFF_REGS + 8);
                }
                if width == 8 {
                    self.code.u8(0x48);
                } else if width == 2 {
                    self.code.u8(0x66);
                }
                if by_cl {
                    self.code.u8(if width == 1 { 0xd2 } else { 0xd3 });
                    self.code.u8(0xc0 | (ext << 3) | CodeBuf::RAX);
                } else {
                    self.code.u8(if width == 1 { 0xc0 } else { 0xc1 });
                    self.code.u8(0xc0 | (ext << 3) | CodeBuf::RAX);
                    self.code.u8(insn.immediate(1) as u8);
                }
                self.emit_save_flags();
                self.emit_store_reg(insn.op0_register(), CodeBuf::RAX);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // CWD (16-bit CDQ)
            Mnemonic::Cwd => {
                self.code.load_u16_zext(CodeBuf::RAX, CodeBuf::R12, OFF_REGS);
                self.code.u8(0x66);
                self.code.u8(0x99); // cwd
                self.code.store_u16(CodeBuf::R12, OFF_REGS + 16, CodeBuf::RDX);
                EmitResult::Continue
            }

            // LODSB / LODSW / LODSD / LODSQ (single or REP, DF-aware)
            Mnemonic::Lodsb | Mnemonic::Lodsw | Mnemonic::Lodsd | Mnemonic::Lodsq => {
                let width: u8 = match m {
                    Mnemonic::Lodsb => 1,
                    Mnemonic::Lodsw => 2,
                    Mnemonic::Lodsd => 4,
                    _ => 8,
                };
                self.emit_save_flags();
                let repeat = insn.has_rep_prefix() || insn.has_repne_prefix();
                let mut loop_top = None;
                let mut done_slot = None;
                if repeat {
                    self.code.load_r64(CodeBuf::R11, CodeBuf::R12, OFF_REGS + 8);
                    if !is_64 {
                        self.code.mov_r32_r32_zext(CodeBuf::R11, CodeBuf::R11);
                    }
                    let top = self.code.len();
                    self.code.test_r64_r64(CodeBuf::R11, CodeBuf::R11);
                    done_slot = Some(self.code.jcc_rel32_slot(0x4)); // je done
                    loop_top = Some(top);
                }
                self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, OFF_REGS + 6 * 8); // RSI
                if !is_64 {
                    self.code.mov_r32_r32_zext(CodeBuf::RCX, CodeBuf::RCX);
                }
                let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                match width {
                    1 => self.code.load_u8_zext(CodeBuf::RAX, ptr, 0),
                    2 => self.code.load_u16_zext(CodeBuf::RAX, ptr, 0),
                    4 => self.code.load_r32(CodeBuf::RAX, ptr, 0),
                    _ => self.code.load_r64(CodeBuf::RAX, ptr, 0),
                }
                match width {
                    1 => self.code.store_u8(CodeBuf::R12, OFF_REGS, CodeBuf::RAX),
                    2 => self.code.store_u16(CodeBuf::R12, OFF_REGS, CodeBuf::RAX),
                    4 => self.code.store_r64(CodeBuf::R12, OFF_REGS, CodeBuf::RAX),
                    _ => self.code.store_r64(CodeBuf::R12, OFF_REGS, CodeBuf::RAX),
                }
                // RSI += width, or -= width when the direction flag is set
                // (RCX held the translated host pointer, so reload the guest RSI)
                self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, OFF_REGS + 6 * 8);
                if !is_64 {
                    self.code.mov_r32_r32_zext(CodeBuf::RCX, CodeBuf::RCX);
                }
                self.code.load_r64(CodeBuf::RDX, CodeBuf::R12, OFF_RFLAGS);
                self.code.shr_r64_imm8(CodeBuf::RDX, 10);
                self.code.alu_r32_imm32(4, CodeBuf::RDX, 1); // and edx, 1
                self.code.test_r64_r64(CodeBuf::RDX, CodeBuf::RDX);
                let forward = self.code.jcc_rel32_slot(0x4); // je forward
                self.code.mov_r64_imm64(CodeBuf::R8, 0u64.wrapping_sub(width as u64));
                let decided = self.code.jmp_rel32_slot();
                let forward_pos = self.code.len();
                self.code.patch_rel32(forward, forward_pos);
                self.code.mov_r64_imm64(CodeBuf::R8, width as u64);
                let decided_pos = self.code.len();
                self.code.patch_rel32(decided, decided_pos);
                self.code.alu_r64_r64(0x01, CodeBuf::RCX, CodeBuf::R8); // add rsi, delta
                if !is_64 {
                    self.code.mov_r32_r32_zext(CodeBuf::RCX, CodeBuf::RCX);
                }
                self.code.store_r64(CodeBuf::R12, OFF_REGS + 6 * 8, CodeBuf::RCX);
                if let (Some(top), Some(done)) = (loop_top, done_slot) {
                    self.code.alu_r64_imm32(5, CodeBuf::R11, 1);
                    self.code.store_r64(CodeBuf::R12, OFF_REGS + 8, CodeBuf::R11);
                    let back = self.code.jmp_rel32_slot();
                    self.code.patch_rel32(back, top);
                    let done_pos = self.code.len();
                    self.code.patch_rel32(done, done_pos);
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // XGETBV: report x87 + SSE state enabled
            Mnemonic::Xgetbv => {
                self.code.load_r32(CodeBuf::RCX, CodeBuf::R12, OFF_REGS);
                self.code.alu_r32_imm32(7, CodeBuf::RCX, 0); // cmp ecx, 0
                let not_zero = self.code.jcc_rel32_slot(0x5); // jne
                self.code.mov_r32_imm32(CodeBuf::RAX, 0x3);
                self.code.store_r64(CodeBuf::R12, OFF_REGS, CodeBuf::RAX);
                self.code.store_m64_imm32(CodeBuf::R12, OFF_REGS + 16, 0);
                let done = self.code.jmp_rel32_slot();
                let not_zero_pos = self.code.len();
                self.code.patch_rel32(not_zero, not_zero_pos);
                self.code.store_m64_imm32_zext(CodeBuf::R12, OFF_REGS, 0);
                self.code.store_m64_imm32(CodeBuf::R12, OFF_REGS + 16, 0);
                let done_pos = self.code.len();
                self.code.patch_rel32(done, done_pos);
                EmitResult::Continue
            }

            // MOVQ / MOVD between an XMM register and a GPR
            Mnemonic::Movq | Mnemonic::Movd
                if insn.op0_kind() == OpKind::Register
                    && insn.op1_kind() == OpKind::Register
                    && (map_xmm(insn.op0_register()).is_some()
                        != map_xmm(insn.op1_register()).is_some()) =>
            {
                if let Some(x) = map_xmm(insn.op0_register()) {
                    if !self.emit_load_reg(CodeBuf::RAX, insn.op1_register()) {
                        return EmitResult::Unsupported;
                    }
                    let x_off = OFF_XMM + (x as i32) * 16;
                    self.code.store_r64(CodeBuf::R12, x_off, CodeBuf::RAX);
                    self.code.store_m64_imm32(CodeBuf::R12, x_off + 8, 0);
                } else if let Some(x) = map_xmm(insn.op1_register()) {
                    let x_off = OFF_XMM + (x as i32) * 16;
                    self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, x_off);
                    if !self.emit_store_reg(insn.op0_register(), CodeBuf::RAX) {
                        return EmitResult::Unsupported;
                    }
                }
                EmitResult::Continue
            }

            // MOVLHPS / MOVHLPS xmm, xmm: the low or high qword of the source
            // goes into the high qword of the destination (a 64-bit lane move).
            Mnemonic::Movlhps | Mnemonic::Movhlps
                if insn.op0_kind() == OpKind::Register
                    && insn.op1_kind() == OpKind::Register =>
            {
                let (Some(d), Some(s)) = (
                    map_xmm(insn.op0_register()),
                    map_xmm(insn.op1_register()),
                ) else {
                    return EmitResult::Unsupported;
                };
                let d_off = OFF_XMM + (d as i32) * 16;
                let s_off = OFF_XMM + (s as i32) * 16;
                let src = if m == Mnemonic::Movlhps { 0 } else { 8 };
                self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, s_off + src);
                self.code.store_r64(CodeBuf::R12, d_off + 8, CodeBuf::RAX);
                EmitResult::Continue
            }

            // ROL / ROR / RCL / RCR r/m, imm8|cl (memory destination)
            Mnemonic::Rol | Mnemonic::Ror | Mnemonic::Rcl | Mnemonic::Rcr
                if insn.op0_kind() == OpKind::Memory
                    && (is_imm_kind(insn.op1_kind())
                        || insn.op1_kind() == OpKind::Register) =>
            {
                let width = insn.memory_size().size();
                if !matches!(width, 1 | 2 | 4 | 8) {
                    return EmitResult::Unsupported;
                }
                let ext: u8 = match m {
                    Mnemonic::Rol => 0,
                    Mnemonic::Ror => 1,
                    Mnemonic::Rcl => 2,
                    _ => 3,
                };
                let by_cl = insn.op1_kind() == OpKind::Register;
                self.emit_save_flags();
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                match width {
                    8 => self.code.load_r64(CodeBuf::RAX, ptr, 0),
                    4 => self.code.load_r32(CodeBuf::RAX, ptr, 0),
                    2 => self.code.load_u16_zext(CodeBuf::RAX, ptr, 0),
                    _ => self.code.load_u8_zext(CodeBuf::RAX, ptr, 0),
                }
                // the rotate needs the guest flags (RCL/RCR read CF)
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                // the pointer is in RCX: park it while CL is used. This has to
                // happen before CL is loaded into RCX, which overwrites the
                // pointer (the store below then wrote to [cl] -- a nullptr).
                self.code.mov_r64_r64(CodeBuf::R8, ptr);
                if by_cl {
                    self.code.load_u8_zext(CodeBuf::RCX, CodeBuf::R12, OFF_REGS + 8);
                }
                if width == 8 {
                    self.code.u8(0x48);
                } else if width == 2 {
                    self.code.u8(0x66);
                }
                if by_cl {
                    self.code.u8(if width == 1 { 0xd2 } else { 0xd3 });
                    self.code.u8(0xc0 | (ext << 3) | CodeBuf::RAX);
                } else {
                    self.code.u8(if width == 1 { 0xc0 } else { 0xc1 });
                    self.code.u8(0xc0 | (ext << 3) | CodeBuf::RAX);
                    self.code.u8(insn.immediate(1) as u8);
                }
                self.emit_save_flags();
                match width {
                    8 => self.code.store_r64(CodeBuf::R8, 0, CodeBuf::RAX),
                    4 => self.code.store_r32(CodeBuf::R8, 0, CodeBuf::RAX),
                    2 => self.code.store_u16(CodeBuf::R8, 0, CodeBuf::RAX),
                    _ => self.code.store_u8(CodeBuf::R8, 0, CodeBuf::RAX),
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // SHL / SHR / SAR [mem], imm8|cl (memory destination)
            Mnemonic::Shl | Mnemonic::Sal | Mnemonic::Shr | Mnemonic::Sar
                if insn.op0_kind() == OpKind::Memory
                    && (is_imm_kind(insn.op1_kind())
                        || insn.op1_kind() == OpKind::Register) =>
            {
                let width = insn.memory_size().size();
                if !matches!(width, 1 | 2 | 4 | 8) {
                    return EmitResult::Unsupported;
                }
                let ext: u8 = match m {
                    Mnemonic::Shl | Mnemonic::Sal => 4,
                    Mnemonic::Shr => 5,
                    _ => 7,
                };
                let by_cl = insn.op1_kind() == OpKind::Register;
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                match width {
                    8 => self.code.load_r64(CodeBuf::RAX, ptr, 0),
                    4 => self.code.load_r32(CodeBuf::RAX, ptr, 0),
                    2 => self.code.load_u16_zext(CodeBuf::RAX, ptr, 0),
                    _ => self.code.load_u8_zext(CodeBuf::RAX, ptr, 0),
                }
                // The pointer sits in RCX, which CL would overwrite: park it in R8
                // first (the rotate arm below does the same).
                self.code.mov_r64_r64(CodeBuf::R8, ptr);
                if by_cl {
                    self.code.load_u8_zext(CodeBuf::RCX, CodeBuf::R12, OFF_REGS + 8);
                }
                if width == 8 {
                    self.code.u8(0x48);
                } else if width == 2 {
                    self.code.u8(0x66);
                }
                if by_cl {
                    self.code.u8(if width == 1 { 0xd2 } else { 0xd3 });
                    self.code.u8(0xc0 | (ext << 3) | CodeBuf::RAX);
                } else {
                    self.code.u8(if width == 1 { 0xc0 } else { 0xc1 });
                    self.code.u8(0xc0 | (ext << 3) | CodeBuf::RAX);
                    self.code.u8(insn.immediate(1) as u8);
                }
                // the shift sets the guest flags; the TLB check above clobbered them
                self.emit_save_flags();
                match width {
                    8 => self.code.store_r64(CodeBuf::R8, 0, CodeBuf::RAX),
                    4 => self.code.store_r32(CodeBuf::R8, 0, CodeBuf::RAX),
                    2 => self.code.store_u16(CodeBuf::R8, 0, CodeBuf::RAX),
                    _ => self.code.store_u8(CodeBuf::R8, 0, CodeBuf::RAX),
                }
                EmitResult::Continue
            }

            // ADC / SBB [mem], r | imm (all widths)
            Mnemonic::Adc | Mnemonic::Sbb if insn.op0_kind() == OpKind::Memory => {
                let width = insn.memory_size().size();
                if !matches!(width, 1 | 2 | 4 | 8) {
                    return EmitResult::Unsupported;
                }
                let ext: u8 = if m == Mnemonic::Adc { 2 } else { 3 };
                self.emit_save_flags();
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                match width {
                    8 => self.code.load_r64(CodeBuf::RAX, ptr, 0),
                    4 => self.code.load_r32(CodeBuf::RAX, ptr, 0),
                    2 => self.code.load_u16_zext(CodeBuf::RAX, ptr, 0),
                    _ => self.code.load_u8_zext(CodeBuf::RAX, ptr, 0),
                }
                self.code.mov_r64_r64(CodeBuf::R8, ptr);
                // the arithmetic needs the guest flags (CF is an input)
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                if insn.op1_kind() == OpKind::Register {
                    if !self.emit_load_reg(CodeBuf::RDX, insn.op1_register()) {
                        return EmitResult::Unsupported;
                    }
                    if width == 8 {
                        self.code.u8(0x48);
                    } else if width == 2 {
                        self.code.u8(0x66);
                    }
                    let op = if m == Mnemonic::Adc { 0x11 } else { 0x19 };
                    if width == 1 {
                        self.code.u8(op - 1);
                    } else {
                        self.code.u8(op);
                    }
                    self.code.u8(0xc0 | (CodeBuf::RDX << 3) | CodeBuf::RAX);
                } else if is_imm_kind(insn.op1_kind()) {
                    let imm = insn.immediate(1);
                    match width {
                        8 => self.code.alu_r64_imm32(ext, CodeBuf::RAX, imm as i32),
                        4 => self.code.alu_r32_imm32(ext, CodeBuf::RAX, imm as i32),
                        2 => {
                            self.code.u8(0x66);
                            self.code.u8(0x81);
                            self.code.u8(0xc0 | (ext << 3) | CodeBuf::RAX);
                            self.code.bytes(&(imm as u16).to_le_bytes());
                        }
                        _ => {
                            self.code.u8(0x80);
                            self.code.u8(0xc0 | (ext << 3) | CodeBuf::RAX);
                            self.code.u8(imm as u8);
                        }
                    }
                } else {
                    return EmitResult::Unsupported;
                }
                self.emit_save_flags();
                match width {
                    8 => self.code.store_r64(CodeBuf::R8, 0, CodeBuf::RAX),
                    4 => self.code.store_r32(CodeBuf::R8, 0, CodeBuf::RAX),
                    2 => self.code.store_u16(CodeBuf::R8, 0, CodeBuf::RAX),
                    _ => self.code.store_u8(CodeBuf::R8, 0, CodeBuf::RAX),
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // CALL r64 (indirect through a register)
            Mnemonic::Call if insn.op0_kind() == OpKind::Register => {
                let step = if is_64 { 8 } else { 4 };
                self.emit_save_flags();
                if !self.emit_load_reg(CodeBuf::R11, insn.op0_register()) {
                    return EmitResult::Unsupported;
                }
                let sp_off = OFF_REGS + (REG_RSP as i32) * 8;
                self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, sp_off);
                self.code.alu_r64_imm32(5, CodeBuf::RCX, step); // sub rsp, step
                if !is_64 {
                    self.code.mov_r32_r32_zext(CodeBuf::RCX, CodeBuf::RCX);
                }
                self.code.mov_r64_r64(CodeBuf::RDX, CodeBuf::RCX);
                let dst_ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                self.code.mov_r64_imm64(CodeBuf::RAX, next_ip);
                if is_64 {
                    self.code.store_r64(dst_ptr, 0, CodeBuf::RAX);
                } else {
                    self.code.store_r32(dst_ptr, 0, CodeBuf::RAX);
                }
                self.code.store_r64(CodeBuf::R12, sp_off, CodeBuf::RDX);
                self.emit_count_add((retired + 1) as i32);
                self.code.store_r64(CodeBuf::R12, OFF_RIP, CodeBuf::R11);
                self.emit_jmp_epilogue();
                EmitResult::Terminated
            }

            // CPUID (leaves the guest flags untouched: the leaf test below
            // would otherwise clobber the flags a following branch reads)
            Mnemonic::Cpuid => {
                self.emit_save_flags();
                self.code.load_r32(CodeBuf::RCX, CodeBuf::R12, OFF_REGS);
                // default answer: zeros
                for slot in [0usize, 8, 16, 24] {
                    self.code.store_m64_imm32_zext(CodeBuf::R12, (OFF_REGS) + slot as i32, 0);
                }
                let mut done_slots = Vec::new();
                for (leaf, a, b, c, d) in [
                    (0x0000_0000u32, 0x16u32, 0x756e_6547u32, 0x6c65_746eu32, 0x4965_6e69u32),
                    (0x0000_0001, 0x0009_06e9, 0x0010_0800, 0x7ffa_ebbf, 0xbfeb_fbff),
                    (0x8000_0000, 0x8000_0008, 0, 0, 0),
                    (0x8000_0001, 0, 0, 1, 0x2010_0800),
                ] {
                    self.code.alu_r32_imm32(7, CodeBuf::RCX, leaf as i32); // cmp ecx, leaf
                    let skip = self.code.jcc_rel32_slot(0x5); // jne
                    // CpuState register slots follow x86 encoding order:
                    // RAX 0, RCX 8, RDX 16, RBX 24.
                    self.code.store_m64_imm32_zext(CodeBuf::R12, OFF_REGS, a);
                    self.code.store_m64_imm32_zext(CodeBuf::R12, OFF_REGS + 24, b); // EBX
                    self.code.store_m64_imm32_zext(CodeBuf::R12, OFF_REGS + 8, c); // ECX
                    self.code.store_m64_imm32_zext(CodeBuf::R12, OFF_REGS + 16, d); // EDX
                    done_slots.push(self.code.jmp_rel32_slot());
                    let skip_pos = self.code.len();
                    self.code.patch_rel32(skip, skip_pos);
                }
                let done_pos = self.code.len();
                for slot in done_slots {
                    self.code.patch_rel32(slot, done_pos);
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // fences and hint instructions are no-ops here
            Mnemonic::Lfence | Mnemonic::Mfence | Mnemonic::Sfence | Mnemonic::Pause => {
                EmitResult::Continue
            }

            // SSE moves of 4, 8 or 16 bytes between an XMM register and memory,
            // and XMM <-> XMM copies
            Mnemonic::Movups
            | Mnemonic::Movdqu
            | Mnemonic::Movaps
            | Mnemonic::Movapd
            | Mnemonic::Movdqa
            | Mnemonic::Movq
            | Mnemonic::Movd
            | Mnemonic::Movss
            | Mnemonic::Movsd
                if insn.op_kind(0) == OpKind::Memory
                    || insn.op_kind(1) == OpKind::Memory
                    || (map_xmm(insn.op0_register()).is_some()
                        && map_xmm(insn.op1_register()).is_some()) =>
            {
                if insn.op0_kind() == OpKind::Register
                    && insn.op1_kind() == OpKind::Register
                {
                    let (Some(d), Some(src)) = (
                        map_xmm(insn.op0_register()),
                        map_xmm(insn.op1_register()),
                    ) else {
                        return EmitResult::Unsupported;
                    };
                    let d_off = OFF_XMM + (d as i32) * 16;
                    let s_off = OFF_XMM + (src as i32) * 16;
                    self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, s_off);
                    self.code.store_r64(CodeBuf::R12, d_off, CodeBuf::RAX);
                    self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, s_off + 8);
                    self.code.store_r64(CodeBuf::R12, d_off + 8, CodeBuf::RAX);
                    return EmitResult::Continue;
                }
                let size = insn.memory_size().size().min(16);
                if !matches!(size, 4 | 8 | 16) {
                    return EmitResult::Unsupported;
                }
                let (x, load) = if insn.op0_kind() == OpKind::Memory {
                    (map_xmm(insn.op1_register()), false)
                } else {
                    (map_xmm(insn.op0_register()), true)
                };
                let Some(x) = x else {
                    return EmitResult::Unsupported;
                };
                let x_off = OFF_XMM + (x as i32) * 16;
                // Flag-neutral move: the TLB check must not leak into the guest RFLAGS.
                self.emit_save_flags();
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, !load, cur_ip, retired);
                if load {
                    match size {
                        4 => {
                            self.code.load_r32(CodeBuf::RAX, ptr, 0);
                            self.code.store_r64(CodeBuf::R12, x_off, CodeBuf::RAX);
                            self.code.store_m64_imm32(CodeBuf::R12, x_off + 8, 0);
                        }
                        8 => {
                            self.code.load_r64(CodeBuf::RAX, ptr, 0);
                            self.code.store_r64(CodeBuf::R12, x_off, CodeBuf::RAX);
                            self.code.store_m64_imm32(CodeBuf::R12, x_off + 8, 0);
                        }
                        _ => {
                            self.code.load_r64(CodeBuf::RAX, ptr, 0);
                            self.code.store_r64(CodeBuf::R12, x_off, CodeBuf::RAX);
                            self.code.load_r64(CodeBuf::RAX, ptr, 8);
                            self.code.store_r64(CodeBuf::R12, x_off + 8, CodeBuf::RAX);
                        }
                    }
                } else {
                    match size {
                        4 => {
                            self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, x_off);
                            self.code.store_r32(ptr, 0, CodeBuf::RAX);
                        }
                        8 => {
                            self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, x_off);
                            self.code.store_r64(ptr, 0, CodeBuf::RAX);
                        }
                        _ => {
                            self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, x_off);
                            self.code.store_r64(ptr, 0, CodeBuf::RAX);
                            self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, x_off + 8);
                            self.code.store_r64(ptr, 8, CodeBuf::RAX);
                        }
                    }
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // CMPSB / CMPSW / CMPSD / CMPSQ (single or REP/REPNE)
            Mnemonic::Cmpsb
            | Mnemonic::Cmpsw
            | Mnemonic::Cmpsd
            | Mnemonic::Cmpsq
                if is_string_src(insn.op0_kind()) =>
            {
                let width: u8 = match m {
                    Mnemonic::Cmpsq => 8,
                    Mnemonic::Cmpsd => 4,
                    Mnemonic::Cmpsw => 2,
                    _ => 1,
                };
                let repeat = insn.has_rep_prefix() || insn.has_repne_prefix();
                let stop_on_zero = insn.has_repne_prefix();
                self.emit_save_flags();
                let mut loop_top = None;
                let mut done_slot = None;
                if repeat {
                    self.code.load_r64(CodeBuf::R11, CodeBuf::R12, OFF_REGS + 8);
                    if !is_64 {
                        self.code.mov_r32_r32_zext(CodeBuf::R11, CodeBuf::R11);
                    }
                    let top = self.code.len();
                    self.code.test_r64_r64(CodeBuf::R11, CodeBuf::R11);
                    done_slot = Some(self.code.jcc_rel32_slot(0x4)); // je done
                    loop_top = Some(top);
                }
                // [RSI] (destination operand) minus [RDI]
                self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, OFF_REGS + 6 * 8);
                if !is_64 {
                    self.code.mov_r32_r32_zext(CodeBuf::RCX, CodeBuf::RCX);
                }
                let a_ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                match width {
                    8 => self.code.load_r64(CodeBuf::RAX, a_ptr, 0),
                    4 => self.code.load_r32(CodeBuf::RAX, a_ptr, 0),
                    2 => self.code.load_u16_zext(CodeBuf::RAX, a_ptr, 0),
                    _ => self.code.load_u8_zext(CodeBuf::RAX, a_ptr, 0),
                }
                self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, OFF_REGS + 7 * 8);
                if !is_64 {
                    self.code.mov_r32_r32_zext(CodeBuf::RCX, CodeBuf::RCX);
                }
                let b_ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                match width {
                    8 => self.code.load_r64(CodeBuf::RDX, b_ptr, 0),
                    4 => self.code.load_r32(CodeBuf::RDX, b_ptr, 0),
                    2 => self.code.load_u16_zext(CodeBuf::RDX, b_ptr, 0),
                    _ => self.code.load_u8_zext(CodeBuf::RDX, b_ptr, 0),
                }
                self.emit_cmp_host(width as usize, CodeBuf::RAX, CodeBuf::RDX);
                if repeat {
                    // count down and stop early on the matching condition
                    self.code.alu_r64_imm32(5, CodeBuf::R11, 1);
                    self.code.store_r64(CodeBuf::R12, OFF_REGS + 8, CodeBuf::R11);
                    let stop = self.code.jcc_rel32_slot(if stop_on_zero { 0x4 } else { 0x5 }); // je/jne
                    let stop_slot = stop;
                    // advance both pointers
                    self.code.load_r64(CodeBuf::RDX, CodeBuf::R12, OFF_REGS + 6 * 8);
                    self.code.alu_r64_imm32(0, CodeBuf::RDX, i32::from(width));
                    if !is_64 {
                        self.code.mov_r32_r32_zext(CodeBuf::RDX, CodeBuf::RDX);
                    }
                    self.code.store_r64(CodeBuf::R12, OFF_REGS + 6 * 8, CodeBuf::RDX);
                    self.code.load_r64(CodeBuf::RDX, CodeBuf::R12, OFF_REGS + 7 * 8);
                    self.code.alu_r64_imm32(0, CodeBuf::RDX, i32::from(width));
                    if !is_64 {
                        self.code.mov_r32_r32_zext(CodeBuf::RDX, CodeBuf::RDX);
                    }
                    self.code.store_r64(CodeBuf::R12, OFF_REGS + 7 * 8, CodeBuf::RDX);
                    let back = self.code.jmp_rel32_slot();
                    self.code.patch_rel32(back, loop_top.unwrap());
                    let stop_pos = self.code.len();
                    self.code.patch_rel32(stop_slot, stop_pos);
                    let done_pos = self.code.len();
                    self.code.patch_rel32(done_slot.unwrap(), done_pos);
                } else {
                    self.code.load_r64(CodeBuf::RDX, CodeBuf::R12, OFF_REGS + 6 * 8);
                    self.code.alu_r64_imm32(0, CodeBuf::RDX, i32::from(width));
                    if !is_64 {
                        self.code.mov_r32_r32_zext(CodeBuf::RDX, CodeBuf::RDX);
                    }
                    self.code.store_r64(CodeBuf::R12, OFF_REGS + 6 * 8, CodeBuf::RDX);
                    self.code.load_r64(CodeBuf::RDX, CodeBuf::R12, OFF_REGS + 7 * 8);
                    self.code.alu_r64_imm32(0, CodeBuf::RDX, i32::from(width));
                    if !is_64 {
                        self.code.mov_r32_r32_zext(CodeBuf::RDX, CodeBuf::RDX);
                    }
                    self.code.store_r64(CodeBuf::R12, OFF_REGS + 7 * 8, CodeBuf::RDX);
                }
                // the compare flags are the result: store them
                self.emit_save_flags();
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // BSF / BSR r, r/m
            Mnemonic::Bsf | Mnemonic::Bsr
                if insn.op0_kind() == OpKind::Register
                    && (insn.op1_kind() == OpKind::Register
                        || insn.op1_kind() == OpKind::Memory) =>
            {
                let Some((_, width, _)) = map_gpr(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                if width != 4 && width != 8 {
                    return EmitResult::Unsupported;
                }
                self.emit_save_flags();
                if insn.op1_kind() == OpKind::Memory {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    if width == 8 {
                        self.code.load_r64(CodeBuf::RCX, ptr, 0);
                    } else {
                        self.code.load_r32(CodeBuf::RCX, ptr, 0);
                    }
                } else if !self.emit_load_reg(CodeBuf::RCX, insn.op1_register()) {
                    return EmitResult::Unsupported;
                }
                if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register()) {
                    return EmitResult::Unsupported;
                }
                if width == 8 {
                    self.code.u8(0x48);
                }
                self.code.u8(0x0f);
                self.code.u8(if m == Mnemonic::Bsf { 0xbc } else { 0xbd });
                self.code.u8(0xc1); // bsf/bsr rax/eax, rcx
                self.emit_save_flags();
                self.emit_store_reg(insn.op0_register(), CodeBuf::RAX);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // BT / BTS / BTR / BTC r/m, r|imm (register form and one word of memory)
            Mnemonic::Bt | Mnemonic::Bts | Mnemonic::Btr | Mnemonic::Btc
                if insn.op0_kind() == OpKind::Register
                    || insn.op0_kind() == OpKind::Memory =>
            {
                let width = if insn.op0_kind() == OpKind::Memory {
                    insn.memory_size().size()
                } else {
                    match map_gpr(insn.op0_register()) {
                        Some((_, w, _)) => w as usize,
                        None => return EmitResult::Unsupported,
                    }
                };
                if !matches!(width, 2 | 4 | 8) {
                    return EmitResult::Unsupported;
                }
                let ext: u8 = match m {
                    Mnemonic::Bt => 4,
                    Mnemonic::Bts => 5,
                    Mnemonic::Btr => 6,
                    _ => 7,
                };
                self.emit_save_flags();
                let ptr_slot = if insn.op0_kind() == OpKind::Memory {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    match width {
                        8 => self.code.load_r64(CodeBuf::RAX, ptr, 0),
                        4 => self.code.load_r32(CodeBuf::RAX, ptr, 0),
                        _ => self.code.load_u16_zext(CodeBuf::RAX, ptr, 0),
                    }
                    self.code.mov_r64_r64(CodeBuf::R8, ptr);
                    Some(CodeBuf::R8)
                } else {
                    if !self.emit_load_reg(CodeBuf::RAX, insn.op0_register()) {
                        return EmitResult::Unsupported;
                    }
                    None
                };
                let bit_is_reg = insn.op1_kind() == OpKind::Register;
                if bit_is_reg && !self.emit_load_reg(CodeBuf::RDX, insn.op1_register()) {
                    return EmitResult::Unsupported;
                }
                if width == 8 {
                    self.code.u8(0x48);
                } else if width == 2 {
                    self.code.u8(0x66);
                }
                if bit_is_reg {
                    // Register-bit forms have their own opcodes and take the bit
                    // index from the ModRM reg field: 0F A3 / AB / B3 / BB.
                    self.code.u8(0x0f);
                    self.code.u8(match m {
                        Mnemonic::Bt => 0xa3,
                        Mnemonic::Bts => 0xab,
                        Mnemonic::Btr => 0xb3,
                        _ => 0xbb,
                    });
                    self.code.u8(0xc0 | (CodeBuf::RDX << 3) | CodeBuf::RAX);
                } else {
                    self.code.u8(0x0f);
                    self.code.u8(0xba);
                    self.code.u8(0xc0 | (ext << 3) | CodeBuf::RAX);
                    self.code.u8(insn.immediate(1) as u8);
                }
                self.emit_save_flags();
                match ptr_slot {
                    Some(ptr) => {
                        // only the modifying forms write back
                        if m != Mnemonic::Bt {
                            match width {
                                8 => self.code.store_r64(ptr, 0, CodeBuf::RAX),
                                4 => self.code.store_r32(ptr, 0, CodeBuf::RAX),
                                _ => self.code.store_u16(ptr, 0, CodeBuf::RAX),
                            }
                        }
                    }
                    None => {
                        if m != Mnemonic::Bt {
                            self.emit_store_reg(insn.op0_register(), CodeBuf::RAX);
                        }
                    }
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // LAHF / SAHF
            Mnemonic::Lahf => {
                self.code.save_flags(CodeBuf::RAX); // pushfq; pop rax
                self.code.alu_r32_imm32(4, CodeBuf::RAX, 0xd5); // and eax, 0xd5
                self.code.alu_r32_imm32(1, CodeBuf::RAX, 0x02); // or eax, 2
                self.code.shl_r64_imm8(CodeBuf::RAX, 8); // into AH
                self.code.load_r64(CodeBuf::RDX, CodeBuf::R12, OFF_REGS);
                self.code.mov_r64_imm64(CodeBuf::RCX, !0xff00u64);
                self.code.alu_r64_r64(0x21, CodeBuf::RDX, CodeBuf::RCX); // and rdx, ~0xff00
                self.code.alu_r64_r64(0x09, CodeBuf::RDX, CodeBuf::RAX); // or rdx, rax
                self.code.store_r64(CodeBuf::R12, OFF_REGS, CodeBuf::RDX);
                EmitResult::Continue
            }
            Mnemonic::Sahf => {
                self.code.save_flags(CodeBuf::R8); // current host flags
                self.code.mov_r64_imm64(CodeBuf::R9, !0xd5u64);
                self.code.alu_r64_r64(0x21, CodeBuf::R8, CodeBuf::R9);
                self.code.load_r64(CodeBuf::RDX, CodeBuf::R12, OFF_REGS);
                self.code.shr_r64_imm8(CodeBuf::RDX, 8);
                self.code.alu_r32_imm32(4, CodeBuf::RDX, 0xd5);
                self.code.alu_r32_imm32(1, CodeBuf::RDX, 0x02);
                self.code.alu_r64_r64(0x09, CodeBuf::R8, CodeBuf::RDX);
                self.code.load_flags(CodeBuf::R8);
                self.emit_save_flags();
                EmitResult::Continue
            }

            // RDTSC / RDTSCP: the host's own timestamp counter
            Mnemonic::Rdtsc | Mnemonic::Rdtscp => {
                self.code.u8(0x0f);
                if m == Mnemonic::Rdtsc {
                    self.code.u8(0x31);
                } else {
                    self.code.u8(0x01);
                    self.code.u8(0xf9);
                }
                self.code.mov_r32_r32_zext(CodeBuf::RAX, CodeBuf::RAX);
                self.code.mov_r32_r32_zext(CodeBuf::RDX, CodeBuf::RDX);
                self.code.store_r64(CodeBuf::R12, OFF_REGS, CodeBuf::RAX);
                self.code.store_r64(CodeBuf::R12, OFF_REGS + 16, CodeBuf::RDX);
                EmitResult::Continue
            }

            // LEAVE
            Mnemonic::Leave => {
                let step = if is_64 { 8 } else { 4 };
                self.emit_save_flags();
                self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, OFF_REGS + 5 * 8); // RBP
                let sp_off = OFF_REGS + (REG_RSP as i32) * 8;
                self.code.store_r64(CodeBuf::R12, sp_off, CodeBuf::RCX);
                self.code.mov_r64_r64(CodeBuf::RDX, CodeBuf::RCX);
                self.code.alu_r64_imm32(0, CodeBuf::RDX, step);
                if !is_64 {
                    self.code.mov_r32_r32_zext(CodeBuf::RDX, CodeBuf::RDX);
                }
                let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                if is_64 {
                    self.code.load_r64(CodeBuf::RAX, ptr, 0);
                } else {
                    self.code.load_r32(CodeBuf::RAX, ptr, 0);
                }
                self.code.store_r64(CodeBuf::R12, OFF_REGS + 5 * 8, CodeBuf::RAX);
                self.code.store_r64(CodeBuf::R12, sp_off, CodeBuf::RDX);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // ENTER imm16, 0 (nested levels are rare in user mode)
            Mnemonic::Enter if insn.immediate(1) == 0 => {
                let step = if is_64 { 8 } else { 4 };
                let alloc = insn.immediate(0);
                self.emit_save_flags();
                let sp_off = OFF_REGS + (REG_RSP as i32) * 8;
                self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, sp_off);
                self.code.alu_r64_imm32(5, CodeBuf::RCX, step);
                if !is_64 {
                    self.code.mov_r32_r32_zext(CodeBuf::RCX, CodeBuf::RCX);
                }
                self.code.mov_r64_r64(CodeBuf::RDX, CodeBuf::RCX);
                let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_REGS + 5 * 8); // RBP
                if is_64 {
                    self.code.store_r64(ptr, 0, CodeBuf::RAX);
                } else {
                    self.code.store_r32(ptr, 0, CodeBuf::RAX);
                }
                self.code.store_r64(CodeBuf::R12, OFF_REGS + 5 * 8, CodeBuf::RDX);
                self.code.alu_r64_imm32(5, CodeBuf::RDX, alloc as i32);
                if !is_64 {
                    self.code.mov_r32_r32_zext(CodeBuf::RDX, CodeBuf::RDX);
                }
                self.code.store_r64(CodeBuf::R12, sp_off, CodeBuf::RDX);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // Two-operand SSE instructions (xmm, xmm/m): bitwise, integer
            // add/sub/compare, unpack, and the scalar double arithmetic.
            _ if sse_op_of(m).is_some()
                && (matches!(insn.op1_kind(), OpKind::Register | OpKind::Memory)
                    || matches!(m, Mnemonic::Pshufd | Mnemonic::Shufps | Mnemonic::Pshufhw | Mnemonic::Pshuflw)) => {
                let (prefix, op, gpr_source) = sse_op_of(m).unwrap();
                if insn.op0_kind() != OpKind::Register {
                    return EmitResult::Unsupported;
                }
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let d_off = OFF_XMM + (d as i32) * 16;
                if gpr_source {
                    // cvtsi2sd xmm, r/m32|64
                    let src64 = insn.memory_size().size() == 8
                        || (insn.op1_kind() == OpKind::Register
                            && matches!(map_gpr(insn.op1_register()), Some((_, 8, _))));
                    if insn.op1_kind() == OpKind::Memory {
                        if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                            return EmitResult::Unsupported;
                        }
                        let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                        if src64 {
                            self.code.load_r64(CodeBuf::RDX, ptr, 0);
                        } else {
                            self.code.load_r32(CodeBuf::RDX, ptr, 0);
                        }
                    } else if !self.emit_load_reg(CodeBuf::RDX, insn.op1_register()) {
                        return EmitResult::Unsupported;
                    }
                    self.code.sse_gp_op(prefix, op, src64, d as u8, CodeBuf::RDX);
                    // keep the upper half of the destination
                    self.code.sse_mem_op(Some(0xf3), &[0x0f, 0x7e], d as u8, CodeBuf::R12, d_off);
                    return EmitResult::Continue;
                }
                let src_is_mem = insn.op1_kind() == OpKind::Memory;
                let sx = if src_is_mem {
                    None
                } else {
                    match map_xmm(insn.op1_register()) {
                        Some(x) => Some(x),
                        None => return EmitResult::Unsupported,
                    }
                };
                if src_is_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                }
                // load the destination, apply the op, store it back
                self.code.sse_mem_op(Some(0xf3), &[0x0f, 0x6f], 0, CodeBuf::R12, d_off);
                if matches!(m, Mnemonic::Pshufd | Mnemonic::Shufps | Mnemonic::Pshufhw | Mnemonic::Pshuflw) {
                    // PSHUFD takes an imm8 the shared path cannot append
                    let imm = insn.immediate(insn.op_count() - 1) as u8;
                    if src_is_mem {
                        self.code
                            .sse_mem_op_with_imm(prefix, op, 0, CodeBuf::R11, 0, imm);
                    } else {
                        let s_off = OFF_XMM + (sx.unwrap() as i32) * 16;
                        self.code
                            .sse_mem_op_with_imm(prefix, op, 0, CodeBuf::R12, s_off, imm);
                    }
                } else if src_is_mem {
                    self.code.sse_mem_op(prefix, op, 0, CodeBuf::R11, 0);
                } else {
                    let s_off = OFF_XMM + (sx.unwrap() as i32) * 16;
                    self.code.sse_mem_op(prefix, op, 0, CodeBuf::R12, s_off);
                }
                self.code.sse_mem_op(Some(0xf3), &[0x0f, 0x7f], 0, CodeBuf::R12, d_off);
                EmitResult::Continue
            }

            // CMPPS / CMPPD / CMPSS / CMPSD xmm, xmm/m, imm8
            Mnemonic::Cmpss | Mnemonic::Cmpsd | Mnemonic::Cmpps | Mnemonic::Cmppd
                if insn.op_count() == 3 && insn.op0_kind() == OpKind::Register =>
            {
                let prefix: u8 = match m {
                    Mnemonic::Cmpss => 0xf3,
                    Mnemonic::Cmpsd => 0xf2,
                    Mnemonic::Cmpps => 0x00,
                    _ => 0x66,
                };
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let d_off = OFF_XMM + (d as i32) * 16;
                let imm = insn.immediate(2) as u8;
                let src_is_mem = insn.op1_kind() == OpKind::Memory;
                let s_off = if src_is_mem {
                    0
                } else {
                    match map_xmm(insn.op1_register()) {
                        Some(x) => OFF_XMM + (x as i32) * 16,
                        None => return EmitResult::Unsupported,
                    }
                };
                if src_is_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                }
                self.code.sse_mem_op(Some(0xf3), &[0x0f, 0x6f], 0, CodeBuf::R12, d_off);
                let base_reg = if src_is_mem { CodeBuf::R11 } else { CodeBuf::R12 };
                let disp = if src_is_mem { 0 } else { s_off };
                self.code.sse_mem_op_with_imm(
                    if prefix == 0 { None } else { Some(prefix) },
                    &[0x0f, 0xc2],
                    0,
                    base_reg,
                    disp,
                    imm,
                );
                self.code.sse_mem_op(Some(0xf3), &[0x0f, 0x7f], 0, CodeBuf::R12, d_off);
                EmitResult::Continue
            }

            // PSRAD / PSRLD / PSLLD xmm, imm8 (66 0F 72 /4, /2, /6)
            Mnemonic::Psrad | Mnemonic::Psrld | Mnemonic::Pslld
                if insn.op0_kind() == OpKind::Register
                    && !matches!(insn.op1_kind(), OpKind::Register | OpKind::Memory) =>
            {
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let ext = match m {
                    Mnemonic::Psrad => 4,
                    Mnemonic::Psrld => 2,
                    _ => 6,
                };
                self.code.sse_xmm_imm(
                    &[0x0f, 0x72],
                    ext,
                    CodeBuf::R12,
                    OFF_XMM + (d as i32) * 16,
                    insn.immediate(insn.op_count() - 1) as u8,
                );
                EmitResult::Continue
            }

            // PSLLDQ / PSRLDQ xmm, imm8
            Mnemonic::Pslldq | Mnemonic::Psrldq if insn.op0_kind() == OpKind::Register => {
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let ext = if m == Mnemonic::Pslldq { 7 } else { 3 };
                self.code.sse_xmm_imm(
                    &[0x0f, 0x73],
                    ext,
                    CodeBuf::R12,
                    OFF_XMM + (d as i32) * 16,
                    insn.immediate(insn.op_count() - 1) as u8,
                );
                EmitResult::Continue
            }

            // x87: loads. The stack lives in `CpuState` (f64 bit patterns), so
            // the host x87 stack is never touched.
            Mnemonic::Fld if insn.op0_kind() == OpKind::Memory => {
                self.emit_save_flags();
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                match insn.memory_size().size() {
                    8 => self.code.load_r64(CodeBuf::R8, ptr, 0),
                    4 => {
                        self.code.load_r32(CodeBuf::R8, ptr, 0);
                        self.code.movq_xmm_r64(0, CodeBuf::R8);
                        self.code.sse_gp_op(Some(0xf3), &[0x0f, 0x5a], false, 0, 0); // cvtss2sd xmm0, xmm0
                        self.code.movq_r64_xmm(CodeBuf::R8, 0);
                    }
                    _ => return EmitResult::Unsupported,
                }
                self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, OFF_X87_TOP);
                self.code.alu_r32_imm8(5, CodeBuf::RAX, 1);
                self.code.alu_r32_imm8(4, CodeBuf::RAX, 7);
                self.code.store_r32(CodeBuf::R12, OFF_X87_TOP, CodeBuf::RAX);
                self.code.lea_r64_idx8(CodeBuf::RDX, CodeBuf::R12, CodeBuf::RAX, OFF_X87);
                self.code.store_r64(CodeBuf::RDX, 0, CodeBuf::R8);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }
            Mnemonic::Fild if insn.op0_kind() == OpKind::Memory => {
                self.emit_save_flags();
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                match insn.memory_size().size() {
                    2 => {
                        self.code.load_u16_zext(CodeBuf::R8, ptr, 0);
                        // sign-extend to 64 bits
                        self.code.shl_r64_imm8(CodeBuf::R8, 48);
                        self.code.sar_r64_imm8(CodeBuf::R8, 48);
                    }
                    4 => self.code.load_r32(CodeBuf::R8, ptr, 0),
                    _ => self.code.load_r64(CodeBuf::R8, ptr, 0),
                }
                self.code.sse_gp_op(Some(0xf2), &[0x0f, 0x2a], true, 0, CodeBuf::R8); // cvtsi2sd xmm0, r8
                self.code.movq_r64_xmm(CodeBuf::R8, 0);
                self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, OFF_X87_TOP);
                self.code.alu_r32_imm8(5, CodeBuf::RAX, 1);
                self.code.alu_r32_imm8(4, CodeBuf::RAX, 7);
                self.code.store_r32(CodeBuf::R12, OFF_X87_TOP, CodeBuf::RAX);
                self.code.lea_r64_idx8(CodeBuf::RDX, CodeBuf::R12, CodeBuf::RAX, OFF_X87);
                self.code.store_r64(CodeBuf::RDX, 0, CodeBuf::R8);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }
            Mnemonic::Fldz => {
                self.emit_save_flags();
                self.emit_x87_push_const(0.0);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }
            Mnemonic::Fld1 => {
                self.emit_save_flags();
                self.emit_x87_push_const(1.0);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }
            Mnemonic::Fldpi => {
                self.emit_save_flags();
                self.emit_x87_push_const(std::f64::consts::PI);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }
            Mnemonic::Fldl2t => {
                self.emit_save_flags();
                self.emit_x87_push_const(std::f64::consts::LOG2_10);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }
            Mnemonic::Fldl2e => {
                self.emit_save_flags();
                self.emit_x87_push_const(std::f64::consts::LOG2_E);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }
            Mnemonic::Fldln2 => {
                self.emit_save_flags();
                self.emit_x87_push_const(std::f64::consts::LN_2);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }
            Mnemonic::Fldlg2 => {
                self.emit_save_flags();
                self.emit_x87_push_const(std::f64::consts::LOG10_2);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // x87: stores (FST / FSTP m32|m64, FISTP m16|m32|m64)
            Mnemonic::Fst | Mnemonic::Fstp if insn.op0_kind() == OpKind::Memory => {
                self.emit_save_flags();
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                self.emit_x87_slot(0, CodeBuf::RDX, CodeBuf::RAX);
                match insn.memory_size().size() {
                    8 => {
                        self.code.load_r64(CodeBuf::R8, CodeBuf::RDX, 0);
                        self.code.store_r64(ptr, 0, CodeBuf::R8);
                    }
                    4 => {
                        self.code.movq_xmm_mem(0, CodeBuf::RDX, 0);
                        self.code.sse_gp_op(Some(0xf2), &[0x0f, 0x5a], false, 0, 0); // cvtsd2ss
                        self.code.sse_mem_op(None, &[0x0f, 0x7e], 0, ptr, 0); // movd [ptr], xmm0
                    }
                    _ => return EmitResult::Unsupported,
                }
                if m == Mnemonic::Fstp {
                    self.emit_x87_adjust_top(false);
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }
            Mnemonic::Fist | Mnemonic::Fistp | Mnemonic::Fisttp
                if insn.op0_kind() == OpKind::Memory =>
            {
                self.emit_save_flags();
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                self.emit_x87_slot(0, CodeBuf::RDX, CodeBuf::RAX);
                self.code.movq_xmm_mem(0, CodeBuf::RDX, 0);
                // round to an integer (the FISTTP form truncates)
                let conv: &[u8] = if m == Mnemonic::Fisttp {
                    &[0x0f, 0x2c]
                } else {
                    &[0x0f, 0x2d]
                };
                self.code.sse_gp_op(Some(0xf2), conv, true, 0, CodeBuf::R8); // cvttsd2si / cvtsd2si r8, xmm0
                match insn.memory_size().size() {
                    2 => self.code.store_u16(ptr, 0, CodeBuf::R8),
                    4 => self.code.store_r32(ptr, 0, CodeBuf::R8),
                    _ => self.code.store_r64(ptr, 0, CodeBuf::R8),
                }
                if m != Mnemonic::Fist {
                    self.emit_x87_adjust_top(false);
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // x87: arithmetic with ST(0)
            Mnemonic::Fadd
            | Mnemonic::Fsub
            | Mnemonic::Fsubr
            | Mnemonic::Fmul
            | Mnemonic::Fdiv
            | Mnemonic::Fdivr => {
                let op: &'static [u8] = match m {
                    Mnemonic::Fadd => &[0x0f, 0x58],
                    Mnemonic::Fsub | Mnemonic::Fsubr => &[0x0f, 0x5c],
                    Mnemonic::Fmul => &[0x0f, 0x59],
                    _ => &[0x0f, 0x5e],
                };
                let swapped = matches!(m, Mnemonic::Fsubr | Mnemonic::Fdivr);
                self.emit_save_flags();
                // operator into xmm1
                if insn.op0_kind() == OpKind::Memory {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    if insn.memory_size().size() == 4 {
                        self.code.movq_xmm_mem(1, ptr, 0);
                        self.code.sse_gp_op(Some(0xf3), &[0x0f, 0x5a], false, 1, 1);
                    } else {
                        self.code.movq_xmm_mem(1, ptr, 0);
                    }
                } else {
                    let Some(i) = st_index_of(insn.op0_register()) else {
                        return EmitResult::Unsupported;
                    };
                    self.emit_x87_slot(i, CodeBuf::R11, CodeBuf::RAX);
                    self.code.movq_xmm_mem(1, CodeBuf::R11, 0);
                }
                self.emit_x87_slot(0, CodeBuf::RDX, CodeBuf::RAX);
                self.code.movq_xmm_mem(0, CodeBuf::RDX, 0);
                if swapped {
                    self.code.sse_gp_op(Some(0xf2), op, false, 1, 0); // xmm1 op= xmm0
                    self.code.movq_mem_xmm(CodeBuf::RDX, 0, 1);
                } else {
                    self.code.sse_gp_op(Some(0xf2), op, false, 0, 1);
                    self.code.movq_mem_xmm(CodeBuf::RDX, 0, 0);
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // x87: FADDP / FSUBP / FMULP / FDIVP (pop after the op)
            Mnemonic::Faddp
            | Mnemonic::Fsubp
            | Mnemonic::Fsubrp
            | Mnemonic::Fmulp
            | Mnemonic::Fdivp
            | Mnemonic::Fdivrp => {
                let op: &'static [u8] = match m {
                    Mnemonic::Faddp => &[0x0f, 0x58],
                    Mnemonic::Fsubp | Mnemonic::Fsubrp => &[0x0f, 0x5c],
                    Mnemonic::Fmulp => &[0x0f, 0x59],
                    _ => &[0x0f, 0x5e],
                };
                self.emit_save_flags();
                let i = if insn.op_count() >= 1 {
                    st_index_of(insn.op0_register()).unwrap_or(1)
                } else {
                    1
                };
                self.emit_x87_slot(i, CodeBuf::R11, CodeBuf::RAX);
                self.code.movq_xmm_mem(1, CodeBuf::R11, 0); // xmm1 = ST(i)
                self.emit_x87_slot(0, CodeBuf::RDX, CodeBuf::RAX);
                self.code.movq_xmm_mem(0, CodeBuf::RDX, 0); // xmm0 = ST(0)
                self.code.sse_gp_op(Some(0xf2), op, false, 1, 0); // xmm1 = xmm1 op xmm0
                self.code.movq_mem_xmm(CodeBuf::R11, 0, 1);
                self.emit_x87_adjust_top(false); // pop
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // x87: FCHS / FABS / FSQRT on ST(0)
            Mnemonic::Fchs | Mnemonic::Fabs => {
                self.emit_save_flags();
                self.emit_x87_slot(0, CodeBuf::RDX, CodeBuf::RAX);
                self.code.load_r64(CodeBuf::R8, CodeBuf::RDX, 0);
                let mask: u64 = if m == Mnemonic::Fchs {
                    0x8000_0000_0000_0000
                } else {
                    0x7fff_ffff_ffff_ffff
                };
                self.code.mov_r64_imm64(CodeBuf::RCX, mask);
                if m == Mnemonic::Fchs {
                    self.code.alu_r64_r64(0x31, CodeBuf::R8, CodeBuf::RCX); // xor
                } else {
                    self.code.alu_r64_r64(0x21, CodeBuf::R8, CodeBuf::RCX); // and
                }
                self.code.store_r64(CodeBuf::RDX, 0, CodeBuf::R8);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }
            Mnemonic::Fsqrt => {
                self.emit_save_flags();
                self.emit_x87_slot(0, CodeBuf::RDX, CodeBuf::RAX);
                self.code.movq_xmm_mem(0, CodeBuf::RDX, 0);
                self.code.sse_gp_op(Some(0xf2), &[0x0f, 0x51], false, 0, 0); // sqrtsd xmm0, xmm0
                self.code.movq_mem_xmm(CodeBuf::RDX, 0, 0);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // x87: FXCH ST(i)
            Mnemonic::Fxch => {
                self.emit_save_flags();
                let i = if insn.op_count() >= 1 {
                    st_index_of(insn.op0_register()).unwrap_or(1)
                } else {
                    1
                };
                self.emit_x87_slot(0, CodeBuf::RDX, CodeBuf::RAX);
                self.emit_x87_slot(i, CodeBuf::R11, CodeBuf::RAX);
                self.code.load_r64(CodeBuf::R8, CodeBuf::RDX, 0);
                self.code.load_r64(CodeBuf::RCX, CodeBuf::R11, 0);
                self.code.store_r64(CodeBuf::RDX, 0, CodeBuf::RCX);
                self.code.store_r64(CodeBuf::R11, 0, CodeBuf::R8);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // x87: FCOMI / FUCOMI (set EFLAGS; the optional I suffix pops) and
            // the plain FCOM/FCOMP/FUCOM/FUCOMP that only touch the status word.
            Mnemonic::Fcomi | Mnemonic::Fcomip | Mnemonic::Fucomi | Mnemonic::Fucomip => {
                self.emit_save_flags();
                let i = if insn.op_count() >= 1 {
                    st_index_of(insn.op0_register()).unwrap_or(1)
                } else {
                    1
                };
                self.emit_x87_slot(i, CodeBuf::R11, CodeBuf::RAX);
                self.code.movq_xmm_mem(1, CodeBuf::R11, 0);
                self.emit_x87_slot(0, CodeBuf::RDX, CodeBuf::RAX);
                self.code.movq_xmm_mem(0, CodeBuf::RDX, 0);
                self.code.sse_gp_op(Some(0x66), &[0x0f, 0x2e], false, 0, 1); // ucomisd xmm0, xmm1
                if matches!(m, Mnemonic::Fcomip | Mnemonic::Fucomip) {
                    self.emit_x87_adjust_top(false);
                }
                self.emit_save_flags();
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // x87: FCOM / FCOMP / FUCOM / FUCOMP — only the status word's
            // C0/C2/C3 change, the integer flags stay.
            Mnemonic::Fcom | Mnemonic::Fcomp | Mnemonic::Fucom | Mnemonic::Fucomp => {
                let i = if insn.op0_kind() == OpKind::Register && insn.op_count() >= 1 {
                    st_index_of(insn.op0_register()).unwrap_or(1)
                } else {
                    1
                };
                self.emit_save_flags();
                if insn.op0_kind() == OpKind::Memory {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.movq_xmm_mem(1, ptr, 0);
                } else {
                    self.emit_x87_slot(i, CodeBuf::R11, CodeBuf::RAX);
                    self.code.movq_xmm_mem(1, CodeBuf::R11, 0);
                }
                self.emit_x87_slot(0, CodeBuf::RDX, CodeBuf::RAX);
                self.code.movq_xmm_mem(0, CodeBuf::RDX, 0);
                self.code.sse_gp_op(Some(0x66), &[0x0f, 0x2e], false, 0, 1); // ucomisd
                // C3 = ZF, C2 = PF, C0 = CF of the comparison, into `x87_sw`.
                // The status-word masking below clobbers flags, so they are kept
                // in R10 until the three `setcc` have read them.
                self.code.save_flags(CodeBuf::R10);
                self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, OFF_X87_SW);
                self.code.mov_r64_imm64(CodeBuf::RCX, !((1 << 14) | (1 << 10) | (1 << 8)));
                self.code.alu_r32_r32(0x21, CodeBuf::RAX, CodeBuf::RCX);
                self.code.load_flags(CodeBuf::R10);
                self.code.u8(0x0f);
                self.code.u8(0x94);
                self.code.u8(0xc2); // setz dl   (C3)
                self.code.u8(0x40);
                self.code.u8(0x0f);
                self.code.u8(0x9a);
                self.code.u8(0xc6); // setp sil  (C2)
                self.code.u8(0x40);
                self.code.u8(0x0f);
                self.code.u8(0x92);
                self.code.u8(0xc7); // setb dil  (C0)
                self.code.u8(0x0f);
                self.code.u8(0xb6);
                self.code.u8(0xd2); // movzx edx, dl
                self.code.u8(0x40);
                self.code.u8(0x0f);
                self.code.u8(0xb6);
                self.code.u8(0xf6); // movzx esi, sil
                self.code.u8(0x40);
                self.code.u8(0x0f);
                self.code.u8(0xb6);
                self.code.u8(0xff); // movzx edi, dil
                self.code.shl_r64_imm8(CodeBuf::RDX, 14);
                self.code.shl_r64_imm8(CodeBuf::RSI, 10);
                self.code.shl_r64_imm8(CodeBuf::RDI, 8);
                self.code.alu_r32_r32(0x09, CodeBuf::RAX, CodeBuf::RDX);
                self.code.alu_r32_r32(0x09, CodeBuf::RAX, CodeBuf::RSI);
                self.code.alu_r32_r32(0x09, CodeBuf::RAX, CodeBuf::RDI);
                self.code.store_r32(CodeBuf::R12, OFF_X87_SW, CodeBuf::RAX);
                if matches!(m, Mnemonic::Fcomp | Mnemonic::Fucomp) {
                    self.emit_x87_adjust_top(false);
                }
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }

            // x87: control / status word
            Mnemonic::Fnstcw if insn.op0_kind() == OpKind::Memory => {
                self.emit_save_flags();
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, OFF_X87_CW);
                self.code.store_u16(ptr, 0, CodeBuf::RAX);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }
            Mnemonic::Fldcw if insn.op0_kind() == OpKind::Memory => {
                self.emit_save_flags();
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                self.code.load_u16_zext(CodeBuf::RAX, ptr, 0);
                self.code.store_r32(CodeBuf::R12, OFF_X87_CW, CodeBuf::RAX);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }
            Mnemonic::Fnstsw if insn.op0_kind() == OpKind::Memory => {
                self.emit_save_flags();
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, OFF_X87_SW);
                self.code.store_u16(ptr, 0, CodeBuf::RAX);
                self.code.load_r64(CodeBuf::R10, CodeBuf::R12, OFF_RFLAGS);
                self.code.load_flags(CodeBuf::R10);
                EmitResult::Continue
            }
            Mnemonic::Fnstsw if insn.op0_kind() == OpKind::Register => {
                // FNSTSW AX
                self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, OFF_X87_SW);
                self.emit_store_reg(insn.op0_register(), CodeBuf::RAX);
                EmitResult::Continue
            }
            Mnemonic::Fninit | Mnemonic::Finit => {
                self.code.store_m32_imm32(CodeBuf::R12, OFF_X87_CW, 0x037f);
                self.code.store_m32_imm32(CodeBuf::R12, OFF_X87_SW, 0);
                self.code.store_m32_imm32(CodeBuf::R12, OFF_X87_TOP, 0);
                EmitResult::Continue
            }

            // AVX moves (VEX): 16 or 32 bytes depending on the operands
            Mnemonic::Vmovdqu
            | Mnemonic::Vmovdqa
            | Mnemonic::Vmovups
            | Mnemonic::Vmovaps
            | Mnemonic::Vmovapd
                if insn.encoding() != EncodingKind::EVEX
                    && (insn.op0_kind() == OpKind::Memory || insn.op1_kind() == OpKind::Memory) =>
            {
                let is_store = insn.op0_kind() == OpKind::Memory;
                let reg = if is_store {
                    insn.op1_register()
                } else {
                    insn.op0_register()
                };
                let Some(x) = map_xmm(reg) else {
                    return EmitResult::Unsupported;
                };
                let bytes = if is_ymm(reg) {
                    32usize
                } else {
                    insn.memory_size().size().clamp(1, 32)
                };
                if bytes != 16 && bytes != 32 {
                    return EmitResult::Unsupported;
                }
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, is_store, cur_ip, retired);
                for h in 0..(bytes / 16) as i32 {
                    let off = xmm_off(x, h);
                    let src_disp = h * 16;
                    if is_store {
                        self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, off);
                        self.code.store_r64(ptr, src_disp, CodeBuf::RAX);
                        self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, off + 8);
                        self.code.store_r64(ptr, src_disp + 8, CodeBuf::RAX);
                    } else {
                        self.code.load_r64(CodeBuf::RAX, ptr, src_disp);
                        self.code.store_r64(CodeBuf::R12, off, CodeBuf::RAX);
                        self.code.load_r64(CodeBuf::RAX, ptr, src_disp + 8);
                        self.code.store_r64(CodeBuf::R12, off + 8, CodeBuf::RAX);
                    }
                }
                if bytes == 16 && !is_store {
                    self.emit_zero_ymm_hi(x);
                }
                EmitResult::Continue
            }

            // AVX register-to-register moves
            Mnemonic::Vmovdqu
            | Mnemonic::Vmovdqa
            | Mnemonic::Vmovups
            | Mnemonic::Vmovaps
            | Mnemonic::Vmovapd

                if insn.encoding() != EncodingKind::EVEX && insn.op0_kind() == OpKind::Register
                    && insn.op1_kind() == OpKind::Register =>
            {
                let (Some(d), Some(src)) = (
                    map_xmm(insn.op0_register()),
                    map_xmm(insn.op1_register()),
                ) else {
                    return EmitResult::Unsupported;
                };
                let halves = if is_ymm(insn.op0_register()) || is_ymm(insn.op1_register()) {
                    2
                } else {
                    1
                };
                for h in 0..halves {
                    let d_off = xmm_off(d, h);
                    let s_off = xmm_off(src, h);
                    self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, s_off);
                    self.code.store_r64(CodeBuf::R12, d_off, CodeBuf::RAX);
                    self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, s_off + 8);
                    self.code.store_r64(CodeBuf::R12, d_off + 8, CodeBuf::RAX);
                }
                if halves == 1 {
                    self.emit_zero_ymm_hi(d);
                }
                EmitResult::Continue
            }

            // AVX three-operand integer SIMD (dest = src1 op src2)
            _ if avx_int_op(m).is_some()
                && insn.encoding() != EncodingKind::EVEX
                && insn.op0_kind() == OpKind::Register
                && insn.op_count() == 3
                && !is_imm_kind(insn.op2_kind()) =>
            {
                let Some((prefix, opcodes)) = avx_int_op(m) else {
                    return EmitResult::Unsupported;
                };
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let use_256 = is_ymm(insn.op0_register()) || is_ymm(insn.op1_register());
                let src_mem = insn.op2_kind() == OpKind::Memory;
                let s2 = if src_mem {
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                }
                let halves = if use_256 { 2 } else { 1 };
                for h in 0..halves {
                    let o = h * 16;
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x6f],
                        0,
                        CodeBuf::R12,
                        xmm_off(s1, h),
                    );
                    if src_mem {
                        self.code.sse_mem_op(Some(prefix), opcodes, 0, CodeBuf::R11, o);
                    } else {
                        self.code
                            .sse_mem_op(Some(prefix), opcodes, 0, CodeBuf::R12, xmm_off(s2, h));
                    }
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x7f],
                        0,
                        CodeBuf::R12,
                        xmm_off(d, h),
                    );
                }
                if !use_256 {
                    self.emit_zero_ymm_hi(d);
                }
                EmitResult::Continue
            }

            // AVX float / scalar ops (VEX: dest = src1 op src2)
            _ if avx_float_op(m).is_some() && insn.encoding() != EncodingKind::EVEX => {
                let (prefix, opcodes, form) = avx_float_op(m).unwrap();
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let two_op = insn.op_count() == 2;
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let src_mem = !two_op && insn.op2_kind() == OpKind::Memory;
                let s2 = if src_mem {
                    d
                } else {
                    let reg = if two_op {
                        insn.op1_register()
                    } else {
                        insn.op2_register()
                    };
                    match map_xmm(reg) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                }
                let halves = if is_ymm(insn.op0_register()) { 2 } else { 1 };
                for h in 0..halves {
                    let s1_off = xmm_off(s1, h);
                    self.code
                        .sse_mem_op(Some(0xf3), &[0x0f, 0x6f], 0, CodeBuf::R12, s1_off);
                    match form {
                        AvxForm::Unary => self.code.sse_mem_op(
                            Some(prefix),
                            opcodes,
                            0,
                            CodeBuf::R12,
                            s1_off,
                        ),
                        AvxForm::Compare if two_op => {
                            if insn.op1_kind() == OpKind::Memory {
                                self.code
                                    .sse_mem_op(Some(prefix), opcodes, 0, CodeBuf::R11, h * 16);
                            } else {
                                self.code.sse_mem_op(
                                    Some(prefix),
                                    opcodes,
                                    0,
                                    CodeBuf::R12,
                                    xmm_off(s2, h),
                                );
                            }
                        }
                        _ => {
                            if src_mem {
                                self.code
                                    .sse_mem_op(Some(prefix), opcodes, 0, CodeBuf::R11, h * 16);
                            } else {
                                self.code.sse_mem_op(
                                    Some(prefix),
                                    opcodes,
                                    0,
                                    CodeBuf::R12,
                                    xmm_off(s2, h),
                                );
                            }
                        }
                    }
                    if form != AvxForm::Compare {
                        self.code.sse_mem_op(
                            Some(0xf3),
                            &[0x0f, 0x7f],
                            0,
                            CodeBuf::R12,
                            xmm_off(d, h),
                        );
                    }
                }
                if form != AvxForm::Compare && halves == 1 {
                    self.emit_zero_ymm_hi(d);
                }
                EmitResult::Continue
            }

            // AVX shuffle / shift by immediate (per 128-bit half)
            Mnemonic::Vpshufd
            | Mnemonic::Vpslldq
            | Mnemonic::Vpsrldq
            | Mnemonic::Vpsllw
            | Mnemonic::Vpslld
            | Mnemonic::Vpsllq
            | Mnemonic::Vpsrlw
            | Mnemonic::Vpsrld
            | Mnemonic::Vpsrlq
            | Mnemonic::Vpsraw
            | Mnemonic::Vpsrad


                if insn.encoding() != EncodingKind::EVEX && insn.op0_kind() == OpKind::Register
                    && insn.op_count() == 3
                    && is_imm_kind(insn.op2_kind()) =>
            {
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let imm = insn.immediate(insn.op_count() - 1) as u8;
                let is_shuf = m == Mnemonic::Vpshufd;
                let (opcode, ext) = match m {
                    Mnemonic::Vpslldq => (0x73u8, 7u8),
                    Mnemonic::Vpsrldq => (0x73, 3),
                    Mnemonic::Vpsllw => (0x71, 6),
                    Mnemonic::Vpslld => (0x72, 6),
                    Mnemonic::Vpsllq => (0x73, 6),
                    Mnemonic::Vpsrlw => (0x71, 2),
                    Mnemonic::Vpsrld => (0x72, 2),
                    Mnemonic::Vpsrlq => (0x73, 2),
                    Mnemonic::Vpsraw => (0x71, 4),
                    Mnemonic::Vpsrad => (0x72, 4),
                    _ => (0x70, 0),
                };
                let src_mem = insn.op1_kind() == OpKind::Memory;
                let s1 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op1_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                let halves = if is_ymm(insn.op0_register()) { 2 } else { 1 };
                for h in 0..halves {
                    let o = h * 16;
                    if src_mem {
                        if is_shuf {
                            self.code.sse_mem_op_with_imm(
                                Some(0x66),
                                &[0x0f, 0x70],
                                0,
                                CodeBuf::R11,
                                o,
                                imm,
                            );
                            self.code.sse_mem_op(
                                Some(0xf3),
                                &[0x0f, 0x7f],
                                0,
                                CodeBuf::R12,
                                xmm_off(d, h),
                            );
                            continue;
                        }
                        self.code
                            .sse_mem_op(Some(0xf3), &[0x0f, 0x6f], 0, CodeBuf::R11, o);
                    } else {
                        self.code.sse_mem_op(
                            Some(0xf3),
                            &[0x0f, 0x6f],
                            0,
                            CodeBuf::R12,
                            xmm_off(s1, h),
                        );
                    }
                    if is_shuf {
                        self.code.u8(0x66);
                        self.code.u8(0x0f);
                        self.code.u8(0x70);
                        self.code.u8(0xc0); // pshufd xmm0, xmm0, imm8
                        self.code.u8(imm);
                    } else {
                        // host xmm0 already holds the value (loaded above)
                        self.code.sse_xmm0_imm(&[0x0f, opcode], ext, imm);
                    }
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x7f],
                        0,
                        CodeBuf::R12,
                        xmm_off(d, h),
                    );
                }
                if halves == 1 {
                    self.emit_zero_ymm_hi(d);
                }
                EmitResult::Continue
            }

            // VZEROUPPER / VZEROALL
            Mnemonic::Vzeroupper | Mnemonic::Vzeroall => {
                let zero_low = m == Mnemonic::Vzeroall;
                for x in 0..16u8 {
                    for h in 0..2 {
                        let off = xmm_off(x, h);
                        if h == 1 || zero_low {
                            self.code.store_m64_imm32(CodeBuf::R12, off, 0);
                            self.code.store_m64_imm32(CodeBuf::R12, off + 8, 0);
                        }
                    }
                }
                EmitResult::Continue
            }

            // AVX broadcasts
            Mnemonic::Vbroadcastss
            | Mnemonic::Vbroadcastsd
            | Mnemonic::Vbroadcastf128
            | Mnemonic::Vpbroadcastb
            | Mnemonic::Vpbroadcastw
            | Mnemonic::Vpbroadcastd
            | Mnemonic::Vpbroadcastq
                if insn.op0_kind() == OpKind::Register
                    && insn.encoding() != EncodingKind::EVEX =>
            {
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let dst_ymm = is_ymm(insn.op0_register());
                let (base, disp) = if insn.op1_kind() == OpKind::Memory {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    (CodeBuf::R11, 0)
                } else {
                    match map_xmm(insn.op1_register()) {
                        Some(x) => (CodeBuf::R12, xmm_off(x, 0)),
                        None => return EmitResult::Unsupported,
                    }
                };
                let halves = if dst_ymm { 2 } else { 1 };
                match m {
                    Mnemonic::Vbroadcastf128 => {
                        if !dst_ymm {
                            return EmitResult::Unsupported;
                        }
                        for h in 0..halves {
                            self.code.load_r64(CodeBuf::RAX, base, disp);
                            self.code.store_r64(CodeBuf::R12, xmm_off(d, h), CodeBuf::RAX);
                            self.code.load_r64(CodeBuf::RAX, base, disp + 8);
                            self.code.store_r64(CodeBuf::R12, xmm_off(d, h) + 8, CodeBuf::RAX);
                        }
                    }
                    Mnemonic::Vbroadcastsd | Mnemonic::Vpbroadcastq => {
                        self.code.load_r64(CodeBuf::RAX, base, disp);
                        self.code.movq_xmm_r64(0, CodeBuf::RAX);
                        self.code.pshufd_xmm0_imm(0x44);
                        for h in 0..halves {
                            self.code.sse_mem_op(
                                Some(0xf3),
                                &[0x0f, 0x7f],
                                0,
                                CodeBuf::R12,
                                xmm_off(d, h),
                            );
                        }
                    }
                    Mnemonic::Vpbroadcastb | Mnemonic::Vpbroadcastw => {
                        let byte = m == Mnemonic::Vpbroadcastb;
                        self.code.movzx_r32_mem(CodeBuf::RAX, base, disp, byte);
                        let mul = if byte { 0x0101_0101 } else { 0x0001_0001 };
                        self.code
                            .imul_r32_r32_imm32(CodeBuf::RAX, CodeBuf::RAX, mul);
                        self.code
                            .sse_gp_op(Some(0x66), &[0x0f, 0x6e], false, 0, CodeBuf::RAX);
                        self.code.pshufd_xmm0_imm(0);
                        for h in 0..halves {
                            self.code.sse_mem_op(
                                Some(0xf3),
                                &[0x0f, 0x7f],
                                0,
                                CodeBuf::R12,
                                xmm_off(d, h),
                            );
                        }
                        if !dst_ymm {
                            self.emit_zero_ymm_hi(d);
                        }
                    }
                    _ => {
                        // vbroadcastss / vpbroadcastd
                        self.code.load_r32(CodeBuf::RAX, base, disp);
                        self.code
                            .sse_gp_op(Some(0x66), &[0x0f, 0x6e], false, 0, CodeBuf::RAX);
                        self.code.pshufd_xmm0_imm(0);
                        for h in 0..halves {
                            self.code.sse_mem_op(
                                Some(0xf3),
                                &[0x0f, 0x7f],
                                0,
                                CodeBuf::R12,
                                xmm_off(d, h),
                            );
                        }
                        if !dst_ymm {
                            self.emit_zero_ymm_hi(d);
                        }
                    }
                }
                EmitResult::Continue
            }

            // AVX insert / extract of a 128-bit lane
            Mnemonic::Vinsertf128 | Mnemonic::Vinserti128
                if insn.encoding() != EncodingKind::EVEX && insn.op0_kind() == OpKind::Register && insn.op_count() == 4 =>
            {
                let (Some(d), Some(s1)) = (
                    map_xmm(insn.op0_register()),
                    map_xmm(insn.op1_register()),
                ) else {
                    return EmitResult::Unsupported;
                };
                let lane = (insn.immediate(insn.op_count() - 1) & 1) as i32;
                let mut src2_mem = None;
                let s2 = if insn.op2_kind() == OpKind::Memory {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    src2_mem = Some(CodeBuf::R11);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                // dst = src1 for both lanes, then overwrite the selected lane
                let other = 1 - lane;
                self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, xmm_off(s1, other));
                self.code.store_r64(CodeBuf::R12, xmm_off(d, other), CodeBuf::RAX);
                self.code
                    .load_r64(CodeBuf::RAX, CodeBuf::R12, xmm_off(s1, other) + 8);
                self.code
                    .store_r64(CodeBuf::R12, xmm_off(d, other) + 8, CodeBuf::RAX);
                if let Some(base) = src2_mem {
                    self.code.load_r64(CodeBuf::RAX, base, 0);
                    self.code.store_r64(CodeBuf::R12, xmm_off(d, lane), CodeBuf::RAX);
                    self.code.load_r64(CodeBuf::RAX, base, 8);
                    self.code
                        .store_r64(CodeBuf::R12, xmm_off(d, lane) + 8, CodeBuf::RAX);
                } else {
                    self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, xmm_off(s2, 0));
                    self.code.store_r64(CodeBuf::R12, xmm_off(d, lane), CodeBuf::RAX);
                    self.code
                        .load_r64(CodeBuf::RAX, CodeBuf::R12, xmm_off(s2, 0) + 8);
                    self.code
                        .store_r64(CodeBuf::R12, xmm_off(d, lane) + 8, CodeBuf::RAX);
                }
                EmitResult::Continue
            }

            Mnemonic::Vextractf128 | Mnemonic::Vextracti128
                if insn.encoding() != EncodingKind::EVEX && insn.op_count() == 3 && insn.op1_kind() == OpKind::Register =>
            {
                let Some(s) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let lane = (insn.immediate(insn.op_count() - 1) & 1) as i32;
                if insn.op0_kind() == OpKind::Memory {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                    self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, xmm_off(s, lane));
                    self.code.store_r64(ptr, 0, CodeBuf::RAX);
                    self.code
                        .load_r64(CodeBuf::RAX, CodeBuf::R12, xmm_off(s, lane) + 8);
                    self.code.store_r64(ptr, 8, CodeBuf::RAX);
                } else {
                    let Some(d) = map_xmm(insn.op0_register()) else {
                        return EmitResult::Unsupported;
                    };
                    self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, xmm_off(s, lane));
                    self.code.store_r64(CodeBuf::R12, xmm_off(d, 0), CodeBuf::RAX);
                    self.code
                        .load_r64(CodeBuf::RAX, CodeBuf::R12, xmm_off(s, lane) + 8);
                    self.code
                        .store_r64(CodeBuf::R12, xmm_off(d, 0) + 8, CodeBuf::RAX);
                    // a 128-bit VEX destination zeroes the upper lane
                    self.code.store_m64_imm32(CodeBuf::R12, xmm_off(d, 1), 0);
                    self.code
                        .store_m64_imm32(CodeBuf::R12, xmm_off(d, 1) + 8, 0);
                }
                EmitResult::Continue
            }

            // AVX permute 128-bit lanes (VPERM2F128 / VPERM2I128)
            Mnemonic::Vperm2f128 | Mnemonic::Vperm2i128
                if insn.encoding() != EncodingKind::EVEX && insn.op0_kind() == OpKind::Register && insn.op_count() == 4 =>
            {
                let (Some(d), Some(s1)) = (
                    map_xmm(insn.op0_register()),
                    map_xmm(insn.op1_register()),
                ) else {
                    return EmitResult::Unsupported;
                };
                let imm = insn.immediate(insn.op_count() - 1) as u8;
                let src2_mem = insn.op2_kind() == OpKind::Memory;
                let s2 = if src2_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                // (selector, zero flag) for the low and high destination lanes
                let picks = [(imm & 3, imm & 8 != 0), ((imm >> 4) & 3, imm & 0x80 != 0)];
                for (lane, &(sel, zero)) in picks.iter().enumerate() {
                    let dst_off = xmm_off(d, lane as i32);
                    if zero {
                        self.code.store_m64_imm32(CodeBuf::R12, dst_off, 0);
                        self.code.store_m64_imm32(CodeBuf::R12, dst_off + 8, 0);
                        continue;
                    }
                    // 0/1 select a lane of src1, 2/3 a lane of src2
                    let (base, src_off) = match sel {
                        0 | 1 => (CodeBuf::R12, xmm_off(s1, (sel & 1) as i32)),
                        2 | 3 => {
                            if src2_mem {
                                (CodeBuf::R11, (sel & 1) as i32 * 16)
                            } else {
                                (CodeBuf::R12, xmm_off(s2, (sel & 1) as i32))
                            }
                        }
                        _ => unreachable!(),
                    };
                    self.code.load_r64(CodeBuf::RAX, base, src_off);
                    self.code
                        .store_r64(CodeBuf::R12, dst_off + (lane as i32) * 0, CodeBuf::RAX);
                    self.code.load_r64(CodeBuf::RAX, base, src_off + 8);
                    self.code
                        .store_r64(CodeBuf::R12, dst_off + 8, CodeBuf::RAX);
                }
                EmitResult::Continue
            }

            // FMA3 (host FMA; the operands keep their architectural order)
            _ if fma_op(m).is_some() && insn.encoding() != EncodingKind::EVEX => {
                if !std::is_x86_feature_detected!("fma") {
                    return EmitResult::Unsupported;
                }
                let (opcode, w, scalar) = fma_op(m).unwrap();
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let src_mem = insn.op2_kind() == OpKind::Memory;
                let s2 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                let halves = if scalar {
                    1
                } else if is_ymm(insn.op0_register()) {
                    2
                } else {
                    1
                };
                for h in 0..halves {
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x6f],
                        0,
                        CodeBuf::R12,
                        xmm_off(d, h),
                    );
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x6f],
                        1,
                        CodeBuf::R12,
                        xmm_off(s1, h),
                    );
                    if src_mem {
                        self.code
                            .sse_mem_op(Some(0xf3), &[0x0f, 0x6f], 2, CodeBuf::R11, h * 16);
                    } else {
                        self.code.sse_mem_op(
                            Some(0xf3),
                            &[0x0f, 0x6f],
                            2,
                            CodeBuf::R12,
                            xmm_off(s2, h),
                        );
                    }
                    self.code.vex3_reg(2, 1, w, false, opcode, 0, 1, 2);
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x7f],
                        0,
                        CodeBuf::R12,
                        xmm_off(d, h),
                    );
                }
                if halves == 1 {
                    self.emit_zero_ymm_hi(d);
                }
                EmitResult::Continue
            }

            // VPERMD / VPERMPS (AVX2, host registers) and VPERMQ / VPERMPD
            Mnemonic::Vpermd | Mnemonic::Vpermps
                if insn.encoding() != EncodingKind::EVEX && insn.op0_kind() == OpKind::Register && insn.op_count() == 3 =>
            {
                if !std::is_x86_feature_detected!("avx2") {
                    return EmitResult::Unsupported;
                }
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let src_mem = insn.op2_kind() == OpKind::Memory;
                let s2 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                let opcode = if m == Mnemonic::Vpermd { 0x36 } else { 0x16 };
                // ymm0 = indices, ymm1 = data
                self.emit_load_ymm(0, s1);
                if src_mem {
                    self.emit_load_ymm_ptr(1, CodeBuf::R11);
                } else {
                    self.emit_load_ymm(1, s2);
                }
                self.code.vex3_reg(2, 1, false, true, opcode, 2, 0, 1);
                self.emit_store_ymm(2, d);
                EmitResult::Continue
            }

            Mnemonic::Vpermq | Mnemonic::Vpermpd
                if insn.encoding() != EncodingKind::EVEX && insn.op0_kind() == OpKind::Register && insn.op_count() == 3 =>
            {
                if !std::is_x86_feature_detected!("avx2") {
                    return EmitResult::Unsupported;
                }
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let imm = insn.immediate(insn.op_count() - 1) as u8;
                let src_mem = insn.op1_kind() == OpKind::Memory;
                if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    self.emit_load_ymm_ptr(0, CodeBuf::R11);
                } else {
                    let Some(s) = map_xmm(insn.op1_register()) else {
                        return EmitResult::Unsupported;
                    };
                    self.emit_load_ymm(0, s);
                }
                let opcode = if m == Mnemonic::Vpermq { 0x00 } else { 0x01 };
                self.code.vex3_reg(3, 1, true, true, opcode, 1, 1, 0);
                self.code.u8(imm);
                self.emit_store_ymm(1, d);
                EmitResult::Continue
            }

            // VSHUFPS/VSHUFPD/VCMPS* with an imm8 (per 128-bit lane)
            Mnemonic::Vshufps
            | Mnemonic::Vshufpd
            | Mnemonic::Vcmpps
            | Mnemonic::Vcmppd
            | Mnemonic::Vcmpss
            | Mnemonic::Vcmpsd
                if insn.encoding() != EncodingKind::EVEX && insn.op0_kind() == OpKind::Register && insn.op_count() == 4 =>
            {
                let (prefix, op) = match m {
                    Mnemonic::Vshufps => (0x00u8, &[0x0f, 0xc6][..]),
                    Mnemonic::Vshufpd => (0x66, &[0x0f, 0xc6][..]),
                    Mnemonic::Vcmpps => (0x00, &[0x0f, 0xc2][..]),
                    Mnemonic::Vcmppd => (0x66, &[0x0f, 0xc2][..]),
                    Mnemonic::Vcmpss => (0xf3, &[0x0f, 0xc2][..]),
                    _ => (0xf2, &[0x0f, 0xc2][..]),
                };
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let imm = insn.immediate(insn.op_count() - 1) as u8;
                let scalar = matches!(m, Mnemonic::Vcmpss | Mnemonic::Vcmpsd);
                let src_mem = insn.op2_kind() == OpKind::Memory;
                let s2 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                let halves = if scalar {
                    1
                } else if is_ymm(insn.op0_register()) {
                    2
                } else {
                    1
                };
                for h in 0..halves {
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x6f],
                        0,
                        CodeBuf::R12,
                        xmm_off(s1, h),
                    );
                    if src_mem {
                        self.code.sse_mem_op_with_imm(
                            Some(prefix),
                            op,
                            0,
                            CodeBuf::R11,
                            h * 16,
                            imm,
                        );
                    } else {
                        self.code.sse_mem_op_with_imm(
                            Some(prefix),
                            op,
                            0,
                            CodeBuf::R12,
                            xmm_off(s2, h),
                            imm,
                        );
                    }
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x7f],
                        0,
                        CodeBuf::R12,
                        xmm_off(d, h),
                    );
                }
                if halves == 1 {
                    self.emit_zero_ymm_hi(d);
                }
                EmitResult::Continue
            }

            // AVX scalar moves: vmovsd / vmovss
            Mnemonic::Vmovsd | Mnemonic::Vmovss
                if insn.encoding() != EncodingKind::EVEX && insn.op0_kind() != OpKind::Immediate8 =>
            {
                let size: i32 = if m == Mnemonic::Vmovsd { 8 } else { 4 };
                if insn.op0_kind() == OpKind::Memory {
                    // store
                    let Some(x) = map_xmm(insn.op1_register()) else {
                        return EmitResult::Unsupported;
                    };
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                    self.code
                        .load_r64(CodeBuf::RAX, CodeBuf::R12, xmm_off(x, 0));
                    if size == 8 {
                        self.code.store_r64(ptr, 0, CodeBuf::RAX);
                    } else {
                        self.code.store_r32(ptr, 0, CodeBuf::RAX);
                    }
                    return EmitResult::Continue;
                }
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                if insn.op1_kind() == OpKind::Memory {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    if size == 8 {
                        self.code.load_r64(CodeBuf::RAX, ptr, 0);
                    } else {
                        self.code.load_r32(CodeBuf::RAX, ptr, 0);
                    }
                    self.code.store_r64(CodeBuf::R12, xmm_off(d, 0), CodeBuf::RAX);
                    self.code
                        .store_m64_imm32(CodeBuf::R12, xmm_off(d, 0) + 8, 0);
                    self.emit_zero_ymm_hi(d);
                    return EmitResult::Continue;
                }
                let Some(s2) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                // 3-operand form keeps bits 127:size from the first source
                if insn.op_count() >= 3 {
                    let Some(s1) = map_xmm(insn.op2_register()) else {
                        return EmitResult::Unsupported;
                    };
                    self.code
                        .load_r64(CodeBuf::RAX, CodeBuf::R12, xmm_off(s1, 0));
                    self.code.store_r64(CodeBuf::R12, xmm_off(d, 0), CodeBuf::RAX);
                    self.code
                        .load_r64(CodeBuf::RAX, CodeBuf::R12, xmm_off(s1, 0) + 8);
                    self.code
                        .store_r64(CodeBuf::R12, xmm_off(d, 0) + 8, CodeBuf::RAX);
                    // then overwrite the low element with the second source
                    self.code
                        .load_r64(CodeBuf::RAX, CodeBuf::R12, xmm_off(s2, 0));
                    self.code.store_r64(CodeBuf::R12, xmm_off(d, 0), CodeBuf::RAX);
                } else {
                    self.code
                        .load_r64(CodeBuf::RAX, CodeBuf::R12, xmm_off(s2, 0));
                    self.code.store_r64(CodeBuf::R12, xmm_off(d, 0), CodeBuf::RAX);
                    self.code
                        .store_m64_imm32(CodeBuf::R12, xmm_off(d, 0) + 8, 0);
                }
                self.emit_zero_ymm_hi(d);
                EmitResult::Continue
            }

            // AVX conversions between integers and scalars
            Mnemonic::Vcvtsi2sd | Mnemonic::Vcvtsi2ss
                if insn.encoding() != EncodingKind::EVEX && insn.op0_kind() == OpKind::Register && insn.op_count() == 3 =>
            {
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let prefix = if m == Mnemonic::Vcvtsi2sd { 0xf2 } else { 0xf3 };
                let src64 = if insn.op2_kind() == OpKind::Memory {
                    insn.memory_size().size() == 8
                } else {
                    matches!(map_gpr(insn.op2_register()), Some((_, 8, _)))
                };
                if insn.op2_kind() == OpKind::Memory {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    if src64 {
                        self.code.load_r64(CodeBuf::RDX, ptr, 0);
                    } else {
                        self.code.load_r32(CodeBuf::RDX, ptr, 0);
                    }
                } else if !self.emit_load_reg(CodeBuf::RDX, insn.op2_register()) {
                    return EmitResult::Unsupported;
                }
                self.code
                    .load_r64(CodeBuf::RAX, CodeBuf::R12, xmm_off(s1, 0));
                self.code.store_r64(CodeBuf::R12, xmm_off(d, 0), CodeBuf::RAX);
                self.code
                    .load_r64(CodeBuf::RAX, CodeBuf::R12, xmm_off(s1, 0) + 8);
                self.code
                    .store_r64(CodeBuf::R12, xmm_off(d, 0) + 8, CodeBuf::RAX);
                self.code
                    .sse_mem_op(Some(0xf3), &[0x0f, 0x6f], 0, CodeBuf::R12, xmm_off(d, 0));
                self.code
                    .sse_gp_op(Some(prefix), &[0x0f, 0x2a], src64, 0, CodeBuf::RDX);
                self.code
                    .sse_mem_op(Some(0xf3), &[0x0f, 0x7f], 0, CodeBuf::R12, xmm_off(d, 0));
                self.emit_zero_ymm_hi(d);
                EmitResult::Continue
            }

            // VCVTSD2SS / VCVTSS2SD (merge into the first source)
            Mnemonic::Vcvtsd2ss | Mnemonic::Vcvtss2sd
                if insn.encoding() != EncodingKind::EVEX && insn.op0_kind() == OpKind::Register && insn.op_count() == 3 =>
            {
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let prefix = if m == Mnemonic::Vcvtsd2ss { 0xf2 } else { 0xf3 };
                let src_mem = insn.op2_kind() == OpKind::Memory;
                let s2 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                self.code
                    .sse_mem_op(Some(0xf3), &[0x0f, 0x6f], 0, CodeBuf::R12, xmm_off(s1, 0));
                if src_mem {
                    self.code
                        .sse_mem_op(Some(prefix), &[0x0f, 0x5a], 0, CodeBuf::R11, 0);
                } else {
                    self.code
                        .sse_mem_op(Some(prefix), &[0x0f, 0x5a], 0, CodeBuf::R12, xmm_off(s2, 0));
                }
                self.code
                    .sse_mem_op(Some(0xf3), &[0x0f, 0x7f], 0, CodeBuf::R12, xmm_off(d, 0));
                self.emit_zero_ymm_hi(d);
                EmitResult::Continue
            }

            // VCVT(T)SD2SI / VCVT(T)SS2SI (scalar to GPR)
            Mnemonic::Vcvttsd2si
            | Mnemonic::Vcvttss2si
            | Mnemonic::Vcvtsd2si
            | Mnemonic::Vcvtss2si
                if insn.encoding() != EncodingKind::EVEX && insn.op0_kind() == OpKind::Register =>
            {
                let Some((_, width, _)) = map_gpr(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                if width != 4 && width != 8 {
                    return EmitResult::Unsupported;
                }
                let src_mem = insn.op1_kind() == OpKind::Memory;
                let s = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op1_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                let prefix = match m {
                    Mnemonic::Vcvttsd2si | Mnemonic::Vcvtsd2si => 0xf2,
                    _ => 0xf3,
                };
                let opcode: &'static [u8] = match m {
                    Mnemonic::Vcvttsd2si | Mnemonic::Vcvttss2si => &[0x0f, 0x2c],
                    _ => &[0x0f, 0x2d],
                };
                if src_mem {
                    self.code
                        .sse_mem_op(Some(0xf3), &[0x0f, 0x6f], 0, CodeBuf::R11, 0);
                } else {
                    self.code
                        .sse_mem_op(Some(0xf3), &[0x0f, 0x6f], 0, CodeBuf::R12, xmm_off(s, 0));
                }
                self.code
                    .sse_xmm_to_gp(Some(prefix), opcode, width == 8, CodeBuf::RAX, 0);
                if !self.emit_store_reg(insn.op0_register(), CodeBuf::RAX) {
                    return EmitResult::Unsupported;
                }
                EmitResult::Continue
            }

            // AVX immediate shuffles / blends / align / round
            Mnemonic::Vpalignr
            | Mnemonic::Vpblendw
            | Mnemonic::Vpblendd
            | Mnemonic::Vpshufhw
            | Mnemonic::Vpshuflw
            | Mnemonic::Vroundps
            | Mnemonic::Vroundpd
            | Mnemonic::Vroundss
            | Mnemonic::Vroundsd
            | Mnemonic::Vpermilps
            | Mnemonic::Vpermilpd


                if insn.encoding() != EncodingKind::EVEX && insn.op0_kind() == OpKind::Register
                    && ((insn.op_count() == 4 && is_imm_kind(insn.op3_kind()))
                        || insn.op_count() == 3) =>
            {
                let (prefix, opcodes): (u8, &'static [u8]) = match m {
                    Mnemonic::Vpalignr => (0x66, &[0x0f, 0x3a, 0x0f]),
                    Mnemonic::Vpblendw => (0x66, &[0x0f, 0x3a, 0x0e]),
                    Mnemonic::Vpblendd => (0x66, &[0x0f, 0x3a, 0x02]),
                    Mnemonic::Vpshufhw => (0xf3, &[0x0f, 0x70]),
                    Mnemonic::Vpshuflw => (0xf2, &[0x0f, 0x70]),
                    Mnemonic::Vroundps => (0x66, &[0x0f, 0x3a, 0x08]),
                    Mnemonic::Vroundpd => (0x66, &[0x0f, 0x3a, 0x09]),
                    Mnemonic::Vroundss => (0x66, &[0x0f, 0x3a, 0x0a]),
                    Mnemonic::Vroundsd => (0x66, &[0x0f, 0x3a, 0x0b]),
                    Mnemonic::Vpermilps => (0x66, &[0x0f, 0x3a, 0x04]),
                    _ => (0x66, &[0x0f, 0x3a, 0x05]),
                };
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let imm = insn.immediate(insn.op_count() - 1) as u8;
                let scalar = matches!(m, Mnemonic::Vroundss | Mnemonic::Vroundsd);
                // three-operand forms (roundps, pshufh/lw, permilps imm) have a
                // single source: the same register feeds both operands
                let three_op = insn.op_count() == 3;
                let src_mem = !three_op && insn.op2_kind() == OpKind::Memory;
                let s2 = if three_op {
                    s1
                } else if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                let halves = if scalar {
                    1
                } else if is_ymm(insn.op0_register()) {
                    2
                } else {
                    1
                };
                for h in 0..halves {
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x6f],
                        0,
                        CodeBuf::R12,
                        xmm_off(s1, h),
                    );
                    if src_mem {
                        self.code.sse_mem_op_with_imm(
                            Some(prefix),
                            opcodes,
                            0,
                            CodeBuf::R11,
                            h * 16,
                            imm,
                        );
                    } else {
                        self.code.sse_mem_op_with_imm(
                            Some(prefix),
                            opcodes,
                            0,
                            CodeBuf::R12,
                            xmm_off(s2, h),
                            imm,
                        );
                    }
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x7f],
                        0,
                        CodeBuf::R12,
                        xmm_off(d, h),
                    );
                }
                if halves == 1 {
                    self.emit_zero_ymm_hi(d);
                }
                EmitResult::Continue
            }

            // VPMOVMSKB r32, xmm/ymm
            Mnemonic::Vpmovmskb if insn.op0_kind() == OpKind::Register => {
                let Some(s) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let wide = is_ymm(insn.op1_register());
                self.code
                    .sse_mem_op(Some(0xf3), &[0x0f, 0x6f], 0, CodeBuf::R12, xmm_off(s, 0));
                self.code
                    .sse_xmm_to_gp(Some(0x66), &[0x0f, 0xd7], false, CodeBuf::RAX, 0);
                if wide {
                    self.code
                        .sse_mem_op(Some(0xf3), &[0x0f, 0x6f], 0, CodeBuf::R12, xmm_off(s, 1));
                    self.code
                        .sse_xmm_to_gp(Some(0x66), &[0x0f, 0xd7], false, CodeBuf::RCX, 0);
                    self.code.shl_r64_imm8(CodeBuf::RCX, 16);
                    self.code.alu_r32_r32(0x09, CodeBuf::RAX, CodeBuf::RCX);
                }
                if !self.emit_store_reg(insn.op0_register(), CodeBuf::RAX) {
                    return EmitResult::Unsupported;
                }
                EmitResult::Continue
            }

            // VPBLENDVB xmm/ymm, xmm, xmm/m, xmm (mask in the 4th operand)
            Mnemonic::Vpblendvb
                if insn.encoding() != EncodingKind::EVEX && insn.op0_kind() == OpKind::Register && insn.op_count() == 4 =>
            {
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(mask) = map_xmm(insn.op3_register()) else {
                    return EmitResult::Unsupported;
                };
                let src_mem = insn.op2_kind() == OpKind::Memory;
                let s2 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                let halves = if is_ymm(insn.op0_register()) { 2 } else { 1 };
                for h in 0..halves {
                    // pblendvb uses XMM0 as the implicit mask
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x6f],
                        0,
                        CodeBuf::R12,
                        xmm_off(mask, h),
                    );
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x6f],
                        1,
                        CodeBuf::R12,
                        xmm_off(s1, h),
                    );
                    if src_mem {
                        self.code.sse_mem_op(
                            Some(0x66),
                            &[0x0f, 0x38, 0x4c],
                            1,
                            CodeBuf::R11,
                            h * 16,
                        );
                    } else {
                        self.code.sse_mem_op(
                            Some(0x66),
                            &[0x0f, 0x38, 0x4c],
                            1,
                            CodeBuf::R12,
                            xmm_off(s2, h),
                        );
                    }
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x7f],
                        1,
                        CodeBuf::R12,
                        xmm_off(d, h),
                    );
                }
                if halves == 1 {
                    self.emit_zero_ymm_hi(d);
                }
                EmitResult::Continue
            }

            // VPSLLVD / VPSRLVD / VPSRAVD (AVX2 variable shift, host AVX2)
            Mnemonic::Vpsllvd
            | Mnemonic::Vpsrlvd
            | Mnemonic::Vpsravd
                if insn.encoding() != EncodingKind::EVEX && insn.op0_kind() == OpKind::Register && insn.op_count() == 3 =>
            {
                if !std::is_x86_feature_detected!("avx2") {
                    return EmitResult::Unsupported;
                }
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let opcode: u8 = match m {
                    Mnemonic::Vpsllvd => 0x47,
                    Mnemonic::Vpsrlvd => 0x45,
                    _ => 0x46,
                };
                let src_mem = insn.op2_kind() == OpKind::Memory;
                if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    self.emit_load_ymm_ptr(1, CodeBuf::R11);
                } else {
                    let Some(s2) = map_xmm(insn.op2_register()) else {
                        return EmitResult::Unsupported;
                    };
                    self.emit_load_ymm(1, s2);
                }
                self.emit_load_ymm(0, s1);
                self.code.vex3_reg(2, 1, false, true, opcode, 2, 0, 1);
                self.emit_store_ymm(2, d);
                EmitResult::Continue
            }

            // VCVTDQ2PS / VCVTPS2DQ / VCVTTPS2DQ (same width per lane)
            Mnemonic::Vcvtdq2ps | Mnemonic::Vcvtps2dq | Mnemonic::Vcvttps2dq
                if insn.encoding() != EncodingKind::EVEX && insn.op0_kind() == OpKind::Register =>
            {
                let (prefix, opcodes): (Option<u8>, &'static [u8]) = match m {
                    Mnemonic::Vcvtdq2ps => (None, &[0x0f, 0x5b]),
                    Mnemonic::Vcvtps2dq => (Some(0x66), &[0x0f, 0x5b]),
                    _ => (Some(0xf3), &[0x0f, 0x5b]),
                };
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let src_mem = insn.op1_kind() == OpKind::Memory;
                let s = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op1_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                let halves = if is_ymm(insn.op0_register()) { 2 } else { 1 };
                for h in 0..halves {
                    if src_mem {
                        self.code.sse_mem_op(prefix, opcodes, 0, CodeBuf::R11, h * 16);
                    } else {
                        self.code
                            .sse_mem_op(prefix, opcodes, 0, CodeBuf::R12, xmm_off(s, h));
                    }
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x7f],
                        0,
                        CodeBuf::R12,
                        xmm_off(d, h),
                    );
                }
                if halves == 1 {
                    self.emit_zero_ymm_hi(d);
                }
                EmitResult::Continue
            }

            // VPMOVSX* / VPMOVZX* (two-operand widening moves)
            _ if pmov_extend_op(m).is_some()
                && insn.encoding() != EncodingKind::EVEX
                && insn.op0_kind() == OpKind::Register =>
            {
                let (opcode, src_bytes) = pmov_extend_op(m).unwrap();
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let src_mem = insn.op1_kind() == OpKind::Memory;
                let (base, base_off) = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    (CodeBuf::R11, 0)
                } else {
                    match map_xmm(insn.op1_register()) {
                        Some(x) => (CodeBuf::R12, xmm_off(x, 0)),
                        None => return EmitResult::Unsupported,
                    }
                };
                let halves = if is_ymm(insn.op0_register()) { 2 } else { 1 };
                for h in 0..halves {
                    self.code.sse_mem_op(
                        Some(0x66),
                        &[0x0f, 0x38, opcode],
                        0,
                        base,
                        base_off + h * src_bytes,
                    );
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x7f],
                        0,
                        CodeBuf::R12,
                        xmm_off(d, h),
                    );
                }
                if halves == 1 {
                    self.emit_zero_ymm_hi(d);
                }
                EmitResult::Continue
            }

            // VPTEST xmm/ymm, xmm/ymm (ZF/CF; the other flags are cleared)
            Mnemonic::Vptest if insn.op0_kind() == OpKind::Register => {
                let Some(s1) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let src_mem = insn.op1_kind() == OpKind::Memory;
                let s2 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op1_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                self.emit_save_flags();
                let halves = if is_ymm(insn.op0_register()) { 2 } else { 1 };
                self.code.alu_r32_r32(0x31, CodeBuf::R8, CodeBuf::R8); // xor r8d, r8d
                self.code.alu_r32_r32(0x31, CodeBuf::R9, CodeBuf::R9);
                for h in 0..halves {
                    for k in 0..2 {
                        let off = k * 8;
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, xmm_off(s1, h) + off);
                        if src_mem {
                            self.code.load_r64(CodeBuf::RCX, CodeBuf::R11, h * 16 + off);
                        } else {
                            self.code
                                .load_r64(CodeBuf::RCX, CodeBuf::R12, xmm_off(s2, h) + off);
                        }
                        // r8 |= rax & rcx ; r9 |= rax & ~rcx
                        self.code.mov_r64_r64(CodeBuf::R10, CodeBuf::RAX);
                        self.code.alu_r64_r64(0x21, CodeBuf::R10, CodeBuf::RCX);
                        self.code.alu_r64_r64(0x09, CodeBuf::R8, CodeBuf::R10);
                        self.code.mov_r64_r64(CodeBuf::R10, CodeBuf::RCX);
                        self.code.not_r64(CodeBuf::R10); // not
                        self.code.alu_r64_r64(0x21, CodeBuf::R10, CodeBuf::RAX);
                        self.code.alu_r64_r64(0x09, CodeBuf::R9, CodeBuf::R10);
                    }
                }
                self.code.test_r64_r64(CodeBuf::R8, CodeBuf::R8);
                self.code.u8(0x0f);
                self.code.u8(0x94);
                self.code.u8(0xc0); // sete al
                self.code.test_r64_r64(CodeBuf::R9, CodeBuf::R9);
                self.code.u8(0x0f);
                self.code.u8(0x94);
                self.code.u8(0xc1); // sete cl
                self.code.load_r64(CodeBuf::RDX, CodeBuf::R12, OFF_RFLAGS);
                self.code.mov_r64_imm64(CodeBuf::R10, !0x8d5u64);
                self.code.alu_r64_r64(0x21, CodeBuf::RDX, CodeBuf::R10);
                self.code.alu_r32_imm32(4, CodeBuf::RAX, 1);
                self.code.shl_r64_imm8(CodeBuf::RAX, 6);
                self.code.alu_r64_r64(0x09, CodeBuf::RDX, CodeBuf::RAX);
                self.code.alu_r32_imm32(4, CodeBuf::RCX, 1);
                self.code.alu_r64_r64(0x09, CodeBuf::RDX, CodeBuf::RCX);
                self.code.store_r64(CodeBuf::R12, OFF_RFLAGS, CodeBuf::RDX);
                self.code.load_flags(CodeBuf::RDX);
                EmitResult::Continue
            }

            // AVX2 gather: one TLB-checked load per lane, fault-suppressed by the mask
            Mnemonic::Vpgatherdd
            | Mnemonic::Vpgatherdq
            | Mnemonic::Vpgatherqd
            | Mnemonic::Vpgatherqq
            | Mnemonic::Vgatherdps
            | Mnemonic::Vgatherdpd
            | Mnemonic::Vgatherqps
            | Mnemonic::Vgatherqpd


                if insn.encoding() != EncodingKind::EVEX && insn.op0_kind() == OpKind::Register
                    && insn.op1_kind() == OpKind::Memory
                    && insn.op2_kind() == OpKind::Register =>
            {
                let (elem, idx_bytes): (i32, i32) = match m {
                    Mnemonic::Vpgatherdd | Mnemonic::Vgatherdps => (4, 4),
                    Mnemonic::Vpgatherdq | Mnemonic::Vgatherdpd => (8, 4),
                    Mnemonic::Vpgatherqd | Mnemonic::Vgatherqps => (4, 8),
                    _ => (8, 8),
                };
                let (Some(d), Some(mask)) = (
                    map_xmm(insn.op0_register()),
                    map_xmm(insn.op2_register()),
                ) else {
                    return EmitResult::Unsupported;
                };
                let Some(idx_x) = map_xmm(insn.memory_index()) else {
                    return EmitResult::Unsupported;
                };
                let lanes: i32 = if is_ymm(insn.memory_index()) { 256 } else { 128 } / idx_bytes;
                let scale = insn.memory_index_scale();
                let disp = insn.memory_displacement64();
                let base_reg = insn.memory_base();
                let base_gpr = if base_reg == Register::None {
                    None
                } else {
                    match map_gpr(base_reg) {
                        Some((g, _, _)) => Some(g),
                        None => return EmitResult::Unsupported,
                    }
                };
                for e in 0..lanes {
                    let mask_off = vec_byte_off(mask, e * elem);
                    if elem == 4 {
                        self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, mask_off);
                        self.code.test_r32_r32(CodeBuf::RAX, CodeBuf::RAX);
                    } else {
                        self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, mask_off);
                        self.code.test_r64_r64(CodeBuf::RAX, CodeBuf::RAX);
                    }
                    let skip = self.code.jcc_rel32_slot(0x9); // jns (mask bit clear)
                    let idx_off = vec_byte_off(idx_x, e * idx_bytes);
                    if idx_bytes == 4 {
                        self.code.load_r32(CodeBuf::RCX, CodeBuf::R12, idx_off);
                    } else {
                        self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, idx_off);
                    }
                    if scale > 1 {
                        self.code.shl_r64_imm8(CodeBuf::RCX, scale.trailing_zeros() as u8);
                    }
                    if base_gpr.is_some() {
                        if !self.emit_load_reg(CodeBuf::RDX, base_reg) {
                            return EmitResult::Unsupported;
                        }
                        self.code.alu_r64_r64(0x01, CodeBuf::RCX, CodeBuf::RDX);
                    }
                    if disp != 0 {
                        self.code.alu_r64_imm32(0, CodeBuf::RCX, disp as i32);
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    let dst_off = vec_byte_off(d, e * elem);
                    if elem == 4 {
                        self.code.load_r32(CodeBuf::RAX, ptr, 0);
                        self.code.store_r32(CodeBuf::R12, dst_off, CodeBuf::RAX);
                    } else {
                        self.code.load_r64(CodeBuf::RAX, ptr, 0);
                        self.code.store_r64(CodeBuf::R12, dst_off, CodeBuf::RAX);
                    }
                    // the gathered lane clears its mask element
                    if elem == 4 {
                        self.code.store_m32_imm32(CodeBuf::R12, mask_off, 0);
                    } else {
                        self.code.store_m64_imm32(CodeBuf::R12, mask_off, 0);
                    }
                    let after = self.code.len();
                    self.code.patch_rel32(skip, after);
                }
                EmitResult::Continue
            }

            // VPMASKMOVD / VPMASKMOVQ (masked load or store)
            Mnemonic::Vpmaskmovd | Mnemonic::Vpmaskmovq
                if insn.encoding() != EncodingKind::EVEX && insn.op_count() == 3 && insn.op1_kind() == OpKind::Register =>
            {
                let elem: i32 = if m == Mnemonic::Vpmaskmovd { 4 } else { 8 };
                let is_store = insn.op0_kind() == OpKind::Memory;
                let Some(mask) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let (vec, vec_is_src) = if is_store {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => (x, true),
                        None => return EmitResult::Unsupported,
                    }
                } else {
                    match map_xmm(insn.op0_register()) {
                        Some(x) => (x, false),
                        None => return EmitResult::Unsupported,
                    }
                };
                let lanes = if is_ymm(insn.op1_register()) { 256 } else { 128 } / elem;
                if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                    return EmitResult::Unsupported;
                }
                self.code.mov_r64_r64(CodeBuf::RDX, CodeBuf::RCX);
                for e in 0..lanes {
                    let mask_off = vec_byte_off(mask, e * elem);
                    if elem == 4 {
                        self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, mask_off);
                        self.code.test_r32_r32(CodeBuf::RAX, CodeBuf::RAX);
                    } else {
                        self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, mask_off);
                        self.code.test_r64_r64(CodeBuf::RAX, CodeBuf::RAX);
                    }
                    let skip = self.code.jcc_rel32_slot(0x9); // jns: element masked off
                    self.code.mov_r64_r64(CodeBuf::RCX, CodeBuf::RDX);
                    if e != 0 {
                        self.code.alu_r64_imm32(0, CodeBuf::RCX, e * elem);
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, is_store, cur_ip, retired);
                    let vec_off = vec_byte_off(vec, e * elem);
                    if is_store {
                        if elem == 4 {
                            self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, vec_off);
                            self.code.store_r32(ptr, 0, CodeBuf::RAX);
                        } else {
                            self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, vec_off);
                            self.code.store_r64(ptr, 0, CodeBuf::RAX);
                        }
                    } else if elem == 4 {
                        self.code.load_r32(CodeBuf::RAX, ptr, 0);
                        self.code.store_r32(CodeBuf::R12, vec_off, CodeBuf::RAX);
                    } else {
                        self.code.load_r64(CodeBuf::RAX, ptr, 0);
                        self.code.store_r64(CodeBuf::R12, vec_off, CodeBuf::RAX);
                    }
                    let done = self.code.jmp_rel32_slot();
                    let skip_pos = self.code.len();
                    self.code.patch_rel32(skip, skip_pos);
                    if !is_store && !vec_is_src {
                        // a masked-off lane of a masked load reads as zero
                        if elem == 4 {
                            self.code.store_m32_imm32(CodeBuf::R12, vec_off, 0);
                        } else {
                            self.code.store_m64_imm32(CodeBuf::R12, vec_off, 0);
                        }
                    }
                    let done_pos = self.code.len();
                    self.code.patch_rel32(done, done_pos);
                }
                if !is_store && !is_ymm(insn.op1_register()) {
                    self.emit_zero_ymm_hi(vec);
                }
                EmitResult::Continue
            }

            // Opmask register instructions (k0..k7)
            Mnemonic::Kmovb
            | Mnemonic::Kmovw
            | Mnemonic::Kmovd
            | Mnemonic::Kmovq => {
                let bytes: i32 = match m {
                    Mnemonic::Kmovb => 1,
                    Mnemonic::Kmovw => 2,
                    Mnemonic::Kmovd => 4,
                    _ => 8,
                };
                let k_idx = |r: Register| -> Option<i32> {
                    use Register::*;
                    Some(match r {
                        K0 => 0,
                        K1 => 1,
                        K2 => 2,
                        K3 => 3,
                        K4 => 4,
                        K5 => 5,
                        K6 => 6,
                        K7 => 7,
                        _ => return Option::None,
                    })
                };
                // source
                let load_src = |this: &mut Self, insn: &Instruction| -> Option<()> {
                    if insn.op1_kind() == OpKind::Memory {
                        return None;
                    }
                    if let Some(k) = k_idx(insn.op1_register()) {
                        this.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + k * 8);
                    } else if insn.op1_kind() == OpKind::Register {
                        if !this.emit_load_reg(CodeBuf::RAX, insn.op1_register()) {
                            return None;
                        }
                    } else {
                        return None;
                    }
                    Some(())
                };
                if insn.op0_kind() == OpKind::Memory {
                    // kmov [mem], k
                    let Some(k) = k_idx(insn.op1_register()) else {
                        return EmitResult::Unsupported;
                    };
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                    self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + k * 8);
                    match bytes {
                        1 => self.code.store_r32(ptr, 0, CodeBuf::RAX),
                        2 => self.code.store_r32(ptr, 0, CodeBuf::RAX),
                        4 => self.code.store_r32(ptr, 0, CodeBuf::RAX),
                        _ => self.code.store_r64(ptr, 0, CodeBuf::RAX),
                    }
                    return EmitResult::Continue;
                }
                let Some(dk) = k_idx(insn.op0_register()) else {
                    // kmov r32/r64, k
                    let Some(k) = k_idx(insn.op1_register()) else {
                        return EmitResult::Unsupported;
                    };
                    self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + k * 8);
                    if !self.emit_store_reg(insn.op0_register(), CodeBuf::RAX) {
                        return EmitResult::Unsupported;
                    }
                    return EmitResult::Continue;
                };
                if insn.op1_kind() == OpKind::Memory {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    if bytes >= 8 {
                        self.code.load_r64(CodeBuf::RAX, ptr, 0);
                    } else {
                        self.code.load_r32(CodeBuf::RAX, ptr, 0);
                    }
                } else {
                    if load_src(self, insn).is_none() {
                        return EmitResult::Unsupported;
                    }
                }
                if bytes < 8 {
                    // narrow writes only touch the low bits
                    let mask_val: u32 = match bytes {
                        1 => 0xff,
                        2 => 0xffff,
                        _ => u32::MAX,
                    };
                    self.code.alu_r32_imm32(4, CodeBuf::RAX, mask_val as i32);
                }
                self.code.store_r64(CodeBuf::R12, OFF_K + dk * 8, CodeBuf::RAX);
                EmitResult::Continue
            }

            // k-register logic: kand/kor/kxor/kxnor/kandn/knot
            Mnemonic::Kandb
            | Mnemonic::Kandw
            | Mnemonic::Kandd
            | Mnemonic::Kandq
            | Mnemonic::Korb
            | Mnemonic::Korw
            | Mnemonic::Kord
            | Mnemonic::Korq
            | Mnemonic::Kxorb
            | Mnemonic::Kxorw
            | Mnemonic::Kxord
            | Mnemonic::Kxorq
            | Mnemonic::Kxnorb
            | Mnemonic::Kxnorw
            | Mnemonic::Kxnord
            | Mnemonic::Kxnorq
            | Mnemonic::Kandnb
            | Mnemonic::Kandnw
            | Mnemonic::Kandnd
            | Mnemonic::Kandnq
            | Mnemonic::Knotb
            | Mnemonic::Knotw
            | Mnemonic::Knotd
            | Mnemonic::Knotq => {
                let k_idx = |r: Register| -> Option<i32> {
                    use Register::*;
                    Some(match r {
                        K0 => 0,
                        K1 => 1,
                        K2 => 2,
                        K3 => 3,
                        K4 => 4,
                        K5 => 5,
                        K6 => 6,
                        K7 => 7,
                        _ => return Option::None,
                    })
                };
                let Some(d) = k_idx(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + d * 8);
                let unary = matches!(
                    m,
                    Mnemonic::Knotb | Mnemonic::Knotw | Mnemonic::Knotd | Mnemonic::Knotq
                );
                if unary {
                    self.code.not_r64(CodeBuf::RAX); // not rax
                } else {
                    let Some(s1) = k_idx(insn.op1_register()) else {
                        return EmitResult::Unsupported;
                    };
                    self.code
                        .load_r64(CodeBuf::RCX, CodeBuf::R12, OFF_K + s1 * 8);
                    let src_reg = if is_imm_kind(insn.op2_kind()) {
                        // kandw k1, k2, imm8
                        self.code
                            .mov_r32_imm32(CodeBuf::RDX, insn.immediate(2) as u32);
                        CodeBuf::RDX
                    } else {
                        let Some(s2) = k_idx(insn.op2_register()) else {
                            return EmitResult::Unsupported;
                        };
                        self.code
                            .load_r64(CodeBuf::RDX, CodeBuf::R12, OFF_K + s2 * 8);
                        CodeBuf::RDX
                    };
                    // copy the source into RCX for the and-not forms
                    let is_andn = matches!(
                        m,
                        Mnemonic::Kandnb
                            | Mnemonic::Kandnw
                            | Mnemonic::Kandnd
                            | Mnemonic::Kandnq
                    );
                    if is_andn {
                        // dst = ~s1 & s2
                        self.code.not_r64(CodeBuf::RCX);
                        self.code.alu_r64_r64(0x21, CodeBuf::RCX, src_reg);
                        self.code.mov_r64_r64(CodeBuf::RAX, CodeBuf::RCX);
                    } else if matches!(
                        m,
                        Mnemonic::Kxorb
                            | Mnemonic::Kxorw
                            | Mnemonic::Kxord
                            | Mnemonic::Kxorq
                    ) {
                        self.code.alu_r64_r64(0x31, CodeBuf::RCX, src_reg);
                        self.code.mov_r64_r64(CodeBuf::RAX, CodeBuf::RCX);
                    } else if matches!(
                        m,
                        Mnemonic::Kxnorb
                            | Mnemonic::Kxnorw
                            | Mnemonic::Kxnord
                            | Mnemonic::Kxnorq
                    ) {
                        self.code.alu_r64_r64(0x31, CodeBuf::RCX, src_reg);
                        self.code.not_r64(CodeBuf::RCX);
                        self.code.mov_r64_r64(CodeBuf::RAX, CodeBuf::RCX);
                    } else if matches!(
                        m,
                        Mnemonic::Korb | Mnemonic::Korw | Mnemonic::Kord | Mnemonic::Korq
                    ) {
                        self.code.alu_r64_r64(0x09, CodeBuf::RCX, src_reg);
                        self.code.mov_r64_r64(CodeBuf::RAX, CodeBuf::RCX);
                    } else {
                        // kand: dst = s1 & s2
                        self.code.alu_r64_r64(0x21, CodeBuf::RCX, src_reg);
                        self.code.mov_r64_r64(CodeBuf::RAX, CodeBuf::RCX);
                    }
                }
                let narrow: u64 = match m {
                    Mnemonic::Kandb | Mnemonic::Korb | Mnemonic::Kxorb | Mnemonic::Kxnorb
                    | Mnemonic::Kandnb | Mnemonic::Knotb => 0xff,
                    Mnemonic::Kandw | Mnemonic::Korw | Mnemonic::Kxorw | Mnemonic::Kxnorw
                    | Mnemonic::Kandnw | Mnemonic::Knotw => 0xffff,
                    Mnemonic::Kandd | Mnemonic::Kord | Mnemonic::Kxord | Mnemonic::Kxnord
                    | Mnemonic::Kandnd | Mnemonic::Knotd => 0xffff_ffff,
                    _ => u64::MAX,
                };
                if narrow != u64::MAX {
                    self.code.mov_r64_imm64(CodeBuf::R10, narrow);
                    self.code.alu_r64_r64(0x21, CodeBuf::RAX, CodeBuf::R10);
                }
                self.code.store_r64(CodeBuf::R12, OFF_K + d * 8, CodeBuf::RAX);
                EmitResult::Continue
            }

            // ktest / kortest: ZF = (a & b) == 0, CF = (~a & b) == 0
            Mnemonic::Ktestb
            | Mnemonic::Ktestw
            | Mnemonic::Ktestd
            | Mnemonic::Ktestq
            | Mnemonic::Kortestb
            | Mnemonic::Kortestw
            | Mnemonic::Kortestd
            | Mnemonic::Kortestq => {
                let k_idx = |r: Register| -> Option<i32> {
                    use Register::*;
                    Some(match r {
                        K0 => 0,
                        K1 => 1,
                        K2 => 2,
                        K3 => 3,
                        K4 => 4,
                        K5 => 5,
                        K6 => 6,
                        K7 => 7,
                        _ => return Option::None,
                    })
                };
                let (Some(a), Some(b)) = (
                    k_idx(insn.op0_register()),
                    k_idx(insn.op1_register()),
                ) else {
                    return EmitResult::Unsupported;
                };
                self.emit_save_flags();
                self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + a * 8);
                self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, OFF_K + b * 8);
                let is_or = matches!(
                    m,
                    Mnemonic::Kortestb
                        | Mnemonic::Kortestw
                        | Mnemonic::Kortestd
                        | Mnemonic::Kortestq
                );
                if is_or {
                    self.code.alu_r64_r64(0x09, CodeBuf::RAX, CodeBuf::RCX);
                    self.code.test_r64_r64(CodeBuf::RAX, CodeBuf::RAX);
                    self.code.u8(0x0f);
                    self.code.u8(0x94);
                    self.code.u8(0xc0); // sete al (ZF)
                    // CF = ZF for kortest
                    self.code.u8(0x0f);
                    self.code.u8(0x94);
                    self.code.u8(0xc1);
                } else {
                    self.code.mov_r64_r64(CodeBuf::RDX, CodeBuf::RAX);
                    self.code.alu_r64_r64(0x21, CodeBuf::RDX, CodeBuf::RCX);
                    self.code.test_r64_r64(CodeBuf::RDX, CodeBuf::RDX);
                    self.code.u8(0x0f);
                    self.code.u8(0x94);
                    self.code.u8(0xc0); // ZF = (a & b) == 0
                    self.code.not_r64(CodeBuf::RAX); // ~a
                    self.code.alu_r64_r64(0x21, CodeBuf::RAX, CodeBuf::RCX);
                    self.code.test_r64_r64(CodeBuf::RAX, CodeBuf::RAX);
                    self.code.u8(0x0f);
                    self.code.u8(0x94);
                    self.code.u8(0xc1); // CF = (~a & b) == 0
                }
                self.code.load_r64(CodeBuf::RDX, CodeBuf::R12, OFF_RFLAGS);
                self.code.mov_r64_imm64(CodeBuf::R10, !0x8d5u64);
                self.code.alu_r64_r64(0x21, CodeBuf::RDX, CodeBuf::R10);
                self.code.alu_r32_imm32(4, CodeBuf::RAX, 1);
                self.code.shl_r64_imm8(CodeBuf::RAX, 6);
                self.code.alu_r64_r64(0x09, CodeBuf::RDX, CodeBuf::RAX);
                self.code.alu_r32_imm32(4, CodeBuf::RCX, 1);
                self.code.alu_r64_r64(0x09, CodeBuf::RDX, CodeBuf::RCX);
                self.code.store_r64(CodeBuf::R12, OFF_RFLAGS, CodeBuf::RDX);
                self.code.load_flags(CodeBuf::RDX);
                EmitResult::Continue
            }

            // EVEX element-wise integer operations (masked or not)
            _ if evex_int_op(m).is_some()
                && (insn.op0_kind() == OpKind::Register
                    || (insn.op0_kind() == OpKind::Memory
                        && insn.op1_kind() == OpKind::Register
                        && evex_int_op(m).unwrap().1 == 6))
                && matches!(insn.op_count(), 2 | 3) =>
            {
                let (elem, kind) = evex_int_op(m).unwrap();
                let store_to_mem = insn.op0_kind() == OpKind::Memory;
                let d = if store_to_mem {
                    0
                } else {
                    match map_xmm(insn.op0_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                let width_reg = if store_to_mem {
                    insn.op1_register()
                } else {
                    insn.op0_register()
                };
                let lanes = reg_bits(width_reg) / 8 / elem;
                let kmask = evex_mask(insn);
                let zeroing = insn.zeroing_masking();
                // source operands
                let is_move = kind == 6;
                let src_reg = if is_move {
                    insn.op1_kind() == OpKind::Register
                } else {
                    insn.op1_kind() == OpKind::Register
                };
                let s1 = if src_reg {
                    match map_xmm(insn.op1_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                } else {
                    0
                };
                let s2_mem = insn.op_count() == 3 && insn.op2_kind() == OpKind::Memory;
                let s2 = if is_move || s2_mem {
                    0
                } else if insn.op_count() == 3 {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                } else {
                    0
                };
                let ptr_reg = if insn.op0_kind() == OpKind::Memory
                    || insn.op1_kind() == OpKind::Memory
                    || (insn.op_count() == 3 && insn.op2_kind() == OpKind::Memory)
                {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let write = insn.op0_kind() == OpKind::Memory;
                    Some(self.emit_tlb_addr_check(CodeBuf::RCX, write, cur_ip, retired))
                } else {
                    None
                };
                for e in 0..lanes {
                    let off = e * elem;
                    let skip = if kmask != 0 {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + (kmask as i32) * 8);
                        self.code.u8(0x48);
                        self.code.u8(0x0f);
                        self.code.u8(0xba);
                        self.code.u8(0xe0);
                        self.code.u8(e as u8); // bt rax, lane
                        Some(self.code.jcc_rel32_slot(0x3)) // jnc
                    } else {
                        None
                    };
                    // active lane
                    if store_to_mem {
                        // masked store: source is op1
                        let Some(p) = ptr_reg else {
                            return EmitResult::Unsupported;
                        };
                        let v_off = zmm_byte_off(s1, off);
                        if elem == 8 {
                            self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, v_off);
                            self.code.store_r64(p, off, CodeBuf::RAX);
                        } else if elem == 4 {
                            self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, v_off);
                            self.code.store_r32(p, off, CodeBuf::RAX);
                        } else if elem == 2 {
                            self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, v_off);
                            self.code.store_r32(p, off, CodeBuf::RAX);
                        } else {
                            self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, v_off);
                            self.code.store_r32(p, off, CodeBuf::RAX);
                        }
                    } else if is_move {
                        // load from register or memory
                        if let Some(p) = ptr_reg {
                            if elem == 8 {
                                self.code.load_r64(CodeBuf::RAX, p, off);
                                self.code.store_r64(CodeBuf::R12, zmm_byte_off(d, off), CodeBuf::RAX);
                            } else {
                                self.code.load_r32(CodeBuf::RAX, p, off);
                                self.code.store_r32(CodeBuf::R12, zmm_byte_off(d, off), CodeBuf::RAX);
                            }
                        } else {
                            let v_off = zmm_byte_off(s1, off);
                            if elem == 8 {
                                self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, v_off);
                                self.code.store_r64(CodeBuf::R12, zmm_byte_off(d, off), CodeBuf::RAX);
                            } else {
                                self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, v_off);
                                self.code.store_r32(CodeBuf::R12, zmm_byte_off(d, off), CodeBuf::RAX);
                            }
                        }
                    } else {
                        // element-wise integer arithmetic
                        let a_off = zmm_byte_off(s1, off);
                        if elem == 8 {
                            self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, a_off);
                        } else {
                            self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, a_off);
                        }
                        if s2_mem {
                            let Some(p) = ptr_reg else {
                                return EmitResult::Unsupported;
                            };
                            if elem == 8 {
                                self.code.load_r64(CodeBuf::RCX, p, off);
                            } else {
                                self.code.load_r32(CodeBuf::RCX, p, off);
                            }
                        } else {
                            let b_off = zmm_byte_off(s2, off);
                            if elem == 8 {
                                self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, b_off);
                            } else {
                                self.code.load_r32(CodeBuf::RCX, CodeBuf::R12, b_off);
                            }
                        }
                        match kind {
                            0 => self.code.alu_r64_r64(0x31, CodeBuf::RAX, CodeBuf::RCX), // xor
                            1 => self.code.alu_r64_r64(0x21, CodeBuf::RAX, CodeBuf::RCX), // and
                            2 => self.code.alu_r64_r64(0x09, CodeBuf::RAX, CodeBuf::RCX), // or
                            3 => {
                                // andn: dst = ~s1 & s2
                                self.code.not_r64(CodeBuf::RAX);
                                self.code.alu_r64_r64(0x21, CodeBuf::RAX, CodeBuf::RCX);
                            }
                            4 => self.code.alu_r64_r64(0x01, CodeBuf::RAX, CodeBuf::RCX), // add
                            7 => {
                                // imul rax, rcx
                                if elem == 8 {
                                    self.code.u8(0x48);
                                }
                                self.code.u8(0x0f);
                                self.code.u8(0xaf);
                                self.code.u8(0xc0 | ((CodeBuf::RAX & 7) << 3) | (CodeBuf::RCX & 7));
                            }
                            _ => self.code.alu_r64_r64(0x29, CodeBuf::RAX, CodeBuf::RCX), // sub
                        }
                        if elem == 8 {
                            self.code.store_r64(CodeBuf::R12, zmm_byte_off(d, off), CodeBuf::RAX);
                        } else {
                            self.code.store_r32(CodeBuf::R12, zmm_byte_off(d, off), CodeBuf::RAX);
                        }
                    }
                    if let Some(slot) = skip {
                        let over = self.code.jmp_rel32_slot();
                        let skip_pos = self.code.len();
                        self.code.patch_rel32(slot, skip_pos);
                        if zeroing && !store_to_mem {
                            if elem == 8 {
                                self.code
                                    .store_m64_imm32(CodeBuf::R12, zmm_byte_off(d, off), 0);
                            } else {
                                self.code
                                    .store_m32_imm32(CodeBuf::R12, zmm_byte_off(d, off), 0);
                            }
                        }
                        let over_pos = self.code.len();
                        self.code.patch_rel32(over, over_pos);
                    }
                }
                EmitResult::Continue
            }

            // EVEX broadcast (masked, 128/256/512 bit)
            Mnemonic::Vpbroadcastb
            | Mnemonic::Vpbroadcastw
            | Mnemonic::Vpbroadcastd
            | Mnemonic::Vpbroadcastq
                if insn.op0_kind() == OpKind::Register
                    && insn.encoding() == EncodingKind::EVEX =>
            {
                let elem: i32 = match m {
                    Mnemonic::Vpbroadcastb => 1,
                    Mnemonic::Vpbroadcastw => 2,
                    Mnemonic::Vpbroadcastd => 4,
                    _ => 8,
                };
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let lanes = reg_bits(insn.op0_register()) / 8 / elem;
                let kmask = evex_mask(insn);
                let zeroing = insn.zeroing_masking();
                // read the broadcast value once into R10 (zero-extended)
                if insn.op1_kind() == OpKind::Memory {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    match elem {
                        1 => self.code.movzx_r32_mem(CodeBuf::R10, ptr, 0, true),
                        2 => self.code.movzx_r32_mem(CodeBuf::R10, ptr, 0, false),
                        4 => self.code.load_r32(CodeBuf::R10, ptr, 0),
                        _ => self.code.load_r64(CodeBuf::R10, ptr, 0),
                    }
                } else if let Some(s1) = map_xmm(insn.op1_register()) {
                    let off = zmm_byte_off(s1, 0);
                    match elem {
                        1 => self.code.movzx_r32_mem(CodeBuf::R10, CodeBuf::R12, off, true),
                        2 => self.code.movzx_r32_mem(CodeBuf::R10, CodeBuf::R12, off, false),
                        4 => self.code.load_r32(CodeBuf::R10, CodeBuf::R12, off),
                        _ => self.code.load_r64(CodeBuf::R10, CodeBuf::R12, off),
                    }
                } else if !self.emit_load_reg(CodeBuf::R10, insn.op1_register()) {
                    // vpbroadcastd/q also takes a general register source
                    return EmitResult::Unsupported;
                }
                for e in 0..lanes {
                    let skip = if kmask != 0 {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + (kmask as i32) * 8);
                        self.code.u8(0x48);
                        self.code.u8(0x0f);
                        self.code.u8(0xba);
                        self.code.u8(0xe0);
                        self.code.u8(e as u8);
                        Some(self.code.jcc_rel32_slot(0x3))
                    } else {
                        None
                    };
                    let off = zmm_byte_off(d, e * elem);
                    match elem {
                        1 => self.code.store_r32(CodeBuf::R12, off, CodeBuf::R10),
                        2 => self.code.store_r32(CodeBuf::R12, off, CodeBuf::R10),
                        4 => self.code.store_r32(CodeBuf::R12, off, CodeBuf::R10),
                        _ => self.code.store_r64(CodeBuf::R12, off, CodeBuf::R10),
                    }
                    if let Some(slot) = skip {
                        let over = self.code.jmp_rel32_slot();
                        let skip_pos = self.code.len();
                        self.code.patch_rel32(slot, skip_pos);
                        if zeroing {
                            if elem == 8 {
                                self.code.store_m64_imm32(CodeBuf::R12, off, 0);
                            } else {
                                self.code.store_m32_imm32(CodeBuf::R12, off, 0);
                            }
                        }
                        let over_pos = self.code.len();
                        self.code.patch_rel32(over, over_pos);
                    }
                }
                EmitResult::Continue
            }

            // EVEX vector compares that write a mask register
            Mnemonic::Vpcmpeqd
            | Mnemonic::Vpcmpeqq
            | Mnemonic::Vpcmpgtd
            | Mnemonic::Vpcmpgtq
            | Mnemonic::Vpcmpd
            | Mnemonic::Vpcmpq
            | Mnemonic::Vpcmpud
            | Mnemonic::Vpcmpuq
                if insn.encoding() == EncodingKind::EVEX
                    && insn.op0_kind() == OpKind::Register =>
            {
                let k_idx = |r: Register| -> Option<i32> {
                    use Register::*;
                    Some(match r {
                        K0 => 0,
                        K1 => 1,
                        K2 => 2,
                        K3 => 3,
                        K4 => 4,
                        K5 => 5,
                        K6 => 6,
                        K7 => 7,
                        _ => return Option::None,
                    })
                };
                let Some(dk) = k_idx(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let elem: i32 = match m {
                    Mnemonic::Vpcmpeqd
                    | Mnemonic::Vpcmpgtd
                    | Mnemonic::Vpcmpd
                    | Mnemonic::Vpcmpud => 4,
                    _ => 8,
                };
                let cmp_mem = insn.op2_kind() == OpKind::Memory;
                let (Some(s1), s2) = (
                    map_xmm(insn.op1_register()),
                    if cmp_mem {
                        0
                    } else {
                        match map_xmm(insn.op2_register()) {
                            Some(x) => x,
                            None => return EmitResult::Unsupported,
                        }
                    },
                ) else {
                    return EmitResult::Unsupported;
                };
                let ptr = if cmp_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    Some(self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired))
                } else {
                    None
                };
                // predicate: 0 eq, 1 lt, 2 le, 4 ne, 5 ge, 6 gt, 7 true
                let signed = !matches!(m, Mnemonic::Vpcmpud | Mnemonic::Vpcmpuq);
                let pred: u8 = match m {
                    Mnemonic::Vpcmpeqd | Mnemonic::Vpcmpeqq => 0,
                    Mnemonic::Vpcmpgtd | Mnemonic::Vpcmpgtq => {
                        if signed {
                            6
                        } else {
                            6
                        }
                    }
                    _ => (insn.immediate(insn.op_count() - 1) & 7) as u8,
                };
                let setcc: u8 = match (pred, signed) {
                    (0, _) => 0x94, // sete
                    (1, true) => 0x9c,  // setl
                    (1, false) => 0x92, // setb
                    (2, true) => 0x9e,  // setle
                    (2, false) => 0x96, // setbe
                    (4, _) => 0x95,  // setne
                    (5, true) => 0x9d, // setge
                    (5, false) => 0x93, // setae
                    (6, true) => 0x9f, // setg
                    (6, false) => 0x97, // seta
                    _ => 0xb0,       // always true (setae on unsigned compare)
                };
                let lanes = reg_bits(insn.op1_register()) / 8 / elem;
                let kmask = evex_mask(insn);
                self.code.alu_r32_r32(0x31, CodeBuf::R8, CodeBuf::R8); // r8d = 0
                for e in 0..lanes {
                    let off = e * elem;
                    let a_off = zmm_byte_off(s1, off);
                    if elem == 8 {
                        self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, a_off);
                        if let Some(p) = ptr {
                            self.code.load_r64(CodeBuf::RCX, p, off);
                        } else {
                            let b_off = zmm_byte_off(s2, off);
                            self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, b_off);
                        }
                        self.code.cmp_r64_r64(CodeBuf::RAX, CodeBuf::RCX);
                    } else {
                        self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, a_off);
                        if let Some(p) = ptr {
                            self.code.load_r32(CodeBuf::RCX, p, off);
                        } else {
                            let b_off = zmm_byte_off(s2, off);
                            self.code.load_r32(CodeBuf::RCX, CodeBuf::R12, b_off);
                        }
                        self.code.alu_r32_r32(0x39, CodeBuf::RAX, CodeBuf::RCX); // cmp
                    }
                    self.code.u8(0x0f);
                    self.code.u8(setcc);
                    self.code.u8(0xc0); // setcc al
                    self.code.alu_r32_imm32(4, CodeBuf::RAX, 1);
                    if e > 0 {
                        self.code.shl_r64_imm8(CodeBuf::RAX, e as u8);
                    }
                    self.code.alu_r64_r64(0x09, CodeBuf::R8, CodeBuf::RAX);
                }
                if kmask != 0 {
                    // k = k | (bits & old_k)  — only the bits the mask selects are written
                    self.code
                        .load_r64(CodeBuf::RCX, CodeBuf::R12, OFF_K + (kmask as i32) * 8);
                    self.code.alu_r64_r64(0x21, CodeBuf::R8, CodeBuf::RCX);
                    self.code.load_r64(CodeBuf::RDX, CodeBuf::R12, OFF_K + dk * 8);
                    self.code.mov_r64_imm64(CodeBuf::R10, u64::MAX);
                    // clear the destination bits then OR the selected ones in
                    self.code.not_r64(CodeBuf::RCX); // ~k
                    self.code.alu_r64_r64(0x21, CodeBuf::RDX, CodeBuf::RCX);
                    self.code.alu_r64_r64(0x09, CodeBuf::RDX, CodeBuf::R8);
                    self.code.store_r64(CodeBuf::R12, OFF_K + dk * 8, CodeBuf::RDX);
                } else {
                    self.code
                        .store_r64(CodeBuf::R12, OFF_K + dk * 8, CodeBuf::R8);
                }
                EmitResult::Continue
            }

            // AVX-512 scatter: per-lane stores suppressed by the opmask
            Mnemonic::Vpscatterdd
            | Mnemonic::Vpscatterdq
            | Mnemonic::Vpscatterqd
            | Mnemonic::Vpscatterqq
            | Mnemonic::Vscatterdps
            | Mnemonic::Vscatterdpd
            | Mnemonic::Vscatterqps
            | Mnemonic::Vscatterqpd
                if insn.op0_kind() == OpKind::Memory && insn.op1_kind() == OpKind::Register =>
            {
                let kmask = evex_mask(insn) as i32;
                if kmask == 0 {
                    return EmitResult::Unsupported;
                }
                let (elem, idx_bytes): (i32, i32) = match m {
                    Mnemonic::Vpscatterdd | Mnemonic::Vscatterdps => (4, 4),
                    Mnemonic::Vpscatterdq | Mnemonic::Vscatterdpd => (8, 4),
                    Mnemonic::Vpscatterqd | Mnemonic::Vscatterqps => (4, 8),
                    _ => (8, 8),
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(idx_x) = map_xmm(insn.memory_index()) else {
                    return EmitResult::Unsupported;
                };
                let lanes = reg_bits(insn.op1_register()) / 8 / elem;
                let scale = insn.memory_index_scale();
                let disp = insn.memory_displacement64();
                let base_reg = insn.memory_base();
                for e in 0..lanes {
                    self.code
                        .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + kmask * 8);
                    self.code.u8(0x48);
                    self.code.u8(0x0f);
                    self.code.u8(0xba);
                    self.code.u8(0xe0);
                    self.code.u8(e as u8); // bt rax, lane
                    let skip = self.code.jcc_rel32_slot(0x3); // jnc
                    let idx_off = zmm_byte_off(idx_x, e * idx_bytes);
                    if idx_bytes == 4 {
                        self.code.load_r32(CodeBuf::RCX, CodeBuf::R12, idx_off);
                    } else {
                        self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, idx_off);
                    }
                    if scale > 1 {
                        self.code.shl_r64_imm8(CodeBuf::RCX, scale.trailing_zeros() as u8);
                    }
                    if base_reg != Register::None {
                        if !self.emit_load_reg(CodeBuf::RDX, base_reg) {
                            return EmitResult::Unsupported;
                        }
                        self.code.alu_r64_r64(0x01, CodeBuf::RCX, CodeBuf::RDX);
                    }
                    if disp != 0 {
                        self.code.alu_r64_imm32(0, CodeBuf::RCX, disp as i32);
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, true, cur_ip, retired);
                    let v_off = zmm_byte_off(s1, e * elem);
                    if elem == 4 {
                        self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, v_off);
                        self.code.store_r32(ptr, 0, CodeBuf::RAX);
                    } else {
                        self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, v_off);
                        self.code.store_r64(ptr, 0, CodeBuf::RAX);
                    }
                    // the stored lane clears its mask bit
                    self.code
                        .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + kmask * 8);
                    self.code.mov_r64_imm64(CodeBuf::R10, !(1u64 << e));
                    self.code.alu_r64_r64(0x21, CodeBuf::RAX, CodeBuf::R10);
                    self.code.store_r64(CodeBuf::R12, OFF_K + kmask * 8, CodeBuf::RAX);
                    let after = self.code.len();
                    self.code.patch_rel32(skip, after);
                }
                EmitResult::Continue
            }

            // EVEX float arithmetic (per-lane scalar host ops so masking works)
            _ if avx_float_op(m).is_some()
                && insn.encoding() == EncodingKind::EVEX
                && insn.op_count() == 3
                && insn.op0_kind() == OpKind::Register =>
            {
                let (prefix, opcodes, form) = avx_float_op(m).unwrap();
                if form == AvxForm::Compare {
                    return EmitResult::Unsupported;
                }
                // packed -> the matching scalar host op: ps -> ss, pd -> sd
                let (elem, scalar_prefix): (i32, u8) = match prefix {
                    0x00 => (4, 0xf3),
                    0x66 => (8, 0xf2),
                    0xf3 => (4, 0xf3),
                    _ => (8, 0xf2),
                };
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let lanes = reg_bits(insn.op0_register()) / 8 / elem;
                let kmask = evex_mask(insn);
                let zeroing = insn.zeroing_masking();
                let src_mem = insn.op2_kind() == OpKind::Memory;
                let mut s2_ptr: Option<u8> = None;
                let s2 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    s2_ptr = Some(ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                // the bitwise float ops have no scalar form: do them on GPRs
                let bitwise: Option<u8> = match opcodes {
                    [0x0f, 0x54] => Some(0x21), // and
                    [0x0f, 0x55] => Some(0x33), // andn
                    [0x0f, 0x56] => Some(0x09), // or
                    [0x0f, 0x57] => Some(0x31), // xor
                    _ => None,
                };
                if let Some(alu) = bitwise {
                    for e in 0..lanes {
                        let off = e * elem;
                        let skip = if kmask != 0 {
                            self.code
                                .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + (kmask as i32) * 8);
                            self.code.u8(0x48);
                            self.code.u8(0x0f);
                            self.code.u8(0xba);
                            self.code.u8(0xe0);
                            self.code.u8(e as u8);
                            Some(self.code.jcc_rel32_slot(0x3))
                        } else {
                            None
                        };
                        let a_off = zmm_byte_off(s1, off);
                        if elem == 8 {
                            self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, a_off);
                        } else {
                            self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, a_off);
                        }
                        if src_mem {
                            let Some(p) = s2_ptr else {
                                return EmitResult::Unsupported;
                            };
                            if elem == 8 {
                                self.code.load_r64(CodeBuf::RCX, p, off);
                            } else {
                                self.code.load_r32(CodeBuf::RCX, p, off);
                            }
                        } else {
                            let b_off = zmm_byte_off(s2, off);
                            if elem == 8 {
                                self.code.load_r64(CodeBuf::RCX, CodeBuf::R12, b_off);
                            } else {
                                self.code.load_r32(CodeBuf::RCX, CodeBuf::R12, b_off);
                            }
                        }
                        if alu == 0x33 {
                            // andn: dst = ~s1 & s2
                            self.code.not_r64(CodeBuf::RAX);
                        }
                        self.code.alu_r64_r64(alu, CodeBuf::RAX, CodeBuf::RCX);
                        let d_off = zmm_byte_off(d, off);
                        if elem == 8 {
                            self.code.store_r64(CodeBuf::R12, d_off, CodeBuf::RAX);
                        } else {
                            self.code.store_r32(CodeBuf::R12, d_off, CodeBuf::RAX);
                        }
                        if let Some(slot) = skip {
                            let over = self.code.jmp_rel32_slot();
                            let skip_pos = self.code.len();
                            self.code.patch_rel32(slot, skip_pos);
                            if zeroing {
                                if elem == 8 {
                                    self.code.store_m64_imm32(CodeBuf::R12, d_off, 0);
                                } else {
                                    self.code.store_m32_imm32(CodeBuf::R12, d_off, 0);
                                }
                            }
                            let over_pos = self.code.len();
                            self.code.patch_rel32(over, over_pos);
                        }
                    }
                    return EmitResult::Continue;
                }
                for e in 0..lanes {
                    let off = e * elem;
                    let skip = if kmask != 0 {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + (kmask as i32) * 8);
                        self.code.u8(0x48);
                        self.code.u8(0x0f);
                        self.code.u8(0xba);
                        self.code.u8(0xe0);
                        self.code.u8(e as u8);
                        Some(self.code.jcc_rel32_slot(0x3))
                    } else {
                        None
                    };
                    let s1_off = zmm_byte_off(s1, off);
                    self.code
                        .sse_mem_op(Some(scalar_prefix), &[0x0f, 0x10], 0, CodeBuf::R12, s1_off);
                    if form == AvxForm::Unary {
                        self.code
                            .sse_mem_op(Some(scalar_prefix), opcodes, 0, CodeBuf::R12, s1_off);
                    } else if src_mem {
                        self.code
                            .sse_mem_op(Some(scalar_prefix), opcodes, 0, CodeBuf::R11, off);
                    } else {
                        let s2_off = zmm_byte_off(s2, off);
                        self.code
                            .sse_mem_op(Some(scalar_prefix), opcodes, 0, CodeBuf::R12, s2_off);
                    }
                    self.code.sse_mem_op(
                        Some(scalar_prefix),
                        &[0x0f, 0x11],
                        0,
                        CodeBuf::R12,
                        zmm_byte_off(d, off),
                    );
                    if let Some(slot) = skip {
                        let over = self.code.jmp_rel32_slot();
                        let skip_pos = self.code.len();
                        self.code.patch_rel32(slot, skip_pos);
                        if zeroing {
                            let d_off = zmm_byte_off(d, off);
                            if elem == 8 {
                                self.code.store_m64_imm32(CodeBuf::R12, d_off, 0);
                            } else {
                                self.code.store_m32_imm32(CodeBuf::R12, d_off, 0);
                            }
                        }
                        let over_pos = self.code.len();
                        self.code.patch_rel32(over, over_pos);
                    }
                }
                EmitResult::Continue
            }

            // EVEX VPTERNLOG{D,Q}: bitwise function of dst, src1, src2 chosen by imm8
            Mnemonic::Vpternlogd | Mnemonic::Vpternlogq
                if insn.op_count() == 4
                    && insn.encoding() == EncodingKind::EVEX
                    && insn.op0_kind() == OpKind::Register =>
            {
                let elem: i32 = if m == Mnemonic::Vpternlogd { 4 } else { 8 };
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let imm = insn.immediate(insn.op_count() - 1) as u8;
                let src_mem = insn.op2_kind() == OpKind::Memory;
                let s2 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                let lanes = reg_bits(insn.op0_register()) / 8 / elem;
                let kmask = evex_mask(insn);
                let zeroing = insn.zeroing_masking();
                for e in 0..lanes {
                    let off = e * elem;
                    let skip = if kmask != 0 {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + (kmask as i32) * 8);
                        self.code.u8(0x48);
                        self.code.u8(0x0f);
                        self.code.u8(0xba);
                        self.code.u8(0xe0);
                        self.code.u8(e as u8);
                        Some(self.code.jcc_rel32_slot(0x3))
                    } else {
                        None
                    };
                    // RBX = A (dst), RDX = result, temps in RAX/RCX
                    if elem == 8 {
                        self.code
                            .load_r64(CodeBuf::RBX, CodeBuf::R12, zmm_byte_off(d, off));
                    } else {
                        self.code
                            .load_r32(CodeBuf::RBX, CodeBuf::R12, zmm_byte_off(d, off));
                    }
                    self.code.alu_r32_r32(0x31, CodeBuf::RDX, CodeBuf::RDX); // rdx = 0
                    for term in 0..8u8 {
                        if imm & (1 << term) == 0 {
                            continue;
                        }
                        // term bits: a = bit2, b = bit1, c = bit0
                        // RAX = (a ? A : ~A)
                        self.code.mov_r64_r64(CodeBuf::RAX, CodeBuf::RBX);
                        if term & 4 == 0 {
                            self.code.not_r64(CodeBuf::RAX);
                        }
                        // RCX = (b ? B : ~B)
                        if elem == 8 {
                            self.code
                                .load_r64(CodeBuf::RCX, CodeBuf::R12, zmm_byte_off(s1, off));
                        } else {
                            self.code
                                .load_r32(CodeBuf::RCX, CodeBuf::R12, zmm_byte_off(s1, off));
                        }
                        if term & 2 == 0 {
                            self.code.not_r64(CodeBuf::RCX);
                        }
                        self.code.alu_r64_r64(0x21, CodeBuf::RAX, CodeBuf::RCX);
                        // RCX = (c ? C : ~C)
                        if src_mem {
                            if elem == 8 {
                                self.code.load_r64(CodeBuf::RCX, CodeBuf::R11, off);
                            } else {
                                self.code.load_r32(CodeBuf::RCX, CodeBuf::R11, off);
                            }
                        } else if elem == 8 {
                            self.code
                                .load_r64(CodeBuf::RCX, CodeBuf::R12, zmm_byte_off(s2, off));
                        } else {
                            self.code
                                .load_r32(CodeBuf::RCX, CodeBuf::R12, zmm_byte_off(s2, off));
                        }
                        if term & 1 == 0 {
                            self.code.not_r64(CodeBuf::RCX);
                        }
                        self.code.alu_r64_r64(0x21, CodeBuf::RAX, CodeBuf::RCX);
                        self.code.alu_r64_r64(0x09, CodeBuf::RDX, CodeBuf::RAX);
                    }
                    let d_off = zmm_byte_off(d, off);
                    if elem == 8 {
                        self.code.store_r64(CodeBuf::R12, d_off, CodeBuf::RDX);
                    } else {
                        self.code.store_r32(CodeBuf::R12, d_off, CodeBuf::RDX);
                    }
                    if let Some(slot) = skip {
                        let over = self.code.jmp_rel32_slot();
                        let skip_pos = self.code.len();
                        self.code.patch_rel32(slot, skip_pos);
                        if zeroing {
                            if elem == 8 {
                                self.code.store_m64_imm32(CodeBuf::R12, d_off, 0);
                            } else {
                                self.code.store_m32_imm32(CodeBuf::R12, d_off, 0);
                            }
                        }
                        let over_pos = self.code.len();
                        self.code.patch_rel32(over, over_pos);
                    }
                }
                EmitResult::Continue
            }

            // EVEX shift by immediate (dword / qword lanes)
            Mnemonic::Vpslld
            | Mnemonic::Vpsllq
            | Mnemonic::Vpsrld
            | Mnemonic::Vpsrlq
            | Mnemonic::Vpsrad
            | Mnemonic::Vpsraq
                if insn.encoding() == EncodingKind::EVEX
                    && insn.op_count() == 3
                    && insn.op0_kind() == OpKind::Register
                    && is_imm_kind(insn.op2_kind()) =>
            {
                let elem: i32 = match m {
                    Mnemonic::Vpsllq | Mnemonic::Vpsrlq | Mnemonic::Vpsraq => 8,
                    _ => 4,
                };
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let cnt = insn.immediate(insn.op_count() - 1) as u8;
                let lanes = reg_bits(insn.op0_register()) / 8 / elem;
                let kmask = evex_mask(insn);
                let zeroing = insn.zeroing_masking();
                for e in 0..lanes {
                    let off = e * elem;
                    let skip = if kmask != 0 {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + (kmask as i32) * 8);
                        self.code.u8(0x48);
                        self.code.u8(0x0f);
                        self.code.u8(0xba);
                        self.code.u8(0xe0);
                        self.code.u8(e as u8);
                        Some(self.code.jcc_rel32_slot(0x3))
                    } else {
                        None
                    };
                    if elem == 8 {
                        self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                    } else {
                        self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                    }
                    if cnt != 0 {
                        match m {
                            Mnemonic::Vpslld | Mnemonic::Vpsllq => {
                                self.code.shl_r64_imm8(CodeBuf::RAX, cnt)
                            }
                            Mnemonic::Vpsrld | Mnemonic::Vpsrlq => {
                                self.code.shr_r64_imm8(CodeBuf::RAX, cnt)
                            }
                            _ => self.code.sar_r64_imm8(CodeBuf::RAX, cnt),
                        }
                    }
                    let d_off = zmm_byte_off(d, off);
                    if elem == 8 {
                        self.code.store_r64(CodeBuf::R12, d_off, CodeBuf::RAX);
                    } else {
                        self.code.store_r32(CodeBuf::R12, d_off, CodeBuf::RAX);
                    }
                    if let Some(slot) = skip {
                        let over = self.code.jmp_rel32_slot();
                        let skip_pos = self.code.len();
                        self.code.patch_rel32(slot, skip_pos);
                        if zeroing {
                            if elem == 8 {
                                self.code.store_m64_imm32(CodeBuf::R12, d_off, 0);
                            } else {
                                self.code.store_m32_imm32(CodeBuf::R12, d_off, 0);
                            }
                        }
                        let over_pos = self.code.len();
                        self.code.patch_rel32(over, over_pos);
                    }
                }
                EmitResult::Continue
            }

            // EVEX dword/float conversions per lane (masked)
            Mnemonic::Vcvtdq2ps | Mnemonic::Vcvtps2dq | Mnemonic::Vcvttps2dq
                if insn.encoding() == EncodingKind::EVEX
                    && insn.op0_kind() == OpKind::Register =>
            {
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let lanes = reg_bits(insn.op0_register()) / 8 / 4;
                let kmask = evex_mask(insn);
                let zeroing = insn.zeroing_masking();
                let src_mem = insn.op1_kind() == OpKind::Memory;
                let s1 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op1_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                for e in 0..lanes {
                    let off = e * 4;
                    let skip = if kmask != 0 {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + (kmask as i32) * 8);
                        self.code.u8(0x48);
                        self.code.u8(0x0f);
                        self.code.u8(0xba);
                        self.code.u8(0xe0);
                        self.code.u8(e as u8);
                        Some(self.code.jcc_rel32_slot(0x3))
                    } else {
                        None
                    };
                    if m == Mnemonic::Vcvtdq2ps {
                        if src_mem {
                            self.code.load_r32(CodeBuf::RAX, CodeBuf::R11, off);
                        } else {
                            self.code
                                .load_r32(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                        }
                        self.code
                            .sse_gp_op(Some(0xf3), &[0x0f, 0x2a], false, 0, CodeBuf::RAX);
                        self.code
                            .sse_xmm_to_gp(Some(0x66), &[0x0f, 0x7e], false, CodeBuf::RAX, 0);
                    } else {
                        let op = if m == Mnemonic::Vcvtps2dq { 0x2d } else { 0x2c };
                        if src_mem {
                            self.code
                                .sse_mem_op(Some(0xf3), &[0x0f, 0x10], 0, CodeBuf::R11, off);
                        } else {
                            self.code.sse_mem_op(
                                Some(0xf3),
                                &[0x0f, 0x10],
                                0,
                                CodeBuf::R12,
                                zmm_byte_off(s1, off),
                            );
                        }
                        self.code
                            .sse_xmm_to_gp(Some(0xf3), &[0x0f, op], false, CodeBuf::RAX, 0);
                    }
                    self.code
                        .store_r32(CodeBuf::R12, zmm_byte_off(d, off), CodeBuf::RAX);
                    if let Some(slot) = skip {
                        let over = self.code.jmp_rel32_slot();
                        let skip_pos = self.code.len();
                        self.code.patch_rel32(slot, skip_pos);
                        if zeroing {
                            self.code
                                .store_m32_imm32(CodeBuf::R12, zmm_byte_off(d, off), 0);
                        }
                        let over_pos = self.code.len();
                        self.code.patch_rel32(over, over_pos);
                    }
                }
                EmitResult::Continue
            }

            // EVEX VPCOMPRESSD/Q: pack the masked lanes to the front
            Mnemonic::Vpcompressd | Mnemonic::Vpcompressq
                if insn.op0_kind() == OpKind::Register && insn.op1_kind() == OpKind::Register =>
            {
                let elem: i32 = if m == Mnemonic::Vpcompressd { 4 } else { 8 };
                let (Some(d), Some(s1)) = (
                    map_xmm(insn.op0_register()),
                    map_xmm(insn.op1_register()),
                ) else {
                    return EmitResult::Unsupported;
                };
                if d == s1 {
                    // in-place packing would clobber lanes it still has to read
                    return EmitResult::Unsupported;
                }
                let lanes = reg_bits(insn.op1_register()) / 8 / elem;
                let kmask = evex_mask(insn) as i32;
                // clear the destination, then write the packed lanes
                for e in 0..lanes {
                    if elem == 4 {
                        self.code
                            .store_m32_imm32(CodeBuf::R12, zmm_byte_off(d, e * elem), 0);
                    } else {
                        self.code
                            .store_m64_imm32(CodeBuf::R12, zmm_byte_off(d, e * elem), 0);
                    }
                }
                self.code.alu_r32_r32(0x31, CodeBuf::R8, CodeBuf::R8); // out index
                for e in 0..lanes {
                    let skip = if kmask != 0 {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + kmask * 8);
                        self.code.u8(0x48);
                        self.code.u8(0x0f);
                        self.code.u8(0xba);
                        self.code.u8(0xe0);
                        self.code.u8(e as u8);
                        Some(self.code.jcc_rel32_slot(0x3))
                    } else {
                        None
                    };
                    if elem == 4 {
                        self.code
                            .load_r32(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, e * elem));
                    } else {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, e * elem));
                    }
                    // rcx = state base + d_off + out * elem
                    self.code.mov_r64_r64(CodeBuf::RCX, CodeBuf::R8);
                    self.code.shl_r64_imm8(CodeBuf::RCX, if elem == 4 { 2 } else { 3 });
                    self.code.alu_r64_r64(0x01, CodeBuf::RCX, CodeBuf::R12);
                    self.code
                        .alu_r64_imm32(0, CodeBuf::RCX, zmm_byte_off(d, 0));
                    if elem == 4 {
                        self.code.store_r32(CodeBuf::RCX, 0, CodeBuf::RAX);
                    } else {
                        self.code.store_r64(CodeBuf::RCX, 0, CodeBuf::RAX);
                    }
                    self.code.alu_r32_imm32(0, CodeBuf::R8, 1); // out += 1
                    if let Some(slot) = skip {
                        let after = self.code.len();
                        self.code.patch_rel32(slot, after);
                    }
                }
                EmitResult::Continue
            }

            // EVEX VPEXPANDD/Q: spread a packed source over the masked lanes
            Mnemonic::Vpexpandd | Mnemonic::Vpexpandq
                if insn.op0_kind() == OpKind::Register && insn.op1_kind() == OpKind::Register =>
            {
                let elem: i32 = if m == Mnemonic::Vpexpandd { 4 } else { 8 };
                let (Some(d), Some(s1)) = (
                    map_xmm(insn.op0_register()),
                    map_xmm(insn.op1_register()),
                ) else {
                    return EmitResult::Unsupported;
                };
                if d == s1 {
                    return EmitResult::Unsupported;
                }
                let lanes = reg_bits(insn.op0_register()) / 8 / elem;
                let kmask = evex_mask(insn) as i32;
                let zeroing = insn.zeroing_masking();
                self.code.alu_r32_r32(0x31, CodeBuf::R8, CodeBuf::R8); // in index
                for e in 0..lanes {
                    let active = if kmask != 0 {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + kmask * 8);
                        self.code.u8(0x48);
                        self.code.u8(0x0f);
                        self.code.u8(0xba);
                        self.code.u8(0xe0);
                        self.code.u8(e as u8);
                        Some(self.code.jcc_rel32_slot(0x3)) // jnc: inactive lane
                    } else {
                        None
                    };
                    // rcx = state base + s1_off + in * elem
                    self.code.mov_r64_r64(CodeBuf::RCX, CodeBuf::R8);
                    self.code.shl_r64_imm8(CodeBuf::RCX, if elem == 4 { 2 } else { 3 });
                    self.code.alu_r64_r64(0x01, CodeBuf::RCX, CodeBuf::R12);
                    self.code
                        .alu_r64_imm32(0, CodeBuf::RCX, zmm_byte_off(s1, 0));
                    if elem == 4 {
                        self.code.load_r32(CodeBuf::RAX, CodeBuf::RCX, 0);
                        self.code
                            .store_r32(CodeBuf::R12, zmm_byte_off(d, e * elem), CodeBuf::RAX);
                    } else {
                        self.code.load_r64(CodeBuf::RAX, CodeBuf::RCX, 0);
                        self.code
                            .store_r64(CodeBuf::R12, zmm_byte_off(d, e * elem), CodeBuf::RAX);
                    }
                    self.code.alu_r32_imm32(0, CodeBuf::R8, 1); // in += 1
                    if let Some(slot) = active {
                        let over = self.code.jmp_rel32_slot();
                        let skip_pos = self.code.len();
                        self.code.patch_rel32(slot, skip_pos);
                        if zeroing {
                            if elem == 4 {
                                self.code
                                    .store_m32_imm32(CodeBuf::R12, zmm_byte_off(d, e * elem), 0);
                            } else {
                                self.code
                                    .store_m64_imm32(CodeBuf::R12, zmm_byte_off(d, e * elem), 0);
                            }
                        }
                        let over_pos = self.code.len();
                        self.code.patch_rel32(over, over_pos);
                    }
                }
                EmitResult::Continue
            }

            // EVEX truncating moves (vpmovdb/dw/qb/qw/qd, unmasked)
            _ if pmov_trunc_op(m).is_some() && evex_mask(insn) == 0 => {
                let (elem_in, elem_out) = pmov_trunc_op(m).unwrap();
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let src_mem = insn.op1_kind() == OpKind::Memory;
                let s1 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op1_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                let out_lanes = reg_bits(insn.op0_register()) / 8 / elem_out;
                // pack groups of source lanes into one destination dword/word
                let per_word = 4 / elem_out; // output elements per dword store
                let mut e_out = 0i32;
                while e_out < out_lanes {
                    let mut word = 0u64;
                    let mut shift = 0i32;
                    for k in 0..per_word.min(out_lanes - e_out) {
                        let src_lane = e_out + k;
                        let off = src_lane * elem_in;
                        if src_mem {
                            if elem_in == 8 {
                                self.code.load_r64(CodeBuf::RAX, CodeBuf::R11, off);
                            } else {
                                self.code.load_r32(CodeBuf::RAX, CodeBuf::R11, off);
                            }
                        } else if elem_in == 8 {
                            self.code
                                .load_r64(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                        } else {
                            self.code
                                .load_r32(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                        }
                        if elem_out < 4 {
                            self.code.alu_r32_imm32(
                                4,
                                CodeBuf::RAX,
                                (1i32 << (elem_out * 8)) - 1,
                            );
                        }
                        if shift > 0 {
                            self.code.shl_r64_imm8(CodeBuf::RAX, shift as u8);
                        }
                        if word == 0 {
                            self.code.mov_r64_r64(CodeBuf::RDX, CodeBuf::RAX);
                        } else {
                            self.code.alu_r64_r64(0x09, CodeBuf::RDX, CodeBuf::RAX);
                        }
                        word += 1;
                        shift += elem_out * 8;
                    }
                    self.code
                        .store_r32(CodeBuf::R12, zmm_byte_off(d, e_out * elem_out), CodeBuf::RDX);
                    e_out += per_word;
                }
                EmitResult::Continue
            }

            // EVEX VPSHUFD / VPSHUFB (unmasked, per 128-bit chunk)
            Mnemonic::Vpshufd | Mnemonic::Vpshufb
                if insn.encoding() == EncodingKind::EVEX
                    && evex_mask(insn) == 0
                    && insn.op0_kind() == OpKind::Register =>
            {
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let chunks = reg_bits(insn.op0_register()) / 128;
                let is_shufd = m == Mnemonic::Vpshufd;
                let src_mem = !is_shufd && insn.op2_kind() == OpKind::Memory;
                let s2 = if is_shufd {
                    0
                } else if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                for c in 0..chunks {
                    let off = c * 16;
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x6f],
                        0,
                        CodeBuf::R12,
                        zmm_byte_off(s1, off),
                    );
                    if m == Mnemonic::Vpshufd {
                        let imm = insn.immediate(insn.op_count() - 1) as u8;
                        self.code.u8(0x66);
                        self.code.u8(0x0f);
                        self.code.u8(0x70);
                        self.code.u8(0xc0);
                        self.code.u8(imm);
                    } else if src_mem {
                        self.code
                            .sse_mem_op(Some(0x66), &[0x0f, 0x38, 0x00], 0, CodeBuf::R11, off);
                    } else {
                        self.code.sse_mem_op(
                            Some(0x66),
                            &[0x0f, 0x38, 0x00],
                            0,
                            CodeBuf::R12,
                            zmm_byte_off(s2, off),
                        );
                    }
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x7f],
                        0,
                        CodeBuf::R12,
                        zmm_byte_off(d, off),
                    );
                }
                EmitResult::Continue
            }

            // EVEX widening moves (vpmovzx/sx, unmasked)
            _ if pmov_extend_op(m).is_some()
                && insn.encoding() == EncodingKind::EVEX
                && evex_mask(insn) == 0
                && insn.op0_kind() == OpKind::Register =>
            {
                let (elem_in, signed) = pmov_extend_elem(m).unwrap();
                let elem_out = elem_in * 2;
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let lanes = reg_bits(insn.op0_register()) / 8 / elem_out;
                let src_mem = insn.op1_kind() == OpKind::Memory;
                let s1 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op1_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                // pack 16-bit results two at a time so a dword store is safe
                let per_store = if elem_out == 2 { 2 } else { 1 };
                let mut lane = 0i32;
                while lane < lanes {
                    for k in 0..per_store.min(lanes - lane) {
                        let cur = lane + k;
                        let src_off = cur * elem_in;
                        let (base, off) = if src_mem {
                            (CodeBuf::R11, src_off)
                        } else {
                            (CodeBuf::R12, zmm_byte_off(s1, src_off))
                        };
                        match elem_in {
                            1 => self.code.movzx_r32_mem(CodeBuf::RAX, base, off, true),
                            2 => self.code.movzx_r32_mem(CodeBuf::RAX, base, off, false),
                            _ => self.code.load_r32(CodeBuf::RAX, base, off),
                        }
                        if signed {
                            let shift = 32 - elem_in * 8;
                            if shift > 0 {
                                self.code.shl_r64_imm8(CodeBuf::RAX, shift as u8);
                                self.code.sar_r64_imm8(CodeBuf::RAX, shift as u8);
                            }
                        }
                        if k == 0 {
                            self.code.mov_r64_r64(CodeBuf::RDX, CodeBuf::RAX);
                        } else {
                            self.code.shl_r64_imm8(CodeBuf::RAX, (elem_out * 8) as u8);
                            self.code.alu_r64_r64(0x09, CodeBuf::RDX, CodeBuf::RAX);
                        }
                    }
                    let d_off = zmm_byte_off(d, lane * elem_out);
                    if elem_out == 8 {
                        self.code.store_r64(CodeBuf::R12, d_off, CodeBuf::RDX);
                    } else {
                        self.code.store_r32(CodeBuf::R12, d_off, CodeBuf::RDX);
                    }
                    lane += per_store;
                }
                EmitResult::Continue
            }

            // EVEX two-table permutes: VPERMT2{D,Q} and VPERMI2{D,Q}
            Mnemonic::Vpermt2d
            | Mnemonic::Vpermt2q
            | Mnemonic::Vpermi2d
            | Mnemonic::Vpermi2q
                if insn.op_count() == 3
                    && insn.encoding() == EncodingKind::EVEX
                    && insn.op0_kind() == OpKind::Register =>
            {
                let elem: i32 = match m {
                    Mnemonic::Vpermt2d | Mnemonic::Vpermi2d => 4,
                    _ => 8,
                };
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let lanes = reg_bits(insn.op0_register()) / 8 / elem;
                let kmask = evex_mask(insn);
                let src_mem = insn.op2_kind() == OpKind::Memory;
                let s2 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                let permt2 = matches!(m, Mnemonic::Vpermt2d | Mnemonic::Vpermt2q);
                let half = lanes * elem;
                // Build the 2N-element table in the scratch area:
                //   permt2 -> [ old dst | op2 ]
                //   permi2 -> [ op1 | old dst ]
                for e in 0..lanes {
                    let off = e * elem;
                    let (lo, hi) = if permt2 {
                        (
                            zmm_byte_off(d, off),
                            if src_mem {
                                None
                            } else {
                                Some(zmm_byte_off(s2, off))
                            },
                        )
                    } else {
                        (zmm_byte_off(s1, off), Some(zmm_byte_off(d, off)))
                    };
                    if elem == 4 {
                        self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, lo);
                        self.code
                            .store_r32(CodeBuf::R12, OFF_SCRATCH + off, CodeBuf::RAX);
                    } else {
                        self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, lo);
                        self.code
                            .store_r64(CodeBuf::R12, OFF_SCRATCH + off, CodeBuf::RAX);
                    }
                    if let Some(hi_off) = hi {
                        if elem == 4 {
                            self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, hi_off);
                            self.code.store_r32(
                                CodeBuf::R12,
                                OFF_SCRATCH + half + off,
                                CodeBuf::RAX,
                            );
                        } else {
                            self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, hi_off);
                            self.code.store_r64(
                                CodeBuf::R12,
                                OFF_SCRATCH + half + off,
                                CodeBuf::RAX,
                            );
                        }
                    }
                }
                if permt2 && src_mem {
                    for e in 0..lanes {
                        let off = e * elem;
                        if elem == 4 {
                            self.code.load_r32(CodeBuf::RAX, CodeBuf::R11, off);
                            self.code.store_r32(
                                CodeBuf::R12,
                                OFF_SCRATCH + half + off,
                                CodeBuf::RAX,
                            );
                        } else {
                            self.code.load_r64(CodeBuf::RAX, CodeBuf::R11, off);
                            self.code.store_r64(
                                CodeBuf::R12,
                                OFF_SCRATCH + half + off,
                                CodeBuf::RAX,
                            );
                        }
                    }
                }
                // Look up each lane's index in the combined table.
                for e in 0..lanes {
                    let off = e * elem;
                    let skip = if kmask != 0 {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + (kmask as i32) * 8);
                        self.code.u8(0x48);
                        self.code.u8(0x0f);
                        self.code.u8(0xba);
                        self.code.u8(0xe0);
                        self.code.u8(e as u8);
                        Some(self.code.jcc_rel32_slot(0x3))
                    } else {
                        None
                    };
                    if elem == 4 {
                        self.code
                            .load_r32(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                        self.code.alu_r32_imm32(7, CodeBuf::RAX, 2 * lanes);
                    } else {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                        self.code.alu_r64_imm32(7, CodeBuf::RAX, 2 * lanes);
                    }
                    let out_of_range = self.code.jcc_rel32_slot(0x3); // jae
                    self.code.shl_r64_imm8(CodeBuf::RAX, if elem == 4 { 2 } else { 3 });
                    self.code.alu_r64_imm32(0, CodeBuf::RAX, OFF_SCRATCH);
                    self.code.alu_r64_r64(0x01, CodeBuf::RAX, CodeBuf::R12);
                    if elem == 4 {
                        self.code.load_r32(CodeBuf::RCX, CodeBuf::RAX, 0);
                        self.code
                            .store_r32(CodeBuf::R12, zmm_byte_off(d, off), CodeBuf::RCX);
                    } else {
                        self.code.load_r64(CodeBuf::RCX, CodeBuf::RAX, 0);
                        self.code
                            .store_r64(CodeBuf::R12, zmm_byte_off(d, off), CodeBuf::RCX);
                    }
                    let done = self.code.jmp_rel32_slot();
                    let oob_pos = self.code.len();
                    self.code.patch_rel32(out_of_range, oob_pos);
                    if elem == 4 {
                        self.code
                            .store_m32_imm32(CodeBuf::R12, zmm_byte_off(d, off), 0);
                    } else {
                        self.code
                            .store_m64_imm32(CodeBuf::R12, zmm_byte_off(d, off), 0);
                    }
                    let done_pos = self.code.len();
                    self.code.patch_rel32(done, done_pos);
                    if let Some(slot) = skip {
                        let after = self.code.len();
                        self.code.patch_rel32(slot, after);
                    }
                }
                EmitResult::Continue
            }

            // EVEX VPTESTMD/MQ: write (src1 & src2) != 0 into a mask register
            Mnemonic::Vptestmd | Mnemonic::Vptestmq
                if insn.encoding() == EncodingKind::EVEX
                    && insn.op0_kind() == OpKind::Register =>
            {
                let k_idx = |r: Register| -> Option<i32> {
                    use Register::*;
                    Some(match r {
                        K0 => 0,
                        K1 => 1,
                        K2 => 2,
                        K3 => 3,
                        K4 => 4,
                        K5 => 5,
                        K6 => 6,
                        K7 => 7,
                        _ => return Option::None,
                    })
                };
                let Some(dk) = k_idx(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let elem: i32 = if m == Mnemonic::Vptestmd { 4 } else { 8 };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let src_mem = insn.op2_kind() == OpKind::Memory;
                let ptr = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    Some(self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired))
                } else {
                    None
                };
                let s2 = if src_mem {
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                let lanes = reg_bits(insn.op1_register()) / 8 / elem;
                let kmask = evex_mask(insn);
                self.emit_save_flags();
                self.code.alu_r32_r32(0x31, CodeBuf::R8, CodeBuf::R8); // result mask
                self.code.alu_r32_r32(0x31, CodeBuf::R9, CodeBuf::R9); // ~a & b accumulator
                for e in 0..lanes {
                    let off = e * elem;
                    let a_off = zmm_byte_off(s1, off);
                    if elem == 4 {
                        self.code.load_r32(CodeBuf::RAX, CodeBuf::R12, a_off);
                    } else {
                        self.code.load_r64(CodeBuf::RAX, CodeBuf::R12, a_off);
                    }
                    if let Some(p) = ptr {
                        if elem == 4 {
                            self.code.load_r32(CodeBuf::RCX, p, off);
                        } else {
                            self.code.load_r64(CodeBuf::RCX, p, off);
                        }
                    } else if elem == 4 {
                        self.code
                            .load_r32(CodeBuf::RCX, CodeBuf::R12, zmm_byte_off(s2, off));
                    } else {
                        self.code
                            .load_r64(CodeBuf::RCX, CodeBuf::R12, zmm_byte_off(s2, off));
                    }
                    // and-term -> bit e of R8
                    self.code.mov_r64_r64(CodeBuf::RDX, CodeBuf::RAX);
                    self.code.alu_r64_r64(0x21, CodeBuf::RDX, CodeBuf::RCX);
                    self.code.test_r64_r64(CodeBuf::RDX, CodeBuf::RDX);
                    self.code.u8(0x0f);
                    self.code.u8(0x95);
                    self.code.u8(0xc0); // setne al
                    self.code.alu_r32_imm32(4, CodeBuf::RAX, 1);
                    if e > 0 {
                        self.code.shl_r64_imm8(CodeBuf::RAX, e as u8);
                    }
                    self.code.alu_r64_r64(0x09, CodeBuf::R8, CodeBuf::RAX);
                }
                // reload the second operand for the CF term (kept simple: recompute)
                for e in 0..lanes {
                    let off = e * elem;
                    if elem == 4 {
                        self.code
                            .load_r32(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                        self.code.not_r64(CodeBuf::RAX);
                        if let Some(p) = ptr {
                            self.code.load_r32(CodeBuf::RCX, p, off);
                        } else {
                            self.code
                                .load_r32(CodeBuf::RCX, CodeBuf::R12, zmm_byte_off(s2, off));
                        }
                        self.code.alu_r64_r64(0x21, CodeBuf::RAX, CodeBuf::RCX);
                    } else {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                        self.code.not_r64(CodeBuf::RAX);
                        if let Some(p) = ptr {
                            self.code.load_r64(CodeBuf::RCX, p, off);
                        } else {
                            self.code
                                .load_r64(CodeBuf::RCX, CodeBuf::R12, zmm_byte_off(s2, off));
                        }
                        self.code.alu_r64_r64(0x21, CodeBuf::RAX, CodeBuf::RCX);
                    }
                    self.code.alu_r64_r64(0x09, CodeBuf::R9, CodeBuf::RAX);
                }
                // store the mask (merge with dst under the writemask)
                if kmask != 0 {
                    self.code
                        .load_r64(CodeBuf::RCX, CodeBuf::R12, OFF_K + (kmask as i32) * 8);
                    self.code.alu_r64_r64(0x21, CodeBuf::R8, CodeBuf::RCX);
                    self.code.load_r64(CodeBuf::RDX, CodeBuf::R12, OFF_K + dk * 8);
                    self.code.not_r64(CodeBuf::RCX);
                    self.code.alu_r64_r64(0x21, CodeBuf::RDX, CodeBuf::RCX);
                    self.code.alu_r64_r64(0x09, CodeBuf::RDX, CodeBuf::R8);
                    self.code.store_r64(CodeBuf::R12, OFF_K + dk * 8, CodeBuf::RDX);
                } else {
                    self.code.store_r64(CodeBuf::R12, OFF_K + dk * 8, CodeBuf::R8);
                }
                // ZF = (result == 0), CF = (~a & b) == 0; other flags cleared
                self.code.test_r64_r64(CodeBuf::R8, CodeBuf::R8);
                self.code.u8(0x0f);
                self.code.u8(0x94);
                self.code.u8(0xc0);
                self.code.test_r64_r64(CodeBuf::R9, CodeBuf::R9);
                self.code.u8(0x0f);
                self.code.u8(0x94);
                self.code.u8(0xc1);
                self.code.load_r64(CodeBuf::RDX, CodeBuf::R12, OFF_RFLAGS);
                self.code.mov_r64_imm64(CodeBuf::R10, !0x8d5u64);
                self.code.alu_r64_r64(0x21, CodeBuf::RDX, CodeBuf::R10);
                self.code.alu_r32_imm32(4, CodeBuf::RAX, 1);
                self.code.shl_r64_imm8(CodeBuf::RAX, 6);
                self.code.alu_r64_r64(0x09, CodeBuf::RDX, CodeBuf::RAX);
                self.code.alu_r32_imm32(4, CodeBuf::RCX, 1);
                self.code.alu_r64_r64(0x09, CodeBuf::RDX, CodeBuf::RCX);
                self.code.store_r64(CodeBuf::R12, OFF_RFLAGS, CodeBuf::RDX);
                self.code.load_flags(CodeBuf::RDX);
                EmitResult::Continue
            }

            // EVEX VPBLENDM{D,Q,B,W}: element-wise select by the opmask
            _ if vpblendm_op(m).is_some()
                && insn.encoding() == EncodingKind::EVEX
                && insn.op0_kind() == OpKind::Register
                && insn.op_count() == 3 =>
            {
                let elem = vpblendm_op(m).unwrap();
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let lanes = reg_bits(insn.op0_register()) / 8 / elem;
                let kmask = evex_mask(insn) as i32;
                if kmask == 0 {
                    return EmitResult::Unsupported;
                }
                let src_mem = insn.op2_kind() == OpKind::Memory;
                let s2 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                for e in 0..lanes {
                    let off = e * elem;
                    self.code
                        .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + kmask * 8);
                    self.code.u8(0x48);
                    self.code.u8(0x0f);
                    self.code.u8(0xba);
                    self.code.u8(0xe0);
                    self.code.u8(e as u8);
                    let use_s1 = self.code.jcc_rel32_slot(0x3); // jnc: mask clear -> src1
                    if src_mem {
                        if elem == 8 {
                            self.code.load_r64(CodeBuf::RAX, CodeBuf::R11, off);
                        } else {
                            self.code.load_r32(CodeBuf::RAX, CodeBuf::R11, off);
                        }
                    } else if elem == 8 {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s2, off));
                    } else {
                        self.code
                            .load_r32(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s2, off));
                    }
                    let have = self.code.jmp_rel32_slot();
                    let s1_pos = self.code.len();
                    self.code.patch_rel32(use_s1, s1_pos);
                    if elem == 8 {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                    } else {
                        self.code
                            .load_r32(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                    }
                    let done_pos = self.code.len();
                    self.code.patch_rel32(have, done_pos);
                    if elem == 8 {
                        self.code
                            .store_r64(CodeBuf::R12, zmm_byte_off(d, off), CodeBuf::RAX);
                    } else {
                        self.code
                            .store_r32(CodeBuf::R12, zmm_byte_off(d, off), CodeBuf::RAX);
                    }
                }
                EmitResult::Continue
            }

            // EVEX VPMOVD2M (vector to mask) and VPMOVM2D (mask to vector)
            Mnemonic::Vpmovd2m
            | Mnemonic::Vpmovq2m
            | Mnemonic::Vpmovb2m
            | Mnemonic::Vpmovw2m => {
                let k_idx = |r: Register| -> Option<i32> {
                    use Register::*;
                    Some(match r {
                        K0 => 0,
                        K1 => 1,
                        K2 => 2,
                        K3 => 3,
                        K4 => 4,
                        K5 => 5,
                        K6 => 6,
                        K7 => 7,
                        _ => return Option::None,
                    })
                };
                let Some(dk) = k_idx(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let elem: i32 = match m {
                    Mnemonic::Vpmovd2m => 4,
                    Mnemonic::Vpmovq2m => 8,
                    Mnemonic::Vpmovb2m => 1,
                    _ => 2,
                };
                let lanes = reg_bits(insn.op1_register()) / 8 / elem;
                self.code.alu_r32_r32(0x31, CodeBuf::R8, CodeBuf::R8);
                for e in 0..lanes {
                    let off = e * elem;
                    match elem {
                        1 => self.code.movzx_r32_mem(
                            CodeBuf::RAX,
                            CodeBuf::R12,
                            zmm_byte_off(s1, off),
                            true,
                        ),
                        2 => self.code.movzx_r32_mem(
                            CodeBuf::RAX,
                            CodeBuf::R12,
                            zmm_byte_off(s1, off),
                            false,
                        ),
                        4 => self
                            .code
                            .load_r32(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off)),
                        _ => self
                            .code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off)),
                    }
                    self.code.test_r64_r64(CodeBuf::RAX, CodeBuf::RAX);
                    self.code.u8(0x0f);
                    self.code.u8(0x95);
                    self.code.u8(0xc0); // setne al
                    self.code.alu_r32_imm32(4, CodeBuf::RAX, 1);
                    if e > 0 {
                        self.code.shl_r64_imm8(CodeBuf::RAX, e as u8);
                    }
                    self.code.alu_r64_r64(0x09, CodeBuf::R8, CodeBuf::RAX);
                }
                self.code.store_r64(CodeBuf::R12, OFF_K + dk * 8, CodeBuf::R8);
                EmitResult::Continue
            }

            Mnemonic::Vpmovm2d
            | Mnemonic::Vpmovm2q
            | Mnemonic::Vpmovm2b
            | Mnemonic::Vpmovm2w => {
                let k_idx = |r: Register| -> Option<i32> {
                    use Register::*;
                    Some(match r {
                        K0 => 0,
                        K1 => 1,
                        K2 => 2,
                        K3 => 3,
                        K4 => 4,
                        K5 => 5,
                        K6 => 6,
                        K7 => 7,
                        _ => return Option::None,
                    })
                };
                let Some(sk) = k_idx(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let elem: i32 = match m {
                    Mnemonic::Vpmovm2d => 4,
                    Mnemonic::Vpmovm2q => 8,
                    Mnemonic::Vpmovm2b => 1,
                    _ => 2,
                };
                let lanes = reg_bits(insn.op0_register()) / 8 / elem;
                for e in 0..lanes {
                    self.code
                        .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + sk * 8);
                    self.code.u8(0x48);
                    self.code.u8(0x0f);
                    self.code.u8(0xba);
                    self.code.u8(0xe0);
                    self.code.u8(e as u8);
                    // CF = mask bit: sbb rax, rax gives 0 or -1
                    self.code.u8(0x48);
                    self.code.u8(0x19);
                    self.code.u8(0xc0);
                    let off = zmm_byte_off(d, e * elem);
                    match elem {
                        1 => self.code.store_r32(CodeBuf::R12, off, CodeBuf::RAX),
                        2 => self.code.store_r32(CodeBuf::R12, off, CodeBuf::RAX),
                        4 => self.code.store_r32(CodeBuf::R12, off, CodeBuf::RAX),
                        _ => self.code.store_r64(CodeBuf::R12, off, CodeBuf::RAX),
                    }
                }
                EmitResult::Continue
            }

            // EVEX VPOPCNTD/Q
            Mnemonic::Vpopcntd | Mnemonic::Vpopcntq
                if insn.encoding() == EncodingKind::EVEX
                    && insn.op0_kind() == OpKind::Register =>
            {
                if !std::is_x86_feature_detected!("popcnt") {
                    return EmitResult::Unsupported;
                }
                let elem: i32 = if m == Mnemonic::Vpopcntd { 4 } else { 8 };
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let lanes = reg_bits(insn.op0_register()) / 8 / elem;
                let kmask = evex_mask(insn);
                let zeroing = insn.zeroing_masking();
                let src_mem = insn.op1_kind() == OpKind::Memory;
                let s1 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op1_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                for e in 0..lanes {
                    let off = e * elem;
                    let skip = if kmask != 0 {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + (kmask as i32) * 8);
                        self.code.u8(0x48);
                        self.code.u8(0x0f);
                        self.code.u8(0xba);
                        self.code.u8(0xe0);
                        self.code.u8(e as u8);
                        Some(self.code.jcc_rel32_slot(0x3))
                    } else {
                        None
                    };
                    if src_mem {
                        if elem == 4 {
                            self.code.load_r32(CodeBuf::RAX, CodeBuf::R11, off);
                        } else {
                            self.code.load_r64(CodeBuf::RAX, CodeBuf::R11, off);
                        }
                    } else if elem == 4 {
                        self.code
                            .load_r32(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                    } else {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                    }
                    self.code.u8(0xf3);
                    self.code.u8(0x48);
                    self.code.u8(0x0f);
                    self.code.u8(0xb8);
                    self.code.u8(0xc0); // popcnt rax, rax
                    let d_off = zmm_byte_off(d, off);
                    if elem == 4 {
                        self.code.store_r32(CodeBuf::R12, d_off, CodeBuf::RAX);
                    } else {
                        self.code.store_r64(CodeBuf::R12, d_off, CodeBuf::RAX);
                    }
                    if let Some(slot) = skip {
                        let over = self.code.jmp_rel32_slot();
                        let skip_pos = self.code.len();
                        self.code.patch_rel32(slot, skip_pos);
                        if zeroing {
                            if elem == 4 {
                                self.code.store_m32_imm32(CodeBuf::R12, d_off, 0);
                            } else {
                                self.code.store_m64_imm32(CodeBuf::R12, d_off, 0);
                            }
                        }
                        let over_pos = self.code.len();
                        self.code.patch_rel32(over, over_pos);
                    }
                }
                EmitResult::Continue
            }

            // EVEX VALIGND / VALIGNQ: concatenate and shift by imm elements
            Mnemonic::Valignd | Mnemonic::Valignq
                if insn.encoding() == EncodingKind::EVEX
                    && insn.op0_kind() == OpKind::Register
                    && insn.op_count() == 4 =>
            {
                let elem: i32 = if m == Mnemonic::Valignd { 4 } else { 8 };
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let imm = insn.immediate(insn.op_count() - 1) as i32 % 64;
                let lanes = reg_bits(insn.op0_register()) / 8 / elem;
                let kmask = evex_mask(insn);
                let zeroing = insn.zeroing_masking();
                let src_mem = insn.op2_kind() == OpKind::Memory;
                let s2 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                for e in 0..lanes {
                    let off = e * elem;
                    let skip = if kmask != 0 {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + (kmask as i32) * 8);
                        self.code.u8(0x48);
                        self.code.u8(0x0f);
                        self.code.u8(0xba);
                        self.code.u8(0xe0);
                        self.code.u8(e as u8);
                        Some(self.code.jcc_rel32_slot(0x3))
                    } else {
                        None
                    };
                    // source element (e + imm) in the concat [op2 | op1]
                    let idx = e + imm;
                    if idx < lanes {
                        let src_off = idx * elem;
                        if src_mem {
                            if elem == 4 {
                                self.code.load_r32(CodeBuf::RAX, CodeBuf::R11, src_off);
                            } else {
                                self.code.load_r64(CodeBuf::RAX, CodeBuf::R11, src_off);
                            }
                        } else if elem == 4 {
                            self.code.load_r32(
                                CodeBuf::RAX,
                                CodeBuf::R12,
                                zmm_byte_off(s2, src_off),
                            );
                        } else {
                            self.code.load_r64(
                                CodeBuf::RAX,
                                CodeBuf::R12,
                                zmm_byte_off(s2, src_off),
                            );
                        }
                    } else {
                        let src_off = (idx - lanes) * elem;
                        if elem == 4 {
                            self.code.load_r32(
                                CodeBuf::RAX,
                                CodeBuf::R12,
                                zmm_byte_off(s1, src_off),
                            );
                        } else {
                            self.code.load_r64(
                                CodeBuf::RAX,
                                CodeBuf::R12,
                                zmm_byte_off(s1, src_off),
                            );
                        }
                    }
                    let d_off = zmm_byte_off(d, off);
                    if elem == 4 {
                        self.code.store_r32(CodeBuf::R12, d_off, CodeBuf::RAX);
                    } else {
                        self.code.store_r64(CodeBuf::R12, d_off, CodeBuf::RAX);
                    }
                    if let Some(slot) = skip {
                        let over = self.code.jmp_rel32_slot();
                        let skip_pos = self.code.len();
                        self.code.patch_rel32(slot, skip_pos);
                        if zeroing {
                            if elem == 4 {
                                self.code.store_m32_imm32(CodeBuf::R12, d_off, 0);
                            } else {
                                self.code.store_m64_imm32(CodeBuf::R12, d_off, 0);
                            }
                        }
                        let over_pos = self.code.len();
                        self.code.patch_rel32(over, over_pos);
                    }
                }
                EmitResult::Continue
            }

            // EVEX variable shifts: VPSLLVD/Q, VPSRLVD/Q, VPSRAVD/Q
            Mnemonic::Vpsllvd
            | Mnemonic::Vpsllvq
            | Mnemonic::Vpsrlvd
            | Mnemonic::Vpsrlvq
            | Mnemonic::Vpsravd
            | Mnemonic::Vpsravq
                if insn.encoding() == EncodingKind::EVEX
                    && insn.op0_kind() == OpKind::Register
                    && insn.op_count() == 3 =>
            {
                let elem: i32 = match m {
                    Mnemonic::Vpsllvq | Mnemonic::Vpsrlvq | Mnemonic::Vpsravq => 8,
                    _ => 4,
                };
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let lanes = reg_bits(insn.op0_register()) / 8 / elem;
                let kmask = evex_mask(insn);
                let zeroing = insn.zeroing_masking();
                let src_mem = insn.op2_kind() == OpKind::Memory;
                let s2 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                for e in 0..lanes {
                    let off = e * elem;
                    let skip = if kmask != 0 {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + (kmask as i32) * 8);
                        self.code.u8(0x48);
                        self.code.u8(0x0f);
                        self.code.u8(0xba);
                        self.code.u8(0xe0);
                        self.code.u8(e as u8);
                        Some(self.code.jcc_rel32_slot(0x3))
                    } else {
                        None
                    };
                    // shift count comes from op2 (cl)
                    if src_mem {
                        if elem == 4 {
                            self.code.load_r32(CodeBuf::RCX, CodeBuf::R11, off);
                        } else {
                            self.code.load_r64(CodeBuf::RCX, CodeBuf::R11, off);
                        }
                    } else if elem == 4 {
                        self.code
                            .load_r32(CodeBuf::RCX, CodeBuf::R12, zmm_byte_off(s2, off));
                    } else {
                        self.code
                            .load_r64(CodeBuf::RCX, CodeBuf::R12, zmm_byte_off(s2, off));
                    }
                    if elem == 4 {
                        self.code
                            .load_r32(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                    } else {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                    }
                    // variable shift: D3 /4 (shl), /5 (shr), /7 (sar) with CL
                    let ext: u8 = match m {
                        Mnemonic::Vpsllvd | Mnemonic::Vpsllvq => 4,
                        Mnemonic::Vpsrlvd | Mnemonic::Vpsrlvq => 5,
                        _ => 7,
                    };
                    if elem == 8 {
                        self.code.u8(0x48);
                    }
                    self.code.u8(0xd3);
                    self.code.u8(0xc0 | (ext << 3) | (CodeBuf::RAX & 7));
                    let d_off = zmm_byte_off(d, off);
                    if elem == 4 {
                        self.code.store_r32(CodeBuf::R12, d_off, CodeBuf::RAX);
                    } else {
                        self.code.store_r64(CodeBuf::R12, d_off, CodeBuf::RAX);
                    }
                    if let Some(slot) = skip {
                        let over = self.code.jmp_rel32_slot();
                        let skip_pos = self.code.len();
                        self.code.patch_rel32(slot, skip_pos);
                        if zeroing {
                            if elem == 4 {
                                self.code.store_m32_imm32(CodeBuf::R12, d_off, 0);
                            } else {
                                self.code.store_m64_imm32(CodeBuf::R12, d_off, 0);
                            }
                        }
                        let over_pos = self.code.len();
                        self.code.patch_rel32(over, over_pos);
                    }
                }
                EmitResult::Continue
            }

            // EVEX VPERMD / VPERMPS / VPERMQ / VPERMPD
            Mnemonic::Vpermd
            | Mnemonic::Vpermps
            | Mnemonic::Vpermq
            | Mnemonic::Vpermpd
                if insn.encoding() == EncodingKind::EVEX
                    && insn.op0_kind() == OpKind::Register
                    && insn.op_count() == 3 =>
            {
                let elem: i32 = match m {
                    Mnemonic::Vpermd | Mnemonic::Vpermps => 4,
                    _ => 8,
                };
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let lanes = reg_bits(insn.op0_register()) / 8 / elem;
                let kmask = evex_mask(insn);
                let zeroing = insn.zeroing_masking();
                let src_mem = insn.op2_kind() == OpKind::Memory;
                let s2 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                // The table lives in scattered 16-byte chunks, so copy it to the
                // contiguous scratch area before indexing into it.
                for e in 0..lanes {
                    let off = e * elem;
                    if src_mem {
                        if elem == 4 {
                            self.code.load_r32(CodeBuf::RAX, CodeBuf::R11, off);
                            self.code
                                .store_r32(CodeBuf::R12, OFF_SCRATCH + off, CodeBuf::RAX);
                        } else {
                            self.code.load_r64(CodeBuf::RAX, CodeBuf::R11, off);
                            self.code
                                .store_r64(CodeBuf::R12, OFF_SCRATCH + off, CodeBuf::RAX);
                        }
                    } else if elem == 4 {
                        self.code
                            .load_r32(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s2, off));
                        self.code
                            .store_r32(CodeBuf::R12, OFF_SCRATCH + off, CodeBuf::RAX);
                    } else {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s2, off));
                        self.code
                            .store_r64(CodeBuf::R12, OFF_SCRATCH + off, CodeBuf::RAX);
                    }
                }
                let imm_sel = matches!(m, Mnemonic::Vpermq | Mnemonic::Vpermpd);
                for e in 0..lanes {
                    let off = e * elem;
                    let skip = if kmask != 0 {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + (kmask as i32) * 8);
                        self.code.u8(0x48);
                        self.code.u8(0x0f);
                        self.code.u8(0xba);
                        self.code.u8(0xe0);
                        self.code.u8(e as u8);
                        Some(self.code.jcc_rel32_slot(0x3))
                    } else {
                        None
                    };
                    if imm_sel {
                        let imm = insn.immediate(insn.op_count() - 1) as u32;
                        let src_lane = ((imm >> (2 * (e as u32 % 4))) & 3) as i32;
                        if elem == 4 {
                            self.code.load_r32(
                                CodeBuf::RAX,
                                CodeBuf::R12,
                                OFF_SCRATCH + src_lane * elem,
                            );
                        } else {
                            self.code.load_r64(
                                CodeBuf::RAX,
                                CodeBuf::R12,
                                OFF_SCRATCH + src_lane * elem,
                            );
                        }
                    } else {
                        if elem == 4 {
                            self.code
                                .load_r32(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                            self.code.alu_r32_imm32(4, CodeBuf::RAX, lanes - 1);
                        } else {
                            self.code
                                .load_r64(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                            self.code.alu_r64_imm32(4, CodeBuf::RAX, lanes - 1);
                        }
                        self.code.shl_r64_imm8(CodeBuf::RAX, if elem == 4 { 2 } else { 3 });
                        self.code.alu_r64_imm32(0, CodeBuf::RAX, OFF_SCRATCH);
                        self.code.alu_r64_r64(0x01, CodeBuf::RAX, CodeBuf::R12);
                        if elem == 4 {
                            self.code.load_r32(CodeBuf::RAX, CodeBuf::RAX, 0);
                        } else {
                            self.code.load_r64(CodeBuf::RAX, CodeBuf::RAX, 0);
                        }
                    }
                    let d_off = zmm_byte_off(d, off);
                    if elem == 4 {
                        self.code.store_r32(CodeBuf::R12, d_off, CodeBuf::RAX);
                    } else {
                        self.code.store_r64(CodeBuf::R12, d_off, CodeBuf::RAX);
                    }
                    if let Some(slot) = skip {
                        let over = self.code.jmp_rel32_slot();
                        let skip_pos = self.code.len();
                        self.code.patch_rel32(slot, skip_pos);
                        if zeroing {
                            if elem == 4 {
                                self.code.store_m32_imm32(CodeBuf::R12, d_off, 0);
                            } else {
                                self.code.store_m64_imm32(CodeBuf::R12, d_off, 0);
                            }
                        }
                        let over_pos = self.code.len();
                        self.code.patch_rel32(over, over_pos);
                    }
                }
                EmitResult::Continue
            }

            // EVEX byte/word integer ops (unmasked): per 128-bit chunk via SSE
            _ if avx_int_op(m).is_some()
                && insn.encoding() == EncodingKind::EVEX
                && evex_mask(insn) == 0
                && insn.op0_kind() == OpKind::Register
                && insn.op_count() == 3 =>
            {
                let Some((prefix, opcodes)) = avx_int_op(m) else {
                    return EmitResult::Unsupported;
                };
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let chunks = reg_bits(insn.op0_register()) / 128;
                let src_mem = insn.op2_kind() == OpKind::Memory;
                let s2 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                for c in 0..chunks {
                    let off = c * 16;
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x6f],
                        0,
                        CodeBuf::R12,
                        zmm_byte_off(s1, off),
                    );
                    if src_mem {
                        self.code
                            .sse_mem_op(Some(prefix), opcodes, 0, CodeBuf::R11, off);
                    } else {
                        self.code.sse_mem_op(
                            Some(prefix),
                            opcodes,
                            0,
                            CodeBuf::R12,
                            zmm_byte_off(s2, off),
                        );
                    }
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x7f],
                        0,
                        CodeBuf::R12,
                        zmm_byte_off(d, off),
                    );
                }
                EmitResult::Continue
            }

            // AVX512-VNNI: VPDPBUSD/S and VPDPWSSD/S (dot product accumulate)
            Mnemonic::Vpdpbusd
            | Mnemonic::Vpdpbusds
            | Mnemonic::Vpdpwssd
            | Mnemonic::Vpdpwssds
                if insn.encoding() == EncodingKind::EVEX
                    && insn.op0_kind() == OpKind::Register
                    && insn.op_count() == 3 =>
            {
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let lanes = reg_bits(insn.op0_register()) / 8 / 4;
                let kmask = evex_mask(insn);
                let zeroing = insn.zeroing_masking();
                let saturating = matches!(m, Mnemonic::Vpdpbusds | Mnemonic::Vpdpwssds);
                let bytes = matches!(m, Mnemonic::Vpdpbusd | Mnemonic::Vpdpbusds);
                let src_mem = insn.op2_kind() == OpKind::Memory;
                let s2 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                for e in 0..lanes {
                    let off = e * 4;
                    let skip = if kmask != 0 {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + (kmask as i32) * 8);
                        self.code.u8(0x48);
                        self.code.u8(0x0f);
                        self.code.u8(0xba);
                        self.code.u8(0xe0);
                        self.code.u8(e as u8);
                        Some(self.code.jcc_rel32_slot(0x3))
                    } else {
                        None
                    };
                    self.code.alu_r32_r32(0x31, CodeBuf::R8, CodeBuf::R8); // accumulator
                    if bytes {
                        // four unsigned bytes * four signed bytes
                        for k in 0..4 {
                            self.code.movzx_r32_mem(
                                CodeBuf::RAX,
                                CodeBuf::R12,
                                zmm_byte_off(s1, off) + k,
                                true,
                            );
                            if src_mem {
                                self.code
                                    .movzx_r32_mem(CodeBuf::RCX, CodeBuf::R11, off + k, true);
                            } else {
                                self.code.movzx_r32_mem(
                                    CodeBuf::RCX,
                                    CodeBuf::R12,
                                    zmm_byte_off(s2, off) + k,
                                    true,
                                );
                            }
                            // sign-extend the second operand's byte
                            self.code.shl_r64_imm8(CodeBuf::RCX, 24);
                            self.code.sar_r64_imm8(CodeBuf::RCX, 24);
                            self.emit_imul_rax_rcx();
                            self.code.alu_r64_r64(0x01, CodeBuf::R8, CodeBuf::RAX);
                        }
                    } else {
                        // two signed words * two signed words
                        for k in 0..2 {
                            self.code.movzx_r32_mem(
                                CodeBuf::RAX,
                                CodeBuf::R12,
                                zmm_byte_off(s1, off) + k * 2,
                                false,
                            );
                            self.code.shl_r64_imm8(CodeBuf::RAX, 16);
                            self.code.sar_r64_imm8(CodeBuf::RAX, 16);
                            if src_mem {
                                self.code.movzx_r32_mem(
                                    CodeBuf::RCX,
                                    CodeBuf::R11,
                                    off + k * 2,
                                    false,
                                );
                            } else {
                                self.code.movzx_r32_mem(
                                    CodeBuf::RCX,
                                    CodeBuf::R12,
                                    zmm_byte_off(s2, off) + k * 2,
                                    false,
                                );
                            }
                            self.code.shl_r64_imm8(CodeBuf::RCX, 16);
                            self.code.sar_r64_imm8(CodeBuf::RCX, 16);
                            self.emit_imul_rax_rcx();
                            self.code.alu_r64_r64(0x01, CodeBuf::R8, CodeBuf::RAX);
                        }
                    }
                    // add the destination dword
                    self.code
                        .load_r32(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(d, off));
                    self.code.shl_r64_imm8(CodeBuf::RAX, 32);
                    self.code.sar_r64_imm8(CodeBuf::RAX, 32);
                    self.code.alu_r64_r64(0x01, CodeBuf::R8, CodeBuf::RAX);
                    if saturating {
                        // clamp to the signed dword range
                        self.code.mov_r64_imm64(CodeBuf::R10, i32::MAX as u64);
                        self.code.cmp_r64_r64(CodeBuf::R8, CodeBuf::R10);
                        let ok_hi = self.code.jcc_rel32_slot(0xe); // jle
                        self.code.mov_r64_r64(CodeBuf::R8, CodeBuf::R10);
                        let hi_pos = self.code.len();
                        self.code.patch_rel32(ok_hi, hi_pos);
                        self.code
                            .mov_r64_imm64(CodeBuf::R10, (-2147483648i64) as u64);
                        self.code.cmp_r64_r64(CodeBuf::R8, CodeBuf::R10);
                        let ok_lo = self.code.jcc_rel32_slot(0xd); // jge
                        self.code.mov_r64_r64(CodeBuf::R8, CodeBuf::R10);
                        let lo_pos = self.code.len();
                        self.code.patch_rel32(ok_lo, lo_pos);
                    }
                    let d_off = zmm_byte_off(d, off);
                    self.code.store_r32(CodeBuf::R12, d_off, CodeBuf::R8);
                    if let Some(slot) = skip {
                        let over = self.code.jmp_rel32_slot();
                        let skip_pos = self.code.len();
                        self.code.patch_rel32(slot, skip_pos);
                        if zeroing {
                            self.code.store_m32_imm32(CodeBuf::R12, d_off, 0);
                        }
                        let over_pos = self.code.len();
                        self.code.patch_rel32(over, over_pos);
                    }
                }
                EmitResult::Continue
            }

            // AVX512-BITALG: VPOPCNTB / VPOPCNTW
            Mnemonic::Vpopcntb | Mnemonic::Vpopcntw
                if insn.encoding() == EncodingKind::EVEX
                    && insn.op0_kind() == OpKind::Register =>
            {
                if !std::is_x86_feature_detected!("popcnt") {
                    return EmitResult::Unsupported;
                }
                let elem: i32 = if m == Mnemonic::Vpopcntb { 1 } else { 2 };
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                if insn.op1_kind() != OpKind::Register {
                    return EmitResult::Unsupported;
                }
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let lanes = reg_bits(insn.op0_register()) / 8 / elem;
                let kmask = evex_mask(insn);
                let zeroing = insn.zeroing_masking();
                for e in 0..lanes {
                    let off = e * elem;
                    let skip = if kmask != 0 {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + (kmask as i32) * 8);
                        self.code.u8(0x48);
                        self.code.u8(0x0f);
                        self.code.u8(0xba);
                        self.code.u8(0xe0);
                        self.code.u8(e as u8);
                        Some(self.code.jcc_rel32_slot(0x3))
                    } else {
                        None
                    };
                    self.code.movzx_r32_mem(
                        CodeBuf::RAX,
                        CodeBuf::R12,
                        zmm_byte_off(s1, off),
                        elem == 1,
                    );
                    self.code.u8(0xf3);
                    self.code.u8(0x48);
                    self.code.u8(0x0f);
                    self.code.u8(0xb8);
                    self.code.u8(0xc0); // popcnt rax, rax
                    // the destination lane is a byte/word: rewrite via a dword window
                    let win = zmm_byte_off(d, off & !3);
                    let mask_shift = ((off & 3) * 8) as u8;
                    self.code.shl_r64_imm8(CodeBuf::RAX, mask_shift);
                    self.code.load_r32(CodeBuf::RCX, CodeBuf::R12, win);
                    let lane_mask: u32 = if elem == 1 { 0xff } else { 0xffff };
                    self.code.mov_r32_imm32(CodeBuf::RDX, lane_mask << mask_shift);
                    self.code.not_r64(CodeBuf::RDX);
                    self.code.alu_r64_r64(0x21, CodeBuf::RCX, CodeBuf::RDX);
                    self.code.alu_r64_r64(0x09, CodeBuf::RCX, CodeBuf::RAX);
                    self.code.store_r32(CodeBuf::R12, win, CodeBuf::RCX);
                    if let Some(slot) = skip {
                        let over = self.code.jmp_rel32_slot();
                        let skip_pos = self.code.len();
                        self.code.patch_rel32(slot, skip_pos);
                        if zeroing {
                            self.code.load_r32(CodeBuf::RCX, CodeBuf::R12, win);
                            self.code.mov_r32_imm32(CodeBuf::RDX, lane_mask << mask_shift);
                            self.code.not_r64(CodeBuf::RDX);
                            self.code.alu_r64_r64(0x21, CodeBuf::RCX, CodeBuf::RDX);
                            self.code.store_r32(CodeBuf::R12, win, CodeBuf::RCX);
                        }
                        let over_pos = self.code.len();
                        self.code.patch_rel32(over, over_pos);
                    }
                }
                EmitResult::Continue
            }

            // AVX512-VBMI: VPERMB (byte permute over the whole register)
            Mnemonic::Vpermb
                if insn.encoding() == EncodingKind::EVEX
                    && insn.op0_kind() == OpKind::Register
                    && insn.op_count() == 3 =>
            {
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let lanes = reg_bits(insn.op0_register()) / 8;
                let kmask = evex_mask(insn);
                let zeroing = insn.zeroing_masking();
                let src_mem = insn.op2_kind() == OpKind::Memory;
                let s2 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                // copy the table into the contiguous scratch area first
                for e in 0..lanes {
                    if src_mem {
                        self.code.movzx_r32_mem(CodeBuf::RAX, CodeBuf::R11, e, true);
                    } else {
                        self.code
                            .movzx_r32_mem(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s2, e), true);
                    }
                    self.code.store_r32(CodeBuf::R12, OFF_SCRATCH + e, CodeBuf::RAX);
                }
                for e in 0..lanes {
                    let skip = if kmask != 0 {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + (kmask as i32) * 8);
                        self.code.u8(0x48);
                        self.code.u8(0x0f);
                        self.code.u8(0xba);
                        self.code.u8(0xe0);
                        self.code.u8(e as u8);
                        Some(self.code.jcc_rel32_slot(0x3))
                    } else {
                        None
                    };
                    self.code
                        .movzx_r32_mem(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, e), true);
                    self.code.alu_r32_imm32(4, CodeBuf::RAX, lanes - 1);
                    self.code.alu_r64_imm32(0, CodeBuf::RAX, OFF_SCRATCH);
                    self.code.alu_r64_r64(0x01, CodeBuf::RAX, CodeBuf::R12);
                    self.code.movzx_r32_mem(CodeBuf::RAX, CodeBuf::RAX, 0, true);
                    // byte store into the lane
                    let off = e;
                    let win = zmm_byte_off(d, off & !3);
                    let shift = (off & 3) * 8;
                    self.code.load_r32(CodeBuf::RCX, CodeBuf::R12, win);
                    self.code.mov_r32_imm32(CodeBuf::RDX, !(0xffu32 << shift));
                    self.code.alu_r64_r64(0x21, CodeBuf::RCX, CodeBuf::RDX);
                    self.code.shl_r64_imm8(CodeBuf::RAX, shift as u8);
                    self.code.alu_r64_r64(0x09, CodeBuf::RCX, CodeBuf::RAX);
                    self.code.store_r32(CodeBuf::R12, win, CodeBuf::RCX);
                    if let Some(slot) = skip {
                        let over = self.code.jmp_rel32_slot();
                        let skip_pos = self.code.len();
                        self.code.patch_rel32(slot, skip_pos);
                        if zeroing {
                            self.code.load_r32(CodeBuf::RCX, CodeBuf::R12, win);
                            self.code.mov_r32_imm32(CodeBuf::RDX, !(0xffu32 << shift));
                            self.code.alu_r64_r64(0x21, CodeBuf::RCX, CodeBuf::RDX);
                            self.code.store_r32(CodeBuf::R12, win, CodeBuf::RCX);
                        }
                        let over_pos = self.code.len();
                        self.code.patch_rel32(over, over_pos);
                    }
                }
                EmitResult::Continue
            }

            // AVX512-IFMA: VPMADD52LUQ / VPMADD52HUQ
            Mnemonic::Vpmadd52luq | Mnemonic::Vpmadd52huq
                if insn.encoding() == EncodingKind::EVEX
                    && insn.op0_kind() == OpKind::Register
                    && insn.op_count() == 3 =>
            {
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let lanes = reg_bits(insn.op0_register()) / 8 / 8;
                let kmask = evex_mask(insn);
                let zeroing = insn.zeroing_masking();
                let src_mem = insn.op2_kind() == OpKind::Memory;
                let s2 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                for e in 0..lanes {
                    let off = e * 8;
                    let skip = if kmask != 0 {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + (kmask as i32) * 8);
                        self.code.u8(0x48);
                        self.code.u8(0x0f);
                        self.code.u8(0xba);
                        self.code.u8(0xe0);
                        self.code.u8(e as u8);
                        Some(self.code.jcc_rel32_slot(0x3))
                    } else {
                        None
                    };
                    self.code
                        .load_r64(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                    // truncate to 52 bits
                    self.code.mov_r64_imm64(CodeBuf::R10, (1u64 << 52) - 1);
                    self.code.alu_r64_r64(0x21, CodeBuf::RAX, CodeBuf::R10);
                    if src_mem {
                        self.code.load_r64(CodeBuf::RCX, CodeBuf::R11, off);
                    } else {
                        self.code
                            .load_r64(CodeBuf::RCX, CodeBuf::R12, zmm_byte_off(s2, off));
                    }
                    self.code.alu_r64_r64(0x21, CodeBuf::RCX, CodeBuf::R10);
                    // 64-bit multiply -> 128-bit (rdx:rax)
                    self.code.u8(0x48);
                    self.code.u8(0xf7);
                    self.code.u8(0xe1); // mul rcx -> rdx:rax
                    if m == Mnemonic::Vpmadd52luq {
                        self.code.alu_r64_r64(0x21, CodeBuf::RAX, CodeBuf::R10);
                    } else {
                        // high 52 bits of the 104-bit product
                        self.code.shr_r64_imm8(CodeBuf::RAX, 52);
                        self.code.shl_r64_imm8(CodeBuf::RDX, 12);
                        self.code.alu_r64_r64(0x09, CodeBuf::RAX, CodeBuf::RDX);
                        self.code.alu_r64_r64(0x21, CodeBuf::RAX, CodeBuf::R10);
                    }
                    self.code
                        .load_r64(CodeBuf::RCX, CodeBuf::R12, zmm_byte_off(d, off));
                    self.code.alu_r64_r64(0x01, CodeBuf::RCX, CodeBuf::RAX);
                    let d_off = zmm_byte_off(d, off);
                    self.code.store_r64(CodeBuf::R12, d_off, CodeBuf::RCX);
                    if let Some(slot) = skip {
                        let over = self.code.jmp_rel32_slot();
                        let skip_pos = self.code.len();
                        self.code.patch_rel32(slot, skip_pos);
                        if zeroing {
                            self.code.store_m64_imm32(CodeBuf::R12, d_off, 0);
                        }
                        let over_pos = self.code.len();
                        self.code.patch_rel32(over, over_pos);
                    }
                }
                EmitResult::Continue
            }

            // AVX512-VBMI2: VPSHLDD/Q and VPSHRDD/Q (double shift, immediate)
            Mnemonic::Vpshldd
            | Mnemonic::Vpshldq
            | Mnemonic::Vpshrdd
            | Mnemonic::Vpshrdq
                if insn.encoding() == EncodingKind::EVEX
                    && insn.op0_kind() == OpKind::Register
                    && insn.op_count() == 4
                    && is_imm_kind(insn.op3_kind()) =>
            {
                let elem: i32 = match m {
                    Mnemonic::Vpshldd | Mnemonic::Vpshrdd => 4,
                    _ => 8,
                };
                let bits = elem * 8;
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let imm = (insn.immediate(insn.op_count() - 1) as i32) % bits;
                let lanes = reg_bits(insn.op0_register()) / 8 / elem;
                let kmask = evex_mask(insn);
                let zeroing = insn.zeroing_masking();
                let src_mem = insn.op2_kind() == OpKind::Memory;
                let s2 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                let left = matches!(m, Mnemonic::Vpshldd | Mnemonic::Vpshldq);
                for e in 0..lanes {
                    let off = e * elem;
                    let skip = if kmask != 0 {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + (kmask as i32) * 8);
                        self.code.u8(0x48);
                        self.code.u8(0x0f);
                        self.code.u8(0xba);
                        self.code.u8(0xe0);
                        self.code.u8(e as u8);
                        Some(self.code.jcc_rel32_slot(0x3))
                    } else {
                        None
                    };
                    if elem == 4 {
                        self.code
                            .load_r32(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                    } else {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                    }
                    if imm != 0 {
                        if left {
                            self.code.shl_r64_imm8(CodeBuf::RAX, imm as u8);
                        } else {
                            self.code.shr_r64_imm8(CodeBuf::RAX, imm as u8);
                        }
                        if src_mem {
                            if elem == 4 {
                                self.code.load_r32(CodeBuf::RCX, CodeBuf::R11, off);
                            } else {
                                self.code.load_r64(CodeBuf::RCX, CodeBuf::R11, off);
                            }
                        } else if elem == 4 {
                            self.code
                                .load_r32(CodeBuf::RCX, CodeBuf::R12, zmm_byte_off(s2, off));
                        } else {
                            self.code
                                .load_r64(CodeBuf::RCX, CodeBuf::R12, zmm_byte_off(s2, off));
                        }
                        let other = (bits - imm) as u8;
                        if left {
                            self.code.shr_r64_imm8(CodeBuf::RCX, other);
                        } else {
                            self.code.shl_r64_imm8(CodeBuf::RCX, other);
                        }
                        self.code.alu_r64_r64(0x09, CodeBuf::RAX, CodeBuf::RCX);
                    }
                    let d_off = zmm_byte_off(d, off);
                    if elem == 4 {
                        self.code.store_r32(CodeBuf::R12, d_off, CodeBuf::RAX);
                    } else {
                        self.code.store_r64(CodeBuf::R12, d_off, CodeBuf::RAX);
                    }
                    if let Some(slot) = skip {
                        let over = self.code.jmp_rel32_slot();
                        let skip_pos = self.code.len();
                        self.code.patch_rel32(slot, skip_pos);
                        if zeroing {
                            if elem == 4 {
                                self.code.store_m32_imm32(CodeBuf::R12, d_off, 0);
                            } else {
                                self.code.store_m64_imm32(CodeBuf::R12, d_off, 0);
                            }
                        }
                        let over_pos = self.code.len();
                        self.code.patch_rel32(over, over_pos);
                    }
                }
                EmitResult::Continue
            }

            // AVX512-GFNI: VGF2P8AFFINEQB / VGF2P8AFFINEINVQB / VGF2P8MULB
            Mnemonic::Vgf2p8affineqb
            | Mnemonic::Vgf2p8affineinvqb
            | Mnemonic::Vgf2p8mulb
                if insn.encoding() == EncodingKind::EVEX
                    && insn.op0_kind() == OpKind::Register =>
            {
                if !std::is_x86_feature_detected!("gfni") {
                    return EmitResult::Unsupported;
                }
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let chunks = reg_bits(insn.op0_register()) / 128;
                let kmask = evex_mask(insn);
                let zeroing = insn.zeroing_masking();
                let src_mem = insn.op2_kind() == OpKind::Memory;
                let s2 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                let affine = m != Mnemonic::Vgf2p8mulb;
                let (map, w, opcode) = match m {
                    Mnemonic::Vgf2p8affineqb => (3u8, true, 0xceu8),
                    Mnemonic::Vgf2p8affineinvqb => (3, true, 0xcf),
                    _ => (2, false, 0xcf),
                };
                for c in 0..chunks {
                    let off = c * 16;
                    // masked variants are handled per 128-bit chunk: skip the whole
                    // chunk when none of its lanes are selected
                    let chunk_mask: u64 = if kmask != 0 {
                        let bits_per = 16 / 8 * 8; // 16 bytes per chunk
                        let lo = (c as u64) * (bits_per / 8) as u64;
                        let _ = lo;
                        0
                    } else {
                        0
                    };
                    let _ = chunk_mask;
                    if kmask != 0 {
                        // whole-chunk guard: if no lane of this chunk is active, skip
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + (kmask as i32) * 8);
                        let shift = (c as u64) * 16;
                        if shift > 0 {
                            self.code.shr_r64_imm8(CodeBuf::RAX, shift as u8);
                        }
                        self.code.alu_r32_imm32(4, CodeBuf::RAX, 0xffff);
                        let no_lane = self.code.jcc_rel32_slot(0x4); // jz -> skip chunk
                        self.code.sse_mem_op(
                            Some(0xf3),
                            &[0x0f, 0x6f],
                            1,
                            CodeBuf::R12,
                            zmm_byte_off(s1, off),
                        );
                        if src_mem {
                            self.code
                                .sse_mem_op(Some(0xf3), &[0x0f, 0x6f], 2, CodeBuf::R11, off);
                        } else {
                            self.code.sse_mem_op(
                                Some(0xf3),
                                &[0x0f, 0x6f],
                                2,
                                CodeBuf::R12,
                                zmm_byte_off(s2, off),
                            );
                        }
                        self.code.vex3_reg(map, 1, w, false, opcode, 0, 1, 2);
                        if affine {
                            let imm = insn.immediate(insn.op_count() - 1) as u8;
                            self.code.u8(imm);
                        }
                        self.code.sse_mem_op(
                            Some(0xf3),
                            &[0x0f, 0x7f],
                            0,
                            CodeBuf::R12,
                            zmm_byte_off(d, off),
                        );
                        let skip_pos = self.code.len();
                        self.code.patch_rel32(no_lane, skip_pos);
                        if zeroing {
                            self.code.xorps_xmm(0, 0);
                            self.code.sse_mem_op(
                                Some(0xf3),
                                &[0x0f, 0x7f],
                                0,
                                CodeBuf::R12,
                                zmm_byte_off(d, off),
                            );
                        }
                        continue;
                    }
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x6f],
                        1,
                        CodeBuf::R12,
                        zmm_byte_off(s1, off),
                    );
                    if src_mem {
                        self.code
                            .sse_mem_op(Some(0xf3), &[0x0f, 0x6f], 2, CodeBuf::R11, off);
                    } else {
                        self.code.sse_mem_op(
                            Some(0xf3),
                            &[0x0f, 0x6f],
                            2,
                            CodeBuf::R12,
                            zmm_byte_off(s2, off),
                        );
                    }
                    self.code.vex3_reg(map, 1, w, false, opcode, 0, 1, 2);
                    if affine {
                        let imm = insn.immediate(insn.op_count() - 1) as u8;
                        self.code.u8(imm);
                    }
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x7f],
                        0,
                        CodeBuf::R12,
                        zmm_byte_off(d, off),
                    );
                }
                EmitResult::Continue
            }

            // AVX512-VPCLMULQDQ: VPCLMULQDQ (host PCLMULQDQ per 128-bit chunk)
            Mnemonic::Vpclmulqdq if insn.encoding() == EncodingKind::EVEX => {
                if !std::is_x86_feature_detected!("pclmulqdq") {
                    return EmitResult::Unsupported;
                }
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let chunks = reg_bits(insn.op0_register()) / 128;
                let src_mem = insn.op2_kind() == OpKind::Memory;
                let s2 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                let imm = insn.immediate(insn.op_count() - 1) as u8;
                for c in 0..chunks {
                    let off = c * 16;
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x6f],
                        0,
                        CodeBuf::R12,
                        zmm_byte_off(s1, off),
                    );
                    self.code.sse_mem_op(
                        Some(0x66),
                        &[0x0f, 0x3a, 0x44],
                        0,
                        if src_mem { CodeBuf::R11 } else { CodeBuf::R12 },
                        if src_mem { off } else { zmm_byte_off(s2, off) },
                    );
                    self.code.u8(imm);
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x7f],
                        0,
                        CodeBuf::R12,
                        zmm_byte_off(d, off),
                    );
                }
                EmitResult::Continue
            }

            // AVX512-BF16: VDPBF16PS (dot product of bf16 pairs into an f32 lane)
            Mnemonic::Vdpbf16ps
                if insn.encoding() == EncodingKind::EVEX
                    && insn.op0_kind() == OpKind::Register
                    && insn.op_count() == 3 =>
            {
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let lanes = reg_bits(insn.op0_register()) / 8 / 4;
                let kmask = evex_mask(insn);
                let zeroing = insn.zeroing_masking();
                let src_mem = insn.op2_kind() == OpKind::Memory;
                let s2 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                for e in 0..lanes {
                    let off = e * 4;
                    let skip = if kmask != 0 {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + (kmask as i32) * 8);
                        self.code.u8(0x48);
                        self.code.u8(0x0f);
                        self.code.u8(0xba);
                        self.code.u8(0xe0);
                        self.code.u8(e as u8);
                        Some(self.code.jcc_rel32_slot(0x3))
                    } else {
                        None
                    };
                    // xmm0 accumulates the two products
                    self.code.xorps_xmm(0, 0);
                    for k in 0..2 {
                        self.code
                            .load_r32(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                        if k == 1 {
                            self.code.shr_r64_imm8(CodeBuf::RAX, 16);
                        }
                        self.code.shl_r64_imm8(CodeBuf::RAX, 16);
                        self.code
                            .sse_gp_op(Some(0x66), &[0x0f, 0x6e], false, 2, CodeBuf::RAX);
                        if src_mem {
                            self.code.load_r32(CodeBuf::RCX, CodeBuf::R11, off);
                        } else {
                            self.code
                                .load_r32(CodeBuf::RCX, CodeBuf::R12, zmm_byte_off(s2, off));
                        }
                        if k == 1 {
                            self.code.shr_r64_imm8(CodeBuf::RCX, 16);
                        }
                        self.code.shl_r64_imm8(CodeBuf::RCX, 16);
                        self.code
                            .sse_gp_op(Some(0x66), &[0x0f, 0x6e], false, 3, CodeBuf::RCX);
                        self.code.u8(0x0f);
                        self.code.u8(0x59);
                        self.code.u8(0xd3); // mulps xmm2, xmm3
                        self.code.u8(0x0f);
                        self.code.u8(0x58);
                        self.code.u8(0xc2); // addps xmm0, xmm2
                    }
                    // add the destination f32 lane
                    self.code
                        .load_r32(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(d, off));
                    self.code
                        .sse_gp_op(Some(0x66), &[0x0f, 0x6e], false, 1, CodeBuf::RAX);
                    self.code.u8(0x0f);
                    self.code.u8(0x58);
                    self.code.u8(0xc1); // addps xmm0, xmm1
                    self.code
                        .sse_xmm_to_gp(Some(0x66), &[0x0f, 0x7e], false, CodeBuf::RAX, 0);
                    let d_off = zmm_byte_off(d, off);
                    self.code.store_r32(CodeBuf::R12, d_off, CodeBuf::RAX);
                    if let Some(slot) = skip {
                        let over = self.code.jmp_rel32_slot();
                        let skip_pos = self.code.len();
                        self.code.patch_rel32(slot, skip_pos);
                        if zeroing {
                            self.code.store_m32_imm32(CodeBuf::R12, d_off, 0);
                        }
                        let over_pos = self.code.len();
                        self.code.patch_rel32(over, over_pos);
                    }
                }
                EmitResult::Continue
            }

            // AVX512-BF16: VCVTNEPS2BF16 (f32 -> bf16, round to nearest even)
            Mnemonic::Vcvtneps2bf16
                if insn.encoding() == EncodingKind::EVEX
                    && insn.op0_kind() == OpKind::Register =>
            {
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let lanes = reg_bits(insn.op0_register()) / 8 / 2;
                let kmask = evex_mask(insn);
                let zeroing = insn.zeroing_masking();
                let src_mem = insn.op1_kind() == OpKind::Memory;
                let s1 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op1_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                // two bf16 results per dword
                let mut lane = 0i32;
                while lane < lanes {
                    let per_store = 2.min(lanes - lane);
                    for k in 0..per_store {
                        let cur = lane + k;
                        let src_off = cur * 4;
                        if src_mem {
                            self.code.load_r32(CodeBuf::RAX, CodeBuf::R11, src_off);
                        } else {
                            self.code.load_r32(
                                CodeBuf::RAX,
                                CodeBuf::R12,
                                zmm_byte_off(s1, src_off),
                            );
                        }
                        // round to nearest even: (x + 0x7fff + ((x >> 16) & 1)) >> 16
                        self.code.mov_r64_r64(CodeBuf::RCX, CodeBuf::RAX);
                        self.code.shr_r64_imm8(CodeBuf::RCX, 16);
                        self.code.alu_r32_imm32(4, CodeBuf::RCX, 1);
                        self.code.alu_r64_imm32(0, CodeBuf::RAX, 0x7fff);
                        self.code.alu_r64_r64(0x01, CodeBuf::RAX, CodeBuf::RCX);
                        self.code.shr_r64_imm8(CodeBuf::RAX, 16);
                        self.code.alu_r32_imm32(4, CodeBuf::RAX, 0xffff);
                        if k == 1 {
                            self.code.shl_r64_imm8(CodeBuf::RAX, 16);
                            self.code.alu_r64_r64(0x09, CodeBuf::RDX, CodeBuf::RAX);
                        } else {
                            self.code.mov_r64_r64(CodeBuf::RDX, CodeBuf::RAX);
                        }
                    }
                    let d_off = zmm_byte_off(d, lane * 2);
                    self.code.store_r32(CodeBuf::R12, d_off, CodeBuf::RDX);
                    lane += per_store;
                }
                let _ = (kmask, zeroing);
                EmitResult::Continue
            }

            // AVX512-VBMI2: VPSHLDVD/Q and VPSHRDVD/Q (variable double shift)
            Mnemonic::Vpshldvd
            | Mnemonic::Vpshldvq
            | Mnemonic::Vpshrdvd
            | Mnemonic::Vpshrdvq
                if insn.encoding() == EncodingKind::EVEX
                    && insn.op0_kind() == OpKind::Register
                    && insn.op_count() == 3 =>
            {
                let elem: i32 = match m {
                    Mnemonic::Vpshldvd | Mnemonic::Vpshrdvd => 4,
                    _ => 8,
                };
                let bits = elem * 8;
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s2) = map_xmm(insn.op2_register()) else {
                    return EmitResult::Unsupported;
                };
                let lanes = reg_bits(insn.op0_register()) / 8 / elem;
                let kmask = evex_mask(insn);
                let zeroing = insn.zeroing_masking();
                // the shift counts are the destination's previous values
                let src_mem = false;
                let s3 = d;
                let left = matches!(m, Mnemonic::Vpshldvd | Mnemonic::Vpshldvq);
                for e in 0..lanes {
                    let off = e * elem;
                    let skip = if kmask != 0 {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + (kmask as i32) * 8);
                        self.code.u8(0x48);
                        self.code.u8(0x0f);
                        self.code.u8(0xba);
                        self.code.u8(0xe0);
                        self.code.u8(e as u8);
                        Some(self.code.jcc_rel32_slot(0x3))
                    } else {
                        None
                    };
                    // first source into RAX
                    if elem == 4 {
                        self.code
                            .load_r32(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                    } else {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off));
                    }
                    // count into R8, masked to the element width
                    if src_mem {
                        if elem == 4 {
                            self.code.load_r32(CodeBuf::R8, CodeBuf::R11, off);
                        } else {
                            self.code.load_r64(CodeBuf::R8, CodeBuf::R11, off);
                        }
                    } else if elem == 4 {
                        self.code
                            .load_r32(CodeBuf::R8, CodeBuf::R12, zmm_byte_off(s3, off));
                    } else {
                        self.code
                            .load_r64(CodeBuf::R8, CodeBuf::R12, zmm_byte_off(s3, off));
                    }
                    self.code.alu_r32_imm32(4, CodeBuf::R8, bits - 1);
                    self.code.test_r64_r64(CodeBuf::R8, CodeBuf::R8);
                    let zero_count = self.code.jcc_rel32_slot(0x4); // jz
                    if elem == 4 {
                        self.code
                            .load_r32(CodeBuf::RDX, CodeBuf::R12, zmm_byte_off(s2, off));
                    } else {
                        self.code
                            .load_r64(CodeBuf::RDX, CodeBuf::R12, zmm_byte_off(s2, off));
                    }
                    self.code.mov_r64_r64(CodeBuf::RCX, CodeBuf::R8);
                    self.code.u8(0xd3);
                    self.code.u8(if left { 0xe0 } else { 0xe8 }); // shl/shr rax, cl
                    self.code.mov_r32_imm32(CodeBuf::RCX, bits as u32);
                    self.code.alu_r64_r64(0x29, CodeBuf::RCX, CodeBuf::R8); // bits - count
                    self.code.u8(0xd3);
                    self.code.u8(if left { 0xea } else { 0xe2 }); // shr/shl rdx, cl
                    self.code.alu_r64_r64(0x09, CodeBuf::RAX, CodeBuf::RDX);
                    let after_count = self.code.len();
                    self.code.patch_rel32(zero_count, after_count);
                    let d_off = zmm_byte_off(d, off);
                    if elem == 4 {
                        self.code.store_r32(CodeBuf::R12, d_off, CodeBuf::RAX);
                    } else {
                        self.code.store_r64(CodeBuf::R12, d_off, CodeBuf::RAX);
                    }
                    if let Some(slot) = skip {
                        let over = self.code.jmp_rel32_slot();
                        let skip_pos = self.code.len();
                        self.code.patch_rel32(slot, skip_pos);
                        if zeroing {
                            if elem == 4 {
                                self.code.store_m32_imm32(CodeBuf::R12, d_off, 0);
                            } else {
                                self.code.store_m64_imm32(CodeBuf::R12, d_off, 0);
                            }
                        }
                        let over_pos = self.code.len();
                        self.code.patch_rel32(over, over_pos);
                    }
                }
                EmitResult::Continue
            }

            // AVX512-VBMI2: VPCOMPRESSB/W and VPEXPANDB/W
            Mnemonic::Vpcompressb
            | Mnemonic::Vpcompressw
            | Mnemonic::Vpexpandb
            | Mnemonic::Vpexpandw
                if insn.op0_kind() == OpKind::Register && insn.op1_kind() == OpKind::Register =>
            {
                let elem: i32 = match m {
                    Mnemonic::Vpcompressb | Mnemonic::Vpexpandb => 1,
                    _ => 2,
                };
                let (Some(d), Some(s1)) = (
                    map_xmm(insn.op0_register()),
                    map_xmm(insn.op1_register()),
                ) else {
                    return EmitResult::Unsupported;
                };
                if d == s1 {
                    return EmitResult::Unsupported;
                }
                let lanes = reg_bits(insn.op0_register()) / 8 / elem;
                let kmask = evex_mask(insn) as i32;
                if kmask == 0 {
                    return EmitResult::Unsupported;
                }
                let compress = matches!(m, Mnemonic::Vpcompressb | Mnemonic::Vpcompressw);
                self.emit_zero_vec(d, lanes * elem);
                self.code.alu_r32_r32(0x31, CodeBuf::R8, CodeBuf::R8); // packed index
                for e in 0..lanes {
                    let skip = {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, OFF_K + kmask * 8);
                        self.code.u8(0x48);
                        self.code.u8(0x0f);
                        self.code.u8(0xba);
                        self.code.u8(0xe0);
                        self.code.u8(e as u8);
                        self.code.jcc_rel32_slot(0x3) // jnc: lane not selected
                    };
                    if compress {
                        // value from source lane e
                        if elem == 1 {
                            self.code.movzx_r32_mem(
                                CodeBuf::RAX,
                                CodeBuf::R12,
                                zmm_byte_off(s1, e),
                                true,
                            );
                        } else {
                            self.code.movzx_r32_mem(
                                CodeBuf::RAX,
                                CodeBuf::R12,
                                zmm_byte_off(s1, e * 2),
                                false,
                            );
                        }
                        // address of destination slot r8
                        self.code.mov_r64_r64(CodeBuf::RCX, CodeBuf::R8);
                        if elem == 2 {
                            self.code.shl_r64_imm8(CodeBuf::RCX, 1);
                        }
                        self.code.alu_r64_imm32(0, CodeBuf::RCX, zmm_byte_off(d, 0));
                        self.code.alu_r64_r64(0x01, CodeBuf::RCX, CodeBuf::R12);
                    } else {
                        // value from the packed source slot r8
                        self.code.mov_r64_r64(CodeBuf::RCX, CodeBuf::R8);
                        if elem == 2 {
                            self.code.shl_r64_imm8(CodeBuf::RCX, 1);
                        }
                        self.code.alu_r64_imm32(0, CodeBuf::RCX, zmm_byte_off(s1, 0));
                        self.code.alu_r64_r64(0x01, CodeBuf::RCX, CodeBuf::R12);
                        if elem == 1 {
                            self.code.movzx_r32_mem(CodeBuf::RAX, CodeBuf::RCX, 0, true);
                        } else {
                            self.code.movzx_r32_mem(CodeBuf::RAX, CodeBuf::RCX, 0, false);
                        }
                        // address of destination lane e
                        self.code.alu_r64_imm32(0, CodeBuf::RCX, 0);
                        self.code.mov_r64_r64(CodeBuf::RCX, CodeBuf::R12);
                        self.code
                            .alu_r64_imm32(0, CodeBuf::RCX, zmm_byte_off(d, e * elem));
                    }
                    // store AL (byte) or AX (word) at [RCX]
                    if elem == 1 {
                        self.code.u8(0x88);
                        self.code.u8(0x01);
                    } else {
                        self.code.u8(0x66);
                        self.code.u8(0x89);
                        self.code.u8(0x01);
                    }
                    self.code.alu_r32_imm32(0, CodeBuf::R8, 1);
                    let after = self.code.len();
                    self.code.patch_rel32(skip, after);
                }
                EmitResult::Continue
            }

            // F16C / AVX512-FP16 conversions: VCVTPH2PS and VCVTPS2PH
            Mnemonic::Vcvtph2ps if insn.op0_kind() == OpKind::Register => {
                if !std::is_x86_feature_detected!("f16c") {
                    return EmitResult::Unsupported;
                }
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let dst_bytes = reg_bits(insn.op0_register()) / 8;
                let chunks = dst_bytes / 16; // 4 floats (4 halves = 8 source bytes) per chunk
                let src_mem = insn.op1_kind() == OpKind::Memory;
                let s1 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op1_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                for c in 0..chunks {
                    let src_off = c * 8;
                    self.code.vex3_mem(
                        2,
                        1,
                        false,
                        false,
                        0x13,
                        0,
                        0,
                        if src_mem { CodeBuf::R11 } else { CodeBuf::R12 },
                        if src_mem { src_off } else { zmm_byte_off(s1, src_off) },
                    );
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x7f],
                        0,
                        CodeBuf::R12,
                        zmm_byte_off(d, c * 16),
                    );
                }
                EmitResult::Continue
            }

            Mnemonic::Vcvtps2ph if insn.op0_kind() == OpKind::Register => {
                if !std::is_x86_feature_detected!("f16c") {
                    return EmitResult::Unsupported;
                }
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let imm = insn.immediate(insn.op_count() - 1) as u8;
                let src_bytes = reg_bits(insn.op1_register()) / 8;
                let chunks = src_bytes / 16;
                for c in 0..chunks {
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x6f],
                        1,
                        CodeBuf::R12,
                        zmm_byte_off(s1, c * 16),
                    );
                    // the destination is the r/m operand, the source the reg one
                    self.code.vex3_reg(3, 1, false, false, 0x1d, 1, 0, 0);
                    self.code.u8(imm);
                    // 4 halves = 8 bytes out of xmm0
                    self.code
                        .sse_xmm_to_gp(Some(0x66), &[0x0f, 0x7e], true, CodeBuf::RAX, 0);
                    self.code.store_r64(
                        CodeBuf::R12,
                        zmm_byte_off(d, c * 8),
                        CodeBuf::RAX,
                    );
                }
                EmitResult::Continue
            }

            // AVX512-FP16 arithmetic (unmasked): widen to f32 with the host F16C
            // unit, do the operation, narrow back.
            _ if fp16_op(m).is_some()
                && insn.encoding() == EncodingKind::EVEX
                && evex_mask(insn) == 0
                && insn.op0_kind() == OpKind::Register =>
            {
                if !std::is_x86_feature_detected!("f16c") {
                    return EmitResult::Unsupported;
                }
                let (opcode, unary) = fp16_op(m).unwrap();
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                let groups = reg_bits(insn.op0_register()) / 8 / 8; // 4 halves per group
                let src_mem = !unary && insn.op2_kind() == OpKind::Memory;
                let (s1, s2) = if unary {
                    let Some(s1) = map_xmm(insn.op1_register()) else {
                        return EmitResult::Unsupported;
                    };
                    (s1, s1)
                } else {
                    let Some(s1) = map_xmm(insn.op1_register()) else {
                        return EmitResult::Unsupported;
                    };
                    let s2 = if src_mem {
                        if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                            return EmitResult::Unsupported;
                        }
                        let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                        self.code.mov_r64_r64(CodeBuf::R11, ptr);
                        0
                    } else {
                        match map_xmm(insn.op2_register()) {
                            Some(x) => x,
                            None => return EmitResult::Unsupported,
                        }
                    };
                    (s1, s2)
                };
                for g in 0..groups {
                    let off = g * 8;
                    // xmm0 = 4 floats from the first source's halves
                    self.code.vex3_mem(
                        2,
                        1,
                        false,
                        false,
                        0x13,
                        0,
                        0,
                        CodeBuf::R12,
                        zmm_byte_off(s1, off),
                    );
                    if unary {
                        self.code.u8(0x0f);
                        self.code.u8(opcode);
                        self.code.u8(0xc0); // op xmm0, xmm0
                    } else {
                        if src_mem {
                            self.code.vex3_mem(
                                2,
                                1,
                                false,
                                false,
                                0x13,
                                1,
                                0,
                                CodeBuf::R11,
                                off,
                            );
                        } else {
                            self.code.vex3_mem(
                                2,
                                1,
                                false,
                                false,
                                0x13,
                                1,
                                0,
                                CodeBuf::R12,
                                zmm_byte_off(s2, off),
                            );
                        }
                        self.code.u8(0x0f);
                        self.code.u8(opcode);
                        self.code.u8(0xc1); // op xmm0, xmm1
                    }
                    // back to halves (round to nearest) and store 8 bytes
                    self.code.vex3_reg(3, 1, false, false, 0x1d, 0, 0, 0);
                    self.code.u8(0);
                    self.code
                        .sse_xmm_to_gp(Some(0x66), &[0x0f, 0x7e], true, CodeBuf::RAX, 0);
                    self.code
                        .store_r64(CodeBuf::R12, zmm_byte_off(d, off), CodeBuf::RAX);
                }
                EmitResult::Continue
            }

            // AVX512-VP2INTERSECT: VP2INTERSECTD/Q — the destination pair is
            // k1 (ModRM.reg) and k2 (the next mask register).
            Mnemonic::Vp2intersectd | Mnemonic::Vp2intersectq
                if insn.encoding() == EncodingKind::EVEX
                    && insn.op0_kind() == OpKind::Register
                    && insn.op_count() == 3 =>
            {
                let k_idx = |r: Register| -> Option<i32> {
                    use Register::*;
                    Some(match r {
                        K0 => 0,
                        K1 => 1,
                        K2 => 2,
                        K3 => 3,
                        K4 => 4,
                        K5 => 5,
                        K6 => 6,
                        other => return Option::None,
                    })
                };
                let Some(dk) = k_idx(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                if dk + 1 > 7 {
                    return EmitResult::Unsupported;
                }
                let elem: i32 = if m == Mnemonic::Vp2intersectd { 4 } else { 8 };
                let Some(s1) = map_xmm(insn.op1_register()) else {
                    return EmitResult::Unsupported;
                };
                let src_mem = insn.op2_kind() == OpKind::Memory;
                let s2 = if src_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op2_register()) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                let lanes = reg_bits(insn.op1_register()) / 8 / elem;
                self.code.alu_r32_r32(0x31, CodeBuf::R8, CodeBuf::R8);
                self.code.alu_r32_r32(0x31, CodeBuf::R9, CodeBuf::R9);
                for i in 0..lanes {
                    let off_i = i * elem;
                    if elem == 4 {
                        self.code
                            .load_r32(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off_i));
                    } else {
                        self.code
                            .load_r64(CodeBuf::RAX, CodeBuf::R12, zmm_byte_off(s1, off_i));
                    }
                    for j in 0..lanes {
                        let off_j = j * elem;
                        if src_mem {
                            if elem == 4 {
                                self.code.load_r32(CodeBuf::RCX, CodeBuf::R11, off_j);
                            } else {
                                self.code.load_r64(CodeBuf::RCX, CodeBuf::R11, off_j);
                            }
                        } else if elem == 4 {
                            self.code
                                .load_r32(CodeBuf::RCX, CodeBuf::R12, zmm_byte_off(s2, off_j));
                        } else {
                            self.code
                                .load_r64(CodeBuf::RCX, CodeBuf::R12, zmm_byte_off(s2, off_j));
                        }
                        if elem == 4 {
                            self.code.alu_r32_r32(0x39, CodeBuf::RAX, CodeBuf::RCX);
                        } else {
                            self.code.cmp_r64_r64(CodeBuf::RAX, CodeBuf::RCX);
                        }
                        self.code.u8(0x0f);
                        self.code.u8(0x94);
                        self.code.u8(0xc2); // sete dl
                        self.code.u8(0x0f);
                        self.code.u8(0xb6);
                        self.code.u8(0xd2); // movzx edx, dl
                        self.code.mov_r64_r64(CodeBuf::R10, CodeBuf::RDX);
                        if j > 0 {
                            self.code.shl_r64_imm8(CodeBuf::RDX, j as u8);
                        }
                        self.code.alu_r64_r64(0x09, CodeBuf::R8, CodeBuf::RDX);
                        if i > 0 {
                            self.code.shl_r64_imm8(CodeBuf::R10, i as u8);
                        }
                        self.code.alu_r64_r64(0x09, CodeBuf::R9, CodeBuf::R10);
                    }
                }
                self.code
                    .store_r64(CodeBuf::R12, OFF_K + dk * 8, CodeBuf::R8);
                self.code
                    .store_r64(CodeBuf::R12, OFF_K + (dk + 1) * 8, CodeBuf::R9);
                EmitResult::Continue
            }

            // SHA-NI (legacy SSE encodings, run on the host SHA unit)
            Mnemonic::Sha1nexte
            | Mnemonic::Sha1msg1
            | Mnemonic::Sha1msg2
            | Mnemonic::Sha1rnds4
            | Mnemonic::Sha256rnds2
            | Mnemonic::Sha256msg1
            | Mnemonic::Sha256msg2
                if insn.op0_kind() == OpKind::Register => {
                    if !std::is_x86_feature_detected!("sha") {
                        return EmitResult::Unsupported;
                    }
                    let (lead, opcode, imm): (&'static [u8], u8, bool) = match m {
                        Mnemonic::Sha1nexte => (&[0x0f, 0x38], 0xc8, false),
                        Mnemonic::Sha1msg1 => (&[0x0f, 0x38], 0xc9, false),
                        Mnemonic::Sha1msg2 => (&[0x0f, 0x38], 0xca, false),
                        Mnemonic::Sha1rnds4 => (&[0x0f, 0x3a], 0xcc, true),
                        Mnemonic::Sha256rnds2 => (&[0x0f, 0x38], 0xcb, false),
                        Mnemonic::Sha256msg1 => (&[0x0f, 0x38], 0xcc, false),
                        _ => (&[0x0f, 0x38], 0xcd, false),
                    };
                    let Some(d) = map_xmm(insn.op0_register()) else {
                        return EmitResult::Unsupported;
                    };
                    let src_mem = insn.op1_kind() == OpKind::Memory;
                    let s1 = if src_mem {
                        if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                            return EmitResult::Unsupported;
                        }
                        let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                        self.code.mov_r64_r64(CodeBuf::R11, ptr);
                        0
                    } else {
                        match map_xmm(insn.op1_register()) {
                            Some(x) => x,
                            None => return EmitResult::Unsupported,
                        }
                    };
                    // stage the operands in host xmm4 (dest) and xmm5 (src)
                    self.code
                        .sse_mem_op(Some(0xf3), &[0x0f, 0x6f], 4, CodeBuf::R12, zmm_byte_off(d, 0));
                    if src_mem {
                        self.code
                            .sse_mem_op(Some(0xf3), &[0x0f, 0x6f], 5, CodeBuf::R11, 0);
                    } else {
                        self.code.sse_mem_op(
                            Some(0xf3),
                            &[0x0f, 0x6f],
                            5,
                            CodeBuf::R12,
                            zmm_byte_off(s1, 0),
                        );
                    }
                    if m == Mnemonic::Sha256rnds2 {
                        // the second source is the implicit XMM0
                        self.code
                            .sse_mem_op(Some(0xf3), &[0x0f, 0x6f], 0, CodeBuf::R12, zmm_byte_off(0, 0));
                    }
                    for b in lead {
                        self.code.u8(*b);
                    }
                    self.code.u8(opcode);
                    self.code.u8(0xc0 | (4 << 3) | 5); // modrm: xmm4, xmm5
                    if imm {
                        let v = insn.immediate(insn.op_count() - 1) as u8;
                        self.code.u8(v);
                    }
                    self.code
                        .sse_mem_op(Some(0xf3), &[0x0f, 0x7f], 4, CodeBuf::R12, zmm_byte_off(d, 0));
                    EmitResult::Continue
                }

            // SM3 / SM4 / SHA512 (VEX / EVEX encodings)
            _ if crypto_vex_op(m).is_some() && insn.op0_kind() == OpKind::Register => {
                let (map, pp, l, opcode, operands_have_vvvv, imm) = crypto_vex_op(m).unwrap();
                if !crypto_feature_present(m) {
                    return EmitResult::Unsupported;
                }
                let Some(d) = map_xmm(insn.op0_register()) else {
                    return EmitResult::Unsupported;
                };
                // stage: xmm4 = dest, xmm5 = first source/vvvv, xmm6 = second source/rm
                self.code
                    .sse_mem_op(Some(0xf3), &[0x0f, 0x6f], 4, CodeBuf::R12, zmm_byte_off(d, 0));
                let src_idx = if operands_have_vvvv { 1 } else { 1 };
                // first source register (vvvv) exists only when the instruction
                // reads a second vector operand
                if operands_have_vvvv {
                    let Some(s1) = map_xmm(insn.op1_register()) else {
                        return EmitResult::Unsupported;
                    };
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x6f],
                        5,
                        CodeBuf::R12,
                        zmm_byte_off(s1, 0),
                    );
                }
                // r/m operand: for the 3-operand forms it is op2, otherwise op1
                let rm_idx = if operands_have_vvvv { 2 } else { 1 };
                let rm_mem = insn.op_kind(rm_idx) == OpKind::Memory;
                let src_reg = if rm_mem {
                    if !self.emit_effective_addr(insn, is_64, CodeBuf::RCX) {
                        return EmitResult::Unsupported;
                    }
                    let ptr = self.emit_tlb_addr_check(CodeBuf::RCX, false, cur_ip, retired);
                    self.code.mov_r64_r64(CodeBuf::R11, ptr);
                    0
                } else {
                    match map_xmm(insn.op_register(rm_idx)) {
                        Some(x) => x,
                        None => return EmitResult::Unsupported,
                    }
                };
                if rm_mem {
                    self.code
                        .sse_mem_op(Some(0xf3), &[0x0f, 0x6f], 6, CodeBuf::R11, 0);
                } else {
                    self.code.sse_mem_op(
                        Some(0xf3),
                        &[0x0f, 0x6f],
                        6,
                        CodeBuf::R12,
                        zmm_byte_off(src_reg, 0),
                    );
                }
                self.code
                    .vex3_reg(map, pp, false, l, opcode, 4, if operands_have_vvvv { 5 } else { 0 }, 6);
                if imm {
                    let v = insn.immediate(insn.op_count() - 1) as u8;
                    self.code.u8(v);
                }
                self.code
                    .sse_mem_op(Some(0xf3), &[0x0f, 0x7f], 4, CodeBuf::R12, zmm_byte_off(d, 0));
                let _ = src_idx;
                EmitResult::Continue
            }

            // HLT -> clean halt exit. INT3 is left to the host (it raises the
            // breakpoint exception through the interrupt hook).
            Mnemonic::Hlt => {
                self.emit_count_add((retired + 1) as i32);
                self.emit_save_flags();
                self.emit_exit_imm(next_ip, ExitReason::Halted);
                EmitResult::Terminated
            }

            _ => EmitResult::Unsupported,
        }
    }
}

enum EmitResult {
    Continue,
    Terminated,
    Unsupported,
}

fn setcc_of(m: Mnemonic) -> Option<u8> {
    use Mnemonic::*;
    Some(match m {
        Seto => 0,
        Setno => 1,
        Setb => 2,
        Setae => 3,
        Sete => 4,
        Setne => 5,
        Setbe => 6,
        Seta => 7,
        Sets => 8,
        Setns => 9,
        Setp => 10,
        Setnp => 11,
        Setl => 12,
        Setge => 13,
        Setle => 14,
        Setg => 15,
        _ => return Option::None,
    })
}

fn cmovcc_of(m: Mnemonic) -> Option<u8> {
    use Mnemonic::*;
    Some(match m {
        Cmovo => 0,
        Cmovno => 1,
        Cmovb => 2,
        Cmovae => 3,
        Cmove => 4,
        Cmovne => 5,
        Cmovbe => 6,
        Cmova => 7,
        Cmovs => 8,
        Cmovns => 9,
        Cmovp => 10,
        Cmovnp => 11,
        Cmovl => 12,
        Cmovge => 13,
        Cmovle => 14,
        Cmovg => 15,
        _ => return Option::None,
    })
}

/// `(mandatory prefix, opcode bytes, source is a GPR)` for the two-operand
/// SSE instructions the JIT emits.
fn sse_op_of(m: Mnemonic) -> Option<(Option<u8>, &'static [u8], bool)> {
    use Mnemonic::*;
    Some(match m {
        Pand => (Some(0x66), &[0x0f, 0xdb], false),
        Por => (Some(0x66), &[0x0f, 0xeb], false),
        Pandn => (Some(0x66), &[0x0f, 0xdf], false),
        Pcmpeqb => (Some(0x66), &[0x0f, 0x74], false),
        Pcmpeqw => (Some(0x66), &[0x0f, 0x75], false),
        Pcmpeqd => (Some(0x66), &[0x0f, 0x76], false),
        Paddb => (Some(0x66), &[0x0f, 0xfc], false),
        Paddw => (Some(0x66), &[0x0f, 0xfd], false),
        Paddd => (Some(0x66), &[0x0f, 0xfe], false),
        Paddq => (Some(0x66), &[0x0f, 0xd4], false),
        Psubb => (Some(0x66), &[0x0f, 0xf8], false),
        Psubw => (Some(0x66), &[0x0f, 0xf9], false),
        Psubd => (Some(0x66), &[0x0f, 0xfa], false),
        Psubq => (Some(0x66), &[0x0f, 0xfb], false),
        Punpcklbw => (Some(0x66), &[0x0f, 0x60], false),
        Punpcklwd => (Some(0x66), &[0x0f, 0x61], false),
        Punpckldq => (Some(0x66), &[0x0f, 0x62], false),
        Punpcklqdq => (Some(0x66), &[0x0f, 0x6c], false),
        Punpckhbw => (Some(0x66), &[0x0f, 0x68], false),
        Punpckhwd => (Some(0x66), &[0x0f, 0x69], false),
        Punpckhdq => (Some(0x66), &[0x0f, 0x6a], false),
        Punpckhqdq => (Some(0x66), &[0x0f, 0x6d], false),
        Pshufd => (Some(0x66), &[0x0f, 0x70], false),
        Pshufhw => (Some(0xf3), &[0x0f, 0x70], false),
        Pshuflw => (Some(0xf2), &[0x0f, 0x70], false),
        Shufps => (None, &[0x0f, 0xc6], false),
        Psrad => (Some(0x66), &[0x0f, 0xe2], false),
        Psrld => (Some(0x66), &[0x0f, 0xd2], false),
        Pslld => (Some(0x66), &[0x0f, 0xf2], false),
        Pmuldq => (Some(0x66), &[0x0f, 0x38, 0x28], false),
        Pmulld => (Some(0x66), &[0x0f, 0x38, 0x40], false),
        Packuswb => (Some(0x66), &[0x0f, 0x67], false),
        Andps => (None, &[0x0f, 0x54], false),
        Addsd => (Some(0xf2), &[0x0f, 0x58], false),
        Subsd => (Some(0xf2), &[0x0f, 0x5c], false),
        Mulsd => (Some(0xf2), &[0x0f, 0x59], false),
        Divsd => (Some(0xf2), &[0x0f, 0x5e], false),
        Sqrtsd => (Some(0xf2), &[0x0f, 0x51], false),
        Comisd => (Some(0x66), &[0x0f, 0x2f], false),
        Ucomisd => (Some(0x66), &[0x0f, 0x2e], false),
        Cvtsi2sd => (Some(0xf2), &[0x0f, 0x2a], true),
        Addss => (Some(0xf3), &[0x0f, 0x58], false),
        Subss => (Some(0xf3), &[0x0f, 0x5c], false),
        Mulss => (Some(0xf3), &[0x0f, 0x59], false),
        Divss => (Some(0xf3), &[0x0f, 0x5e], false),
        Cvtsi2ss => (Some(0xf3), &[0x0f, 0x2a], true),
        _ => return Option::None,
    })
}

/// The implicit `ES:(E)DI` destination of a string instruction.
fn is_string_dest(k: OpKind) -> bool {
    matches!(k, OpKind::MemoryESRDI | OpKind::MemoryESEDI)
}

/// The implicit `(E)SI` source of a string instruction.
fn is_string_src(k: OpKind) -> bool {
    matches!(k, OpKind::MemorySegRSI | OpKind::MemorySegESI)
}

/// `ST(i)`'s slot index for an iced operand register.
fn st_index_of(reg: Register) -> Option<u32> {
    use Register::*;
    Some(match reg {
        ST0 => 0,
        ST1 => 1,
        ST2 => 2,
        ST3 => 3,
        ST4 => 4,
        ST5 => 5,
        ST6 => 6,
        ST7 => 7,
        _ => return Option::None,
    })
}

/// How an AVX float op uses its operands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AvxForm {
    /// dest = src1 op src2
    Bin,
    /// dest = op(src1)
    Unary,
    /// flags = compare(op0, op1); destination untouched
    Compare,
}

/// SSE encoding of the VEX-encoded float and scalar operations we support.
fn avx_float_op(m: Mnemonic) -> Option<(u8, &'static [u8], AvxForm)> {
    use AvxForm::*;
    use Mnemonic::*;
    Some(match m {
        Vaddps => (0x00, &[0x0f, 0x58], Bin),
        Vaddpd => (0x66, &[0x0f, 0x58], Bin),
        Vaddss => (0xf3, &[0x0f, 0x58], Bin),
        Vaddsd => (0xf2, &[0x0f, 0x58], Bin),
        Vsubps => (0x00, &[0x0f, 0x5c], Bin),
        Vsubpd => (0x66, &[0x0f, 0x5c], Bin),
        Vsubss => (0xf3, &[0x0f, 0x5c], Bin),
        Vsubsd => (0xf2, &[0x0f, 0x5c], Bin),
        Vmulps => (0x00, &[0x0f, 0x59], Bin),
        Vmulpd => (0x66, &[0x0f, 0x59], Bin),
        Vmulss => (0xf3, &[0x0f, 0x59], Bin),
        Vmulsd => (0xf2, &[0x0f, 0x59], Bin),
        Vdivps => (0x00, &[0x0f, 0x5e], Bin),
        Vdivpd => (0x66, &[0x0f, 0x5e], Bin),
        Vdivss => (0xf3, &[0x0f, 0x5e], Bin),
        Vdivsd => (0xf2, &[0x0f, 0x5e], Bin),
        Vminps => (0x00, &[0x0f, 0x5d], Bin),
        Vminpd => (0x66, &[0x0f, 0x5d], Bin),
        Vmaxps => (0x00, &[0x0f, 0x5f], Bin),
        Vmaxpd => (0x66, &[0x0f, 0x5f], Bin),
        Vandps => (0x00, &[0x0f, 0x54], Bin),
        Vandpd => (0x66, &[0x0f, 0x54], Bin),
        Vandnps => (0x00, &[0x0f, 0x55], Bin),
        Vandnpd => (0x66, &[0x0f, 0x55], Bin),
        Vorps => (0x00, &[0x0f, 0x56], Bin),
        Vorpd => (0x66, &[0x0f, 0x56], Bin),
        Vxorps => (0x00, &[0x0f, 0x57], Bin),
        Vxorpd => (0x66, &[0x0f, 0x57], Bin),
        Vunpcklps => (0x00, &[0x0f, 0x14], Bin),
        Vunpcklpd => (0x66, &[0x0f, 0x14], Bin),
        Vunpckhps => (0x00, &[0x0f, 0x15], Bin),
        Vunpckhpd => (0x66, &[0x0f, 0x15], Bin),
        Vsqrtps => (0x00, &[0x0f, 0x51], Unary),
        Vsqrtpd => (0x66, &[0x0f, 0x51], Unary),
        Vsqrtss => (0xf3, &[0x0f, 0x51], Unary),
        Vsqrtsd => (0xf2, &[0x0f, 0x51], Unary),
        Vcomiss => (0x00, &[0x0f, 0x2f], Compare),
        Vcomisd => (0x66, &[0x0f, 0x2f], Compare),
        Vucomiss => (0x00, &[0x0f, 0x2e], Compare),
        Vucomisd => (0x66, &[0x0f, 0x2e], Compare),
        _ => return Option::None,
    })
}

/// Mandatory prefix and opcode bytes of the integer SIMD operations the AVX
/// path shares with SSE (`vpxor` -> `66 0F EF`, ...).
fn avx_int_op(m: Mnemonic) -> Option<(u8, &'static [u8])> {
    use Mnemonic::*;
    Some(match m {
        Vpxor => (0x66, &[0x0f, 0xef]),
        Vpand => (0x66, &[0x0f, 0xdb]),
        Vpor => (0x66, &[0x0f, 0xeb]),
        Vpandn => (0x66, &[0x0f, 0xdf]),
        Vpaddb => (0x66, &[0x0f, 0xfc]),
        Vpaddw => (0x66, &[0x0f, 0xfd]),
        Vpaddd => (0x66, &[0x0f, 0xfe]),
        Vpaddq => (0x66, &[0x0f, 0xd4]),
        Vpsubb => (0x66, &[0x0f, 0xf8]),
        Vpsubw => (0x66, &[0x0f, 0xf9]),
        Vpsubd => (0x66, &[0x0f, 0xfa]),
        Vpsubq => (0x66, &[0x0f, 0xfb]),
        Vpcmpeqb => (0x66, &[0x0f, 0x74]),
        Vpcmpeqw => (0x66, &[0x0f, 0x75]),
        Vpcmpeqd => (0x66, &[0x0f, 0x76]),
        Vpcmpeqq => (0x66, &[0x0f, 0x38, 0x29]),
        Vpcmpgtb => (0x66, &[0x0f, 0x64]),
        Vpcmpgtw => (0x66, &[0x0f, 0x65]),
        Vpcmpgtd => (0x66, &[0x0f, 0x66]),
        Vpcmpgtq => (0x66, &[0x0f, 0x38, 0x37]),
        Vpunpcklbw => (0x66, &[0x0f, 0x60]),
        Vpunpcklwd => (0x66, &[0x0f, 0x61]),
        Vpunpckldq => (0x66, &[0x0f, 0x62]),
        Vpunpcklqdq => (0x66, &[0x0f, 0x6c]),
        Vpunpckhbw => (0x66, &[0x0f, 0x68]),
        Vpunpckhwd => (0x66, &[0x0f, 0x69]),
        Vpunpckhdq => (0x66, &[0x0f, 0x6a]),
        Vpunpckhqdq => (0x66, &[0x0f, 0x6d]),
        Vpshufb => (0x66, &[0x0f, 0x38, 0x00]),
        Vpmulld => (0x66, &[0x0f, 0x38, 0x40]),
        Vpmuludq => (0x66, &[0x0f, 0xf4]),
        Vpmaddwd => (0x66, &[0x0f, 0xf5]),
        Vpacksswb => (0x66, &[0x0f, 0x63]),
        Vpackuswb => (0x66, &[0x0f, 0x67]),
        Vpackssdw => (0x66, &[0x0f, 0x6b]),
        Vpminsd => (0x66, &[0x0f, 0x38, 0x39]),
        Vpmaxsd => (0x66, &[0x0f, 0x38, 0x3d]),
        Vpminub => (0x66, &[0x0f, 0xda]),
        Vpmaxub => (0x66, &[0x0f, 0xde]),
        Vpavgb => (0x66, &[0x0f, 0xe0]),
        Vpavgw => (0x66, &[0x0f, 0xe3]),
        Vpsubusb => (0x66, &[0x0f, 0xd8]),
        Vpsubusw => (0x66, &[0x0f, 0xd9]),
        Vpaddusb => (0x66, &[0x0f, 0xdc]),
        Vpaddusw => (0x66, &[0x0f, 0xdd]),
        Vpsadbw => (0x66, &[0x0f, 0xf6]),
        Vpsllw => (0x66, &[0x0f, 0xf1]),
        Vpslld => (0x66, &[0x0f, 0xf2]),
        Vpsllq => (0x66, &[0x0f, 0xf3]),
        Vpsrlw => (0x66, &[0x0f, 0xd1]),
        Vpsrld => (0x66, &[0x0f, 0xd2]),
        Vpsrlq => (0x66, &[0x0f, 0xd3]),
        Vpsraw => (0x66, &[0x0f, 0xe1]),
        Vpsrad => (0x66, &[0x0f, 0xe2]),
        Vpmullw => (0x66, &[0x0f, 0xd5]),
        Vpmulhw => (0x66, &[0x0f, 0xe5]),
        Vpmulhuw => (0x66, &[0x0f, 0xe4]),
        Vpmulhrsw => (0x66, &[0x0f, 0x38, 0x0b]),
        Vpmaddubsw => (0x66, &[0x0f, 0x38, 0x04]),
        Vpmuldq => (0x66, &[0x0f, 0x38, 0x28]),
        Vpsignb => (0x66, &[0x0f, 0x38, 0x08]),
        Vpsignw => (0x66, &[0x0f, 0x38, 0x09]),
        Vpsignd => (0x66, &[0x0f, 0x38, 0x0a]),
        Vpminuw => (0x66, &[0x0f, 0x38, 0x3a]),
        Vpmaxuw => (0x66, &[0x0f, 0x38, 0x3e]),
        Vpminsb => (0x66, &[0x0f, 0x38, 0x38]),
        Vpmaxsb => (0x66, &[0x0f, 0x38, 0x3c]),
        Vpminsw => (0x66, &[0x0f, 0xea]),
        Vpmaxsw => (0x66, &[0x0f, 0xee]),
        Vpackusdw => (0x66, &[0x0f, 0x38, 0x2b]),
        Vpaddsw => (0x66, &[0x0f, 0xed]),
        Vpaddsb => (0x66, &[0x0f, 0xec]),
        Vpsubsw => (0x66, &[0x0f, 0xe9]),
        Vpsubsb => (0x66, &[0x0f, 0xe8]),
        Vphaddw => (0x66, &[0x0f, 0x38, 0x01]),
        Vphaddd => (0x66, &[0x0f, 0x38, 0x02]),
        Vphaddsw => (0x66, &[0x0f, 0x38, 0x03]),
        Vphsubw => (0x66, &[0x0f, 0x38, 0x05]),
        Vphsubd => (0x66, &[0x0f, 0x38, 0x06]),
        Vphsubsw => (0x66, &[0x0f, 0x38, 0x07]),
        Vpermilps => (0x66, &[0x0f, 0x38, 0x0c]),
        Vpermilpd => (0x66, &[0x0f, 0x38, 0x0d]),
        _ => return Option::None,
    })
}

/// Opcode, W bit and scalar flag of the FMA3 forms we emulate.
/// Every form runs on the host's own FMA unit, so the rounding matches.
fn fma_op(m: Mnemonic) -> Option<(u8, bool, bool)> {
    use Mnemonic::*;
    Some(match m {
        Vfmadd132ps => (0x98, false, false),
        Vfmadd132pd => (0x98, true, false),
        Vfmadd132ss => (0x99, false, true),
        Vfmadd132sd => (0x99, true, true),
        Vfmadd213ps => (0xa8, false, false),
        Vfmadd213pd => (0xa8, true, false),
        Vfmadd213ss => (0xa9, false, true),
        Vfmadd213sd => (0xa9, true, true),
        Vfmadd231ps => (0xb8, false, false),
        Vfmadd231pd => (0xb8, true, false),
        Vfmadd231ss => (0xb9, false, true),
        Vfmadd231sd => (0xb9, true, true),
        Vfmsub132ps => (0x9a, false, false),
        Vfmsub132pd => (0x9a, true, false),
        Vfmsub132ss => (0x9b, false, true),
        Vfmsub132sd => (0x9b, true, true),
        Vfmsub213ps => (0xaa, false, false),
        Vfmsub213pd => (0xaa, true, false),
        Vfmsub213ss => (0xab, false, true),
        Vfmsub213sd => (0xab, true, true),
        Vfmsub231ps => (0xba, false, false),
        Vfmsub231pd => (0xba, true, false),
        Vfmsub231ss => (0xbb, false, true),
        Vfmsub231sd => (0xbb, true, true),
        Vfnmadd132ps => (0x9c, false, false),
        Vfnmadd132pd => (0x9c, true, false),
        Vfnmadd132ss => (0x9d, false, true),
        Vfnmadd132sd => (0x9d, true, true),
        Vfnmadd213ps => (0xac, false, false),
        Vfnmadd213pd => (0xac, true, false),
        Vfnmadd213ss => (0xad, false, true),
        Vfnmadd213sd => (0xad, true, true),
        Vfnmadd231ps => (0xbc, false, false),
        Vfnmadd231pd => (0xbc, true, false),
        Vfnmadd231ss => (0xbd, false, true),
        Vfnmadd231sd => (0xbd, true, true),
        Vfnmsub132ps => (0x9e, false, false),
        Vfnmsub132pd => (0x9e, true, false),
        Vfnmsub132ss => (0x9f, false, true),
        Vfnmsub132sd => (0x9f, true, true),
        Vfnmsub213ps => (0xae, false, false),
        Vfnmsub213pd => (0xae, true, false),
        Vfnmsub213ss => (0xaf, false, true),
        Vfnmsub213sd => (0xaf, true, true),
        Vfnmsub231ps => (0xbe, false, false),
        Vfnmsub231pd => (0xbe, true, false),
        Vfnmsub231ss => (0xbf, false, true),
        Vfnmsub231sd => (0xbf, true, true),
        _ => return Option::None,
    })
}

/// Opcode and source width per 128-bit lane of the widening moves.
fn pmov_extend_op(m: Mnemonic) -> Option<(u8, i32)> {
    use Mnemonic::*;
    Some(match m {
        Vpmovzxbw => (0x30, 8),
        Vpmovzxbd => (0x31, 4),
        Vpmovzxbq => (0x32, 2),
        Vpmovzxwd => (0x33, 8),
        Vpmovzxwq => (0x34, 4),
        Vpmovzxdq => (0x35, 8),
        Vpmovsxbw => (0x20, 8),
        Vpmovsxbd => (0x21, 4),
        Vpmovsxbq => (0x22, 2),
        Vpmovsxwd => (0x23, 8),
        Vpmovsxwq => (0x24, 4),
        Vpmovsxdq => (0x25, 8),
        _ => return Option::None,
    })
}

/// Byte offset inside the 256-bit register slot of element `byte_off`.
fn vec_byte_off(x: u8, byte_off: i32) -> i32 {
    xmm_off(x, byte_off >> 4) + (byte_off & 15)
}

/// Byte offset of `byte_off` inside the 512-bit register slot of `x`.
fn zmm_byte_off(x: u8, byte_off: i32) -> i32 {
    let chunk = byte_off >> 4;
    let within = byte_off & 15;
    let base = match chunk {
        0 => OFF_XMM + (x as i32) * 16,
        1 => OFF_YMM_HI + (x as i32) * 16,
        2 => OFF_ZMM_HI + (x as i32) * 32,
        _ => OFF_ZMM_HI + (x as i32) * 32 + 16,
    };
    base + within
}

/// Width in bits of a register operand (128, 256 or 512).
fn reg_bits(reg: Register) -> i32 {
    use Register::*;
    match reg {
        XMM0 | XMM1 | XMM2 | XMM3 | XMM4 | XMM5 | XMM6 | XMM7 | XMM8 | XMM9 | XMM10 | XMM11
        | XMM12 | XMM13 | XMM14 | XMM15 => 128,
        YMM0 | YMM1 | YMM2 | YMM3 | YMM4 | YMM5 | YMM6 | YMM7 | YMM8 | YMM9 | YMM10 | YMM11
        | YMM12 | YMM13 | YMM14 | YMM15 => 256,
        ZMM0 | ZMM1 | ZMM2 | ZMM3 | ZMM4 | ZMM5 | ZMM6 | ZMM7 | ZMM8 | ZMM9 | ZMM10 | ZMM11
        | ZMM12 | ZMM13 | ZMM14 | ZMM15 => 512,
        _ => 0,
    }
}

/// The mask register index of an EVEX instruction (0 = no masking).
fn evex_mask(insn: &Instruction) -> u8 {
    use Register::*;
    match insn.op_mask() {
        K1 => 1,
        K2 => 2,
        K3 => 3,
        K4 => 4,
        K5 => 5,
        K6 => 6,
        K7 => 7,
        _ => 0,
    }
}

/// Element-wise EVEX integer operations: (element bytes, op id).
fn evex_int_op(m: Mnemonic) -> Option<(i32, u8)> {
    use Mnemonic::*;
    Some(match m {
        // bitwise
        Vpxord => (4, 0),
        Vpxorq => (8, 0),
        Vpandd => (4, 1),
        Vpandq => (8, 1),
        Vpord => (4, 2),
        Vporq => (8, 2),
        Vpandnd => (4, 3),
        Vpandnq => (8, 3),
        // arithmetic
        Vpaddd => (4, 4),
        Vpaddq => (8, 4),
        Vpsubd => (4, 5),
        Vpsubq => (8, 5),
        Vpmulld => (4, 7),
        Vpmullq => (8, 7),
        // EVEX moves
        Vmovdqu32 => (4, 6),
        Vmovdqu64 => (8, 6),
        Vmovdqa32 => (4, 6),
        Vmovdqa64 => (8, 6),
        Vmovdqu8 => (1, 6),
        Vmovdqu16 => (2, 6),
        _ => return Option::None,
    })
}

/// Source and destination element sizes of the AVX-512 truncating moves.
fn pmov_trunc_op(m: Mnemonic) -> Option<(i32, i32)> {
    use Mnemonic::*;
    Some(match m {
        Vpmovdb => (4, 1),
        Vpmovdw => (4, 2),
        Vpmovqb => (8, 1),
        Vpmovqw => (8, 2),
        Vpmovqd => (8, 4),
        Vpmovwb => (2, 1),
        _ => return Option::None,
    })
}

/// Element size (bytes) of the source and the signedness of a widening move.
fn pmov_extend_elem(m: Mnemonic) -> Option<(i32, bool)> {
    use Mnemonic::*;
    Some(match m {
        Vpmovzxbw => (1, false),
        Vpmovzxbd => (1, false),
        Vpmovzxbq => (1, false),
        Vpmovzxwd => (2, false),
        Vpmovzxwq => (2, false),
        Vpmovzxdq => (4, false),
        Vpmovsxbw => (1, true),
        Vpmovsxbd => (1, true),
        Vpmovsxbq => (1, true),
        Vpmovsxwd => (2, true),
        Vpmovsxwq => (2, true),
        Vpmovsxdq => (4, true),
        _ => return Option::None,
    })
}

/// Element size of the masked blend instructions.
fn vpblendm_op(m: Mnemonic) -> Option<i32> {
    use Mnemonic::*;
    Some(match m {
        Vpblendmd => 4,
        Vpblendmq => 8,
        Vpblendmb => 1,
        Vpblendmw => 2,
        _ => return Option::None,
    })
}

/// SSE opcode and unary flag of the FP16 arithmetic instructions.
fn fp16_op(m: Mnemonic) -> Option<(u8, bool)> {
    use Mnemonic::*;
    Some(match m {
        Vaddph => (0x58, false),
        Vsubph => (0x5c, false),
        Vmulph => (0x59, false),
        Vdivph => (0x5e, false),
        Vmaxph => (0x5f, false),
        Vminph => (0x5d, false),
        Vsqrtph => (0x51, true),
        _ => return Option::None,
    })
}

/// (map, pp, 256-bit form, opcode, has vvvv source, has imm8)
fn crypto_vex_op(m: Mnemonic) -> Option<(u8, u8, bool, u8, bool, bool)> {
    use Mnemonic::*;
    Some(match m {
        Vsm3msg1 => (2, 0, false, 0xda, true, false),
        Vsm3msg2 => (2, 1, false, 0xda, true, false),
        Vsm3rnds2 => (3, 1, false, 0xde, true, true),
        Vsm4key4 => (2, 2, false, 0xda, true, false),
        Vsm4rnds4 => (2, 3, false, 0xda, true, false),
        Vsha512msg1 => (2, 3, true, 0xcc, false, false),
        Vsha512msg2 => (2, 3, true, 0xcd, false, false),
        Vsha512rnds2 => (2, 3, true, 0xcb, true, false),
        _ => return Option::None,
    })
}

/// Host support for the SM3 / SM4 / SHA512 instruction groups.
fn crypto_feature_present(m: Mnemonic) -> bool {
    match m {
        Mnemonic::Vsm3msg1 | Mnemonic::Vsm3msg2 | Mnemonic::Vsm3rnds2 => {
            std::is_x86_feature_detected!("sm3")
        }
        Mnemonic::Vsm4key4 | Mnemonic::Vsm4rnds4 => std::is_x86_feature_detected!("sm4"),
        _ => std::is_x86_feature_detected!("sha512"),
    }
}

fn is_special_reg(reg: Register) -> bool {
    use Register::*;
    matches!(
        reg,
        CR0 | CR1 | CR2 | CR3 | CR4 | CR8 | DR0 | DR1 | DR2 | DR3 | DR6 | DR7
            | ES | CS | SS | DS | FS | GS
    )
}

fn is_imm_kind(k: OpKind) -> bool {
    matches!(
        k,
        OpKind::Immediate8
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate32to64
            | OpKind::Immediate64
    )
}

/// Emit the Win64 ABI entry/exit trampoline:
/// `extern "C" fn(state: rcx, read_tlb: rdx, write_tlb: r8, entry: r9)`
fn emit_trampoline(code: &mut CodeBuf) -> (*const u8, *const u8) {
    code.align(16);
    let tramp = code.cursor();

    code.push_r64(CodeBuf::RBX);
    code.push_r64(CodeBuf::RBP);
    code.push_r64(CodeBuf::RDI);
    code.push_r64(CodeBuf::RSI);
    code.push_r64(CodeBuf::R12);
    code.push_r64(CodeBuf::R13);
    code.push_r64(CodeBuf::R14);
    code.push_r64(CodeBuf::R15);

    code.mov_r64_r64(CodeBuf::R12, CodeBuf::RCX); // &mut CpuState
    code.mov_r64_r64(CodeBuf::R13, CodeBuf::RDX); // read_tlb
    code.mov_r64_r64(CodeBuf::R14, CodeBuf::R8); // write_tlb
    code.jmp_r64(CodeBuf::R9); // enter compiled block!

    code.align(16);
    let epilogue = code.cursor();
    // The guest's direction flag must not leak into the host: `std`/`popfq`
    // set the real DF and the Rust code after the run uses string moves.
    code.u8(0xfc); // cld
    code.pop_r64(CodeBuf::R15);
    code.pop_r64(CodeBuf::R14);
    code.pop_r64(CodeBuf::R13);
    code.pop_r64(CodeBuf::R12);
    code.pop_r64(CodeBuf::RSI);
    code.pop_r64(CodeBuf::RDI);
    code.pop_r64(CodeBuf::RBP);
    code.pop_r64(CodeBuf::RBX);
    code.ret();

    (tramp, epilogue)
}

// Small helper extensions on CodeBuf used by `jit.rs`.
impl CodeBuf {
    #[inline]
    pub fn rex_cmp_mem(&mut self, reg: u8, base: u8, disp: i32) {
        self.u8(0x48 | if reg >= 8 { 4 } else { 0 } | if base >= 8 { 1 } else { 0 });
        self.u8(0x3b);
        self.emit_disp_raw(reg, base, disp);
    }

    #[inline]
    pub fn mov_r32_r32_zext(&mut self, dst: u8, src: u8) {
        if dst >= 8 || src >= 8 {
            self.u8(0x40 | if src >= 8 { 4 } else { 0 } | if dst >= 8 { 1 } else { 0 });
        }
        self.u8(0x89);
        self.u8(0xc0 | ((src & 7) << 3) | (dst & 7));
    }

    #[inline]
    pub fn load_u16_zext(&mut self, dst: u8, base: u8, disp: i32) {
        let mut rex = 0x40u8;
        if dst >= 8 {
            rex |= 4;
        }
        if base >= 8 {
            rex |= 1;
        }
        if rex != 0x40 {
            self.u8(rex);
        }
        self.u8(0x0f);
        self.u8(0xb7);
        self.emit_disp_raw(dst, base, disp);
    }

    #[inline]
    pub fn load_u8_zext(&mut self, dst: u8, base: u8, disp: i32) {
        let mut rex = 0x40u8;
        if dst >= 8 {
            rex |= 4;
        }
        if base >= 8 {
            rex |= 1;
        }
        if rex != 0x40 {
            self.u8(rex);
        }
        self.u8(0x0f);
        self.u8(0xb6);
        self.emit_disp_raw(dst, base, disp);
    }

    #[inline]
    pub fn store_u16(&mut self, base: u8, disp: i32, src: u8) {
        self.u8(0x66);
        let mut rex = 0x40u8;
        if src >= 8 {
            rex |= 4;
        }
        if base >= 8 {
            rex |= 1;
        }
        if rex != 0x40 {
            self.u8(rex);
        }
        self.u8(0x89);
        self.emit_disp_raw(src, base, disp);
    }

    #[inline]
    pub fn store_u8(&mut self, base: u8, disp: i32, src: u8) {
        let mut rex = 0x40u8;
        if src >= 8 {
            rex |= 4;
        }
        if base >= 8 {
            rex |= 1;
        }
        if rex != 0x40 || src >= 4 {
            self.u8(rex);
        }
        self.u8(0x88);
        self.emit_disp_raw(src, base, disp);
    }

    #[inline]
    pub fn store_m64_imm32_zext(&mut self, base: u8, disp: i32, imm: u32) {
        self.store_m32_imm32(base, disp, imm);
        self.store_m32_imm32(base, disp + 4, 0);
    }

    #[inline]
    pub(crate) fn emit_disp_raw(&mut self, reg: u8, base: u8, disp: i32) {
        let rm = base & 7;
        let reg = reg & 7;
        if disp == 0 && rm != 5 {
            self.u8((reg << 3) | rm);
            if rm == 4 {
                self.u8(0x24);
            }
        } else if (-128..=127).contains(&disp) {
            self.u8(0x40 | (reg << 3) | rm);
            if rm == 4 {
                self.u8(0x24);
            }
            self.u8(disp as u8);
        } else {
            self.u8(0x80 | (reg << 3) | rm);
            if rm == 4 {
                self.u8(0x24);
            }
            self.i32(disp);
        }
    }
}
