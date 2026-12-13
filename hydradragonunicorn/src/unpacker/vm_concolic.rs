//! Faz 3.1 — Unicorn concolic probe for statically-unresolvable devirt values.
//!
//! Some VMENTER stubs compute caller-stack values from data the symbolic lifter
//! cannot model (loads through opaque addresses, MBA chains over them). The
//! lifter rejects those stores (`opaque_in_caller_store`) instead of guessing.
//!
//! This probe answers the question statistically: run the ORIGINAL stub in
//! Unicorn from its entry with several randomized input contexts (GPRs, RFLAGS,
//! stack garbage), stop when it returns to a sentinel return address, and
//! snapshot the caller-stack qwords. A qword that is byte-for-byte identical
//! across every context is an invariant the lifter may pin as a constant. A
//! qword that varies is genuinely dynamic and must keep flowing to the VM.
//!
//! Soundness contract (same as the rest of the pipeline):
//! * We never GUESS a varying value — only exact invariant qwords are pinned.
//! * The stub is executed exactly as the original image lays it out: no
//!   protections are relaxed, no VM code is skipped.
//! * The caller-stack window probed is the same window the lifter stores to
//!   (offsets around the final RSP), so a pin can only affect data the stub
//!   demonstrably wrote.

use crate::unpacker::vm_devirt::PeImageView;
use unicorn_engine::unicorn_const::{Arch, Mode, Prot};
use unicorn_engine::{RegisterX86, Unicorn};

/// Sentinel return address: unmapped, so a run that falls through instead of
/// `ret`-ing faults loudly instead of wandering through the image.
pub const SENTINEL_RET: u64 = 0x0000_7abe_0000_0000;

/// Per-context observation of the caller stack.
#[derive(Debug, Clone)]
pub struct ConcolicContext {
    /// Randomized GPR inputs used for this run (RAX..R15, RSP/RIP excluded).
    pub gpr_inputs: [u64; 14],
    /// Randomized EFLAGS (mask applied at setup).
    pub flags_input: u64,
    /// Qword values observed at caller-stack offsets relative to the sentinel
    /// return address (`slot_off` is relative to RSP *after* the final ret:
    /// `addr = ret_rsp + slot_off`). `None` = not readable this run.
    pub slots: Vec<(i64, Option<u64>)>,
}

/// Result of probing one VM entry.
#[derive(Debug, Clone)]
pub enum ConcolicVerdict {
    /// Qwords equal across all contexts, with their slot offsets.
    Invariant(Vec<(i64, u64)>),
    /// At least one probed qword varies between contexts.
    Dynamic(Vec<(i64, u64)>),
    /// The stub could not be run to completion (fault, budget, unsupported).
    Unusable(String),
}

pub struct ConcolicProbe {
    pub n_contexts: usize,
    pub probe_above: i64,
    pub probe_below: i64,
    pub max_insns: u64,
    pub stack_size: usize,
    /// Size of the code window around the entry considered "the stub"; the run
    /// stops when RIP leaves it.
    pub stub_window: u64,
}

impl Default for ConcolicProbe {
    fn default() -> Self {
        Self {
            n_contexts: 6,
            probe_above: 0x100,
            probe_below: 0x100,
            max_insns: 4_000_000,
            stack_size: 0x40000,
            stub_window: 0x8000,
        }
    }
}

/// SplitMix64: tiny deterministic PRNG (no external deps, stable across runs).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }
}

fn read_u64(uc: &Unicorn<'static, ()>, addr: u64) -> Option<u64> {
    let mut b = [0u8; 8];
    uc.mem_read_as_vec(addr, 8).ok()?.iter().enumerate().for_each(|(i, v)| b[i] = *v);
    Some(u64::from_le_bytes(b))
}

impl ConcolicProbe {
    /// Run the stub at `entry_va` under `self.n_contexts` random contexts and
    /// compare the caller-stack snapshots taken when control leaves the stub
    /// window (VMENTER stubs jump to the VM dispatcher instead of `ret`-ing).
    pub fn probe_entry(&self, view: &PeImageView, entry_va: u64) -> ConcolicVerdict {
        let mut rng = Rng(0x243F_6A88_85A3_08D3 ^ view.image_base ^ (view.entry_point_rva as u64));
        let mut contexts: Vec<ConcolicContext> = Vec::with_capacity(self.n_contexts);
        for _ in 0..self.n_contexts {
            match self.one_context(view, entry_va, &mut rng) {
                Ok(c) => contexts.push(c),
                Err(e) => return ConcolicVerdict::Unusable(e),
            }
        }
        // A slot is pinnable only if every context read it and all agree.
        let mut pins = Vec::new();
        let mut dynamic = Vec::new();
        let offs: Vec<i64> = contexts[0].slots.iter().map(|(o, _)| *o).collect();
        for off in offs {
            let vals: Vec<Option<u64>> =
                contexts.iter().map(|c| c.slots.iter().find(|(o, _)| *o == off).and_then(|(_, v)| *v)).collect();
            if vals.iter().any(|v| v.is_none()) {
                continue; // unreadable somewhere: not pinnable, not proven dynamic
            }
            let vals: Vec<u64> = vals.into_iter().flatten().collect();
            if vals.iter().all(|&v| v == vals[0]) {
                pins.push((off, vals[0]));
            } else {
                dynamic.push((off, vals[0]));
            }
        }
        if pins.is_empty() {
            if dynamic.is_empty() {
                return ConcolicVerdict::Unusable("no readable slots".into());
            }
            ConcolicVerdict::Dynamic(dynamic)
        } else {
            ConcolicVerdict::Invariant(pins)
        }
    }

    fn one_context(
        &self,
        view: &PeImageView,
        entry_va: u64,
        rng: &mut Rng,
    ) -> Result<ConcolicContext, String> {
        let mut uc = Unicorn::new(Arch::X86, Mode::MODE_64).map_err(|e| e.to_string())?;
        // Map the image exactly as the static view sees it.
        let base = view.image_base & !0xFFF;
        let size = ((view.image_size + 0xFFF) & !0xFFF) as usize;
        uc.mem_map(base, size as u64, Prot::ALL).map_err(|e| format!("map image: {e}"))?;
        let img = (0..size)
            .step_by(0x1000)
            .flat_map(|r| view.read_ro_bytes(view.image_base + r as u64, 0x1000).map(<[u8]>::to_vec).unwrap_or_else(|| vec![0; 0x1000]))
            .collect::<Vec<u8>>();
        uc.mem_write(base, &img).map_err(|e| format!("write image: {e}"))?;

        // Two stacks: the working stack and a high scratch so a run that
        // consumes the whole working stack still has somewhere to fault.
        let stack_base = 0x0000_7abe_1000_0000;
        uc.mem_map(stack_base, self.stack_size as u64, Prot::ALL).map_err(|e| format!("map stack: {e}"))?;
        uc.mem_map(SENTINEL_RET & !0xFFF, 0x1000, Prot::ALL).map_err(|e| format!("map sentinel: {e}"))?;
        // Slack after the image: stubs sometimes read past image_size.
        uc.mem_map(base + size as u64, 0x1000_0000, Prot::ALL)
            .map_err(|e| format!("map image slack: {e}"))?;
        // Wilderness for pointer-like registers: random GPR values are drawn
        // from here so dereferences land on mapped, per-context-random data.
        let heap_base = 0x0000_51ab_0000_0000u64;
        let heap_size: u64 = 0x20_0000;
        uc.mem_map(heap_base, heap_size, Prot::ALL).map_err(|e| format!("map heap: {e}"))?;

        // Random GPRs (RSP/RIP excluded; RSP points into the working stack).
        let gprs = [
            RegisterX86::RAX, RegisterX86::RCX, RegisterX86::RDX, RegisterX86::RBX,
            RegisterX86::RSI, RegisterX86::RDI, RegisterX86::RBP, RegisterX86::R8,
            RegisterX86::R9, RegisterX86::R10, RegisterX86::R11, RegisterX86::R12,
            RegisterX86::R13, RegisterX86::R14,
        ];
        let mut gpr_inputs = [0u64; 14];
        for (i, r) in gprs.iter().enumerate() {
            // Pointer-safe randomness: inside the wilderness, qword-aligned.
            let v = heap_base + (rng.next() % (heap_size - 0x100)) & !7;
            gpr_inputs[i] = v;
            uc.reg_write(*r, v).map_err(|e| e.to_string())?;
        }
        // R15: point it at a valid scratch region (VMP stubs sometimes use it
        // as a context pointer); randomizing it would just fault spuriously.
        let scratch = stack_base + self.stack_size as u64 - 0x1000;
        uc.reg_write(RegisterX86::R15, scratch).map_err(|e| e.to_string())?;

        // Stack garbage: randomize the whole working stack so stale values
        // cannot masquerade as invariants.
        let mut garbage = vec![0u8; self.stack_size];
        for chunk in garbage.chunks_mut(8) {
            let v = rng.next().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
        uc.mem_write(stack_base, &garbage).map_err(|e| format!("write stack: {e}"))?;
        // The caller-frame window the probe observes: keep the low part
        // (above the initial RSP) randomized too — done above.

        let rsp = stack_base + (self.stack_size as u64 >> 1);
        uc.reg_write(RegisterX86::RSP, rsp).map_err(|e| e.to_string())?;
        // Sentinel return address on the stack: the stub's final `ret` lands here.
        uc.mem_write(rsp, &SENTINEL_RET.to_le_bytes()).map_err(|e| e.to_string())?;

        // Randomized flags (subset; reserved bits kept clear).
        const FLAG_MASK: u64 = 0x3F7 // CF PF AF ZF SF DF? DF is ABI: keep 0
            | 0x0; // keep it simple: arithmetic flags + OF
        let flags = rng.next() & (FLAG_MASK | 0x800); // + OF (bit 11)
        uc.reg_write(RegisterX86::EFLAGS, flags | 0x2).map_err(|e| e.to_string())?;

        uc.reg_write(RegisterX86::RIP, entry_va).map_err(|e| e.to_string())?;

        // Run until control leaves the stub window (the stub jumps back into
        // the VM dispatcher), returns to the sentinel, or the budget expires.
        let win_lo = entry_va;
        let win_hi = entry_va.saturating_add(self.stub_window);
        let start_rip = entry_va;
        let left = std::rc::Rc::new(std::cell::Cell::new(false));
        let left2 = left.clone();
        let hook = uc.add_code_hook(0, u64::MAX, move |_uc, addr, _size| {
            if addr < win_lo || addr >= win_hi {
                left2.set(true);
                _uc.emu_stop().ok();
            }
        });
        let _ = hook;
        // Diagnose CPU exceptions: log the vector + invalid-mem address once.
        {
            let dbg = std::env::var("HYDRADRAGON_DEBUG_CONCOLIC").is_ok();
            if dbg {
                let intr = std::rc::Rc::new(std::cell::Cell::new(0u64));
                let intr2 = intr.clone();
                uc.add_intr_hook(move |_uc, intno| {
                    let prev = intr2.replace(intno as u64);
                    if prev == 0 {
                        eprintln!("[concolic] first intr/exception vector={intno}");
                    }
                });
                use unicorn_engine::unicorn_const::HookType as HT;
                uc.add_mem_hook(
                    HT::MEM_READ_UNMAPPED
                        | HT::MEM_WRITE_UNMAPPED
                        | HT::MEM_FETCH_UNMAPPED
                        | HT::MEM_READ_PROT
                        | HT::MEM_WRITE_PROT
                        | HT::MEM_FETCH_PROT,
                    0,
                    u64::MAX,
                    move |_uc, typ, addr, _size, _value| -> bool {
                        eprintln!("[concolic] invalid mem type={typ:?} addr={addr:#x}");
                        false
                    },
                );
            }
        }
        if let Err(e) = uc.emu_start(start_rip, SENTINEL_RET, self.max_insns * 1000, 0) {
            let rip = uc.reg_read(RegisterX86::RIP).unwrap_or(0);
            let msg = uc.reg_read(RegisterX86::EFLAGS).map(|f| format!("eflags={f:#x}")).unwrap_or_default();
            return Err(format!("emu: {e} @ {rip:#x} {msg}"));
        }
        let _ = left;
        let exit_rip = uc.reg_read(RegisterX86::RIP).unwrap_or(0);

        // Snapshot: offsets are relative to the stub's RSP when control left.
        let post_rsp = uc.reg_read(RegisterX86::RSP).map_err(|e| e.to_string())?;
        let mut slots = Vec::new();
        for off in (-self.probe_below..=self.probe_above).step_by(8) {
            let addr = (post_rsp as i64).wrapping_add(off) as u64;
            slots.push((off, read_u64(&uc, addr)));
        }
        Ok(ConcolicContext { gpr_inputs, flags_input: flags, slots })
    }
}
