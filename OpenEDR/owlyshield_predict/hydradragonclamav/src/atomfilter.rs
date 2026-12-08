use daachorse::DoubleArrayAhoCorasick;

pub type SlotId = u32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SlotTarget {
    Extended { sig_index: u32 },
    LogicalSubsig { sig_index: u32, subsig_index: u32 },
}

#[derive(Clone, Debug)]
pub struct SlotDef {
    pub target: SlotTarget,
    pub threshold: u32,
    pub file_type_target: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExtSlot {
    Atom(SlotId),
    AutoMatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubsigSlot {
    Atom(SlotId),
    AutoMatch,
    External,
}

/// Automata and mappings for a single file-type target.
pub struct PerTarget {
    pub target: u32,
    pub exact: Option<DoubleArrayAhoCorasick<u32>>,
    pub nocase: Option<DoubleArrayAhoCorasick<u32>>,
    pub atom_to_slots: Vec<Box<[SlotId]>>,
    pub pattern_lens: Vec<usize>,
    pub slot_to_values: Vec<Box<[u32]>>,
    /// Per-exact-atom 4-byte literal guard dispatch (`wmetcalf/clamav#1`,
    /// `libclamav/matcher-ac.c`).
    pub guard_dispatch: crate::ac_guard::GuardDispatchTable,
    /// Optional 3-byte exact seed bitmap (`wmetcalf/clamav#1`,
    /// `libclamav/matcher-bm.c`).
    pub exact_seeds: Option<crate::bm_opt::ExactSeedBitmap>,
}

impl std::fmt::Debug for PerTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PerTarget")
            .field("target", &self.target)
            .field("exact", &self.exact.as_ref().map(|_| "Some(automaton)"))
            .field("nocase", &self.nocase.as_ref().map(|_| "Some(automaton)"))
            .field("atom_to_slots", &self.atom_to_slots)
            .field("pattern_lens", &self.pattern_lens)
            .finish()
    }
}

pub(crate) fn automatch_extended(ext_slot: &[ExtSlot]) -> Vec<u32> {
    ext_slot
        .iter()
        .enumerate()
        .filter(|(_, slot)| matches!(slot, ExtSlot::AutoMatch))
        .map(|(si, _)| si as u32)
        .collect()
}

/// The full atom-filter database: per-target daachorse automata (exact + nocase)
/// and shared slot/ext/logical metadata.  At scan time the appropriate per-target
/// automaton is selected based on the buffer's detected file type.
pub struct AtomFilterDb {
    /// Per-target automata, indexed by file_type_target.
    /// `per_target[0]` is the "full" automaton (target 0 = any file) containing
    /// ALL patterns regardless of target.  `per_target[1..]` are specific
    /// targets (1, 3, 5, 6, …).
    /// NOTE: upstream daachorse 5 already has a built-in 2-gram match-candidate
    /// prefilter inside each automaton — no separate ClamavPrefilter is stored.
    pub per_target: Vec<PerTarget>,
    pub slots: Vec<SlotDef>,
    pub ext_slot: Vec<ExtSlot>,
    pub ext_automatch: Vec<u32>,
    pub literal_slots: Vec<bool>,
    pub log_subsig_slots: Vec<Box<[SubsigSlot]>>,
    /// Logical signatures with a subsignature the atoms do not cover (AutoMatch /
    /// External), ascending: the only ones that can be candidates without an atom
    /// hit. Derived from `log_subsig_slots` (not serialised), so a scan visits
    /// these instead of every logical signature.
    pub log_unindexed: Vec<u32>,
    /// Some slot has threshold 0 (reached without any hit). Derived, not
    /// serialised: candidate selection then checks every slot, not only the hit ones.
    pub any_zero_threshold: bool,
}

/// Indices of the logical signatures with a non-atom subsignature slot.
pub fn unindexed_logical(log_subsig_slots: &[Box<[SubsigSlot]>]) -> Vec<u32> {
    log_subsig_slots
        .iter()
        .enumerate()
        .filter(|(_, s)| s.iter().any(|x| !matches!(x, SubsigSlot::Atom(_))))
        .map(|(i, _)| i as u32)
        .collect()
}

impl std::fmt::Debug for AtomFilterDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AtomFilterDb")
            .field("per_target", &self.per_target)
            .field("slots", &self.slots)
            .field("ext_slot", &self.ext_slot)
            .field("log_subsig_slots", &self.log_subsig_slots)
            .finish()
    }
}

impl AtomFilterDb {
    pub fn empty() -> Self {
        AtomFilterDb {
            per_target: Vec::new(),
            slots: Vec::new(),
            ext_slot: Vec::new(),
            ext_automatch: Vec::new(),
            literal_slots: Vec::new(),
            log_subsig_slots: Vec::new(),
            log_unindexed: Vec::new(),
            any_zero_threshold: false,
        }
    }

    /// Serialise the entire atomfilter into a byte vector.
    ///
    /// Format (all integers little-endian):
    ///   1. version (u8) = 5 (v5 = includes PR #1 guard_dispatch + exact_seeds)
    ///   2. per_target count (u32)
    ///   4. for each per_target:
    ///        target (u32)
    ///
    ///        exact scanner: has (u8) + len (u32) + bytes (ClamavFastScanner wire format)
    ///        nocase scanner: has (u8) + len (u32) + bytes
    ///
    ///        atom_to_slots count (u32)
    ///        for each: slot_id count (u32) + [SlotId; count]
    ///
    ///        pattern_lens count (u32)
    ///        for each: u64
    ///
    ///        slot_to_values count (u32)
    ///        for each: u32 count (u32) + [u32; count]
    ///
    ///        guard_dispatch (encoded by `ac_guard::write_guard_dispatches`)
    ///        exact_seeds: has (u8) + optional ExactSeedBitmap
    ///
    ///   5. slots count (u32)
    ///   6. for each slot: target_tag (u32: 0=Extended, 1=LogicalSubsig),
    ///        sig_index (u32), subsig_index (u32, 0 if Extended),
    ///        threshold (u32), file_type_target (u32)
    ///
    ///   7. ext_slot count (u32)
    ///   8. for each: u32 (SlotId, or u32::MAX for AutoMatch)
    ///
    ///   9. log_subsig_slots count (u32)
    ///   10. for each: subsig count (u32) + for each: u32
    ///        (SlotId, u32::MAX for AutoMatch, u32::MAX-1 for External)
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        let _ = self.write_to(&mut buf);
        buf
    }

    /// Stream the atomfilter in v5 wire format directly to any [`std::io::Write`]
    /// sink without allocating a large contiguous `Vec<u8>`.
    pub fn write_to<W: std::io::Write>(&self, out: &mut W) -> std::io::Result<()> {
        // 1. version
        out.write_all(&[5u8])?;

        // 2+3. per_target (no separate prefilter blob: upstream daachorse 5
        // automata carry their own built-in 2-gram prefilter)
        out.write_all(&(self.per_target.len() as u32).to_le_bytes())?;
        for pt in &self.per_target {
            out.write_all(&pt.target.to_le_bytes())?;

            // exact automaton
            write_auto_to(out, pt.exact.as_ref())?;
            // nocase automaton
            write_auto_to(out, pt.nocase.as_ref())?;

            // atom_to_slots
            out.write_all(&(pt.atom_to_slots.len() as u32).to_le_bytes())?;
            for ids in &pt.atom_to_slots {
                out.write_all(&(ids.len() as u32).to_le_bytes())?;
                for &id in ids.iter() {
                    out.write_all(&id.to_le_bytes())?;
                }
            }

            // pattern_lens
            out.write_all(&(pt.pattern_lens.len() as u32).to_le_bytes())?;
            for &len in &pt.pattern_lens {
                out.write_all(&(len as u64).to_le_bytes())?;
            }

            // slot_to_values
            out.write_all(&(pt.slot_to_values.len() as u32).to_le_bytes())?;
            for ids in &pt.slot_to_values {
                out.write_all(&(ids.len() as u32).to_le_bytes())?;
                for &id in ids.iter() {
                    out.write_all(&id.to_le_bytes())?;
                }
            }

            // guard_dispatch + exact_seeds (wmetcalf/clamav#1)
            crate::ac_guard::write_guard_table_to(out, &pt.guard_dispatch)?;
            match &pt.exact_seeds {
                Some(seeds) => {
                    out.write_all(&[1u8])?;
                    seeds.write_to_writer(out)?;
                }
                None => out.write_all(&[0u8])?,
            }
        }

        // 5+6. slots
        out.write_all(&(self.slots.len() as u32).to_le_bytes())?;
        for s in &self.slots {
            let (tag, si, ssi) = match s.target {
                SlotTarget::Extended { sig_index } => (0u32, sig_index, 0u32),
                SlotTarget::LogicalSubsig {
                    sig_index,
                    subsig_index,
                } => (1u32, sig_index, subsig_index),
            };
            out.write_all(&tag.to_le_bytes())?;
            out.write_all(&si.to_le_bytes())?;
            out.write_all(&ssi.to_le_bytes())?;
            out.write_all(&s.threshold.to_le_bytes())?;
            out.write_all(&s.file_type_target.to_le_bytes())?;
        }

        // 7+8. ext_slot
        out.write_all(&(self.ext_slot.len() as u32).to_le_bytes())?;
        for es in &self.ext_slot {
            let v: u32 = match es {
                ExtSlot::Atom(id) => *id,
                ExtSlot::AutoMatch => u32::MAX,
            };
            out.write_all(&v.to_le_bytes())?;
        }

        // 9+10. log_subsig_slots
        out.write_all(&(self.log_subsig_slots.len() as u32).to_le_bytes())?;
        for ss in &self.log_subsig_slots {
            out.write_all(&(ss.len() as u32).to_le_bytes())?;
            for slot in ss.iter() {
                let v: u32 = match slot {
                    SubsigSlot::Atom(id) => *id,
                    SubsigSlot::AutoMatch => u32::MAX,
                    SubsigSlot::External => u32::MAX - 1,
                };
                out.write_all(&v.to_le_bytes())?;
            }
        }

        Ok(())
    }

    /// Deserialise from a byte slice produced by [`to_bytes`].
    /// Returns `None` on any format error.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut pos = 0usize;

        // 1. version (v5 only)
        if bytes.get(pos).copied()? != 5 {
            return None;
        }
        pos += 1;

        // 2. per_target count
        let pt_count = read_u32(bytes, &mut pos)? as usize;

        // 4. per_target array
        let mut per_target = Vec::with_capacity(pt_count);
        for _ in 0..pt_count {
            let target = read_u32(bytes, &mut pos)?;

            let exact = read_auto(bytes, &mut pos)?;
            let nocase = read_auto(bytes, &mut pos)?;

            // atom_to_slots
            let ats_count = read_u32(bytes, &mut pos)? as usize;
            let mut atom_to_slots = Vec::with_capacity(ats_count);
            for _ in 0..ats_count {
                let ids_count = read_u32(bytes, &mut pos)? as usize;
                let mut ids = Vec::with_capacity(ids_count);
                for _ in 0..ids_count {
                    ids.push(read_u32(bytes, &mut pos)?);
                }
                atom_to_slots.push(ids.into_boxed_slice());
            }

            // pattern_lens
            let pl_count = read_u32(bytes, &mut pos)? as usize;
            let mut pattern_lens = Vec::with_capacity(pl_count);
            for _ in 0..pl_count {
                pattern_lens.push(read_u64(bytes, &mut pos)? as usize);
            }

            // slot_to_values
            let stv_count = read_u32(bytes, &mut pos)? as usize;
            let mut slot_to_values = Vec::with_capacity(stv_count);
            for _ in 0..stv_count {
                let ids_count = read_u32(bytes, &mut pos)? as usize;
                let mut ids = Vec::with_capacity(ids_count);
                for _ in 0..ids_count {
                    ids.push(read_u32(bytes, &mut pos)?);
                }
                slot_to_values.push(ids.into_boxed_slice());
            }

            let guard_dispatch = crate::ac_guard::read_guard_table(bytes, &mut pos)?;
            let has_seeds = *bytes.get(pos)?;
            pos += 1;
            let exact_seeds = match has_seeds {
                0 => None,
                1 => Some(crate::bm_opt::ExactSeedBitmap::read_from(bytes, &mut pos)?),
                _ => return None,
            };

            per_target.push(PerTarget {
                target,
                exact,
                nocase,
                atom_to_slots,
                pattern_lens,
                slot_to_values,
                guard_dispatch,
                exact_seeds,
            });
        }

        // 5. slots count
        let slots_count = read_u32(bytes, &mut pos)? as usize;
        let mut slots = Vec::with_capacity(slots_count);
        for _ in 0..slots_count {
            let tag = read_u32(bytes, &mut pos)?;
            let si = read_u32(bytes, &mut pos)?;
            let ssi = read_u32(bytes, &mut pos)?;
            let threshold = read_u32(bytes, &mut pos)?;
            let file_type_target = read_u32(bytes, &mut pos)?;
            let target = match tag {
                0 => SlotTarget::Extended { sig_index: si },
                1 => SlotTarget::LogicalSubsig {
                    sig_index: si,
                    subsig_index: ssi,
                },
                _ => return None,
            };
            slots.push(SlotDef {
                target,
                threshold,
                file_type_target,
            });
        }

        // ext_slot
        let es_count = read_u32(bytes, &mut pos)? as usize;
        let mut ext_slot = Vec::with_capacity(es_count);
        for _ in 0..es_count {
            let v = read_u32(bytes, &mut pos)?;
            ext_slot.push(if v == u32::MAX {
                ExtSlot::AutoMatch
            } else {
                ExtSlot::Atom(v)
            });
        }

        // log_subsig_slots
        let lss_count = read_u32(bytes, &mut pos)? as usize;
        let mut log_subsig_slots = Vec::with_capacity(lss_count);
        for _ in 0..lss_count {
            let count = read_u32(bytes, &mut pos)? as usize;
            let mut ss = Vec::with_capacity(count);
            for _ in 0..count {
                let v = read_u32(bytes, &mut pos)?;
                ss.push(if v == u32::MAX {
                    SubsigSlot::AutoMatch
                } else if v == u32::MAX - 1 {
                    SubsigSlot::External
                } else {
                    SubsigSlot::Atom(v)
                });
            }
            log_subsig_slots.push(ss.into_boxed_slice());
        }

        let log_unindexed = unindexed_logical(&log_subsig_slots);
        let any_zero_threshold = slots.iter().any(|s| s.threshold == 0);
        let ext_automatch = automatch_extended(&ext_slot);
        Some(AtomFilterDb {
            per_target,
            slots,
            ext_slot,
            ext_automatch,
            literal_slots: Vec::new(),
            any_zero_threshold,
            log_subsig_slots,
            log_unindexed,
        })
    }
}

// -- helpers --

fn write_auto_to<W: std::io::Write>(
    out: &mut W,
    auto: Option<&DoubleArrayAhoCorasick<u32>>,
) -> std::io::Result<()> {
    match auto {
        Some(scanner) => {
            let bytes = scanner.serialize();
            out.write_all(&[1u8])?;
            out.write_all(&(bytes.len() as u32).to_le_bytes())?;
            out.write_all(&bytes)
        }
        None => {
            out.write_all(&[0u8])?;
            out.write_all(&0u32.to_le_bytes())
        }
    }
}

fn read_auto(bytes: &[u8], pos: &mut usize) -> Option<Option<DoubleArrayAhoCorasick<u32>>> {
    let has = bytes.get(*pos).copied()?;
    *pos += 1;
    let len = read_u32(bytes, pos)? as usize;
    if has == 0 {
        if len != 0 {
            return None;
        }
        return Some(None);
    }
    let slice = bytes.get(*pos..*pos + len)?;
    *pos += len;
    let (scanner, _rest) = DoubleArrayAhoCorasick::<u32>::deserialize(slice).ok()?;
    Some(Some(scanner))
}

fn read_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let slice = bytes.get(*pos..*pos + 4)?;
    *pos += 4;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let slice = bytes.get(*pos..*pos + 8)?;
    *pos += 8;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}
