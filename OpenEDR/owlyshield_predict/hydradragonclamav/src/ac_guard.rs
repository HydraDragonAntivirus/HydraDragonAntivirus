//! AC 4-byte literal guard groups ported from ClamAV PR #1:
//!   https://github.com/wmetcalf/clamav/pull/1 (`0476b6103`)
//!   Upstream file: `libclamav/matcher-ac.c` (`ac_literal_guard_key`,
//!   `cli_ac_guard_group`, `ac_build_guard_group`, `ac_offer_guard_run`,
//!   `ac_dispatch_guard_group`).
//!
//! When a crowded exact atom maps to at least [`AC_GUARD_GROUP_MIN`] slots that
//! share the same fixed-byte `skip` distance (`0..=255`) to a 4-byte exact
//! literal guard key after the atom, those slots are moved into an
//! open-addressed hash table keyed by the 4-byte guard value. At scan time, a
//! single 4-byte probe narrows candidate slots on a hit or skips the whole
//! group on a miss, while falling back to visiting all group slots when
//! `after_key + skip + 4 > hay.len()`.

use crate::atomfilter::SlotId;

/// Minimum run of slots with identical `skip` to build a guard group.
pub const AC_GUARD_GROUP_MIN: usize = 32;

/// Maximum slots in a single guard group (matches `uint16_t` index range).
pub const AC_GUARD_GROUP_MAX: usize = 32768;

/// Maximum guard-table byte payload per target automaton (4 MiB).
pub const AC_GUARD_GROUP_BUDGET: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GuardSlot {
    pub key: u32,
    pub start: u16,
    pub len: u16,
}

#[derive(Clone, Debug)]
pub struct LiteralGuardGroup {
    pub skip: u8,
    pub mask: u32,
    pub table: Box<[GuardSlot]>,
    pub entries: Box<[SlotId]>,
}

#[derive(Clone, Debug)]
pub struct AtomGuardDispatch {
    pub unguarded: Box<[SlotId]>,
    pub groups: Box<[LiteralGuardGroup]>,
}

/// Compact sparse table of [`AtomGuardDispatch`] entries keyed by exact atom
/// index `vi`. Uses a 1-bit-per-atom bitset (`bits`) plus a sorted slice of
/// `(vi, AtomGuardDispatch)` pairs so common unguarded atoms cost 1 bit instead
/// of a 32-byte `Option<AtomGuardDispatch>`.
#[derive(Clone, Debug, Default)]
pub struct GuardDispatchTable {
    bits: Box<[u64]>,
    entries: Box<[(u32, AtomGuardDispatch)]>,
}

impl GuardDispatchTable {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn group_count(&self) -> usize {
        self.entries.iter().map(|(_, d)| d.groups.len()).sum()
    }

    pub fn mem_bytes(&self) -> usize {
        self.bits.len() * std::mem::size_of::<u64>()
            + self.entries.len() * std::mem::size_of::<(u32, AtomGuardDispatch)>()
            + self
                .entries
                .iter()
                .map(|(_, d)| d.mem_bytes())
                .sum::<usize>()
    }

    #[inline(always)]
    pub fn get(&self, vi: usize) -> Option<&AtomGuardDispatch> {
        let word_idx = vi >> 6;
        if word_idx >= self.bits.len() {
            return None;
        }
        if (self.bits[word_idx] >> (vi & 63)) & 1 == 0 {
            return None;
        }
        let target = vi as u32;
        self.entries
            .binary_search_by_key(&target, |&(k, _)| k)
            .ok()
            .map(|idx| &self.entries[idx].1)
    }

    pub fn from_entries(n_atoms: usize, mut entries: Vec<(u32, AtomGuardDispatch)>) -> Self {
        if entries.is_empty() {
            return Self::default();
        }
        entries.sort_unstable_by_key(|&(k, _)| k);
        let words = n_atoms.div_ceil(64);
        let mut bits = vec![0u64; words].into_boxed_slice();
        for &(vi, _) in &entries {
            let v = vi as usize;
            if v < n_atoms {
                bits[v >> 6] |= 1u64 << (v & 63);
            }
        }
        Self {
            bits,
            entries: entries.into_boxed_slice(),
        }
    }
}

#[inline(always)]
fn guard_hash(key: u32) -> u32 {
    let mut h = key ^ (key >> 16);
    h = h.wrapping_mul(0x7feb_352d);
    h ^= h >> 15;
    h
}

impl LiteralGuardGroup {
    #[inline]
    pub fn mem_bytes(&self) -> usize {
        self.table.len() * std::mem::size_of::<GuardSlot>()
            + self.entries.len() * std::mem::size_of::<SlotId>()
    }

    pub fn build(skip: u8, items: &[(SlotId, u32)]) -> Option<Self> {
        let count = items.len();
        if count < AC_GUARD_GROUP_MIN || count > AC_GUARD_GROUP_MAX {
            return None;
        }
        let mut capacity = 1usize;
        while capacity < 2 * count {
            capacity *= 2;
        }
        let mask = (capacity - 1) as u32;

        // Bucket items by key so identical keys share a contiguous slice in `entries`.
        let mut sorted: Vec<(u32, SlotId)> = items.iter().map(|&(s, k)| (k, s)).collect();
        sorted.sort_unstable_by_key(|&(k, _)| k);

        let mut table = vec![
            GuardSlot {
                key: 0,
                start: 0,
                len: 0,
            };
            capacity
        ]
        .into_boxed_slice();
        let mut entries = Vec::with_capacity(count);

        let mut i = 0usize;
        while i < sorted.len() {
            let key = sorted[i].0;
            let start = entries.len();
            while i < sorted.len() && sorted[i].0 == key {
                entries.push(sorted[i].1);
                i += 1;
            }
            let len = entries.len() - start;
            let mut idx = (guard_hash(key) & mask) as usize;
            while table[idx].len != 0 {
                idx = (idx + 1) & (mask as usize);
            }
            table[idx] = GuardSlot {
                key,
                start: start as u16,
                len: len as u16,
            };
        }

        Some(Self {
            skip,
            mask,
            table,
            entries: entries.into_boxed_slice(),
        })
    }

    /// Look up candidate slots for `hay` after an atom ending at `after_key`.
    ///
    /// If `after_key + skip + 4 > hay.len()`, returns all slots in the group
    /// (bounds fallback matching `matcher-ac.c:ac_dispatch_guard_group`).
    #[inline]
    pub fn lookup<'a>(&'a self, hay: &[u8], after_key: usize) -> &'a [SlotId] {
        let Some(pos) = after_key.checked_add(self.skip as usize) else {
            return &self.entries;
        };
        let Some(end) = pos.checked_add(4) else {
            return &self.entries;
        };
        if end > hay.len() {
            return &self.entries;
        }
        // SAFETY: `pos + 4 <= hay.len()` was just verified.
        let key = unsafe {
            let ptr = hay.as_ptr().add(pos) as *const [u8; 4];
            u32::from_le_bytes(*ptr)
        };
        let mask = self.mask as usize;
        let mut idx = (guard_hash(key) as usize) & mask;
        loop {
            let slot = self.table[idx];
            if slot.len == 0 {
                return &[];
            }
            if slot.key == key {
                let s = slot.start as usize;
                let e = s + slot.len as usize;
                return &self.entries[s..e];
            }
            idx = (idx + 1) & mask;
        }
    }
}

impl AtomGuardDispatch {
    pub fn mem_bytes(&self) -> usize {
        self.unguarded.len() * std::mem::size_of::<SlotId>()
            + self.groups.iter().map(|g| g.mem_bytes()).sum::<usize>()
    }
}

/// Candidate guard group run across an atom value `vi` and a fixed `skip`.
struct CandidateRun {
    vi: usize,
    skip: u8,
    items: Vec<(SlotId, u32)>,
    est_bytes: usize,
}

fn estimate_group_bytes(count: usize) -> usize {
    let mut capacity = 1usize;
    while capacity < 2 * count {
        capacity *= 2;
    }
    capacity * std::mem::size_of::<GuardSlot>() + count * std::mem::size_of::<SlotId>()
}

/// Flat packed atom byte arena (zero per-atom heap allocations).
#[derive(Clone, Copy)]
pub struct FlatAtoms<'a> {
    pub data: &'a [u8],
    pub starts: &'a [u32],
}

impl<'a> FlatAtoms<'a> {
    #[inline]
    pub fn get(&self, idx: usize) -> &'a [u8] {
        let s = self.starts[idx] as usize;
        let e = self.starts[idx + 1] as usize;
        &self.data[s..e]
    }
}

/// Build per-atom 4-byte guard dispatches for a `PerTarget` exact automaton,
/// prioritizing the largest runs up to [`AC_GUARD_GROUP_BUDGET`] bytes.
///
/// `guard_for_slot(slot_id, atom_bytes)` returns `Some((skip, key))` only when
/// `slot_id` is safe to guard (single pattern whose exact atom came from
/// `best_literal` and has 4 contiguous exact bytes `skip` bytes after the atom).
pub fn build_guard_dispatches(
    atoms: FlatAtoms<'_>,
    atom_to_slots: &[Box<[SlotId]>],
    guard_for_slot: impl Fn(SlotId, &[u8]) -> Option<(u8, u32)>,
) -> GuardDispatchTable {
    let n_atoms = atom_to_slots.len();
    let mut candidates: Vec<CandidateRun> = Vec::new();
    let mut unguarded_per_atom: Vec<(usize, Vec<SlotId>)> = Vec::new();

    for (vi, slots) in atom_to_slots.iter().enumerate() {
        if slots.len() < AC_GUARD_GROUP_MIN {
            continue;
        }
        let atom = atoms.get(vi);
        let mut by_skip: std::collections::BTreeMap<u8, Vec<(SlotId, u32)>> =
            std::collections::BTreeMap::new();
        let mut unguarded: Vec<SlotId> = Vec::new();

        for &sid in slots.iter() {
            if let Some((skip, key)) = guard_for_slot(sid, atom) {
                by_skip.entry(skip).or_default().push((sid, key));
            } else {
                unguarded.push(sid);
            }
        }

        let mut any_group_candidate = false;
        for (skip, list) in by_skip {
            if list.len() >= AC_GUARD_GROUP_MIN {
                any_group_candidate = true;
                for chunk in list.chunks(AC_GUARD_GROUP_MAX) {
                    if chunk.len() >= AC_GUARD_GROUP_MIN {
                        let items = chunk.to_vec();
                        let est_bytes = estimate_group_bytes(items.len());
                        if est_bytes <= AC_GUARD_GROUP_BUDGET {
                            candidates.push(CandidateRun {
                                vi,
                                skip,
                                items,
                                est_bytes,
                            });
                        } else {
                            for &(sid, _) in chunk {
                                unguarded.push(sid);
                            }
                        }
                    } else {
                        for &(sid, _) in chunk {
                            unguarded.push(sid);
                        }
                    }
                }
            } else {
                for (sid, _) in list {
                    unguarded.push(sid);
                }
            }
        }

        if any_group_candidate {
            unguarded_per_atom.push((vi, unguarded));
        }
    }

    if candidates.is_empty() {
        return GuardDispatchTable::default();
    }

    // Largest runs first, mirroring `ac_guard_largest_run_first` + `ac_install_guard_groups`.
    candidates.sort_unstable_by(|a, b| b.items.len().cmp(&a.items.len()));

    let mut remaining_budget = AC_GUARD_GROUP_BUDGET;
    let mut groups_per_atom: std::collections::HashMap<usize, Vec<LiteralGuardGroup>> =
        std::collections::HashMap::new();
    let mut extra_unguarded: std::collections::HashMap<usize, Vec<SlotId>> =
        std::collections::HashMap::new();

    for cand in candidates {
        if cand.est_bytes <= remaining_budget {
            if let Some(group) = LiteralGuardGroup::build(cand.skip, &cand.items) {
                remaining_budget -= cand.est_bytes;
                groups_per_atom.entry(cand.vi).or_default().push(group);
                continue;
            }
        }
        let u = extra_unguarded.entry(cand.vi).or_default();
        for (sid, _) in cand.items {
            u.push(sid);
        }
    }

    let mut entries = Vec::new();
    for (vi, mut unguarded) in unguarded_per_atom {
        let Some(groups) = groups_per_atom.remove(&vi) else {
            continue;
        };
        if let Some(extra) = extra_unguarded.remove(&vi) {
            unguarded.extend(extra);
        }
        entries.push((
            vi as u32,
            AtomGuardDispatch {
                unguarded: unguarded.into_boxed_slice(),
                groups: groups.into_boxed_slice(),
            },
        ));
    }

    GuardDispatchTable::from_entries(n_atoms, entries)
}

pub fn write_guard_table(buf: &mut Vec<u8>, table: &GuardDispatchTable) {
    let _ = write_guard_table_to(buf, table);
}

pub fn write_guard_table_to<W: std::io::Write>(
    out: &mut W,
    table: &GuardDispatchTable,
) -> std::io::Result<()> {
    out.write_all(&(table.bits.len() as u32).to_le_bytes())?;
    for &w in table.bits.iter() {
        out.write_all(&w.to_le_bytes())?;
    }
    out.write_all(&(table.entries.len() as u32).to_le_bytes())?;
    for (vi, disp) in table.entries.iter() {
        out.write_all(&vi.to_le_bytes())?;
        out.write_all(&(disp.unguarded.len() as u32).to_le_bytes())?;
        for &sid in disp.unguarded.iter() {
            out.write_all(&sid.to_le_bytes())?;
        }
        out.write_all(&(disp.groups.len() as u32).to_le_bytes())?;
        for g in disp.groups.iter() {
            out.write_all(&[g.skip])?;
            out.write_all(&g.mask.to_le_bytes())?;
            out.write_all(&(g.table.len() as u32).to_le_bytes())?;
            for slot in g.table.iter() {
                out.write_all(&slot.key.to_le_bytes())?;
                out.write_all(&slot.start.to_le_bytes())?;
                out.write_all(&slot.len.to_le_bytes())?;
            }
            out.write_all(&(g.entries.len() as u32).to_le_bytes())?;
            for &sid in g.entries.iter() {
                out.write_all(&sid.to_le_bytes())?;
            }
        }
    }
    Ok(())
}

pub fn read_guard_table(bytes: &[u8], pos: &mut usize) -> Option<GuardDispatchTable> {
    let blen = read_u32(bytes, pos)? as usize;
    let mut bits = Vec::with_capacity(blen);
    for _ in 0..blen {
        let slice = bytes.get(*pos..*pos + 8)?;
        *pos += 8;
        bits.push(u64::from_le_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]));
    }
    let count = read_u32(bytes, pos)? as usize;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let vi = read_u32(bytes, pos)?;
        let ulen = read_u32(bytes, pos)? as usize;
        let mut unguarded = Vec::with_capacity(ulen);
        for _ in 0..ulen {
            unguarded.push(read_u32(bytes, pos)?);
        }
        let glen = read_u32(bytes, pos)? as usize;
        let mut groups = Vec::with_capacity(glen);
        for _ in 0..glen {
            let skip = *bytes.get(*pos)?;
            *pos += 1;
            let mask = read_u32(bytes, pos)?;
            let tlen = read_u32(bytes, pos)? as usize;
            let mut table = Vec::with_capacity(tlen);
            for _ in 0..tlen {
                let key = read_u32(bytes, pos)?;
                let start = read_u16(bytes, pos)?;
                let len = read_u16(bytes, pos)?;
                table.push(GuardSlot { key, start, len });
            }
            let elen = read_u32(bytes, pos)? as usize;
            let mut g_entries = Vec::with_capacity(elen);
            for _ in 0..elen {
                g_entries.push(read_u32(bytes, pos)?);
            }
            groups.push(LiteralGuardGroup {
                skip,
                mask,
                table: table.into_boxed_slice(),
                entries: g_entries.into_boxed_slice(),
            });
        }
        entries.push((
            vi,
            AtomGuardDispatch {
                unguarded: unguarded.into_boxed_slice(),
                groups: groups.into_boxed_slice(),
            },
        ));
    }
    Some(GuardDispatchTable {
        bits: bits.into_boxed_slice(),
        entries: entries.into_boxed_slice(),
    })
}

fn read_u16(bytes: &[u8], pos: &mut usize) -> Option<u16> {
    let slice = bytes.get(*pos..*pos + 2)?;
    *pos += 2;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let slice = bytes.get(*pos..*pos + 4)?;
    *pos += 4;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_group_lookup_hit_miss_and_bounds_fallback() {
        let items: Vec<(SlotId, u32)> = (0u32..48)
            .map(|i| {
                let key = u32::from_le_bytes([b'G', b'U', (i as u8) + b'0', b'!']);
                (100 + i, key)
            })
            .collect();
        let group = LiteralGuardGroup::build(2, &items).unwrap();

        // Hit for item 5
        let mut buf = b"__XXGU5!__".to_vec();
        assert_eq!(group.lookup(&buf, 2), &[105]);

        // Definite miss
        buf[4..8].copy_from_slice(b"ZZZZ");
        assert!(group.lookup(&buf, 2).is_empty());

        // Bounds fallback when after_key + skip + 4 > hay.len()
        let short = b"__XXGU5";
        assert_eq!(group.lookup(short, 2).len(), 48);
    }
}
