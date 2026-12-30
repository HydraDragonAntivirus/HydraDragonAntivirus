//! Flat guest memory space with separate read/write inline software TLBs
//! and sticky per-page W^X tracking.
//!
//! Each TLB entry is 16 bytes:
//! - `guest_page`: 4 KiB-aligned guest address (`u64::MAX` = empty).
//! - `host_delta`: `host_ptr.wrapping_sub(guest_page)` so `guest_addr + host_delta`
//!   yields the direct host pointer in a single `add` instruction.
//!
//! Separating `read_tlb` and `write_tlb` makes W^X tracking virtually free:
//! - A page is inserted into `write_tlb` only on its **first** write (via the
//!   slow path), which simultaneously sets its sticky W^X bit.
//! - Every subsequent write to that data page hits `write_tlb` in ~2 cycles
//!   with zero W^X bookkeeping instructions.

use std::collections::BTreeSet;

pub const PAGE_SIZE: usize = 0x1000;
pub const PAGE_MASK: u64 = (PAGE_SIZE as u64) - 1;
pub const TLB_ENTRIES: usize = 4096;
pub const TLB_MASK: usize = TLB_ENTRIES - 1;

/// Page permission bits (the `uc_prot` values).
pub const PROT_NONE: u8 = 0;
pub const PROT_READ: u8 = 1;
pub const PROT_WRITE: u8 = 2;
pub const PROT_EXEC: u8 = 4;
pub const PROT_ALL: u8 = PROT_READ | PROT_WRITE | PROT_EXEC;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TlbEntry {
    pub guest_page: u64,
    pub host_delta: u64,
}

impl TlbEntry {
    pub const EMPTY: Self = Self {
        guest_page: u64::MAX,
        host_delta: 0,
    };
}

pub struct Region {
    pub base: u64,
    pub data: Vec<u8>,
    /// Permission bits for the whole region (`PROT_*`).
    pub perms: u8,
}

pub struct MemSpace {
    regions: Vec<Region>,
    pub read_tlb: Box<[TlbEntry; TLB_ENTRIES]>,
    pub write_tlb: Box<[TlbEntry; TLB_ENTRIES]>,
    /// 4096-bit bloom filter over written pages `(page >> 12) & 4095`.
    wx_filter: [u64; 64],
    /// Exact set of written 4 KiB-aligned guest pages (sticky for W^X).
    written_pages: BTreeSet<u64>,
    /// Subset of written pages not yet synced back to an external emulator.
    pending_sync: BTreeSet<u64>,
    pub wx_enabled: bool,
}

impl Default for MemSpace {
    fn default() -> Self {
        Self::new()
    }
}

impl MemSpace {
    pub fn new() -> Self {
        Self {
            regions: Vec::new(),
            read_tlb: Box::new([TlbEntry::EMPTY; TLB_ENTRIES]),
            write_tlb: Box::new([TlbEntry::EMPTY; TLB_ENTRIES]),
            wx_filter: [0; 64],
            written_pages: BTreeSet::new(),
            pending_sync: BTreeSet::new(),
            wx_enabled: true,
        }
    }

    pub fn map(&mut self, base: u64, size: usize) -> Result<(), &'static str> {
        self.map_with_perms(base, size, PROT_ALL)
    }

    pub fn map_with_perms(
        &mut self,
        base: u64,
        size: usize,
        perms: u8,
    ) -> Result<(), &'static str> {
        let aligned_base = base & !PAGE_MASK;
        // A mapping that wraps the address space (a fault address near the top
        // of the range becomes a page like 0xFFFF_FFFF_FFFF_F000) is not a
        // mapping: it used to be allocated with a length that wrapped and then
        // matched every other region in the page lookup below.
        let end = base
            .checked_add(size as u64)
            .and_then(|e| e.checked_add(PAGE_MASK))
            .ok_or("mapping wraps the address space")?;
        let aligned_end = end & !PAGE_MASK;
        let alloc_size = aligned_end.wrapping_sub(aligned_base) as usize;
        if alloc_size == 0 {
            return Err("zero-size mapping");
        }
        for r in &self.regions {
            let r_end = r.base + r.data.len() as u64;
            if aligned_base < r_end && aligned_end > r.base {
                return Err("overlapping mapping");
            }
        }
        self.regions.push(Region {
            base: aligned_base,
            data: vec![0u8; alloc_size],
            perms,
        });
        self.invalidate_tlbs();
        Ok(())
    }

    #[inline]
    fn invalidate_tlbs(&mut self) {
        self.read_tlb.fill(TlbEntry::EMPTY);
        self.write_tlb.fill(TlbEntry::EMPTY);
    }

    /// Change the permission bits of every already-mapped page overlapping
    /// `[base, base + size)`. Returns false when nothing overlaps.
    pub fn protect(&mut self, base: u64, size: usize, perms: u8) -> bool {
        let end = base.saturating_add(size as u64);
        let mut found = false;
        for r in self.regions.iter_mut() {
            let r_end = r.base.saturating_add(r.data.len() as u64);
            if r.base < end && r_end > base {
                r.perms = perms;
                found = true;
            }
        }
        if found {
            self.invalidate_tlbs();
        }
        found
    }

    /// `(base, size, perms)` for every mapped region, in mapping order.
    pub fn region_ranges(&self) -> Vec<(u64, usize, u8)> {
        self.regions
            .iter()
            .map(|r| (r.base, r.data.len(), r.perms))
            .collect()
    }

    /// `(base, size, perms)` of the region containing `addr`.
    pub fn region_of(&self, addr: u64) -> Option<(u64, usize, u8)> {
        self.regions
            .iter()
            .find(|r| addr >= r.base && addr < r.base + r.data.len() as u64)
            .map(|r| (r.base, r.data.len(), r.perms))
    }

    /// Permission bits of the page containing `addr` (0 when unmapped).
    #[inline]
    pub fn perms_of(&self, addr: u64) -> u8 {
        let page = addr & !PAGE_MASK;
        match self
            .regions
            .iter()
            .find(|r| page >= r.base && page < r.base + r.data.len() as u64)
        {
            Some(r) => r.perms,
            None => PROT_NONE,
        }
    }

    pub fn unmap(&mut self, base: u64, size: usize) -> bool {
        let end = base.saturating_add(size as u64);
        let before = self.regions.len();
        self.regions.retain(|r| {
            let r_end = r.base.saturating_add(r.data.len() as u64);
            !(r.base < end && r_end > base)
        });
        if self.regions.len() != before {
            self.invalidate_tlbs();
            return true;
        }
        false
    }

    pub fn write_bytes(&mut self, addr: u64, src: &[u8]) -> bool {
        let mut remaining = src;
        let mut cur = addr;
        while !remaining.is_empty() {
            let Some(r) = self
                .regions
                .iter_mut()
                .find(|r| cur >= r.base && cur < r.base + r.data.len() as u64)
            else {
                return false;
            };
            let off = (cur - r.base) as usize;
            let n = remaining.len().min(r.data.len() - off);
            r.data[off..off + n].copy_from_slice(&remaining[..n]);
            cur += n as u64;
            remaining = &remaining[n..];
        }
        true
    }

    pub fn read_bytes(&self, addr: u64, dst: &mut [u8]) -> bool {
        let mut remaining = dst;
        let mut cur = addr;
        while !remaining.is_empty() {
            let Some(r) = self
                .regions
                .iter()
                .find(|r| cur >= r.base && cur < r.base + r.data.len() as u64)
            else {
                return false;
            };
            let off = (cur - r.base) as usize;
            let n = remaining.len().min(r.data.len() - off);
            remaining[..n].copy_from_slice(&r.data[off..off + n]);
            cur += n as u64;
            remaining = &mut remaining[n..];
        }
        true
    }

    /// Return a direct pointer slice starting at `addr` (within its mapped region).
    #[inline]
    pub fn slice_from(&self, addr: u64) -> Option<&[u8]> {
        let r = self
            .regions
            .iter()
            .find(|r| addr >= r.base && addr < r.base + r.data.len() as u64)?;
        Some(&r.data[(addr - r.base) as usize..])
    }

    /// Translate a guest page into a host pointer for `read_tlb` or `write_tlb`.
    #[inline]
    fn host_page_mut_perm(&mut self, page: u64, need: u8) -> Option<*mut u8> {
        // `page >= base` then the offset inside the region, so neither side can
        // wrap: with `page + PAGE_SIZE <= base + len` a page like
        // 0xFFFF_FFFF_FFFF_F000 wrapped to 0 and matched the first region.
        let r = self.regions.iter_mut().find(|r| {
            page >= r.base && (page - r.base) + PAGE_SIZE as u64 <= r.data.len() as u64
        })?;
        if r.perms & need != need {
            return None;
        }
        let off = (page - r.base) as usize;
        Some(unsafe { r.data.as_mut_ptr().add(off) })
    }

    #[inline]
    pub fn fill_read_tlb(&mut self, addr: u64) -> Option<*mut u8> {
        let page = addr & !PAGE_MASK;
        let host_page = self.host_page_mut_perm(page, PROT_READ)?;
        let slot = ((page >> 12) as usize) & TLB_MASK;
        self.read_tlb[slot] = TlbEntry {
            guest_page: page,
            host_delta: (host_page as u64).wrapping_sub(page),
        };
        Some(unsafe { host_page.add((addr & PAGE_MASK) as usize) })
    }

    #[inline]
    pub fn fill_write_tlb(&mut self, addr: u64) -> Option<*mut u8> {
        let page = addr & !PAGE_MASK;
        let host_page = self.host_page_mut_perm(page, PROT_WRITE)?;
        let slot = ((page >> 12) as usize) & TLB_MASK;
        self.write_tlb[slot] = TlbEntry {
            guest_page: page,
            host_delta: (host_page as u64).wrapping_sub(page),
        };
        if self.wx_enabled {
            self.mark_written(page);
        }
        Some(unsafe { host_page.add((addr & PAGE_MASK) as usize) })
    }

    #[inline]
    pub fn mark_written(&mut self, page: u64) {
        let page = page & !PAGE_MASK;
        let bit = ((page >> 12) as usize) & 4095;
        self.wx_filter[bit >> 6] |= 1u64 << (bit & 63);
        self.written_pages.insert(page);
        self.pending_sync.insert(page);
    }

    #[inline]
    pub fn is_written(&self, addr: u64) -> bool {
        if !self.wx_enabled || self.written_pages.is_empty() {
            return false;
        }
        let page = addr & !PAGE_MASK;
        let bit = ((page >> 12) as usize) & 4095;
        if self.wx_filter[bit >> 6] & (1u64 << (bit & 63)) == 0 {
            return false;
        }
        self.written_pages.contains(&page)
    }

    pub fn clear_written(&mut self) {
        self.wx_filter = [0; 64];
        self.written_pages.clear();
        self.write_tlb.fill(TlbEntry::EMPTY);
    }

    #[inline]
    pub fn written_pages(&self) -> &BTreeSet<u64> {
        &self.written_pages
    }

    /// Return and clear pages written since the last sync. Also resets
    /// `write_tlb` so subsequent writes re-record into `pending_sync`.
    pub fn take_pending_sync(&mut self) -> Vec<u64> {
        if self.pending_sync.is_empty() {
            return Vec::new();
        }
        let out: Vec<u64> = self.pending_sync.iter().copied().collect();
        self.pending_sync.clear();
        self.write_tlb.fill(TlbEntry::EMPTY);
        out
    }
}
