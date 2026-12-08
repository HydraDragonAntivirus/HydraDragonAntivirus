//! Boyer–Moore optimizations ported from ClamAV PR #1:
//!   https://github.com/wmetcalf/clamav/pull/1 (`0476b6103`)
//!   Upstream file: `libclamav/matcher-bm.c` (`bm_exact_seed`,
//!   `cli_bm_prepare_exact_seeds`, `bm_radix_sort_offsets`).
//!
//! Two pure-Rust accelerations are provided:
//! 1. [`ExactSeedBitmap`]: a 2 MiB (2^24-bit) bitmap of all 3-byte prefixes of
//!    exact atoms in a target automaton. On sparse/clean regions of a buffer,
//!    scanning 3-byte seeds skips definite-miss byte ranges before invoking the
//!    Aho-Corasick DFA over coalesced active windows.
//! 2. [`radix_sort_u32`] / [`radix_sort_usize`]: 4-pass 8-bit LSD radix sort for
//!    large offset/candidate arrays (`len >= 128`), skipping invariant byte
//!    passes and already-sorted slices, falling back to `sort_unstable` when the
//!    span exceeds `i32::MAX` (mirroring `bm_radix_sort_offsets`).

/// Size of the 2^24-bit 3-byte seed bitmap in bytes (2 MiB).
pub const EXACT_SEED_BYTES: usize = 1 << 21;

/// Minimum slice length for radix sort (matches `data->cnt < 128` in `matcher-bm.c`).
pub const RADIX_SORT_MIN_LEN: usize = 128;

/// Maximum seed density (25% of 2^24 = 4,194,304 bits) above which the bitmap
/// would rarely skip regions and is omitted to save memory and scan overhead.
const MAX_DENSE_SEED_BITS: u32 = 1 << 22;

/// 3-byte exact seed bitmap (`1 << 21` bytes = 2 MiB), mirroring
/// `cli_bm_prepare_exact_seeds` in `wmetcalf/clamav#1`.
#[derive(Clone)]
pub struct ExactSeedBitmap {
    bits: Box<[u8]>,
    pub set_bits: u32,
    pub max_atom_len: usize,
}

impl std::fmt::Debug for ExactSeedBitmap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExactSeedBitmap")
            .field("set_bits", &self.set_bits)
            .field("max_atom_len", &self.max_atom_len)
            .field("bytes", &self.bits.len())
            .finish()
    }
}

impl ExactSeedBitmap {
    /// Build a 3-byte seed bitmap from all exact atoms in an automaton.
    ///
    /// Returns `None` if no atoms are supplied, if any atom is shorter than
    /// 3 bytes (cannot be keyed by 3 bytes), or if the resulting bitmap is
    /// denser than 25%.
    pub fn from_atoms<'a>(atoms: impl IntoIterator<Item = &'a [u8]>) -> Option<Self> {
        let mut bits = vec![0u8; EXACT_SEED_BYTES].into_boxed_slice();
        let mut max_atom_len = 0usize;
        let mut any = false;
        for atom in atoms {
            if atom.len() < 3 {
                return None;
            }
            any = true;
            if atom.len() > max_atom_len {
                max_atom_len = atom.len();
            }
            let seed = bm_exact_seed(atom[0], atom[1], atom[2]);
            bits[seed >> 3] |= 1u8 << (seed & 7);
        }
        if !any {
            return None;
        }
        let set_bits: u32 = bits.iter().map(|b| b.count_ones()).sum();
        if set_bits == 0 || set_bits > MAX_DENSE_SEED_BITS {
            return None;
        }
        Some(Self {
            bits,
            set_bits,
            max_atom_len,
        })
    }

    #[inline(always)]
    pub fn contains_3(&self, b0: u8, b1: u8, b2: u8) -> bool {
        let seed = bm_exact_seed(b0, b1, b2);
        // SAFETY: `seed` is 24 bits (`0..1<<24`), so `seed >> 3 < 1 << 21 == self.bits.len()`.
        unsafe { (*self.bits.get_unchecked(seed >> 3) >> (seed & 7)) & 1 != 0 }
    }

    /// Memory consumed by the bitmap in bytes.
    pub fn mem_bytes(&self) -> usize {
        self.bits.len()
    }

    /// Coalesced active-window iterator: skips contiguous runs where no 3-byte
    /// window hits `ExactSeedBitmap`, and invokes `f(win_start, win_end)` for
    /// each active region `[win_start, win_end)` that may contain exact atoms.
    ///
    /// Soundness invariant: every exact atom match `[pos, pos + atom_len)` with
    /// `3 <= atom_len <= self.max_atom_len` starts at a position `pos` where
    /// `contains_3(hay[pos], hay[pos+1], hay[pos+2]) == true`. Since `j` scans
    /// every untested index `< win_end` and extends `win_end` to
    /// `(j + max_atom_len).min(hay.len())` on every seed hit, every matching
    /// atom lies strictly inside some emitted `[win_start, win_end)`.
    pub fn for_each_active_window(&self, hay: &[u8], mut f: impl FnMut(usize, usize)) {
        if hay.len() < 3 || self.max_atom_len < 3 {
            return;
        }
        let max_start = hay.len() - 3;
        let mut i = 0usize;
        while i <= max_start {
            while i <= max_start && !self.contains_3(hay[i], hay[i + 1], hay[i + 2]) {
                i += 1;
            }
            if i > max_start {
                break;
            }
            let win_start = i;
            let mut win_end = (i + self.max_atom_len).min(hay.len());
            let mut j = i + 1;
            while j < win_end && j <= max_start {
                if self.contains_3(hay[j], hay[j + 1], hay[j + 2]) {
                    let ext = (j + self.max_atom_len).min(hay.len());
                    if ext > win_end {
                        win_end = ext;
                    }
                }
                j += 1;
            }
            f(win_start, win_end);
            i = win_end;
        }
    }

    pub fn write_to(&self, buf: &mut Vec<u8>) {
        let _ = self.write_to_writer(buf);
    }

    pub fn write_to_writer<W: std::io::Write>(&self, out: &mut W) -> std::io::Result<()> {
        out.write_all(&(self.max_atom_len as u32).to_le_bytes())?;
        out.write_all(&self.set_bits.to_le_bytes())?;
        out.write_all(&(self.bits.len() as u32).to_le_bytes())?;
        out.write_all(&self.bits)
    }

    pub fn read_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let max_atom_len = read_u32(bytes, pos)? as usize;
        let set_bits = read_u32(bytes, pos)?;
        let len = read_u32(bytes, pos)? as usize;
        if len != EXACT_SEED_BYTES {
            return None;
        }
        let slice = bytes.get(*pos..*pos + len)?;
        *pos += len;
        Some(Self {
            bits: slice.to_vec().into_boxed_slice(),
            set_bits,
            max_atom_len,
        })
    }
}

#[inline(always)]
fn bm_exact_seed(b0: u8, b1: u8, b2: u8) -> usize {
    ((b0 as usize) << 16) | ((b1 as usize) << 8) | (b2 as usize)
}

fn read_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let slice = bytes.get(*pos..*pos + 4)?;
    *pos += 4;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// 4-pass 8-bit LSD radix sort for `u32` offset tables (`len >= 128`), ported
/// from `bm_radix_sort_offsets` in `wmetcalf/clamav#1` (`libclamav/matcher-bm.c`).
///
/// Preserves the `i32::MAX` span fallback and skips byte passes where all
/// elements share the same byte, as well as already-sorted slices.
pub fn radix_sort_u32(offsets: &mut [u32]) {
    let count = offsets.len();
    if count < RADIX_SORT_MIN_LEN {
        offsets.sort_unstable();
        return;
    }

    let first = offsets[0];
    let mut minimum = first;
    let mut maximum = first;
    let mut variation = 0u32;
    let mut sorted = true;
    let mut prev = first;
    for &x in &offsets[1..] {
        if x < minimum {
            minimum = x;
        }
        if x > maximum {
            maximum = x;
        }
        variation |= x ^ first;
        if prev > x {
            sorted = false;
        }
        prev = x;
    }

    if maximum - minimum > i32::MAX as u32 {
        offsets.sort_unstable();
        return;
    }
    if sorted {
        return;
    }

    let mut scratch = vec![0u32; count];
    let mut input_is_offsets = true;
    for bits in (0u32..32).step_by(8) {
        if ((variation >> bits) & 255) == 0 {
            continue;
        }
        let (input, output): (&[u32], &mut [u32]) = if input_is_offsets {
            (&*offsets, &mut scratch)
        } else {
            (&scratch, &mut *offsets)
        };
        let mut bins = [0usize; 256];
        for &v in input {
            bins[((v >> bits) & 255) as usize] += 1;
        }
        let mut cursor = 0usize;
        for b in &mut bins {
            let size = *b;
            *b = cursor;
            cursor += size;
        }
        for &v in input {
            let bucket = ((v >> bits) & 255) as usize;
            output[bins[bucket]] = v;
            bins[bucket] += 1;
        }
        input_is_offsets = !input_is_offsets;
    }
    if !input_is_offsets {
        offsets.copy_from_slice(&scratch);
    }
}

/// LSD radix sort for `usize` index/offset tables (`len >= 128`).
///
/// Uses the same 8-bit LSD radix sort when all values fit in `u32` and their
/// span is `<= i32::MAX`, falling back to `sort_unstable` otherwise.
pub fn radix_sort_usize(items: &mut [usize]) {
    let count = items.len();
    if count < RADIX_SORT_MIN_LEN {
        items.sort_unstable();
        return;
    }

    let first = items[0];
    let mut minimum = first;
    let mut maximum = first;
    let mut variation = 0usize;
    let mut sorted = true;
    let mut prev = first;
    for &x in &items[1..] {
        if x < minimum {
            minimum = x;
        }
        if x > maximum {
            maximum = x;
        }
        variation |= x ^ first;
        if prev > x {
            sorted = false;
        }
        prev = x;
    }

    if sorted {
        return;
    }
    if maximum > u32::MAX as usize || (maximum - minimum) > i32::MAX as usize {
        items.sort_unstable();
        return;
    }

    let mut scratch = vec![0usize; count];
    let mut input_is_items = true;
    for bits in (0usize..32).step_by(8) {
        if ((variation >> bits) & 255) == 0 {
            continue;
        }
        let (input, output): (&[usize], &mut [usize]) = if input_is_items {
            (&*items, &mut scratch)
        } else {
            (&scratch, &mut *items)
        };
        let mut bins = [0usize; 256];
        for &v in input {
            bins[(v >> bits) & 255] += 1;
        }
        let mut cursor = 0usize;
        for b in &mut bins {
            let size = *b;
            *b = cursor;
            cursor += size;
        }
        for &v in input {
            let bucket = (v >> bits) & 255;
            output[bins[bucket]] = v;
            bins[bucket] += 1;
        }
        input_is_items = !input_is_items;
    }
    if !input_is_items {
        items.copy_from_slice(&scratch);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use daachorse::DoubleArrayAhoCorasick;

    #[test]
    fn seed_bitmap_windows_match_full_daachorse_scan() {
        let atoms: Vec<&[u8]> = vec![
            b"AlphaAtom",
            b"Bravo1234",
            b"XYZ",
            b"TailBoundary",
        ];
        let pma = DoubleArrayAhoCorasick::<u32>::with_values(
            atoms.iter().enumerate().map(|(i, a)| (*a, i as u32)),
        )
        .unwrap();
        let seeds = ExactSeedBitmap::from_atoms(atoms.iter().copied()).unwrap();

        let mut hay = vec![0xAAu8; 4096];
        hay[0..3].copy_from_slice(b"XYZ");
        hay[200..209].copy_from_slice(b"AlphaAtom");
        hay[204..213].copy_from_slice(b"Bravo1234"); // overlaps near AlphaAtom
        hay[4084..4096].copy_from_slice(b"TailBoundary");
        // Also place XYZ at exact last 3 bytes in a separate buffer
        let mut edge = [0x11u8; 64];
        edge[61..64].copy_from_slice(b"XYZ");

        for buf in [&hay[..], &edge[..]] {
            let mut expected: Vec<(u32, usize, usize)> = pma
                .find_overlapping_iter(buf)
                .map(|m| (m.value(), m.start(), m.end()))
                .collect();
            expected.sort_unstable();

            let mut windowed = Vec::new();
            seeds.for_each_active_window(buf, |ws, we| {
                for m in pma.find_overlapping_iter(&buf[ws..we]) {
                    windowed.push((m.value(), ws + m.start(), ws + m.end()));
                }
            });
            windowed.sort_unstable();
            assert_eq!(windowed, expected);
        }
    }

    #[test]
    fn radix_sort_matches_std_sort() {
        let mut seed = 0x1234_5678u32;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };

        for len in [0usize, 1, 127, 128, 129, 1024, 4096] {
            let mut a: Vec<u32> = (0..len).map(|_| next() & 0x00ff_ffff).collect();
            let mut b = a.clone();
            radix_sort_u32(&mut a);
            b.sort_unstable();
            assert_eq!(a, b);
        }

        // Large span > i32::MAX fallback
        let mut wide = vec![0u32; 256];
        for (i, v) in wide.iter_mut().enumerate() {
            *v = if i % 2 == 0 {
                u32::MAX - (i as u32)
            } else {
                i as u32
            };
        }
        let mut wide_expected = wide.clone();
        radix_sort_u32(&mut wide);
        wide_expected.sort_unstable();
        assert_eq!(wide, wide_expected);

        // usize variant
        let mut u: Vec<usize> = (0..500).rev().collect();
        let mut u_expected = u.clone();
        radix_sort_usize(&mut u);
        u_expected.sort_unstable();
        assert_eq!(u, u_expected);
    }
}
