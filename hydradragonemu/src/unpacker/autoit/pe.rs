//! The little bit of PE parsing EA06 needs: walk the resource directory to the
//! `RT_RCDATA` / `"SCRIPT"` entry and return its bytes.

const DIR_RESOURCE: usize = 2;
const RT_RCDATA: u32 = 10;

fn u16_at(d: &[u8], off: usize) -> Option<u16> {
    d.get(off..off.checked_add(2)?)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(d: &[u8], off: usize) -> Option<u32> {
    d.get(off..off.checked_add(4)?)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

struct Image<'a> {
    data: &'a [u8],
    sections: Vec<(u32, u32, u32, u32)>, // (va, vsize, raw_ptr, raw_size)
    size_of_headers: u32,
    res_rva: u32,
    res_size: u32,
}

impl<'a> Image<'a> {
    fn parse(data: &'a [u8]) -> Option<Self> {
        if &data[0..2] != b"MZ" {
            return None;
        }
        let pe = u32_at(data, 0x3c)? as usize;
        if data.get(pe..pe + 4)? != b"PE\0\0" {
            return None;
        }
        let nsec = u16_at(data, pe + 6)? as usize;
        let opt_size = u16_at(data, pe + 20)? as usize;
        let opt = pe + 24;
        let magic = u16_at(data, opt)?;
        let size_of_headers = u32_at(data, opt + 60).unwrap_or(0);
        let dirs = if magic == 0x20b { opt + 112 } else { opt + 96 };
        let res = dirs + DIR_RESOURCE * 8;
        let res_rva = u32_at(data, res)?;
        let res_size = u32_at(data, res + 4)?;

        let mut sections = Vec::new();
        let sec_table = opt + opt_size;
        for i in 0..nsec {
            let b = sec_table + i * 40;
            sections.push((
                u32_at(data, b + 12)?, // VirtualAddress
                u32_at(data, b + 8)?,  // VirtualSize
                u32_at(data, b + 20)?, // PointerToRawData
                u32_at(data, b + 16)?, // SizeOfRawData
            ));
        }
        Some(Image {
            data,
            sections,
            size_of_headers,
            res_rva,
            res_size,
        })
    }

    fn off(&self, rva: u32) -> Option<usize> {
        if rva < self.size_of_headers {
            return Some(rva as usize);
        }
        for (va, vsize, raw, rsize) in &self.sections {
            let span = (*vsize).max(*rsize);
            if rva >= *va && rva < va.saturating_add(span) {
                let delta = rva - va;
                if delta >= *rsize {
                    return None;
                }
                return Some((raw + delta) as usize);
            }
        }
        None
    }

    /// Named directory entries are stored before the id-keyed ones.
    fn dir_entries(&self, off: usize) -> Vec<(u32, u32)> {
        let named = u16_at(self.data, off + 12).unwrap_or(0) as usize;
        let ids = u16_at(self.data, off + 14).unwrap_or(0) as usize;
        let mut out = Vec::with_capacity(named + ids);
        for i in 0..(named + ids).min(4096) {
            let b = off + 16 + i * 8;
            match (u32_at(self.data, b), u32_at(self.data, b + 4)) {
                (Some(name), Some(ptr)) => out.push((name, ptr)),
                _ => break,
            }
        }
        out
    }

    fn name_of(&self, name_field: u32) -> Option<String> {
        if name_field & 0x8000_0000 == 0 {
            return None; // an id, not a name
        }
        let off = self.off(self.res_rva + (name_field & 0x7FFF_FFFF))?;
        let len = u16_at(self.data, off)? as usize;
        let bytes = self.data.get(off + 2..off + 2 + len * 2)?;
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(String::from_utf16_lossy(&units))
    }

    fn script_resource(&self) -> Option<(u32, u32)> {
        if self.res_rva == 0 || self.res_size == 0 {
            return None;
        }
        let root_off = self.off(self.res_rva)?;
        let mut rcdata = None;
        for (name, ptr) in self.dir_entries(root_off) {
            if name & 0x8000_0000 == 0 && name == RT_RCDATA {
                rcdata = Some(self.off(self.res_rva + (ptr & 0x7FFF_FFFF))?);
                break;
            }
        }
        let rcdata_off = rcdata?;
        for (name, ptr) in self.dir_entries(rcdata_off) {
            if self.name_of(name).as_deref() == Some("SCRIPT") {
                let dir_off = self.off(self.res_rva + (ptr & 0x7FFF_FFFF))?;
                let first = self.dir_entries(dir_off).into_iter().next()?;
                let data_entry = self.off(self.res_rva + (first.1 & 0x7FFF_FFFF))?;
                let rva = u32_at(self.data, data_entry)?;
                let size = u32_at(self.data, data_entry + 4)?;
                return Some((rva, size));
            }
        }
        None
    }
}

/// The `SCRIPT` RT_RCDATA resource of an EA06 executable.
pub fn script_resource(data: &[u8]) -> Option<Vec<u8>> {
    let img = Image::parse(data)?;
    let (rva, size) = img.script_resource()?;
    let off = img.off(rva)?;
    Some(data.get(off..off + size as usize)?.to_vec())
}

/// Data past the last section (pefile's `get_overlay`): some builders store the
/// compiled script there instead of in a resource (AutoIt-Ripper PR #17).
pub fn overlay(data: &[u8]) -> Option<&[u8]> {
    let img = Image::parse(data)?;
    let end = img
        .sections
        .iter()
        .map(|(_, _, raw, rsize)| (*raw as usize).saturating_add(*rsize as usize))
        .max()?;
    if end >= data.len() {
        return None;
    }
    Some(&data[end..])
}
