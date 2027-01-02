//! Just enough PE + CLI metadata parsing to reach the ManifestResource rows of a
//! managed assembly. Self-contained: no AsmResolver, no dnlib, no .NET runtime.
//!
//! Adapted from the standalone `costura-decompressor` tool
//! (Simple-Costura-Decompressor/rust).

fn u16_at(d: &[u8], off: usize) -> Option<u16> {
    let b = d.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(d: &[u8], off: usize) -> Option<u32> {
    let b = d.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn u64_at(d: &[u8], off: usize) -> Option<u64> {
    let b = d.get(off..off.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(b);
    Some(u64::from_le_bytes(a))
}

fn cstr_at(d: &[u8], off: usize, limit: usize) -> Option<String> {
    let window = d.get(off..off.checked_add(limit)?)?;
    let nul = window.iter().position(|c| *c == 0)?;
    Some(String::from_utf8_lossy(&window[..nul]).into_owned())
}

#[derive(Clone, Debug)]
struct Section {
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_pointer: u32,
}

pub struct PeImage<'a> {
    pub data: &'a [u8],
    sections: Vec<Section>,
    size_of_headers: u32,
    dirs: Vec<(u32, u32)>,
}

/// CLI header fields we need: metadata root and the embedded resources blob.
#[derive(Clone, Copy, Debug)]
pub struct CliInfo {
    pub metadata_rva: u32,
    pub resources_rva: u32,
    pub resources_size: u32,
}

pub fn parse_image(data: &[u8]) -> Option<PeImage<'_>> {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return None;
    }
    let mut pe_off = u32_at(data, 0x3c)? as usize;
    let sig_ok = |o: usize| data.get(o..o + 4).map(|b| b == b"PE\0\0").unwrap_or(false);
    if !sig_ok(pe_off) {
        // Some protected files keep a wrong e_lfanew; scan the DOS stub instead.
        let limit = data.len().min(0x4000);
        pe_off = (0x40..limit.saturating_sub(4)).find(|&i| sig_ok(i))?;
    }

    let coff = pe_off + 4;
    let num_sections = u16_at(data, coff + 2)? as usize;
    let opt_size = u16_at(data, coff + 16)? as usize;
    let opt = coff + 20;
    let (num_dirs_off, dirs_off) = match u16_at(data, opt)? {
        0x10b => (opt + 92, opt + 96),
        0x20b => (opt + 108, opt + 112),
        _ => return None,
    };
    let size_of_headers = u32_at(data, opt + 60).unwrap_or(0);
    let num_dirs = u32_at(data, num_dirs_off).unwrap_or(0) as usize;

    let mut dirs = Vec::with_capacity(num_dirs.min(16));
    for i in 0..num_dirs.min(16) {
        let base = dirs_off + i * 8;
        match (u32_at(data, base), u32_at(data, base + 4)) {
            (Some(rva), Some(size)) => dirs.push((rva, size)),
            _ => break,
        }
    }

    let sec_table = opt + opt_size;
    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let base = sec_table + i * 40;
        let (Some(vsize), Some(va), Some(rsize), Some(rptr)) = (
            u32_at(data, base + 8),
            u32_at(data, base + 12),
            u32_at(data, base + 16),
            u32_at(data, base + 20),
        ) else {
            break;
        };
        sections.push(Section {
            virtual_size: vsize,
            virtual_address: va,
            raw_size: rsize,
            raw_pointer: rptr,
        });
    }
    if sections.is_empty() {
        return None;
    }
    Some(PeImage {
        data,
        sections,
        size_of_headers,
        dirs,
    })
}

impl PeImage<'_> {
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        if rva < self.size_of_headers && (rva as usize) < self.data.len() {
            return Some(rva as usize);
        }
        for s in &self.sections {
            let span = s.virtual_size.max(s.raw_size);
            if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span) {
                let delta = rva - s.virtual_address;
                if delta >= s.raw_size {
                    return None;
                }
                let off = s.raw_pointer.checked_add(delta)? as usize;
                return (off <= self.data.len()).then_some(off);
            }
        }
        None
    }

    /// The CLI header lives in data directory 14.
    pub fn cli_info(&self) -> Option<CliInfo> {
        let (cli_rva, _) = *self.dirs.get(14)?;
        if cli_rva == 0 {
            return None;
        }
        let off = self.rva_to_offset(cli_rva)?;
        Some(CliInfo {
            metadata_rva: u32_at(self.data, off + 8)?,
            resources_rva: u32_at(self.data, off + 24)?,
            resources_size: u32_at(self.data, off + 28)?,
        })
    }
}

// --- metadata tables -------------------------------------------------------

use crate::unpacker::costura::tables::{self, Coded, Col, SCHEMA};

#[derive(Clone, Copy, Default)]
struct Span {
    off: usize,
    len: usize,
}

impl Span {
    fn end(&self) -> usize {
        self.off.saturating_add(self.len)
    }
    fn get<'a>(&self, data: &'a [u8]) -> &'a [u8] {
        data.get(self.off..self.end().min(data.len())).unwrap_or(&[])
    }
}

/// One embedded manifest resource, still inside the CLI resources blob.
#[derive(Clone, Debug)]
pub struct ResourceEntry {
    pub name: String,
    /// Offset inside the CLI resources blob.
    pub offset: u32,
}

pub struct Metadata<'a> {
    pub data: &'a [u8],
    strings: Span,
    tables: Span,
    rows: [u32; 64],
    str_idx: usize,
    guid_idx: usize,
    blob_idx: usize,
    rows_start: usize,
}

impl<'a> Metadata<'a> {
    /// `None` when the image has no usable metadata (`BSJB` root / `#~` stream).
    pub fn of_image(image: &PeImage<'a>) -> Option<Self> {
        let cli = image.cli_info()?;
        if cli.metadata_rva == 0 {
            return None;
        }
        let root = image.rva_to_offset(cli.metadata_rva)?;
        Self::parse(image.data, root)
    }

    fn parse(data: &'a [u8], root: usize) -> Option<Self> {
        if u32_at(data, root)? != 0x424a_5342 {
            return None;
        }
        let ver_len = u32_at(data, root + 12)? as usize;
        let mut pos = root + 16 + ver_len;
        let _flags = u16_at(data, pos)?;
        let stream_count = u16_at(data, pos + 2)? as usize;
        pos += 4;

        let (mut tables, mut strings) = (Span::default(), Span::default());
        for _ in 0..stream_count.min(64) {
            let off = u32_at(data, pos)? as usize;
            let len = u32_at(data, pos + 4)? as usize;
            let name = cstr_at(data, pos + 8, 32)?;
            pos += 8 + (name.len() + 1 + 3) / 4 * 4;
            let span = Span {
                off: root + off,
                len,
            };
            match name.as_str() {
                "#~" | "#-" => tables = span,
                "#Strings" => strings = span,
                _ => {}
            }
        }
        if tables.len == 0 {
            return None;
        }

        let t = tables.get(data);
        if t.len() < 24 {
            return None;
        }
        let heap_sizes = t[6];
        let valid = u64_at(t, 8)?;
        let mut p = 24usize;
        let mut rows = [0u32; 64];
        for (i, slot) in rows.iter_mut().enumerate() {
            if valid & (1u64 << i) != 0 {
                *slot = u32_at(t, p)?;
                p += 4;
            }
        }
        if heap_sizes & 0x40 != 0 {
            p += 4;
        }
        Some(Metadata {
            data,
            strings,
            tables,
            rows,
            str_idx: if heap_sizes & 0x01 != 0 { 4 } else { 2 },
            guid_idx: if heap_sizes & 0x02 != 0 { 4 } else { 2 },
            blob_idx: if heap_sizes & 0x04 != 0 { 4 } else { 2 },
            rows_start: p,
        })
    }

    fn col_size(&self, col: Col) -> usize {
        match col {
            Col::U8 => 1,
            Col::U16 => 2,
            Col::U32 => 4,
            Col::Str => self.str_idx,
            Col::Guid => self.guid_idx,
            Col::Blob => self.blob_idx,
            Col::Idx(t) => {
                if self.rows.get(t).copied().unwrap_or(0) >= 0x1_0000 {
                    4
                } else {
                    2
                }
            }
            Col::C(coded) => {
                let max = coded
                    .tables()
                    .iter()
                    .map(|t| self.rows.get(*t).copied().unwrap_or(0))
                    .max()
                    .unwrap_or(0);
                if max >= (1u32 << (16 - coded.tag_bits())) {
                    4
                } else {
                    2
                }
            }
        }
    }

    fn row_size(&self, table: usize) -> usize {
        SCHEMA
            .get(table)
            .map(|cols| cols.iter().map(|c| self.col_size(*c)).sum())
            .unwrap_or(0)
    }

    fn table_offset(&self, table: usize) -> Option<usize> {
        let stream = self.tables.get(self.data);
        let mut off = self.rows_start;
        for t in 0..table {
            let count = self.rows.get(t).copied().unwrap_or(0) as usize;
            if count == 0 {
                continue;
            }
            let size = self.row_size(t);
            if size == 0 {
                return None;
            }
            off = off.checked_add(size.checked_mul(count)?)?;
        }
        (off <= stream.len()).then_some(off)
    }

    fn string(&self, index: usize) -> String {
        let heap = self.strings.get(self.data);
        match heap.get(index..) {
            Some(rest) => {
                let end = rest.iter().position(|c| *c == 0).unwrap_or(rest.len());
                String::from_utf8_lossy(&rest[..end]).into_owned()
            }
            None => String::new(),
        }
    }

    /// Embedded manifest resources (Implementation column is null: stored here).
    pub fn resource_entries(&self) -> Vec<ResourceEntry> {
        let mut out = Vec::new();
        let Some(base) = self.table_offset(tables::MANIFESTRESOURCE) else {
            return out;
        };
        let stream = self.tables.get(self.data);
        let row_size = self.row_size(tables::MANIFESTRESOURCE);
        let count = self.rows[tables::MANIFESTRESOURCE] as usize;
        let impl_off = 8 + self.str_idx;
        let impl_size = self.col_size(Col::C(Coded::Implementation));

        for i in 0..count {
            let row = base + i * row_size;
            let Some(offset) = u32_at(stream, row) else {
                break;
            };
            let name_idx = if self.str_idx == 4 {
                u32_at(stream, row + 8).unwrap_or(0) as usize
            } else {
                u16_at(stream, row + 8).unwrap_or(0) as usize
            };
            let impl_idx = if impl_size == 4 {
                u32_at(stream, row + impl_off).unwrap_or(0)
            } else {
                u16_at(stream, row + impl_off).unwrap_or(0) as u32
            };
            if impl_idx != 0 {
                continue; // lives in another file of a multi-file assembly
            }
            out.push(ResourceEntry {
                name: self.string(name_idx),
                offset,
            });
        }
        out
    }
}
