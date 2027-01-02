//! Fody/Costura (and other resource-bundler) extraction, statically.
//!
//! A Costura-packed .NET assembly keeps its dependency DLLs as embedded manifest
//! resources named `costura.<file>.dll.compressed` (raw DEFLATE) or
//! `costura.<file>.dll` (stored). The loader stub only unpacks them in memory at
//! startup, so a file scanner never sees them: they are carved here instead, with
//! no .NET runtime and no emulation.
//!
//! The PE header, CLI header and metadata `#~` table stream are parsed directly
//! (`dotnet`), then every Costura resource is inflated and handed back.

pub mod dotnet;
mod tables;

use std::io::Read;

use dotnet::{Metadata, ResourceEntry, parse_image};

/// How many Costura members to hand back at most; a heavily bundled app can
/// carry dozens, and the caller scans each of them.
pub const MAX_MEMBERS: usize = 8;
/// Cap on a single inflated member (a 200 MB "DLL" is not a DLL).
pub const MAX_MEMBER_BYTES: usize = 64 * 1024 * 1024;

/// One extracted embedded assembly.
#[derive(Clone, Debug)]
pub struct Member {
    /// File name with the `costura.` prefix and `.compressed` suffix removed.
    pub name: String,
    pub data: Vec<u8>,
    /// True when the payload was DEFLATE-compressed in the resource.
    pub compressed: bool,
}

/// What a file carries, without inflating anything yet.
#[derive(Clone, Debug, Default)]
pub struct Manifest {
    /// Costura resource names (`costura.foo.dll.compressed`, ...).
    pub members: Vec<String>,
    /// Other embedded resource names, for reporting.
    pub others: Vec<String>,
}

impl Manifest {
    pub fn is_costura(&self) -> bool {
        !self.members.is_empty()
    }
}

/// Costura resource name -> output file name.
///
/// `costura.foo.dll.compressed` -> (`foo.dll`, true)
/// `costura.foo.dll`            -> (`foo.dll`, false)
pub fn classify(name: &str) -> Option<(String, bool)> {
    let lower = name.to_ascii_lowercase();
    if !lower.starts_with("costura.") {
        return None;
    }
    let rest = &name["costura.".len()..];
    if rest.is_empty() {
        return None;
    }
    let (inner, compressed) = match lower.strip_suffix(".compressed") {
        Some(_) => (&rest[..rest.len() - ".compressed".len()], true),
        None => (rest, false),
    };
    if inner.is_empty() {
        return None;
    }
    // Never let a crafted name escape into a path.
    let clean = inner.replace(['/', '\\'], "_").trim_matches('.').to_string();
    Some((clean, compressed))
}

/// Read the manifest of a file: does it bundle Costura resources?
pub fn manifest(data: &[u8]) -> Manifest {
    let mut out = Manifest::default();
    let Some(image) = parse_image(data) else {
        return out;
    };
    let Some(meta) = Metadata::of_image(&image) else {
        return out;
    };
    for entry in meta.resource_entries() {
        match classify(&entry.name) {
            Some((file, _)) if !file.is_empty() => out.members.push(entry.name),
            _ => out.others.push(entry.name),
        }
    }
    out
}

/// Cheap check: does this file carry Costura resources?
pub fn is_costura(data: &[u8]) -> bool {
    manifest(data).is_costura()
}

/// Extract every Costura member of a file. Returns an empty list when the file is
/// not a managed image or carries no Costura resources, so it is safe to call on
/// any PE.
pub fn unpack(data: &[u8]) -> Vec<Member> {
    unpack_limited(data, MAX_MEMBERS)
}

/// As [`unpack`], handing back at most `limit` members.
pub fn unpack_limited(data: &[u8], limit: usize) -> Vec<Member> {
    let Some(image) = parse_image(data) else {
        return Vec::new();
    };
    let Some(meta) = Metadata::of_image(&image) else {
        return Vec::new();
    };
    let entries = meta.resource_entries();
    if entries.is_empty() {
        return Vec::new();
    }
    let carved = carve(&image, &entries);

    let mut out: Vec<Member> = Vec::new();
    for (name, raw) in carved {
        let Some((file, compressed)) = classify(&name) else {
            continue;
        };
        if raw.is_empty() {
            continue;
        }
        let payload = if compressed {
            match inflate(&raw) {
                Some(d) => d,
                None => continue,
            }
        } else {
            raw
        };
        if payload.is_empty() || payload.len() > MAX_MEMBER_BYTES {
            continue;
        }
        out.push(Member {
            name: file,
            data: payload,
            compressed,
        });
        if out.len() >= limit {
            break;
        }
    }
    out
}

/// Carve the embedded resources out of the CLI resources blob. Each resource is
/// prefixed with its own `u32` length and the entries are laid out in offset
/// order, so the next entry bounds the previous one.
fn carve(image: &dotnet::PeImage<'_>, entries: &[ResourceEntry]) -> Vec<(String, Vec<u8>)> {
    let Some(cli) = image.cli_info() else {
        return Vec::new();
    };
    if cli.resources_rva == 0 || cli.resources_size == 0 {
        return Vec::new();
    }
    let Some(blob_off) = image.rva_to_offset(cli.resources_rva) else {
        return Vec::new();
    };
    let blob_end = blob_off
        .saturating_add(cli.resources_size as usize)
        .min(image.data.len());
    if blob_off >= blob_end {
        return Vec::new();
    }

    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by_key(|i| entries[*i].offset);

    let mut out = Vec::with_capacity(entries.len());
    for (pos, idx) in order.iter().enumerate() {
        let entry = &entries[*idx];
        let start = blob_off.saturating_add(entry.offset as usize);
        let region_end = order
            .get(pos + 1)
            .map(|n| blob_off.saturating_add(entries[*n].offset as usize))
            .unwrap_or(blob_end)
            .min(blob_end);
        if start >= region_end {
            continue;
        }
        let region = &image.data[start..region_end];
        let len = region
            .first_chunk::<4>()
            .map(|b| u32::from_le_bytes(*b) as usize)
            .filter(|len| *len + 4 <= region.len());
        let payload = match len {
            Some(len) => region[4..4 + len].to_vec(),
            None => region.to_vec(),
        };
        out.push((entry.name.clone(), payload));
    }
    out
}

/// Raw DEFLATE, with zlib/gzip wrappers tried as a fallback (a few bundlers wrap
/// the stream).
pub fn inflate(data: &[u8]) -> Option<Vec<u8>> {
    for attempt in 0..3 {
        let mut out = Vec::new();
        let ok = match attempt {
            0 => flate2::read::DeflateDecoder::new(data).read_to_end(&mut out),
            1 => flate2::read::ZlibDecoder::new(data).read_to_end(&mut out),
            _ => flate2::read::GzDecoder::new(data).read_to_end(&mut out),
        };
        if ok.is_ok() && !out.is_empty() {
            return Some(out);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_costura_names() {
        assert_eq!(
            classify("costura.newtonsoft.json.dll.compressed"),
            Some(("newtonsoft.json.dll".into(), true))
        );
        assert_eq!(classify("costura.foo.dll"), Some(("foo.dll".into(), false)));
        assert_eq!(classify("app.resources"), None);
        assert_eq!(classify("costura."), None);
        let (name, _) = classify("costura.../..\\evil.dll.compressed").unwrap();
        assert!(!name.contains('/') && !name.contains('\\'));
    }

    #[test]
    fn non_pe_is_ignored() {
        assert!(unpack(b"not a pe file at all").is_empty());
        assert!(manifest(b"MZ").members.is_empty());
    }
}
