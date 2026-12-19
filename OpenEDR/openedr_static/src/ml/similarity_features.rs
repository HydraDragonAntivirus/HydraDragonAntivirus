//! Lightweight feature vector for supervised similarity hashing.
//!
//! Separate from the PE classifier vector (`pe_combined.rs`): a similarity hash is a
//! different model with different feature subsets (structure, byte content, strings,
//! APIs/URLs), trained on labeled pairs rather than on file verdicts. Every feature
//! here is cheap to compute from raw bytes without emulation, unpacking or the heavy
//! PE feature extractor.
//!
//! The vector is partitioned into four groups. The Python trainer can fit one hash
//! mapping per group (or any explicit subset), so one mapping can focus on PE
//! structure while another focuses on ASCII strings or APIs/URLs. The exact same
//! extractor is used by `pe_feature_dump --similarity` for training and by
//! `multron_server_rs` at pre-detect time.
//!
//! Scanning is bounded (`SIMILARITY_SCAN_BYTES`), log-scaled where counts can grow
//! large, and completely deterministic. Malformed or non-PE files never panic and
//! simply zero the PE-only features.

use std::collections::HashSet;

/// Length of the similarity feature vector (structure + content + strings + api/url).
pub const SIMILARITY_FEATURE_COUNT: usize = 28 + 20 + 33 + 71;

/// Bytes inspected for byte statistics and string/token extraction.
pub const SIMILARITY_SCAN_BYTES: usize = 16 * 1024 * 1024;

/// Feature-group boundaries in the vector.
pub const STRUCTURE_RANGE: std::ops::Range<usize> = 0..28;
pub const CONTENT_RANGE: std::ops::Range<usize> = 28..48;
pub const STRINGS_RANGE: std::ops::Range<usize> = 48..81;
pub const API_URL_RANGE: std::ops::Range<usize> = 81..152;

/// Named feature subsets; the trainer maps one supervised hash per subset by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SimilarityFeatureGroup {
    Structure,
    Content,
    Strings,
    ApiUrl,
}

impl SimilarityFeatureGroup {
    pub const ALL: [SimilarityFeatureGroup; 4] = [
        SimilarityFeatureGroup::Structure,
        SimilarityFeatureGroup::Content,
        SimilarityFeatureGroup::Strings,
        SimilarityFeatureGroup::ApiUrl,
    ];

    pub fn name(self) -> &'static str {
        match self {
            SimilarityFeatureGroup::Structure => "structure",
            SimilarityFeatureGroup::Content => "content",
            SimilarityFeatureGroup::Strings => "strings",
            SimilarityFeatureGroup::ApiUrl => "api_url",
        }
    }

    pub fn range(self) -> std::ops::Range<usize> {
        match self {
            SimilarityFeatureGroup::Structure => STRUCTURE_RANGE,
            SimilarityFeatureGroup::Content => CONTENT_RANGE,
            SimilarityFeatureGroup::Strings => STRINGS_RANGE,
            SimilarityFeatureGroup::ApiUrl => API_URL_RANGE,
        }
    }
}

/// Feature names in vector order. This array length is checked by tests.
pub const SIMILARITY_FEATURE_NAMES: [&str; SIMILARITY_FEATURE_COUNT] = [
    // ---- structure (0..28)
    "pe_is_pe",
    "pe_is_64bit",
    "pe_is_dll",
    "pe_is_dotnet",
    "pe_has_signature",
    "pe_subsystem",
    "pe_dll_characteristics",
    "pe_section_count",
    "pe_sections_exec",
    "pe_sections_write",
    "pe_sections_exec_write",
    "pe_sections_named_standard",
    "pe_section_entropy_mean",
    "pe_section_entropy_max",
    "pe_section_entropy_min",
    "pe_sections_high_entropy",
    "pe_overlay_ratio",
    "pe_overlay_size",
    "pe_import_dll_count",
    "pe_import_func_count",
    "pe_import_ordinal_count",
    "pe_export_count",
    "pe_resource_present",
    "pe_resource_size",
    "pe_debug_count",
    "pe_tls_present",
    "pe_reloc_table_size",
    "pe_clr_size",
    // ---- content (28..48)
    "content_size",
    "content_entropy",
    "content_printable_ratio",
    "content_zero_ratio",
    "content_high_ratio",
    "content_letter_ratio",
    "content_digit_ratio",
    "content_space_ratio",
    "content_distinct_bytes",
    "content_chunk_entropy_mean",
    "content_chunk_entropy_std",
    "content_chunk_entropy_max",
    "content_byte_bin_0",
    "content_byte_bin_1",
    "content_byte_bin_2",
    "content_byte_bin_3",
    "content_byte_bin_4",
    "content_byte_bin_5",
    "content_byte_bin_6",
    "content_byte_bin_7",
    // ---- strings (48..81)
    "strings_ascii_count",
    "strings_utf16_count",
    "strings_ascii_chars",
    "strings_utf16_chars",
    "strings_ascii_mean_len",
    "strings_utf16_mean_len",
    "strings_ascii_ratio",
    "strings_registry_count",
    "strings_path_count",
    "strings_ascii_token_bin_0",
    "strings_ascii_token_bin_1",
    "strings_ascii_token_bin_2",
    "strings_ascii_token_bin_3",
    "strings_ascii_token_bin_4",
    "strings_ascii_token_bin_5",
    "strings_ascii_token_bin_6",
    "strings_ascii_token_bin_7",
    "strings_ascii_token_bin_8",
    "strings_ascii_token_bin_9",
    "strings_ascii_token_bin_10",
    "strings_ascii_token_bin_11",
    "strings_ascii_token_bin_12",
    "strings_ascii_token_bin_13",
    "strings_ascii_token_bin_14",
    "strings_ascii_token_bin_15",
    "strings_utf16_token_bin_0",
    "strings_utf16_token_bin_1",
    "strings_utf16_token_bin_2",
    "strings_utf16_token_bin_3",
    "strings_utf16_token_bin_4",
    "strings_utf16_token_bin_5",
    "strings_utf16_token_bin_6",
    "strings_utf16_token_bin_7",
    // ---- api / url (81..152)
    "api_import_dll_unique",
    "api_import_func_unique",
    "api_import_func_ratio",
    "api_import_func_bin_0",
    "api_import_func_bin_1",
    "api_import_func_bin_2",
    "api_import_func_bin_3",
    "api_import_func_bin_4",
    "api_import_func_bin_5",
    "api_import_func_bin_6",
    "api_import_func_bin_7",
    "api_import_func_bin_8",
    "api_import_func_bin_9",
    "api_import_func_bin_10",
    "api_import_func_bin_11",
    "api_import_func_bin_12",
    "api_import_func_bin_13",
    "api_import_func_bin_14",
    "api_import_func_bin_15",
    "api_import_func_bin_16",
    "api_import_func_bin_17",
    "api_import_func_bin_18",
    "api_import_func_bin_19",
    "api_import_func_bin_20",
    "api_import_func_bin_21",
    "api_import_func_bin_22",
    "api_import_func_bin_23",
    "api_import_func_bin_24",
    "api_import_func_bin_25",
    "api_import_func_bin_26",
    "api_import_func_bin_27",
    "api_import_func_bin_28",
    "api_import_func_bin_29",
    "api_import_func_bin_30",
    "api_import_func_bin_31",
    "api_import_dll_bin_0",
    "api_import_dll_bin_1",
    "api_import_dll_bin_2",
    "api_import_dll_bin_3",
    "api_import_dll_bin_4",
    "api_import_dll_bin_5",
    "api_import_dll_bin_6",
    "api_import_dll_bin_7",
    "url_count",
    "url_https_ratio",
    "url_ip_host_count",
    "url_unique_host_count",
    "url_host_bin_0",
    "url_host_bin_1",
    "url_host_bin_2",
    "url_host_bin_3",
    "url_host_bin_4",
    "url_host_bin_5",
    "url_host_bin_6",
    "url_host_bin_7",
    "url_host_bin_8",
    "url_host_bin_9",
    "url_host_bin_10",
    "url_host_bin_11",
    "url_host_bin_12",
    "url_host_bin_13",
    "url_host_bin_14",
    "url_host_bin_15",
    "url_path_bin_0",
    "url_path_bin_1",
    "url_path_bin_2",
    "url_path_bin_3",
    "url_path_bin_4",
    "url_path_bin_5",
    "url_path_bin_6",
    "url_path_bin_7",
];

pub fn similarity_feature_names() -> &'static [&'static str] {
    &SIMILARITY_FEATURE_NAMES
}

/// Index of a named feature in the similarity vector.
pub fn similarity_feature_index(name: &str) -> Option<usize> {
    SIMILARITY_FEATURE_NAMES.iter().position(|n| *n == name)
}

/// The feature indices of a named group (in vector order).
pub fn similarity_group_indices(group: SimilarityFeatureGroup) -> Vec<usize> {
    group.range().collect()
}

const MAX_STRINGS_PER_KIND: usize = 100_000;
const MAX_TOKENS: usize = 400_000;
const MAX_URLS: usize = 4096;
const MAX_UNIQUE_HOSTS: usize = 8192;
const MAX_IMPORT_DLLS: usize = 512;
const MAX_IMPORT_FUNCS: usize = 8192;
const MAX_SECTIONS: usize = 96;
const SECTION_ENTROPY_BYTES: usize = 4 * 1024 * 1024;

/// Extract the lightweight similarity feature vector from raw file bytes.
pub fn extract_similarity_features(data: &[u8]) -> [f32; SIMILARITY_FEATURE_COUNT] {
    let scan = &data[..data.len().min(SIMILARITY_SCAN_BYTES)];
    let pe = pe_summary(data);

    let mut v = [0f32; SIMILARITY_FEATURE_COUNT];

    // ---- structure
    let s = STRUCTURE_RANGE.start;
    v[s] = pe.is_pe as u8 as f32;
    v[s + 1] = pe.is_64bit as u8 as f32;
    v[s + 2] = pe.is_dll as u8 as f32;
    v[s + 3] = pe.is_dotnet as u8 as f32;
    v[s + 4] = pe.has_signature as u8 as f32;
    v[s + 5] = pe.subsystem as f32;
    v[s + 6] = ln1p(pe.dll_characteristics as f64) as f32;
    v[s + 7] = ln1p(pe.section_count as f64) as f32;
    v[s + 8] = ln1p(pe.sections_exec as f64) as f32;
    v[s + 9] = ln1p(pe.sections_write as f64) as f32;
    v[s + 10] = ln1p(pe.sections_exec_write as f64) as f32;
    v[s + 11] = ln1p(pe.sections_named_standard as f64) as f32;
    v[s + 12] = pe.sec_entropy_mean as f32;
    v[s + 13] = pe.sec_entropy_max as f32;
    v[s + 14] = pe.sec_entropy_min as f32;
    v[s + 15] = ln1p(pe.sections_high_entropy as f64) as f32;
    v[s + 16] = pe.overlay_ratio;
    v[s + 17] = ln1p(pe.overlay_size as f64) as f32;
    v[s + 18] = ln1p(pe.import_dll_count as f64) as f32;
    v[s + 19] = ln1p(pe.import_func_count as f64) as f32;
    v[s + 20] = ln1p(pe.import_ordinal_count as f64) as f32;
    v[s + 21] = ln1p(pe.export_count as f64) as f32;
    v[s + 22] = pe.resource_present as u8 as f32;
    v[s + 23] = ln1p(pe.resource_size as f64) as f32;
    v[s + 24] = ln1p(pe.debug_count as f64) as f32;
    v[s + 25] = pe.tls_present as u8 as f32;
    v[s + 26] = ln1p(pe.reloc_table_size as f64) as f32;
    v[s + 27] = ln1p(pe.clr_size as f64) as f32;

    // ---- content stats
    let c = CONTENT_RANGE.start;
    let (ratios, byte_bins) = byte_stats(scan);
    v[c] = ln1p(data.len() as f64) as f32;
    v[c + 1] = ratios.entropy as f32;
    v[c + 2] = ratios.printable as f32;
    v[c + 3] = ratios.zero as f32;
    v[c + 4] = ratios.high as f32;
    v[c + 5] = ratios.letter as f32;
    v[c + 6] = ratios.digit as f32;
    v[c + 7] = ratios.space as f32;
    v[c + 8] = ratios.distinct as f32;
    let (mean, std, max) = chunk_entropy_stats(scan);
    v[c + 9] = mean as f32;
    v[c + 10] = std as f32;
    v[c + 11] = max as f32;
    for (i, x) in byte_bins.iter().enumerate() {
        v[c + 12 + i] = *x as f32;
    }

    // ---- strings + URLs
    let mut str_acc = StringAccumulator::default();
    scan_strings(scan, &mut str_acc);

    let t = STRINGS_RANGE.start;
    let ascii_count = str_acc.ascii_count as u64;
    let utf16_count = str_acc.utf16_count as u64;
    let total_strings = ascii_count + utf16_count;
    v[t] = ln1p(ascii_count as f64) as f32;
    v[t + 1] = ln1p(utf16_count as f64) as f32;
    v[t + 2] = ln1p(str_acc.ascii_chars as f64) as f32;
    v[t + 3] = ln1p(str_acc.utf16_chars as f64) as f32;
    v[t + 4] = if ascii_count > 0 {
        str_acc.ascii_chars as f32 / ascii_count as f32
    } else {
        0.0
    };
    v[t + 5] = if utf16_count > 0 {
        str_acc.utf16_chars as f32 / utf16_count as f32
    } else {
        0.0
    };
    v[t + 6] = if total_strings > 0 {
        ascii_count as f32 / total_strings as f32
    } else {
        0.0
    };
    v[t + 7] = ln1p(str_acc.registry_count as f64) as f32;
    v[t + 8] = ln1p(str_acc.path_count as f64) as f32;
    for (i, count) in str_acc.ascii_token_bins.iter().enumerate() {
        v[t + 9 + i] = ln1p(*count as f64) as f32;
    }
    for (i, count) in str_acc.utf16_token_bins.iter().enumerate() {
        v[t + 25 + i] = ln1p(*count as f64) as f32;
    }

    // ---- api / url
    let a = API_URL_RANGE.start;
    v[a] = ln1p(pe.import_dll_unique as f64) as f32;
    v[a + 1] = ln1p(pe.import_func_unique as f64) as f32;
    v[a + 2] = if pe.import_func_count > 0 {
        pe.import_func_unique as f32 / pe.import_func_count as f32
    } else {
        0.0
    };
    for (i, count) in pe.import_func_bins.iter().enumerate() {
        v[a + 3 + i] = ln1p(*count as f64) as f32;
    }
    for (i, count) in pe.import_dll_bins.iter().enumerate() {
        v[a + 35 + i] = ln1p(*count as f64) as f32;
    }
    let urls = &str_acc.urls;
    v[a + 43] = ln1p(urls.count as f64) as f32;
    v[a + 44] = if urls.count > 0 {
        urls.https as f32 / urls.count as f32
    } else {
        0.0
    };
    v[a + 45] = ln1p(urls.ip_hosts as f64) as f32;
    v[a + 46] = ln1p(urls.unique_hosts.len() as f64) as f32;
    for (i, count) in urls.host_bins.iter().enumerate() {
        v[a + 47 + i] = ln1p(*count as f64) as f32;
    }
    for (i, count) in urls.path_bins.iter().enumerate() {
        v[a + 63 + i] = ln1p(*count as f64) as f32;
    }

    v
}

// --------------------------------------------------------------------- PE summary

#[derive(Default)]
struct PeSummary {
    is_pe: bool,
    is_64bit: bool,
    is_dll: bool,
    is_dotnet: bool,
    has_signature: bool,
    subsystem: u16,
    dll_characteristics: u16,
    section_count: u16,
    sections_exec: u32,
    sections_write: u32,
    sections_exec_write: u32,
    sections_named_standard: u32,
    sec_entropy_mean: f64,
    sec_entropy_max: f64,
    sec_entropy_min: f64,
    sections_high_entropy: u32,
    overlay_ratio: f32,
    overlay_size: u64,
    import_dll_count: u32,
    import_func_count: u32,
    import_ordinal_count: u32,
    export_count: u32,
    resource_present: bool,
    resource_size: u32,
    debug_count: u32,
    tls_present: bool,
    reloc_table_size: u32,
    clr_size: u32,
    import_dll_bins: [u32; 8],
    import_func_bins: [u32; 32],
    import_dll_unique: u32,
    import_func_unique: u32,
}

#[derive(Clone, Copy, Default)]
struct SecInfo {
    va: u32,
    vsize: u32,
    raw_size: u32,
    raw_ptr: u32,
}

fn rd16(data: &[u8], off: usize) -> Option<u16> {
    let s = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn rd32(data: &[u8], off: usize) -> Option<u32> {
    let s = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn rd64(data: &[u8], off: usize) -> Option<u64> {
    let s = data.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn pe_summary(data: &[u8]) -> PeSummary {
    let mut out = PeSummary::default();
    if data.len() < 0x40 || &data[..2] != b"MZ" {
        return out;
    }
    let Some(pe_off) = rd32(data, 0x3c).map(|x| x as usize) else {
        return out;
    };
    if pe_off.checked_add(24).is_none_or(|e| e > data.len()) || &data[pe_off..pe_off + 4] != b"PE\0\0" {
        return out;
    }
    let coff = pe_off + 4;
    let Some(machine) = rd16(data, coff) else { return out };
    if machine == 0 {
        return out;
    }
    let Some(num_sections) = rd16(data, coff + 2) else { return out };
    let Some(coff_chars) = rd16(data, coff + 18) else { return out };
    let Some(opt_size) = rd16(data, coff + 16).map(|x| x as usize) else {
        return out;
    };
    let opt = pe_off + 24;
    let Some(magic) = rd16(data, opt) else { return out };
    if magic != 0x10b && magic != 0x20b {
        return out;
    }
    let is_64 = magic == 0x20b;
    let Some(subsystem) = rd16(data, opt + 68) else { return out };
    let Some(dll_chars) = rd16(data, opt + 70) else { return out };
    let dirs_rel = if is_64 { 112usize } else { 96usize };
    let num_dirs = rd32(data, opt + dirs_rel - 4).unwrap_or(0).min(16) as usize;
    let dirs_off = opt + dirs_rel;
    let dir = |i: usize| -> (u32, u32) {
        if i >= num_dirs {
            return (0, 0);
        }
        let o = dirs_off + i * 8;
        (rd32(data, o).unwrap_or(0), rd32(data, o + 4).unwrap_or(0))
    };

    out.is_pe = true;
    out.is_64bit = is_64;
    out.is_dll = (coff_chars & 0x2000) != 0;
    out.subsystem = subsystem;
    out.dll_characteristics = dll_chars;
    out.section_count = num_sections;

    // Sections.
    let sec_table = opt + opt_size;
    let n_sec = (num_sections as usize).min(MAX_SECTIONS);
    let mut sections: Vec<SecInfo> = Vec::with_capacity(n_sec);
    let mut max_end = 0usize;
    let mut entropy_sum = 0.0f64;
    let mut entropy_n = 0u32;
    let mut entropy_min = f64::MAX;
    let mut entropy_max = 0.0f64;
    for i in 0..n_sec {
        let s = sec_table + i * 40;
        let Some(raw_size) = rd32(data, s + 16) else { break };
        let Some(raw_ptr) = rd32(data, s + 20) else { break };
        let va = rd32(data, s + 12).unwrap_or(0);
        let vsize = rd32(data, s + 8).unwrap_or(0);
        let chars = rd32(data, s + 36).unwrap_or(0);
        let name = data.get(s..s + 8).unwrap_or(&[]);
        let name_trim: Vec<u8> = name
            .iter()
            .take_while(|&&b| b != 0)
            .map(|b| b.to_ascii_lowercase())
            .collect();
        if matches!(
            name_trim.as_slice(),
            b".text" | b".data" | b".rdata" | b".rsrc" | b".reloc" | b".pdata" | b".bss"
                | b".idata" | b".edata" | b".tls"
        ) {
            out.sections_named_standard += 1;
        }
        let exec = (chars & 0x2000_0000) != 0;
        let write = (chars & 0x8000_0000) != 0;
        if exec {
            out.sections_exec += 1;
        }
        if write {
            out.sections_write += 1;
        }
        if exec && write {
            out.sections_exec_write += 1;
        }
        let start = raw_ptr as usize;
        if raw_size > 0 && start < data.len() {
            let end = start.saturating_add(raw_size as usize).min(data.len());
            let slice = &data[start..end.min(start + SECTION_ENTROPY_BYTES)];
            let ent = shannon_entropy(slice);
            entropy_sum += ent;
            entropy_n += 1;
            entropy_min = entropy_min.min(ent);
            entropy_max = entropy_max.max(ent);
            if raw_size >= 512 && ent >= 6.5 {
                out.sections_high_entropy += 1;
            }
            max_end = max_end.max(end);
        }
        sections.push(SecInfo {
            va,
            vsize,
            raw_size,
            raw_ptr,
        });
    }
    if entropy_n > 0 {
        out.sec_entropy_mean = entropy_sum / entropy_n as f64;
        out.sec_entropy_min = entropy_min;
        out.sec_entropy_max = entropy_max;
    }
    let headers_end = rd32(data, opt + 60).unwrap_or(0) as usize;
    let file_end = max_end.max(headers_end.min(data.len()));
    let overlay = data.len().saturating_sub(file_end) as u64;
    out.overlay_size = overlay;
    out.overlay_ratio = if data.is_empty() {
        0.0
    } else {
        (overlay as f32 / data.len() as f32).clamp(0.0, 1.0)
    };

    let rva_to_off = |rva: u32| -> Option<usize> {
        if rva == 0 {
            return None;
        }
        let rva_us = rva as usize;
        if rva_us < headers_end && rva_us < data.len() {
            return Some(rva_us);
        }
        for sec in &sections {
            let va = sec.va as usize;
            let span = (sec.raw_size.max(sec.vsize)) as usize;
            if rva_us >= va && rva_us < va.saturating_add(span) {
                let off = (sec.raw_ptr as usize).checked_add(rva_us - va)?;
                if off < data.len() {
                    return Some(off);
                }
            }
        }
        None
    };

    // Data directories.
    let (export_rva, _export_size) = dir(0);
    if export_rva != 0 {
        if let Some(off) = rva_to_off(export_rva) {
            out.export_count = rd32(data, off + 24).unwrap_or(0);
        }
    }
    let (import_rva, _import_size) = dir(1);
    if import_rva != 0 {
        parse_imports(data, import_rva, &rva_to_off, &mut out);
    }
    let (res_rva, res_size) = dir(2);
    out.resource_present = res_rva != 0 && res_size != 0;
    out.resource_size = res_size;
    let (_sec_rva, sec_size) = dir(4);
    out.has_signature = sec_size != 0;
    let (_reloc_rva, reloc_size) = dir(5);
    out.reloc_table_size = reloc_size;
    let (dbg_rva, dbg_size) = dir(6);
    if dbg_rva != 0 || dbg_size != 0 {
        let n = dbg_size / 28;
        out.debug_count = if n > 0 { n } else { 1 };
    }
    let (tls_rva, tls_size) = dir(9);
    out.tls_present = tls_rva != 0 && tls_size != 0;
    let (clr_rva, clr_size) = dir(14);
    out.clr_size = clr_size;
    out.is_dotnet = clr_rva != 0 && clr_size != 0;

    out
}

fn read_cstr(data: &[u8], off: usize, max: usize) -> &[u8] {
    let end = data.len().min(off.saturating_add(max));
    if off >= end {
        return &[];
    }
    let slice = &data[off..end];
    let len = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    &slice[..len]
}

fn parse_imports(
    data: &[u8],
    import_rva: u32,
    rva_to_off: &impl Fn(u32) -> Option<usize>,
    out: &mut PeSummary,
) {
    let Some(mut off) = rva_to_off(import_rva) else {
        return;
    };
    let mut dll_hashes: HashSet<u64> = HashSet::new();
    let mut func_hashes: HashSet<u64> = HashSet::new();
    let mut processed_funcs = 0usize;
    for _ in 0..MAX_IMPORT_DLLS {
        let Some(slice) = data.get(off..off.saturating_add(20)) else {
            break;
        };
        let oft = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
        let name_rva = u32::from_le_bytes([slice[12], slice[13], slice[14], slice[15]]);
        let ft = u32::from_le_bytes([slice[16], slice[17], slice[18], slice[19]]);
        if oft == 0 && name_rva == 0 && ft == 0 {
            break;
        }
        off += 20;
        if name_rva == 0 {
            continue;
        }
        let Some(name_off) = rva_to_off(name_rva) else {
            continue;
        };
        let dll_name = read_cstr(data, name_off, 128);
        if dll_name.is_empty() {
            continue;
        }
        out.import_dll_count += 1;
        let h = hash_lower(dll_name);
        out.import_dll_bins[(h % 8) as usize] += 1;
        if dll_hashes.len() < MAX_IMPORT_DLLS {
            dll_hashes.insert(h);
        }
        let thunk_rva = if oft != 0 { oft } else { ft };
        if thunk_rva == 0 {
            continue;
        }
        let step = if out.is_64bit { 8usize } else { 4usize };
        for j in 0..MAX_IMPORT_FUNCS {
            let Some(thunk_off) = rva_to_off(thunk_rva.saturating_add((j * step) as u32)) else {
                break;
            };
            let val = if out.is_64bit {
                match rd64(data, thunk_off) {
                    Some(v) => v,
                    None => break,
                }
            } else {
                match rd32(data, thunk_off) {
                    Some(v) => v as u64,
                    None => break,
                }
            };
            if val == 0 {
                break;
            }
            let ordinal_flag = if out.is_64bit {
                1u64 << 63
            } else {
                1u64 << 31
            };
            if val & ordinal_flag != 0 {
                out.import_ordinal_count += 1;
                continue;
            }
            out.import_func_count += 1;
            if processed_funcs >= MAX_IMPORT_FUNCS {
                continue;
            }
            processed_funcs += 1;
            let func_name_rva = (val & 0x7fff_ffff) as u32;
            let Some(func_off) = rva_to_off(func_name_rva) else {
                continue;
            };
            // Skip the 2-byte hint.
            let fname = read_cstr(data, func_off.saturating_add(2), 128);
            if fname.is_empty() {
                continue;
            }
            let fh = hash_lower(fname);
            out.import_func_bins[(fh % 32) as usize] += 1;
            if func_hashes.len() < MAX_IMPORT_FUNCS {
                func_hashes.insert(fh);
            }
        }
    }
    out.import_dll_unique = dll_hashes.len() as u32;
    out.import_func_unique = func_hashes.len() as u32;
}

// --------------------------------------------------------------------- content stats

struct Ratios {
    entropy: f64,
    printable: f32,
    zero: f32,
    high: f32,
    letter: f32,
    digit: f32,
    space: f32,
    distinct: f32,
}

fn byte_stats(scan: &[u8]) -> (Ratios, [f32; 8]) {
    if scan.is_empty() {
        return (
            Ratios {
                entropy: 0.0,
                printable: 0.0,
                zero: 0.0,
                high: 0.0,
                letter: 0.0,
                digit: 0.0,
                space: 0.0,
                distinct: 0.0,
            },
            [0.0; 8],
        );
    }
    let mut counts = [0u64; 256];
    for &b in scan {
        counts[b as usize] += 1;
    }
    let n = scan.len() as f64;
    let mut entropy = 0.0f64;
    let mut bins = [0u64; 8];
    let mut printable = 0u64;
    let mut zero = 0u64;
    let mut high = 0u64;
    let mut letter = 0u64;
    let mut digit = 0u64;
    let mut space = 0u64;
    let mut distinct = 0u64;
    for (b, &c) in counts.iter().enumerate() {
        if c == 0 {
            continue;
        }
        distinct += 1;
        let p = c as f64 / n;
        entropy -= p * p.log2();
        bins[b >> 5] += c;
        if (0x20..=0x7e).contains(&b) {
            printable += c;
        }
        match b as u8 {
            0 => zero += c,
            0x80..=0xff => high += c,
            b'a'..=b'z' | b'A'..=b'Z' => letter += c,
            b'0'..=b'9' => digit += c,
            b' ' | b'\t' | b'\r' | b'\n' => space += c,
            _ => {}
        }
    }
    let r = Ratios {
        entropy,
        printable: (printable as f64 / n) as f32,
        zero: (zero as f64 / n) as f32,
        high: (high as f64 / n) as f32,
        letter: (letter as f64 / n) as f32,
        digit: (digit as f64 / n) as f32,
        space: (space as f64 / n) as f32,
        distinct: distinct as f32 / 256.0,
    };
    let mut out_bins = [0f32; 8];
    for i in 0..8 {
        out_bins[i] = (bins[i] as f64 / n) as f32;
    }
    (r, out_bins)
}

fn chunk_entropy_stats(scan: &[u8]) -> (f64, f64, f64) {
    const CHUNK: usize = 4096;
    if scan.is_empty() {
        return (0.0, 0.0, 0.0);
    }
    if scan.len() <= CHUNK {
        let e = shannon_entropy(scan);
        return (e, 0.0, e);
    }
    let max_chunks = 64usize;
    let n_chunks = (scan.len() / CHUNK).min(max_chunks);
    let mut ents = Vec::with_capacity(n_chunks);
    if scan.len() <= CHUNK * max_chunks {
        for i in 0..n_chunks {
            ents.push(shannon_entropy(&scan[i * CHUNK..(i + 1) * CHUNK]));
        }
    } else {
        let span = scan.len() - CHUNK;
        for i in 0..max_chunks {
            let start = i * span / (max_chunks - 1);
            ents.push(shannon_entropy(&scan[start..start + CHUNK]));
        }
    }
    let n = ents.len() as f64;
    let mean = ents.iter().sum::<f64>() / n;
    let var = ents.iter().map(|e| (e - mean) * (e - mean)).sum::<f64>() / n;
    let max = ents.iter().copied().fold(0.0f64, f64::max);
    (mean, var.sqrt(), max)
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    let mut e = 0.0f64;
    for &c in counts.iter() {
        if c > 0 {
            let p = c as f64 / n;
            e -= p * p.log2();
        }
    }
    e
}

// --------------------------------------------------------------------- strings

#[derive(Default)]
struct UrlAccumulator {
    count: u32,
    https: u32,
    ip_hosts: u32,
    unique_hosts: HashSet<u64>,
    host_bins: [u32; 16],
    path_bins: [u32; 8],
}

#[derive(Default)]
struct StringAccumulator {
    ascii_count: u64,
    utf16_count: u64,
    ascii_chars: u64,
    utf16_chars: u64,
    registry_count: u64,
    path_count: u64,
    tokens_processed: usize,
    ascii_token_bins: [u32; 16],
    utf16_token_bins: [u32; 8],
    urls: UrlAccumulator,
}

fn scan_strings(scan: &[u8], acc: &mut StringAccumulator) {
    // ASCII runs.
    let mut run_start: Option<usize> = None;
    let mut ascii_seen = 0usize;
    for (i, &b) in scan.iter().enumerate() {
        if is_printable(b) {
            if run_start.is_none() {
                run_start = Some(i);
            }
        } else if let Some(s) = run_start.take() {
            if i - s >= 4 && ascii_seen < MAX_STRINGS_PER_KIND {
                ascii_seen += 1;
                process_string(&scan[s..i], true, acc);
            }
        }
    }
    if let Some(s) = run_start {
        if scan.len() - s >= 4 && ascii_seen < MAX_STRINGS_PER_KIND {
            process_string(&scan[s..], true, acc);
        }
    }

    // UTF-16LE runs (printable ASCII followed by 0x00).
    let mut buf: Vec<u8> = Vec::with_capacity(128);
    let mut i = 0usize;
    let mut utf16_seen = 0usize;
    while i + 1 < scan.len() {
        let lo = scan[i];
        let hi = scan[i + 1];
        if hi == 0 && is_printable(lo) && lo != 0 {
            buf.push(lo);
            i += 2;
        } else {
            if buf.len() >= 4 && utf16_seen < MAX_STRINGS_PER_KIND {
                utf16_seen += 1;
                process_string(&buf, false, acc);
            }
            buf.clear();
            i += 1;
        }
    }
    if buf.len() >= 4 && utf16_seen < MAX_STRINGS_PER_KIND {
        process_string(&buf, false, acc);
    }
}

fn is_printable(b: u8) -> bool {
    crate::pe_strings::is_print(b)
}

fn process_string(s: &[u8], ascii: bool, acc: &mut StringAccumulator) {
    if ascii {
        acc.ascii_count += 1;
        acc.ascii_chars += s.len() as u64;
    } else {
        acc.utf16_count += 1;
        acc.utf16_chars += s.len() as u64;
    }
    if contains_ascii_ci(s, b"hkey_")
        || contains_ascii_ci(s, b"\\registry")
        || contains_ascii_ci(s, b"currentversion")
    {
        acc.registry_count += 1;
    }
    if contains_ascii_ci(s, b":\\")
        || contains_ascii_ci(s, b"%appdata%")
        || contains_ascii_ci(s, b"%temp%")
        || contains_ascii_ci(s, b"\\windows\\")
        || contains_ascii_ci(s, b"\\system32\\")
        || contains_ascii_ci(s, b"/usr/")
        || contains_ascii_ci(s, b"/etc/")
    {
        acc.path_count += 1;
    }
    tokenize_into_bins(s, ascii, acc);
    extract_urls(s, acc);
}

fn tokenize_into_bins(s: &[u8], ascii: bool, acc: &mut StringAccumulator) {
    let mut token: Vec<u8> = Vec::with_capacity(32);
    let flush = |token: &mut Vec<u8>, acc: &mut StringAccumulator| {
        if token.len() >= 4 && acc.tokens_processed < MAX_TOKENS {
            acc.tokens_processed += 1;
            let h = fnv1a64(token);
            if ascii {
                acc.ascii_token_bins[(h % 16) as usize] += 1;
            } else {
                acc.utf16_token_bins[(h % 8) as usize] += 1;
            }
        }
        token.clear();
    };
    for &b in s {
        if b.is_ascii_alphanumeric() || b == b'_' {
            token.push(b.to_ascii_lowercase());
        } else {
            flush(&mut token, acc);
        }
    }
    flush(&mut token, acc);
}

fn extract_urls(s: &[u8], acc: &mut StringAccumulator) {
    let mut pos = 0usize;
    while pos < s.len() && (acc.urls.count as usize) < MAX_URLS {
        let Some((start, is_https)) = find_url_start(s, pos) else {
            return;
        };
        let mut end = start;
        let max_end = (start + 256).min(s.len());
        while end < max_end && is_url_char(s[end]) {
            end += 1;
        }
        if end <= start {
            pos = start + 1;
            continue;
        }
        let raw = &s[start..end];
        // Strip scheme / leading www.
        let after_scheme = if starts_ci(raw, b"https://") {
            &raw[8..]
        } else if starts_ci(raw, b"http://") {
            &raw[7..]
        } else if starts_ci(raw, b"ftp://") {
            &raw[6..]
        } else if starts_ci(raw, b"www.") {
            raw
        } else {
            // "www." inside? find_url_start only returns http/https/ftp/www at start
            &raw[4..]
        };
        let host_end = after_scheme
            .iter()
            .position(|&b| matches!(b, b'/' | b'?' | b'#' | b':'))
            .unwrap_or(after_scheme.len());
        let host = &after_scheme[..host_end];
        if !host.is_empty() {
            acc.urls.count += 1;
            if is_https {
                acc.urls.https += 1;
            }
            if is_ipv4_host(host) {
                acc.urls.ip_hosts += 1;
            }
            let host_hash = hash_lower(host);
            acc.urls.host_bins[(host_hash % 16) as usize] += 1;
            if acc.urls.unique_hosts.len() < MAX_UNIQUE_HOSTS {
                acc.urls.unique_hosts.insert(host_hash);
            }
            let path = if host_end < after_scheme.len() {
                &after_scheme[host_end..]
            } else {
                b"/"
            };
            let path_hash = hash_lower(path);
            acc.urls.path_bins[(path_hash % 8) as usize] += 1;
        }
        pos = end.max(start + 1);
    }
}

fn find_url_start(s: &[u8], from: usize) -> Option<(usize, bool)> {
    // Find earliest case-insensitive occurrence of a supported scheme.
    let mut best: Option<(usize, bool)> = None;
    let needles: [(&[u8], bool); 4] = [
        (b"https://", true),
        (b"http://", false),
        (b"ftp://", false),
        (b"www.", false),
    ];
    for (needle, https) in needles {
        if s.len() < needle.len() || from > s.len() - needle.len() {
            continue;
        }
        let mut i = from;
        while i + needle.len() <= s.len() {
            if eq_ci(&s[i..i + needle.len()], needle) {
                if best.is_none_or(|(b, _)| i < b) {
                    best = Some((i, https));
                }
                break;
            }
            i += 1;
        }
    }
    best
}

fn is_url_char(b: u8) -> bool {
    b.is_ascii_graphic() && !matches!(b, b'"' | b'\'' | b'<' | b'>' | b'(' | b')' | b'[' | b']')
}

fn is_ipv4_host(host: &[u8]) -> bool {
    let parts: Vec<&[u8]> = host.split(|&b| b == b'.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.iter().all(|b| b.is_ascii_digit()))
}

fn starts_ci(hay: &[u8], needle: &[u8]) -> bool {
    hay.len() >= needle.len() && eq_ci(&hay[..needle.len()], needle)
}

fn eq_ci(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| x.eq_ignore_ascii_case(y))
}

fn contains_ascii_ci(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    (0..=hay.len() - needle.len()).any(|i| eq_ci(&hay[i..i + needle.len()], needle))
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn hash_lower(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b.to_ascii_lowercase() as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn ln1p(x: f64) -> f64 {
    if x <= 0.0 {
        0.0
    } else {
        x.ln_1p()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_groups_match_the_vector() {
        assert_eq!(SIMILARITY_FEATURE_NAMES.len(), SIMILARITY_FEATURE_COUNT);
        assert_eq!(similarity_feature_names().len(), SIMILARITY_FEATURE_COUNT);
        let mut covered = vec![false; SIMILARITY_FEATURE_COUNT];
        for g in SimilarityFeatureGroup::ALL {
            let idx = similarity_group_indices(g);
            assert!(!idx.is_empty());
            for i in idx {
                assert!(!covered[i], "feature {i} belongs to two groups");
                covered[i] = true;
                assert_eq!(similarity_feature_index(SIMILARITY_FEATURE_NAMES[i]), Some(i));
            }
        }
        assert!(covered.iter().all(|&c| c));
        assert_eq!(STRUCTURE_RANGE.start, 0);
        assert_eq!(STRUCTURE_RANGE.end, CONTENT_RANGE.start);
        assert_eq!(CONTENT_RANGE.end, STRINGS_RANGE.start);
        assert_eq!(STRINGS_RANGE.end, API_URL_RANGE.start);
        assert_eq!(API_URL_RANGE.end, SIMILARITY_FEATURE_COUNT);
        assert_eq!(SIMILARITY_FEATURE_NAMES[STRUCTURE_RANGE.start], "pe_is_pe");
        assert_eq!(SIMILARITY_FEATURE_NAMES[CONTENT_RANGE.start], "content_size");
        assert_eq!(SIMILARITY_FEATURE_NAMES[STRINGS_RANGE.start], "strings_ascii_count");
        assert_eq!(SIMILARITY_FEATURE_NAMES[API_URL_RANGE.start], "api_import_dll_unique");
        assert_eq!(SIMILARITY_FEATURE_NAMES[SIMILARITY_FEATURE_COUNT - 1], "url_path_bin_7");
    }

    #[test]
    fn extract_is_deterministic_and_finite() {
        let data = b"hello world hello world http://example.com/a/b HKEY_CURRENT_USER\\Software\\Test \
                     C:\\Windows\\System32\\cmd.exe one two three four";
        let a = extract_similarity_features(data);
        let b = extract_similarity_features(data);
        assert_eq!(a, b);
        assert!(a.iter().all(|x| x.is_finite()));
        let urls = API_URL_RANGE.start;
        assert!(a[urls + 43] > 0.0, "url_count should be set: {}", a[urls + 43]);
        assert_eq!(a[urls + 44], 0.0, "plain http URL is not counted as https");
    }

    #[test]
    fn url_and_string_features_populate() {
        let data = b"const char *u = \"https://Evil.Example.com:8443/gate.php\"; \
                     HKEY_LOCAL_MACHINE\\Software\\Microsoft\\CurrentVersion\\Run \
                     C:\\Users\\Public\\dropper.exe";
        let f = extract_similarity_features(data);
        let a = API_URL_RANGE.start;
        assert!(f[a + 43] > 0.0, "url_count");
        assert!(f[a + 44] > 0.0, "https ratio");
        assert!(f[a + 46] > 0.0, "unique hosts");
        assert!(f[a + 47..a + 63].iter().any(|&x| x > 0.0), "host bins");
        assert!(f[a + 63..a + 71].iter().any(|&x| x > 0.0), "path bins");
        let s = STRINGS_RANGE.start;
        assert!(f[s] > 0.0, "ascii count");
        assert!(f[s + 7] > 0.0, "registry count");
        assert!(f[s + 8] > 0.0, "path count");
        assert!(f[s + 9..s + 25].iter().any(|&x| x > 0.0), "string token bins");
    }

    /// Minimal PE32 with one .text section and one import DLL / two imports.
    fn tiny_pe() -> Vec<u8> {
        let mut d = vec![0u8; 0x600];
        d[..2].copy_from_slice(b"MZ");
        d[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        d[0x40..0x44].copy_from_slice(b"PE\0\0");
        let coff = 0x44;
        d[coff..coff + 2].copy_from_slice(&0x14cu16.to_le_bytes()); // x86
        d[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        d[coff + 16..coff + 18].copy_from_slice(&0xe0u16.to_le_bytes()); // optional header size
        let opt = 0x58;
        d[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes());
        d[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
        d[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // subsystem console
        d[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
        // import directory entry 1 at opt + 96 + 8
        let imp = opt + 96 + 8;
        d[imp..imp + 4].copy_from_slice(&0x1100u32.to_le_bytes()); // import RVA
        d[imp + 4..imp + 8].copy_from_slice(&0x60u32.to_le_bytes());
        // section table at opt + 0xe0
        let sec = opt + 0xe0;
        d[sec..sec + 5].copy_from_slice(b".text");
        d[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes()); // VirtualSize
        d[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VA
        d[sec + 16..sec + 20].copy_from_slice(&0x400u32.to_le_bytes()); // RawSize
        d[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // RawPtr
        d[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // code|exec|read
        // Section raw 0x200..0x600; RVA 0x1000 -> 0x200, RVA 0x1100 -> 0x300
        // Import descriptor at RVA 0x1100 (file 0x300): OFT=0x1120, Name=0x1140, FT=0x1160
        let desc = 0x300;
        d[desc..desc + 4].copy_from_slice(&0x1120u32.to_le_bytes());
        d[desc + 12..desc + 16].copy_from_slice(&0x1140u32.to_le_bytes());
        d[desc + 16..desc + 20].copy_from_slice(&0x1160u32.to_le_bytes());
        // DLL name "KERNEL32.dll" at RVA 0x1140 -> file 0x340
        d[0x340..0x34c].copy_from_slice(b"KERNEL32.dll");
        // INT at RVA 0x1120 -> file 0x320: entry to 0x1180 then 0
        d[0x320..0x324].copy_from_slice(&0x1180u32.to_le_bytes());
        // Import name "CreateFileA" at RVA 0x1180 -> file 0x380 (hint 2 bytes)
        d[0x382..0x38d].copy_from_slice(b"CreateFileA");
        // IAT at RVA 0x1160 -> file 0x360: entry to 0x11a0 then 0
        d[0x360..0x364].copy_from_slice(&0x11a0u32.to_le_bytes());
        d[0x3a2..0x3a9].copy_from_slice(b"WinExec");
        d
    }

    #[test]
    fn parses_minimal_pe_structure_and_imports() {
        let pe = tiny_pe();
        let f = extract_similarity_features(&pe);
        let s = STRUCTURE_RANGE.start;
        assert_eq!(f[s], 1.0, "pe_is_pe");
        assert_eq!(f[s + 7], 1f32.ln_1p(), "section_count");
        assert!(f[s + 8] > 0.0, "exec sections");
        assert!(f[s + 11] > 0.0, "named section .text");
        assert!(f[s + 12] > 0.0, "entropy mean");
        assert!(f[s + 18] > 0.0, "import dll count");
        assert!(f[s + 19] > 0.0, "import func count");
        let a = API_URL_RANGE.start;
        assert!(f[a] > 0.0, "unique import dlls");
        assert!(f[a + 1] > 0.0, "unique import funcs");
        assert!(f[a + 3..a + 35].iter().any(|&x| x > 0.0), "import func bins");
        assert!(f[a + 35..a + 43].iter().any(|&x| x > 0.0), "import dll bins");
        assert!((f[a + 2] - 1.0).abs() < 1e-6, "all imports unique");
    }

    #[test]
    fn non_pe_and_garbage_do_not_panic() {
        for data in [&b""[..], b"MZ", b"MZ\x90\x00garbage", b"PE\0\0", &[0xffu8; 100]] {
            let f = extract_similarity_features(data);
            assert_eq!(f[STRUCTURE_RANGE.start], 0.0);
            assert!(f.iter().all(|x| x.is_finite()));
        }
    }
}
