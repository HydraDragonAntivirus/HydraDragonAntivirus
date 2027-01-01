use iced_x86::{Decoder, DecoderOptions, Mnemonic};

use super::features::PeFeatureVector;

fn shannon_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    // Entropy is a statistic: on a multi-megabyte image (an unpacked payload is up
    // to 64 MiB) a stride that keeps about a megabyte of samples gives the same
    // value and is that much faster.
    let stride = (data.len() / (1 << 20)).max(1);
    let len = data.len().div_ceil(stride) as f32;
    let mut counts = [0u64; 256];
    if stride == 1 {
        for &b in data {
            counts[b as usize] += 1;
        }
    } else {
        for &b in data.iter().step_by(stride) {
            counts[b as usize] += 1;
        }
    }
    let mut entropy = 0.0f32;
    for &c in &counts {
        if c == 0 {
            continue;
        }
        let p = c as f32 / len;
        entropy -= p * p.log2();
    }
    entropy
}

#[inline]
fn ln1p(x: f32) -> f32 {
    if x.is_nan() || x <= 0.0 {
        0.0
    } else {
        (x + 1.0).ln()
    }
}

// Lenient Pure-Rust PE Parser matching Python pefile
#[derive(Debug, Clone, Default)]
struct DataDir {
    virtual_address: u32,
    size: u32,
}

#[derive(Debug, Clone, Default)]
struct Section {
    name: [u8; 8],
    virtual_size: u32,
    virtual_address: u32,
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
    characteristics: u32,
}

#[derive(Debug, Clone, Default)]
struct ParsedPe {
    machine: u16,
    characteristics: u16,
    size_of_optional_header: u16,
    major_linker_version: u8,
    minor_linker_version: u8,
    size_of_code: u32,
    size_of_initialized_data: u32,
    size_of_uninitialized_data: u32,
    address_of_entry_point: u32,
    image_base: u64,
    section_alignment: u32,
    file_alignment: u32,
    major_os_version: u16,
    minor_os_version: u16,
    major_image_version: u16,
    minor_image_version: u16,
    major_subsystem_version: u16,
    minor_subsystem_version: u16,
    size_of_image: u32,
    size_of_headers: u32,
    checksum: u32,
    subsystem: u16,
    dll_characteristics: u16,
    size_of_stack_reserve: u64,
    size_of_stack_commit: u64,
    size_of_heap_reserve: u64,
    size_of_heap_commit: u64,
    loader_flags: u32,
    num_rva_and_sizes: u32,
    data_dirs: Vec<DataDir>,
    sections: Vec<Section>,
}

/// Whether `data` parses as a PE (the cheap test `inner_of_members` needs; the
/// full `extract_pe_features` also decodes the code section).
pub fn is_pe(data: &[u8]) -> bool {
    parse_pe_lenient(data).is_some()
}

fn parse_pe_lenient(data: &[u8]) -> Option<ParsedPe> {
    if data.len() < 64 {
        return None;
    }

    let e_magic = u16::from_le_bytes([data[0], data[1]]);
    if e_magic != 0x5A4D && e_magic != 0x4D5A {
        return None;
    }

    let e_lfanew = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
    if e_lfanew + 24 > data.len() {
        return None;
    }

    if &data[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return None;
    }

    let fh = e_lfanew + 4;
    let machine = u16::from_le_bytes([data[fh], data[fh + 1]]);
    let number_of_sections = u16::from_le_bytes([data[fh + 2], data[fh + 3]]);
    let size_of_optional_header = u16::from_le_bytes([data[fh + 16], data[fh + 17]]);
    let characteristics = u16::from_le_bytes([data[fh + 18], data[fh + 19]]);

    let mut pe = ParsedPe {
        machine,
        characteristics,
        size_of_optional_header,
        ..Default::default()
    };

    let opt = fh + 20;
    if size_of_optional_header > 0 && opt + 2 <= data.len() {
        let magic = u16::from_le_bytes([data[opt], data[opt + 1]]);
        let is_64 = magic == 0x20B;

        if opt + 28 <= data.len() {
            pe.major_linker_version = data[opt + 2];
            pe.minor_linker_version = data[opt + 3];
            pe.size_of_code = u32::from_le_bytes([data[opt + 4], data[opt + 5], data[opt + 6], data[opt + 7]]);
            pe.size_of_initialized_data = u32::from_le_bytes([data[opt + 8], data[opt + 9], data[opt + 10], data[opt + 11]]);
            pe.size_of_uninitialized_data = u32::from_le_bytes([data[opt + 12], data[opt + 13], data[opt + 14], data[opt + 15]]);
            pe.address_of_entry_point = u32::from_le_bytes([data[opt + 16], data[opt + 17], data[opt + 18], data[opt + 19]]);
        }

        if !is_64 && opt + 68 <= data.len() {
            pe.image_base = u32::from_le_bytes([data[opt + 28], data[opt + 29], data[opt + 30], data[opt + 31]]) as u64;
            pe.section_alignment = u32::from_le_bytes([data[opt + 32], data[opt + 33], data[opt + 34], data[opt + 35]]);
            pe.file_alignment = u32::from_le_bytes([data[opt + 36], data[opt + 37], data[opt + 38], data[opt + 39]]);
            pe.major_os_version = u16::from_le_bytes([data[opt + 40], data[opt + 41]]);
            pe.minor_os_version = u16::from_le_bytes([data[opt + 42], data[opt + 43]]);
            pe.major_image_version = u16::from_le_bytes([data[opt + 44], data[opt + 45]]);
            pe.minor_image_version = u16::from_le_bytes([data[opt + 46], data[opt + 47]]);
            pe.major_subsystem_version = u16::from_le_bytes([data[opt + 48], data[opt + 49]]);
            pe.minor_subsystem_version = u16::from_le_bytes([data[opt + 50], data[opt + 51]]);
            pe.size_of_image = u32::from_le_bytes([data[opt + 56], data[opt + 57], data[opt + 58], data[opt + 59]]);
            pe.size_of_headers = u32::from_le_bytes([data[opt + 60], data[opt + 61], data[opt + 62], data[opt + 63]]);
            pe.checksum = u32::from_le_bytes([data[opt + 64], data[opt + 65], data[opt + 66], data[opt + 67]]);

            if opt + 96 <= data.len() {
                pe.subsystem = u16::from_le_bytes([data[opt + 68], data[opt + 69]]);
                pe.dll_characteristics = u16::from_le_bytes([data[opt + 70], data[opt + 71]]);
                pe.size_of_stack_reserve = u32::from_le_bytes([data[opt + 72], data[opt + 73], data[opt + 74], data[opt + 75]]) as u64;
                pe.size_of_stack_commit = u32::from_le_bytes([data[opt + 76], data[opt + 77], data[opt + 78], data[opt + 79]]) as u64;
                pe.size_of_heap_reserve = u32::from_le_bytes([data[opt + 80], data[opt + 81], data[opt + 82], data[opt + 83]]) as u64;
                pe.size_of_heap_commit = u32::from_le_bytes([data[opt + 84], data[opt + 85], data[opt + 86], data[opt + 87]]) as u64;
                pe.loader_flags = u32::from_le_bytes([data[opt + 88], data[opt + 89], data[opt + 90], data[opt + 91]]);
                pe.num_rva_and_sizes = u32::from_le_bytes([data[opt + 92], data[opt + 93], data[opt + 94], data[opt + 95]]);

                let dd_start = opt + 96;
                let count = pe.num_rva_and_sizes.min(16) as usize;
                for i in 0..count {
                    let cur = dd_start + i * 8;
                    if cur + 8 <= data.len() {
                        let virtual_address = u32::from_le_bytes([data[cur], data[cur + 1], data[cur + 2], data[cur + 3]]);
                        let size = u32::from_le_bytes([data[cur + 4], data[cur + 5], data[cur + 6], data[cur + 7]]);
                        pe.data_dirs.push(DataDir { virtual_address, size });
                    }
                }
            }
        } else if is_64 && opt + 108 <= data.len() {
            pe.image_base = u64::from_le_bytes([
                data[opt + 24], data[opt + 25], data[opt + 26], data[opt + 27],
                data[opt + 28], data[opt + 29], data[opt + 30], data[opt + 31],
            ]);
            pe.section_alignment = u32::from_le_bytes([data[opt + 32], data[opt + 33], data[opt + 34], data[opt + 35]]);
            pe.file_alignment = u32::from_le_bytes([data[opt + 36], data[opt + 37], data[opt + 38], data[opt + 39]]);
            pe.major_os_version = u16::from_le_bytes([data[opt + 40], data[opt + 41]]);
            pe.minor_os_version = u16::from_le_bytes([data[opt + 42], data[opt + 43]]);
            pe.major_image_version = u16::from_le_bytes([data[opt + 44], data[opt + 45]]);
            pe.minor_image_version = u16::from_le_bytes([data[opt + 46], data[opt + 47]]);
            pe.major_subsystem_version = u16::from_le_bytes([data[opt + 48], data[opt + 49]]);
            pe.minor_subsystem_version = u16::from_le_bytes([data[opt + 50], data[opt + 51]]);
            pe.size_of_image = u32::from_le_bytes([data[opt + 56], data[opt + 57], data[opt + 58], data[opt + 59]]);
            pe.size_of_headers = u32::from_le_bytes([data[opt + 60], data[opt + 61], data[opt + 62], data[opt + 63]]);
            pe.checksum = u32::from_le_bytes([data[opt + 64], data[opt + 65], data[opt + 66], data[opt + 67]]);
            pe.subsystem = u16::from_le_bytes([data[opt + 68], data[opt + 69]]);
            pe.dll_characteristics = u16::from_le_bytes([data[opt + 70], data[opt + 71]]);
            pe.size_of_stack_reserve = u64::from_le_bytes([
                data[opt + 72], data[opt + 73], data[opt + 74], data[opt + 75],
                data[opt + 76], data[opt + 77], data[opt + 78], data[opt + 79],
            ]);
            pe.size_of_stack_commit = u64::from_le_bytes([
                data[opt + 80], data[opt + 81], data[opt + 82], data[opt + 83],
                data[opt + 84], data[opt + 85], data[opt + 86], data[opt + 87],
            ]);
            pe.size_of_heap_reserve = u64::from_le_bytes([
                data[opt + 88], data[opt + 89], data[opt + 90], data[opt + 91],
                data[opt + 92], data[opt + 93], data[opt + 94], data[opt + 95],
            ]);
            pe.size_of_heap_commit = u64::from_le_bytes([
                data[opt + 96], data[opt + 97], data[opt + 98], data[opt + 99],
                data[opt + 100], data[opt + 101], data[opt + 102], data[opt + 103],
            ]);
            pe.loader_flags = u32::from_le_bytes([data[opt + 104], data[opt + 105], data[opt + 106], data[opt + 107]]);

            if opt + 112 <= data.len() {
                pe.num_rva_and_sizes = u32::from_le_bytes([data[opt + 108], data[opt + 109], data[opt + 110], data[opt + 111]]);
                let dd_start = opt + 112;
                let count = pe.num_rva_and_sizes.min(16) as usize;
                for i in 0..count {
                    let cur = dd_start + i * 8;
                    if cur + 8 <= data.len() {
                        let virtual_address = u32::from_le_bytes([data[cur], data[cur + 1], data[cur + 2], data[cur + 3]]);
                        let size = u32::from_le_bytes([data[cur + 4], data[cur + 5], data[cur + 6], data[cur + 7]]);
                        pe.data_dirs.push(DataDir { virtual_address, size });
                    }
                }
            }
        }
    }

    let sec_offset = opt + size_of_optional_header as usize;
    let num_sec = number_of_sections.min(96) as usize;
    for i in 0..num_sec {
        let cur = sec_offset + i * 40;
        if cur + 40 > data.len() {
            break;
        }
        let mut name = [0u8; 8];
        name.copy_from_slice(&data[cur..cur + 8]);
        let virtual_size = u32::from_le_bytes([data[cur + 8], data[cur + 9], data[cur + 10], data[cur + 11]]);
        let virtual_address = u32::from_le_bytes([data[cur + 12], data[cur + 13], data[cur + 14], data[cur + 15]]);
        let size_of_raw_data = u32::from_le_bytes([data[cur + 16], data[cur + 17], data[cur + 18], data[cur + 19]]);
        let pointer_to_raw_data = u32::from_le_bytes([data[cur + 20], data[cur + 21], data[cur + 22], data[cur + 23]]);
        let characteristics = u32::from_le_bytes([data[cur + 36], data[cur + 37], data[cur + 38], data[cur + 39]]);

        pe.sections.push(Section {
            name,
            virtual_size,
            virtual_address,
            size_of_raw_data,
            pointer_to_raw_data,
            characteristics,
        });
    }

    Some(pe)
}

pub fn extract_pe_features(bytes: &[u8]) -> Option<PeFeatureVector> {
    let pe = parse_pe_lenient(bytes)?;

    let sections = &pe.sections;
    let section_count = sections.len() as f32;
    let size_of_image = pe.size_of_image;

    let _t_ent = crate::memtrack::stage("ml:pe_entropy");
    let mut entropies: Vec<f32> = sections
        .iter()
        .map(|s| {
            let start = s.pointer_to_raw_data as usize;
            let size = s.size_of_raw_data as usize;
            let data = if start < bytes.len() {
                &bytes[start..(start + size).min(bytes.len())]
            } else {
                &[]
            };
            shannon_entropy(data)
        })
        .collect();
    entropies.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let sec_entropy_mean = if entropies.is_empty() {
        0.0
    } else {
        entropies.iter().sum::<f32>() / entropies.len() as f32
    };
    let sec_entropy_min = *entropies.first().unwrap_or(&0.0);
    let sec_entropy_max = *entropies.last().unwrap_or(&0.0);

    let is_arm32 = matches!(pe.machine, 0x01c0 | 0x01c2 | 0x01c4);
    let is_arm64 = pe.machine == 0xaa64;
    let bitness = if pe.machine == 0x8664 { 64 } else { 32 };

    let mut total_instructions = 0u64;
    let mut total_add = 0u64;
    let mut total_mov = 0u64;

    if is_arm64 || is_arm32 {
        // ARMNT (0x01c4) and THUMB (0x01c2) PEs hold Thumb-2 code; only 0x01c0 is A32.
        let mode = if is_arm64 { 0u8 } else if pe.machine == 0x01c0 { 1 } else { 2 };
        for section in sections {
            let start = section.pointer_to_raw_data as usize;
            let size = section.size_of_raw_data as usize;
            let code = if start < bytes.len() {
                &bytes[start..(start + size).min(bytes.len().min(start + 65536))]
            } else {
                continue;
            };
            let base_addr = pe.image_base.wrapping_add(section.virtual_address as u64);
            arm_counts(mode, code, base_addr, &mut total_instructions, &mut total_add, &mut total_mov);
        }
    } else {
        for section in sections {
            let start = section.pointer_to_raw_data as usize;
            let size = section.size_of_raw_data as usize;
            let code = if start < bytes.len() {
                &bytes[start..(start + size).min(bytes.len().min(start + 65536))]
            } else {
                continue;
            };
            if code.is_empty() {
                continue;
            }
            let base_addr = pe.image_base.wrapping_add(section.virtual_address as u64);
            let mut decoder = Decoder::with_ip(bitness, code, base_addr, DecoderOptions::NONE);
            for insn in &mut decoder {
                total_instructions += 1;
                match insn.mnemonic() {
                    Mnemonic::Add => total_add += 1,
                    Mnemonic::Mov => total_mov += 1,
                    _ => {}
                }
            }
        }
    }

    let likely_packed = if total_instructions > 0 {
        (total_add > total_mov) as u8 as f32
    } else {
        0.0
    };
    let add_mov_ratio = if total_mov > 0 {
        (total_add as f32 / total_mov as f32).min(10.0)
    } else {
        0.0
    };
    let instructions_per_kb = if size_of_image > 0 {
        (total_instructions as f32 / (size_of_image as f32 / 1024.0 + 1e-6)).min(1000.0)
    } else {
        0.0
    };

    let last_section = sections
        .iter()
        .max_by_key(|s| s.pointer_to_raw_data.saturating_add(s.size_of_raw_data));
    let (overlay_exists, overlay_size) = if let Some(ls) = last_section {
        let pe_end = (ls.pointer_to_raw_data as u64).saturating_add(ls.size_of_raw_data as u64);
        let file_size = bytes.len() as u64;
        if file_size > pe_end {
            (1.0, (file_size - pe_end) as f32)
        } else {
            (0.0, 0.0)
        }
    } else {
        (0.0, 0.0)
    };

    let has_rich_header = detect_rich_header(bytes) as u8 as f32;

    // Data Directory entries (Standard 16 entries)
    let get_dd = |idx: usize| pe.data_dirs.get(idx).cloned().unwrap_or_default();

    let exp = get_dd(0);
    let imp = get_dd(1);
    let res = get_dd(2);
    let exc = get_dd(3);
    let cert = get_dd(4);
    let reloc = get_dd(5);
    let debug = get_dd(6);
    let tls = get_dd(9);
    let load_cfg = get_dd(10);
    let bound_imp = get_dd(11);
    let iat = get_dd(12);
    let delay_imp = get_dd(13);
    let clr = get_dd(14);

    let export_table_size = exp.size as f32;
    let import_table_size = imp.size as f32;
    let resource_table_size = res.size as f32;
    let exception_table_size = exc.size as f32;
    let certificate_table_size = cert.size as f32;
    let base_relocation_table_size = reloc.size as f32;
    let debug_table_size = debug.size as f32;
    let tls_table_size = tls.size as f32;
    let load_config_table_size = load_cfg.size as f32;
    let bound_import_table_size = bound_imp.size as f32;
    let iat_table_size = iat.size as f32;
    let delay_import_table_size = delay_imp.size as f32;
    let clr_runtime_header_size = clr.size as f32;

    let imports_count = if imp.size >= 20 { (imp.size / 20) as f32 } else { 0.0 };
    let exports_count = if exp.size >= 40 { (exp.size / 40) as f32 } else { 0.0 };
    let resources_count = if res.size >= 16 { (res.size / 16) as f32 } else { 0.0 };
    let num_delay_imports = if delay_imp.size >= 32 { (delay_imp.size / 32) as f32 } else { 0.0 };
    let num_bound_imports = if bound_imp.size >= 8 { (bound_imp.size / 8) as f32 } else { 0.0 };
    let num_debug_entries = if debug.size >= 28 { (debug.size / 28) as f32 } else { 0.0 };
    let num_reloc_blocks = if reloc.size >= 8 { (reloc.size / 8) as f32 } else { 0.0 };
    let num_reloc_entries = if reloc.size >= 8 { ((reloc.size - 8) / 2) as f32 } else { 0.0 };
    let num_tls_callbacks = if tls.size >= 24 { 1.0 } else { 0.0 };
    let cert_size = cert.size as f32;

    Some(PeFeatureVector {
        size_of_optional_header: ln1p(pe.size_of_optional_header as f32),
        coff_characteristics: ln1p(pe.characteristics as f32),
        machine: ln1p(pe.machine as f32),
        major_linker_version: pe.major_linker_version as f32,
        minor_linker_version: pe.minor_linker_version as f32,
        size_of_code: ln1p(pe.size_of_code as f32),
        size_of_initialized_data: ln1p(pe.size_of_initialized_data as f32),
        size_of_uninitialized_data: ln1p(pe.size_of_uninitialized_data as f32),
        address_of_entry_point: ln1p(pe.address_of_entry_point as f32),
        image_base: ln1p(pe.image_base as f32),
        section_alignment: ln1p(pe.section_alignment as f32),
        file_alignment: ln1p(pe.file_alignment as f32),
        major_operating_system_version: pe.major_os_version as f32,
        minor_operating_system_version: pe.minor_os_version as f32,
        major_image_version: pe.major_image_version as f32,
        minor_image_version: pe.minor_image_version as f32,
        major_subsystem_version: pe.major_subsystem_version as f32,
        minor_subsystem_version: pe.minor_subsystem_version as f32,
        size_of_image: ln1p(size_of_image as f32),
        size_of_headers: ln1p(pe.size_of_headers as f32),
        checksum: ln1p(pe.checksum as f32),
        subsystem: pe.subsystem as f32,
        dll_characteristics: ln1p(pe.dll_characteristics as f32),
        size_of_stack_reserve: ln1p(pe.size_of_stack_reserve as f32),
        size_of_stack_commit: ln1p(pe.size_of_stack_commit as f32),
        size_of_heap_reserve: ln1p(pe.size_of_heap_reserve as f32),
        size_of_heap_commit: ln1p(pe.size_of_heap_commit as f32),
        loader_flags: ln1p(pe.loader_flags as f32),
        number_of_rva_and_sizes: ln1p(pe.num_rva_and_sizes as f32),
        export_table_size: ln1p(export_table_size),
        import_table_size: ln1p(import_table_size),
        resource_table_size: ln1p(resource_table_size),
        exception_table_size: ln1p(exception_table_size),
        certificate_table_size: ln1p(certificate_table_size),
        base_relocation_table_size: ln1p(base_relocation_table_size),
        debug_table_size: ln1p(debug_table_size),
        tls_table_size: ln1p(tls_table_size),
        load_config_table_size: ln1p(load_config_table_size),
        bound_import_table_size: ln1p(bound_import_table_size),
        iat_table_size: ln1p(iat_table_size),
        delay_import_table_size: ln1p(delay_import_table_size),
        clr_runtime_header_size: ln1p(clr_runtime_header_size),
        imports_count: ln1p(imports_count),
        exports_count: ln1p(exports_count),
        resources_count: ln1p(resources_count),
        sections_count: section_count,
        overlay_exists,
        overlay_size: ln1p(overlay_size),
        sec_entropy_mean,
        sec_entropy_min,
        sec_entropy_max,
        total_instructions: ln1p(total_instructions as f32),
        total_add_instructions: ln1p(total_add as f32),
        total_mov_instructions: ln1p(total_mov as f32),
        is_likely_packed: likely_packed,
        add_mov_ratio,
        instructions_per_kb,
        num_tls_callbacks,
        num_delay_imports,
        num_reloc_entries: ln1p(num_reloc_entries),
        num_reloc_blocks: ln1p(num_reloc_blocks),
        num_bound_imports,
        num_debug_entries,
        cert_size: ln1p(cert_size),
        has_rich_header,
    })
}

fn detect_rich_header(bytes: &[u8]) -> bool {
    memchr::memmem::find(bytes, b"Rich").is_some()
}

/// Values that contradict each other in a PE made to look ordinary (part of the v2 vector,
/// for the shell and for the inner image). Each one is a mismatch between two things the
/// file states, not a single flag the author can simply clear.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct PeMimicryMetrics {
    /// ln(1 + size_of_code) / (1 + import descriptors): much code that imports almost
    /// nothing (resolves its APIs itself or is packed).
    pub code_to_import_ratio: f32,
    /// 1 when a Rich header is there but its checksum does not match the DOS header and
    /// stub it was computed over (copied from another file or written by hand).
    pub compiler_dissonance_flag: f32,
    /// Highest entropy of a section without a standard compiler / linker name (0 if none).
    pub non_standard_section_entropy_max: f32,
    /// 1 when the debug directory is declared but cannot be read, or a CodeView entry
    /// holds no RSDS / NB10 record with a `.pdb` path.
    pub fake_debug_directory_flag: f32,
}

impl PeMimicryMetrics {
    pub const LEN: usize = 4;
    pub const NAMES: [&'static str; 4] =
        ["code_to_import_ratio", "compiler_dissonance_flag", "non_standard_section_entropy_max", "fake_debug_directory_flag"];

    pub fn to_array(&self) -> [f32; 4] {
        [
            self.code_to_import_ratio,
            self.compiler_dissonance_flag,
            self.non_standard_section_entropy_max,
            self.fake_debug_directory_flag,
        ]
    }
}

/// What a file infector (a classic virus: Neshta, Virut, Sality, Expiro...) changes in
/// the program it infects, so the model can tell an infected copy from its clean
/// original. Without these the two have almost the same vector (same headers, same
/// imports, same sections), and a model trained on infected copies flags the clean
/// program too.
///
/// * appender / section adder: the virus goes into a new or the last section, which is
///   made executable (often writable too), and the entry point is moved there or
///   near the end of a section;
/// * prepender: the virus is a PE of its own and carries the whole host after its
///   image, in the overlay.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct PeInfectorMetrics {
    /// Position of the entry point's section among the sections in address order:
    /// 0 = first, 1 = last (0 with one section or none).
    pub ep_section_position: f32,
    /// 1 when the entry point is in the last section (by address) of a file with more
    /// than one section: where appenders and section adders put themselves.
    pub ep_in_last_section: f32,
    /// 1 when the entry point is in no section (header or past the image).
    pub ep_outside_sections: f32,
    /// 1 when the entry point's section is not marked as code nor executable.
    pub ep_section_not_code: f32,
    /// Where in its section the entry point is, 0 = start .. 1 = end. Compilers put it
    /// in the code; an appended virus body sits at the end of the section.
    pub ep_offset_in_section: f32,
    /// Sections both writable and executable.
    pub wx_section_count: f32,
    /// 1 when the last section (by address) is executable in a file with more than one
    /// section (normally .rsrc / .reloc / data).
    pub last_section_executable: f32,
    /// 1 when the overlay is itself a PE (MZ + PE header): a prepender's host.
    pub overlay_is_pe: f32,
    /// Overlay share of the file when the overlay is a PE (0 otherwise).
    pub overlay_pe_share: f32,
}

const SCN_CNT_CODE: u32 = 0x0000_0020;
const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const SCN_MEM_WRITE: u32 = 0x8000_0000;

impl PeInfectorMetrics {
    pub const LEN: usize = 9;
    pub const NAMES: [&'static str; 9] = [
        "inf_ep_section_position",
        "inf_ep_in_last_section",
        "inf_ep_outside_sections",
        "inf_ep_section_not_code",
        "inf_ep_offset_in_section",
        "inf_wx_section_count",
        "inf_last_section_executable",
        "inf_overlay_is_pe",
        "inf_overlay_pe_share",
    ];

    pub fn to_array(&self) -> [f32; 9] {
        [
            self.ep_section_position,
            self.ep_in_last_section,
            self.ep_outside_sections,
            self.ep_section_not_code,
            self.ep_offset_in_section,
            self.wx_section_count,
            self.last_section_executable,
            self.overlay_is_pe,
            self.overlay_pe_share,
        ]
    }
}

pub fn extract_pe_infector(bytes: &[u8]) -> Option<PeInfectorMetrics> {
    let pe = parse_pe_lenient(bytes)?;
    let mut by_address: Vec<&Section> = pe.sections.iter().collect();
    by_address.sort_by_key(|s| s.virtual_address);
    let n = by_address.len();
    let span = |s: &Section| s.virtual_size.max(s.size_of_raw_data).max(1);
    let ep = pe.address_of_entry_point;
    let ep_idx = by_address
        .iter()
        .position(|s| ep >= s.virtual_address && (ep - s.virtual_address) < span(s));

    let mut m = PeInfectorMetrics::default();
    match ep_idx {
        Some(i) => {
            let s = by_address[i];
            if n > 1 {
                m.ep_section_position = i as f32 / (n - 1) as f32;
                m.ep_in_last_section = (i == n - 1) as u8 as f32;
            }
            m.ep_section_not_code = (s.characteristics & (SCN_CNT_CODE | SCN_MEM_EXECUTE) == 0) as u8 as f32;
            m.ep_offset_in_section = ((ep - s.virtual_address) as f32 / span(s) as f32).clamp(0.0, 1.0);
        }
        // A DLL without an entry point (0) is not "outside".
        None => m.ep_outside_sections = (ep != 0) as u8 as f32,
    }
    m.wx_section_count = pe
        .sections
        .iter()
        .filter(|s| s.characteristics & SCN_MEM_WRITE != 0 && s.characteristics & SCN_MEM_EXECUTE != 0)
        .count() as f32;
    if n > 1 {
        m.last_section_executable = (by_address[n - 1].characteristics & SCN_MEM_EXECUTE != 0) as u8 as f32;
    }

    // Overlay: after the last raw section (as `overlay_size` in the v1 vector).
    let image_end = pe
        .sections
        .iter()
        .map(|s| s.pointer_to_raw_data as usize + s.size_of_raw_data as usize)
        .max()
        .unwrap_or(0);
    if image_end > 0 && image_end + 0x40 <= bytes.len() && bytes[image_end..].starts_with(b"MZ") {
        let overlay = &bytes[image_end..];
        let is_pe = rd32(overlay, 0x3c)
            .map(|lfanew| lfanew as usize)
            .and_then(|o| overlay.get(o..o.checked_add(4)?))
            .is_some_and(|sig| sig == b"PE\0\0");
        if is_pe {
            m.overlay_is_pe = 1.0;
            m.overlay_pe_share = overlay.len() as f32 / bytes.len() as f32;
        }
    }
    Some(m)
}

/// Section names compilers and linkers emit (MSVC, MinGW, Delphi, Go, NSIS stub, Windows).
const STANDARD_SECTIONS: &[&[u8]] = &[
    b".text", b".data", b".rdata", b".rsrc", b".reloc", b".pdata", b".xdata", b".idata", b".edata",
    b".tls", b".bss", b".CRT", b".didat", b".gfids", b".giats", b".00cfg", b".sxdata", b".textbss",
    b".orpc", b".retplne", b".voltbl", b".fptable", b".debug", b".code", b".itext", b".rodata",
    b".ndata", b".crt", b".eh_fram", b".buildid", b".symtab", b".gehcont", b".gxfg", b".wixburn",
    b"CODE", b"DATA", b"BSS", b"INIT", b"PAGE",
    // Windows' own build (System32): forwarder thunks, mutable read-only data, CFG / XFG.
    b"fothk", b".mrdata", b"RT", b"SCPCFG", b"SCPCFGFP", b"SCPCFGNP", b"SCPCFGES", b".a64xrm", b".hexpthk",
];

pub fn extract_pe_mimicry(bytes: &[u8]) -> Option<PeMimicryMetrics> {
    let pe = parse_pe_lenient(bytes)?;
    let imp = pe.data_dirs.get(1).map_or(0, |d| d.size);
    let imports_count = if imp >= 20 { (imp / 20) as f32 } else { 0.0 };

    let non_standard_section_entropy_max = pe
        .sections
        .iter()
        .filter(|s| {
            let n = &s.name[..s.name.iter().position(|&b| b == 0).unwrap_or(8)];
            !STANDARD_SECTIONS.contains(&n)
        })
        .map(|s| {
            let start = s.pointer_to_raw_data as usize;
            let end = start.saturating_add(s.size_of_raw_data as usize).min(bytes.len());
            shannon_entropy(bytes.get(start..end).unwrap_or(&[]))
        })
        .fold(0.0f32, f32::max);

    Some(PeMimicryMetrics {
        code_to_import_ratio: ln1p(pe.size_of_code as f32) / (1.0 + imports_count),
        compiler_dissonance_flag: rich_checksum_mismatch(bytes) as u8 as f32,
        non_standard_section_entropy_max,
        fake_debug_directory_flag: fake_debug_directory(bytes, &pe) as u8 as f32,
    })
}

fn rd32(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(o..o.checked_add(4)?)?.try_into().ok()?))
}

/// The Rich header sits between the DOS stub and the PE header: "DanS", three zero
/// dwords and (comp id, count) pairs, all XORed with a key, then "Rich" and the key. The
/// linker makes the key a checksum of the DOS header + stub (e_lfanew left out) and the
/// entries, so a header copied from another file or edited no longer matches. False when
/// there is no Rich header (`has_rich_header` covers that).
fn rich_checksum_mismatch(bytes: &[u8]) -> bool {
    let Some(e_lfanew) = rd32(bytes, 0x3c) else { return false };
    let end = (e_lfanew as usize).min(bytes.len());
    if end < 0x48 {
        return false;
    }
    let Some(rich) = (0x40..end.saturating_sub(7)).step_by(4).find(|&o| &bytes[o..o + 4] == b"Rich") else {
        return false;
    };
    let Some(key) = rd32(bytes, rich + 4) else { return false };
    let Some(dans) = (0x40..rich).step_by(4).rev().find(|&o| rd32(bytes, o).map(|v| v ^ key) == Some(0x536e_6144)) else {
        return true; // "Rich" and a key with no "DanS" start: not a header a linker wrote
    };
    let mut sum = dans as u32;
    for (i, &b) in bytes[..dans].iter().enumerate() {
        if !(0x3c..0x40).contains(&i) {
            sum = sum.wrapping_add((b as u32).rotate_left(i as u32));
        }
    }
    let mut o = dans + 16;
    while o + 8 <= rich {
        let (id, count) = (rd32(bytes, o).unwrap_or(0) ^ key, rd32(bytes, o + 4).unwrap_or(0) ^ key);
        sum = sum.wrapping_add(id.rotate_left(count & 0x1f));
        o += 8;
    }
    sum != key
}

/// Offset in `bytes` of `rva` (raw layout, or a memory image where the two are the same).
fn rva_to_offset(pe: &ParsedPe, rva: u32) -> Option<usize> {
    pe.sections
        .iter()
        .find(|s| rva >= s.virtual_address && rva - s.virtual_address < s.virtual_size.max(s.size_of_raw_data))
        .map(|s| s.pointer_to_raw_data as usize + (rva - s.virtual_address) as usize)
        .or_else(|| (rva < pe.size_of_headers).then_some(rva as usize))
}

fn fake_debug_directory(bytes: &[u8], pe: &ParsedPe) -> bool {
    let Some(dir) = pe.data_dirs.get(6).filter(|d| d.size > 0) else { return false };
    let Some(base) = rva_to_offset(pe, dir.virtual_address).filter(|&o| o.saturating_add(28) <= bytes.len()) else {
        return true; // declared, but not in the file
    };
    let codeview_ok = |at: usize, size: usize| -> bool {
        let Some(rec) = bytes.get(at..at.saturating_add(size)) else { return false };
        let path = match rec.get(..4) {
            Some(b"RSDS") => &rec[24.min(rec.len())..],
            Some(b"NB10") => &rec[16.min(rec.len())..],
            _ => return false,
        };
        let path = &path[..path.iter().position(|&b| b == 0).unwrap_or(path.len())];
        path.len() > 4 && path.iter().all(|&b| b >= 0x20) && path[path.len() - 4..].eq_ignore_ascii_case(b".pdb")
    };
    (0..(dir.size as usize / 28).min(16)).any(|i| {
        let e = base + i * 28;
        if rd32(bytes, e + 12) != Some(2) {
            return false; // only CodeView entries carry a PDB path
        }
        let size = rd32(bytes, e + 16).unwrap_or(0) as usize;
        let by_ptr = rd32(bytes, e + 24).is_some_and(|p| codeview_ok(p as usize, size));
        let by_rva = rd32(bytes, e + 20).and_then(|r| rva_to_offset(pe, r)).is_some_and(|o| codeview_ok(o, size));
        !(by_ptr || by_rva)
    })
}

/// Instructions, ADD-family and MOV-family instructions of ARM code (exarmo).
/// mode: 0 = AArch64, 1 = A32, 2 = T32/Thumb.
fn arm_counts(mode: u8, code: &[u8], addr: u64, total: &mut u64, add: &mut u64, mov: &mut u64) {
    match mode {
        0 => {
            for (_, r) in exarmo_aarch64::disassemble(code, addr) {
                if let Ok(ins) = r {
                    *total += 1;
                    let (a, m) = arm_add_mov(ins.mnemonic().name());
                    *add += a as u64;
                    *mov += m as u64;
                }
            }
        }
        1 => {
            for (_, r) in exarmo_aarch32::a32::disassemble(code, addr) {
                if let Ok(ins) = r {
                    *total += 1;
                    let (a, m) = arm_add_mov(ins.mnemonic().name());
                    *add += a as u64;
                    *mov += m as u64;
                }
            }
        }
        _ => {
            for (_, r) in exarmo_aarch32::t32::disassemble(code, addr, exarmo_aarch32::ItState::Outside) {
                if let Ok(ins) = r {
                    *total += 1;
                    let (a, m) = arm_add_mov(ins.mnemonic().name());
                    *add += a as u64;
                    *mov += m as u64;
                }
            }
        }
    }
}

/// Whether an ARM / ARM64 mnemonic is an ADD (`add`, `adds`, `addw`) or a MOV
/// (`mov`, `movs`, `movw`, `movt`, `movz`, `movn`, `movk`), with or without a
/// condition code (`addeq`, `movsne`) or width suffix (`add.w`).
fn arm_add_mov(mnemonic: &str) -> (bool, bool) {
    const COND: [&str; 18] = ["", "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al"];
    let m = mnemonic.split('.').next().unwrap_or("");
    let ends = |rest: &str, forms: &[&str]| forms.iter().any(|f| rest.strip_prefix(f).is_some_and(|c| COND.contains(&c)));
    (
        m.strip_prefix("add").is_some_and(|r| ends(r, &["", "s", "w"])),
        m.strip_prefix("mov").is_some_and(|r| ends(r, &["", "s", "w", "t", "z", "n", "k"])),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Linker-built system files: Rich checksum and CodeView record are genuine; one
    /// changed byte in the DOS stub breaks the checksum.
    #[test]
    fn mimicry_on_linker_built_files() {
        let dir = std::path::Path::new(r"C:\Windows\System32");
        let mut seen = 0;
        for f in ["notepad.exe", "kernel32.dll", "cmd.exe", "ntdll.dll"] {
            let Ok(bytes) = std::fs::read(dir.join(f)) else { continue };
            seen += 1;
            let m = extract_pe_mimicry(&bytes).expect("PE");
            assert_eq!(m.compiler_dissonance_flag, 0.0, "{f}: Rich checksum");
            assert_eq!(m.fake_debug_directory_flag, 0.0, "{f}: CodeView");
            assert!(m.code_to_import_ratio > 0.0, "{f}");
            assert_eq!(m.non_standard_section_entropy_max, 0.0, "{f}: only standard section names");
            let mut forged = bytes.clone();
            forged[0x4e] ^= 1; // "This program cannot be run in DOS mode" text
            assert_eq!(extract_pe_mimicry(&forged).unwrap().compiler_dissonance_flag, 1.0, "{f}: edited stub");
        }
        if seen == 0 {
            eprintln!("no System32 files, skipped");
        }
        assert_eq!(extract_pe_mimicry(b"MZ not a pe"), None);
    }

    fn le32(d: &[u8], o: usize) -> u32 {
        u32::from_le_bytes(d[o..o + 4].try_into().unwrap())
    }

    /// (offset of AddressOfEntryPoint, offset of the section table, section count)
    fn layout(d: &[u8]) -> (usize, usize, usize) {
        let fh = le32(d, 0x3c) as usize + 4;
        let sections = u16::from_le_bytes([d[fh + 2], d[fh + 3]]) as usize;
        let opt_size = u16::from_le_bytes([d[fh + 16], d[fh + 17]]) as usize;
        (fh + 20 + 16, fh + 20 + opt_size, sections)
    }

    /// A clean program and the same program as a file infector leaves it: Virut-style
    /// (entry point moved into the last section, made writable + executable) and a
    /// Neshta-style prepender (another PE carrying the clean one in its overlay).
    #[test]
    fn infector_traces_separate_a_clean_program_from_its_infected_copy() {
        let dir = std::path::Path::new(r"C:\Windows\System32");
        let (Ok(host), Ok(virus)) = (std::fs::read(dir.join("notepad.exe")), std::fs::read(dir.join("cmd.exe"))) else {
            eprintln!("no System32 files, skipped");
            return;
        };
        let clean = extract_pe_infector(&host).expect("PE");
        assert_eq!(clean.ep_in_last_section, 0.0);
        assert_eq!(clean.ep_outside_sections, 0.0);
        assert_eq!(clean.ep_section_not_code, 0.0);
        assert_eq!(clean.wx_section_count, 0.0);
        assert_eq!(clean.last_section_executable, 0.0);
        assert_eq!(clean.overlay_is_pe, 0.0);

        let mut appended = host.clone();
        let (aep, table, n) = layout(&appended);
        let last = (0..n).map(|i| table + i * 40).max_by_key(|&h| le32(&appended, h + 12)).unwrap();
        let va = le32(&appended, last + 12);
        appended[aep..aep + 4].copy_from_slice(&(va + 0x10).to_le_bytes());
        let ch = le32(&appended, last + 36) | 0x2000_0000 | 0x8000_0000;
        appended[last + 36..last + 40].copy_from_slice(&ch.to_le_bytes());
        let inf = extract_pe_infector(&appended).unwrap();
        assert_eq!(inf.ep_in_last_section, 1.0);
        assert_eq!(inf.ep_section_position, 1.0);
        assert_eq!(inf.last_section_executable, 1.0);
        assert!(inf.wx_section_count >= 1.0);
        assert_ne!(inf.to_array(), clean.to_array());

        let mut prepended = virus.clone();
        prepended.extend_from_slice(&host);
        let pre = extract_pe_infector(&prepended).unwrap();
        assert_eq!(pre.overlay_is_pe, 1.0);
        let share = host.len() as f32 / prepended.len() as f32;
        assert!((pre.overlay_pe_share - share).abs() < 0.01, "{} vs {share}", pre.overlay_pe_share);
        assert_eq!(extract_pe_infector(&virus).unwrap().overlay_is_pe, 0.0);
    }
}

#[cfg(test)]
mod arm_tests {
    use super::*;

    #[test]
    fn add_and_mov_families() {
        for m in ["add", "adds", "addw", "addeq", "addseq", "add.w"] {
            assert_eq!(arm_add_mov(m), (true, false), "{m}");
        }
        for m in ["mov", "movs", "movw", "movt", "movz", "movk", "movne", "movs.w"] {
            assert_eq!(arm_add_mov(m), (false, true), "{m}");
        }
        for m in ["adc", "adr", "adrp", "addhn", "mvn", "movi", "ldr", "b"] {
            assert_eq!(arm_add_mov(m), (false, false), "{m}");
        }
    }

    #[test]
    fn thumb_code_and_undecodable_words() {
        // Thumb: movs r0, #1; adds r0, #2; bx lr
        let (mut t, mut a, mut m) = (0, 0, 0);
        arm_counts(2, &[0x01, 0x20, 0x02, 0x30, 0x70, 0x47], 0x1000, &mut t, &mut a, &mut m);
        assert_eq!((t, a, m), (3, 1, 1));
        // ARM64: add x0, x0, #1; an undefined word; mov x0, #1 (movz)
        let code = [0x00, 0x04, 0x00, 0x91, 0xff, 0xff, 0xff, 0xff, 0x20, 0x00, 0x80, 0xd2];
        let (mut t, mut a, mut m) = (0, 0, 0);
        arm_counts(0, &code, 0x1000, &mut t, &mut a, &mut m);
        assert_eq!((t, a, m), (2, 1, 1));
    }
}
