//! CLI tool for static VM/mutation section classification, opt-in trace-based
//! devirtualization, and binary-wide symbolic CFG VM devirtualization/recompilation.
//!
//! Usage:
//!   cargo run --example vm_devirt -- <pe_path> [start_rva_hex] [max_insns] [--dump <out_path>] [--devirt-pe <out_path>] [--max-entries <N>]

use std::env;
use std::fs;
use std::process;

use hydradragonunicorn::unpacker::engine::{
    ENTRY_RETURN_ADDR, Sample, UnpackerEngine, entrypoint, parse_pe_bytes,
};
use hydradragonunicorn::unpacker::vm::{DevirtConfig, SectionVmKind, detect_vm_sections};
use hydradragonunicorn::unpacker::vm_concolic::{ConcolicProbe, ConcolicVerdict};
use hydradragonunicorn::unpacker::vm_devirt::{BinaryDevirtConfig, PeImageView, devirtualize_pe_bytes};
use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter};

fn parse_hex_u64(s: &str) -> Result<u64, String> {
    let clean = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(clean, 16).map_err(|e| format!("invalid hex '{s}': {e}"))
}

fn kind_label(kind: SectionVmKind) -> &'static str {
    match kind {
        SectionVmKind::Normal => "Normal",
        SectionVmKind::Mutated => "Mutated",
        SectionVmKind::Virtualized => "Virtualized",
    }
}

/// Dump full Intel assembly for every executable section (iced-x86), like the
/// vm_devirt analysis already uses. Writes raw `db` for
/// undecodable bytes and resyncs; never pads to virtual_size.
fn dump_asm(pe: &[u8], out_path: &str) -> Result<(), String> {
    use std::fmt::Write as _;
    // Before-devirt input may be a packed VMProtect image; unpack LZMA first
    // (same as classification + devirtualize_pe_bytes do internally).
    let unpacked_owned: Option<Vec<u8>> = if !pe.is_empty() && vmpunpacker::detect(pe) {
        vmpunpacker::unpack(pe).ok()
    } else {
        None
    };
    let pe: &[u8] = unpacked_owned.as_deref().unwrap_or(pe);
    let (_dos, _pe, opt, secs) =
        parse_pe_bytes(pe).map_err(|e| format!("parse_pe_bytes: {e}"))?;
    let bitness = 64u32;
    let image_base = opt.image_base;

    let mut formatter = IntelFormatter::new();
    let mut out = String::new();
    let _ = writeln!(out, "; bitness={bitness} image_base={image_base:#x} sections={}", secs.len());

    for sec in &secs {
        let name = if sec.name.is_empty() { "<unnamed>" } else { sec.name.as_str() };
        let raw_off = sec.pointer_to_raw_data as usize;
        let raw_size = sec.size_of_raw_data as usize;
        let va = image_base + sec.virtual_address as u64;

        let _ = writeln!(out, "\n; ===== section {name} VA={va:#x} RVA={:#x} size={raw_size}", sec.virtual_address);
        // IMAGE_SCN_MEM_EXECUTE = 0x2000_0000
        if (sec.characteristics & 0x2000_0000) == 0 {
            let _ = writeln!(out, "; (non-executable, skipped)");
            continue;
        }
        // Skip raw VMProtect VM bytecode sections (L3G*); after devirt these are
        // lifted into native `.devirt`. Disassembling 36+45 MB of VM junk byte-by-byte
        // is what blows output past GBs.
        if name.starts_with("L3G") {
            let _ = writeln!(out, "; (raw VMProtect VM section, skipped; see .devirt after)");
            continue;
        }
        let end = raw_off.saturating_add(raw_size).min(pe.len());
        if raw_off >= pe.len() || end <= raw_off {
            let _ = writeln!(out, "; (no file contents)");
            continue;
        }
        let code = &pe[raw_off..end];

        let mut off = 0usize;
        while off < code.len() {
            let ip = va + off as u64;
            let mut dec = Decoder::with_ip(bitness, &code[off..], ip, DecoderOptions::NONE);
            if !dec.can_decode() {
                break;
            }
            let ins = dec.decode();
            if ins.is_invalid() {
                let _ = writeln!(out, "{ip:016x}  db {:02x}", code[off]);
                off += 1;
                continue;
            }
            let len = ins.len();
            let mut hex = String::new();
            for i in 0..len.min(16) {
                if off + i < code.len() {
                    let _ = write!(hex, "{:02x}", code[off + i]);
                }
            }
            let mut text = String::new();
            formatter.format(&ins, &mut text);
            let _ = writeln!(out, "{:016x}  {:<24} {}", ins.ip(), hex, text);
            off += len.max(1);
        }
    }

    std::fs::write(out_path, out).map_err(|e| format!("write {out_path}: {e}"))?;
    Ok(())
}

fn print_usage(prog: &str) {
    eprintln!(
        "Usage: {prog} <pe_path> [start_rva_hex] [max_insns] [--dump <out_path>] [--devirt-pe <out_path>] [--max-entries <N>] [--max-blocks <N>] [--max-entry-insns <N>] [--max-code-growth <N>] [--min-vm-insns <N>] [--no-rebuild] [--no-vm-exits] [--vm-sections-only] [--oep <hex>] [--diagnose-bailouts]"
    );
}

#[allow(clippy::too_many_arguments)]
fn run_binary_devirt(
    pe_bytes: &[u8],
    out_path: Option<&str>,
    max_entries: usize,
    diagnose_bailouts: bool,
    concolic: bool,
    max_blocks: Option<usize>,
    max_entry_insns: Option<usize>,
    max_code_growth: Option<usize>,
    min_vm_insns: Option<usize>,
    rebuild_runnable_pe: bool,
    allow_vm_exits: bool,
    patch_vm_sections_only: bool,
    oep_rva: Option<u32>,
    asm_dir: Option<&str>,
) {
    let label = out_path.unwrap_or("<diagnostics-only>");
    println!("\n=== Binary-Wide Symbolic CFG Devirtualization -> {label} ===");
    let defaults = BinaryDevirtConfig::default();
    let dcfg = BinaryDevirtConfig {
        max_entries,
        collect_diagnostics: diagnose_bailouts,
        max_blocks_per_entry: max_blocks.unwrap_or(defaults.max_blocks_per_entry),
        max_total_insns_per_entry: max_entry_insns.unwrap_or(defaults.max_total_insns_per_entry),
        max_code_growth_percent: max_code_growth.unwrap_or(defaults.max_code_growth_percent),
        min_vm_insns_replaced: min_vm_insns.unwrap_or(defaults.min_vm_insns_replaced),
        rebuild_runnable_pe,
        allow_vm_exits,
        patch_vm_sections_only,
        oep_rva,
        ..defaults
    };
    println!(
        "Limits: max_blocks_per_entry={} max_total_insns_per_entry={} max_code_growth_percent={} min_vm_insns_replaced={}",
        dcfg.max_blocks_per_entry,
        dcfg.max_total_insns_per_entry,
        dcfg.max_code_growth_percent,
        dcfg.min_vm_insns_replaced
    );
    let (devirt_pe, rep) = match devirtualize_pe_bytes(pe_bytes, dcfg) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("devirtualize_pe_bytes failed: {e}");
            process::exit(1);
        }
    };

    if let Some(p) = out_path {
        if let Err(e) = fs::write(p, &devirt_pe) {
            eprintln!("Failed to write devirtualized PE {p}: {e}");
            process::exit(1);
        }
    }

    // `--concolic`: probe the opaque_in_caller_store entries with randomized
    // Unicorn contexts and report invariant caller-stack qwords.
    if concolic {
        if let Ok(view) = PeImageView::from_pe_bytes(pe_bytes) {
            let probe = ConcolicProbe::default();
            println!("
=== Concolic probe (opaque_in_caller_store entries) ===");
            for (kind, patch_rva, _bip, reason, _detail) in rep.bailout_samples.iter() {
                if !reason.starts_with("opaque_in_caller_store") {
                    continue;
                }
                let entry_va = view.image_base + *patch_rva as u64;
                match probe.probe_entry(&view, entry_va) {
                    ConcolicVerdict::Invariant(pins) => {
                        println!(
                            "  {:?} @ {entry_va:#x}: {} invariant qwords: {}",
                            kind,
                            pins.len(),
                            pins.iter().take(8).map(|(o, v)| format!("{o:#x}={v:#x}")).collect::<Vec<_>>().join(" ")
                        );
                    }
                    ConcolicVerdict::Dynamic(dyns) => {
                        println!(
                            "  {:?} @ {entry_va:#x}: dynamic ({} varying slots, e.g. {})",
                            kind,
                            dyns.len(),
                            dyns.iter().take(6).map(|(o, v)| format!("{o:#x}={v:#x}")).collect::<Vec<_>>().join(" ")
                        );
                    }
                    ConcolicVerdict::Unusable(e) => {
                        println!("  {:?} @ {entry_va:#x}: unusable: {e}", kind);
                    }
                }
            }
        }
    }

    // `--asm <dir>`: dump full Intel assembly before & after devirt.
    if let Some(dir) = asm_dir {
        if let Err(e) = fs::create_dir_all(dir) {
            eprintln!("failed to create asm dir {dir}: {e}");
            process::exit(1);
        }
        let before = format!("{dir}/before.asm");
        let after = format!("{dir}/after.asm");
        match dump_asm(pe_bytes, &before) {
            Ok(()) => println!("wrote before-devirt assembly -> {before}"),
            Err(e) => eprintln!("before asm failed: {e}"),
        }
        match dump_asm(&devirt_pe, &after) {
            Ok(()) => println!("wrote after-devirt assembly -> {after}"),
            Err(e) => eprintln!("after asm failed: {e}"),
        }
    }

    println!(
        "Arch: {} | Discovered entries: {} (vmenter={}, trampoline={}, standalone={})",
        if rep.is_64 { "x64" } else { "x86" },
        rep.discovered_total,
        rep.discovered_vmenters,
        rep.discovered_trampolines,
        rep.discovered_standalone
    );
    println!(
        "Devirtualized & patched: {} (vmenter={}, trampoline={}) ({:.2}%) | of which exit back to the VM: {} | Partial: {} | Failed: {} | entry repoints kept (vm_sections_only): {}",
        rep.devirtualized_total,
        rep.devirtualized_vmenters,
        rep.devirtualized_trampolines,
        rep.entry_devirt_pct,
        rep.hybrid_vm_exits,
        rep.partially_lifted,
        rep.failed,
        rep.entry_repoints_kept
    );
    println!(
        "Eliminated raw VM insns: {} -> Native .devirt insns: {} (reduction: {:.1}%) | Opaque branches folded: {}",
        rep.raw_vm_insns_eliminated,
        rep.recompiled_native_insns,
        rep.code_reduction_pct,
        rep.opaque_branches_folded
    );
    let vv = &rep.vm_ref_validation;
    println!(
        "VM-ref validation: scanned_insns={} remaining_vm_section_refs={}{}",
        vv.scanned_insns,
        vv.remaining_vm_section_refs,
        if vv.remaining_vm_section_refs == 0 { " (OK: zero remaining)" } else { " (LEFTOVER!)" }
    );
    for s in vv.samples.iter().take(15) {
        println!("  leftover {s}");
    }
    println!(
        "Unique VM bytes visited: {} / {} ({:.3}%) | .devirt section: RVA={:?} size={}",
        rep.unique_vm_bytes_visited,
        rep.total_vm_section_bytes,
        rep.vm_byte_coverage_pct,
        rep.devirt_section_rva.map(|r| format!("{r:#x}")),
        rep.devirt_section_size
    );
    if let Some(ref vr) = rep.vmp_rebuild {
        println!(
            "VMP runnable PE rebuild: rebuilt={} OEP={:?} .vmpinit={:?} .import={:?} key32={:?} (DLLs={}, entries={}, fixups={}) | runtime={:?} loader_data={:?} mode={:?} loader_patches={} rt_data_pages={}",
            vr.rebuilt,
            vr.oep_rva.map(|r| format!("{r:#x}")),
            vr.init_stub_rva.map(|r| format!("{r:#x}")),
            vr.import_section_rva.map(|r| format!("{r:#x}")),
            vr.key32.map(|k| format!("{k:#x}")),
            vr.import_dlls,
            vr.import_entries,
            vr.fixup_records,
            vr.runtime_entry_rva.map(|r| format!("{r:#x}")),
            vr.loader_data_ptr_rva.map(|r| format!("{r:#x}")),
            vr.loader_data_mode,
            vr.loader_image_patches,
            vr.runtime_data_pages,
        );
        for w in &vr.warnings {
            println!("  [vmp_rebuild warning] {w}");
        }
    }
    if let Some(ref cr) = rep.crc_repair {
        println!(
            "VMP CRC repair: table1={} ({} entries, {} updated) | table2={} ({} entries, {} updated) | outer_crc_slots={} | key={:?}",
            cr.table1_found,
            cr.table1_entries_total,
            cr.table1_entries_updated,
            cr.table2_found,
            cr.table2_entries_total,
            cr.table2_entries_updated,
            cr.outer_crc_slots_updated,
            cr.crc_key.map(|k| format!("{k:#x}")),
        );
    }

    if !rep.bailout_reasons.is_empty() {
        println!("\nTop bailout reasons:");
        for (reason, count) in rep.bailout_reasons.iter().take(15) {
            println!("  {count:5}x  {reason}");
        }
    }

    if diagnose_bailouts {
        println!("\n--- Diagnostic: Bailouts by entry kind (top 25) ---");
        for (kind, reason, count) in rep.bailouts_by_kind.iter().take(25) {
            println!("  {count:5}x  [{kind:?}]  {reason}");
        }

        println!("\n--- Diagnostic: Indirect-jmp IP clusters (top 25) ---");
        for (kind, ip, tag, count) in rep.indirect_jmp_ip_clusters.iter().take(25) {
            println!("  {count:5}x  [{kind:?}] @ {ip:#x}  {tag}");
        }

        println!("\n--- Diagnostic: Bailout samples (up to 35) ---");
        for (kind, patch_rva, bip, reason, detail) in rep.bailout_samples.iter().take(35) {
            println!("  [{kind:?}] patch_rva={patch_rva:#x} @ {bip:#x} [{reason}] => {detail}");
        }
    }

    if !rep.patched_sites.is_empty() {
        if let Ok((_dos, _pe, opt, secs)) = parse_pe_bytes(&devirt_pe) {
            let bitness = if rep.is_64 { 64 } else { 32 };
            let mut formatter = IntelFormatter::new();
            println!("\nSample devirtualized .devirt stubs (first 5):");
            for site in rep.patched_sites.iter().take(5) {
                println!(
                    "  [{:?}] patch_rva={:#x} ({}B) -> stub_rva={:#x} ({} VM -> {} native, {} opaque folded)",
                    site.kind,
                    site.patch_rva,
                    site.patch_size,
                    site.stub_rva,
                    site.raw_vm_insns,
                    site.native_insns,
                    site.opaque_branches_folded
                );
                if let Some(sec) = secs.iter().find(|s| {
                    site.stub_rva >= s.virtual_address
                        && site.stub_rva
                            < s.virtual_address + s.virtual_size.max(s.size_of_raw_data)
                }) {
                    let raw_off =
                        (sec.pointer_to_raw_data + (site.stub_rva - sec.virtual_address)) as usize;
                    let end = (raw_off + 96).min(devirt_pe.len());
                    if raw_off < end {
                        let va = opt.image_base + site.stub_rva as u64;
                        let mut dec = Decoder::with_ip(
                            bitness,
                            &devirt_pe[raw_off..end],
                            va,
                            DecoderOptions::NONE,
                        );
                        for _ in 0..15 {
                            if !dec.can_decode() {
                                break;
                            }
                            let ins = dec.decode();
                            if ins.is_invalid() {
                                break;
                            }
                            let mut text = String::new();
                            formatter.format(&ins, &mut text);
                            println!("    {:#014x}: {text}", ins.ip());
                            if matches!(
                                ins.flow_control(),
                                iced_x86::FlowControl::Return
                                    | iced_x86::FlowControl::UnconditionalBranch
                            ) && !text.starts_with("jmp 0x")
                            {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(windows)]
fn ensure_unicorn_dll() {
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.to_path_buf());
            for anc in dir.ancestors() {
                candidates.push(anc.join("OpenMalwareScannerPortable"));
                candidates.push(anc.join("hydradragonunicorn").join("DLLs"));
                candidates.push(anc.join("DLLs"));
            }
        }
    }
    let manifest = env!("CARGO_MANIFEST_DIR");
    candidates.push(
        std::path::Path::new(manifest)
            .join("..")
            .join("OpenMalwareScannerPortable"),
    );
    candidates.push(std::path::Path::new(manifest).join("DLLs"));

    let mut extra: Vec<std::path::PathBuf> = Vec::new();
    for c in candidates {
        if c.join("unicorn.dll").is_file() {
            extra.push(c);
        }
    }
    if extra.is_empty() {
        return;
    }
    let cur = env::var_os("PATH").unwrap_or_default();
    let mut dirs: Vec<std::path::PathBuf> = extra;
    dirs.extend(env::split_paths(&cur));
    if let Ok(joined) = env::join_paths(dirs) {
        // SAFETY: called once at startup, before any unicorn calls or threads.
        unsafe { env::set_var("PATH", joined) };
    }
}

#[cfg(not(windows))]
fn ensure_unicorn_dll() {}

fn main() {
    ensure_unicorn_dll();
    let args: Vec<String> = env::args().collect();
    let prog = args.first().map(String::as_str).unwrap_or("vm_devirt");
    let mut dump_path: Option<String> = None;
    let mut devirt_pe_path: Option<String> = None;
    let mut max_entries: usize = usize::MAX;
    let mut diagnose_bailouts = false;
    let mut concolic = false;
    let mut max_blocks: Option<usize> = None;
    let mut max_entry_insns: Option<usize> = None;
    let mut max_code_growth: Option<usize> = None;
    let mut min_vm_insns: Option<usize> = None;
    let mut rebuild_runnable_pe = true;
    let mut allow_vm_exits = true;
    let mut patch_vm_sections_only = false;
    let mut oep_rva: Option<u32> = None;
    let mut asm_dir: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--dump" => {
                i += 1;
                let Some(out) = args.get(i) else {
                    eprintln!("--dump requires an output path");
                    print_usage(prog);
                    process::exit(2);
                };
                dump_path = Some(out.clone());
            }
            "--devirt-pe" => {
                i += 1;
                let Some(out) = args.get(i) else {
                    eprintln!("--devirt-pe requires an output path");
                    print_usage(prog);
                    process::exit(2);
                };
                devirt_pe_path = Some(out.clone());
            }
            "--max-entries" => {
                i += 1;
                let Some(val) = args.get(i).and_then(|v| v.parse::<usize>().ok()) else {
                    eprintln!("--max-entries requires an integer");
                    print_usage(prog);
                    process::exit(2);
                };
                max_entries = val;
            }
            "--diagnose-bailouts" => {
                diagnose_bailouts = true;
            }
            "--concolic" => {
                concolic = true;
            }
            "--asm" => {
                i += 1;
                let Some(out) = args.get(i) else {
                    eprintln!("--asm requires an output directory");
                    print_usage(prog);
                    process::exit(2);
                };
                asm_dir = Some(out.clone());
            }
            "--no-rebuild" => {
                rebuild_runnable_pe = false;
            }
            "--no-vm-exits" => {
                allow_vm_exits = false;
            }
            "--vm-sections-only" => {
                patch_vm_sections_only = true;
            }
            "--oep" => {
                i += 1;
                let Some(val) = args
                    .get(i)
                    .and_then(|v| parse_hex_u64(v).ok())
                    .and_then(|v| u32::try_from(v).ok())
                else {
                    eprintln!("--oep requires a 32-bit hex RVA");
                    print_usage(prog);
                    process::exit(2);
                };
                oep_rva = Some(val);
            }
            "--max-blocks" | "--max-entry-insns" | "--max-code-growth" | "--min-vm-insns" => {
                let flag = args[i].clone();
                i += 1;
                let Some(val) = args.get(i).and_then(|v| v.parse::<usize>().ok()) else {
                    eprintln!("{flag} requires an integer");
                    print_usage(prog);
                    process::exit(2);
                };
                match flag.as_str() {
                    "--max-blocks" => max_blocks = Some(val),
                    "--max-entry-insns" => max_entry_insns = Some(val),
                    "--max-code-growth" => max_code_growth = Some(val),
                    _ => min_vm_insns = Some(val),
                }
            }
            _ => positional.push(args[i].clone()),
        }
        i += 1;
    }

    let Some(path) = positional.first().map(String::as_str) else {
        print_usage(prog);
        process::exit(2);
    };
    let rva_override = positional.get(1).and_then(|s| parse_hex_u64(s).ok());
    let max_insns = positional
        .get(2)
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(50_000);
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("Failed to read {path}: {e}");
            process::exit(1);
        }
    };

    let static_pe_owned: Option<Vec<u8>> = if !bytes.is_empty() && vmpunpacker::detect(&bytes) {
        match vmpunpacker::unpack(&bytes) {
            Ok(unpacked) => {
                println!(
                    "[vmpunpacker] Statically unpacked VMProtect LZMA image in memory: {} -> {} bytes",
                    bytes.len(),
                    unpacked.len()
                );
                Some(unpacked)
            }
            Err(e) => {
                eprintln!("[vmpunpacker] static unpack failed, classifying packed image: {e}");
                None
            }
        }
    } else {
        None
    };
    let static_bytes = static_pe_owned.as_deref().unwrap_or(&bytes);

    println!("=== Static VM / Mutation Classification: {path} ===");
    match detect_vm_sections(static_bytes) {
        Ok(prof) => {
            println!(
                "Arch: {} | Executable sections: {} | Max VM score: {:.2} | Virtualized: {} | Mutated: {}",
                if prof.is_pe64 { "x64" } else { "x86" },
                prof.executable_sections.len(),
                prof.max_vm_score,
                prof.has_virtualized,
                prof.has_mutated
            );
            for s in &prof.executable_sections {
                let name = if s.name.is_empty() {
                    "<unnamed>"
                } else {
                    s.name.as_str()
                };
                println!(
                    "  {name:10} VA={:#010x} size={:9} ent={:.3} cf={:5} ind={:4} ({:.1}%) ctx_save={:3} score={:.2} [{}]",
                    s.virtual_address,
                    s.raw_size,
                    s.entropy,
                    s.control_flow_insns,
                    s.indirect_branches,
                    s.indirect_branch_ratio * 100.0,
                    s.context_save_markers,
                    s.vm_score,
                    kind_label(s.kind)
                );
            }
        }
        Err(e) => {
            eprintln!("detect_vm_sections failed: {e}");
            process::exit(1);
        }
    }

    let only_binary_devirt = (devirt_pe_path.is_some() || diagnose_bailouts)
        && dump_path.is_none()
        && rva_override.is_none();
    if !only_binary_devirt {
        let sample = match Sample::from_bytes(&bytes) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("Sample::from_bytes failed: {e}");
                process::exit(1);
            }
        };

        let start = match rva_override {
            Some(rva) => sample.base_addr + rva,
            None => entrypoint(&sample.opt_header),
        };

        let mut eng = UnpackerEngine::new(sample, path).with_trace_mode(true);
        if let Err(e) = eng.init_uc() {
            eprintln!("init_uc failed: {e}");
            process::exit(1);
        }
        let is_64 = eng.is_64();
        if rva_override.is_some() {
            if let Some(uc) = eng.unicorn_mut() {
                if let Ok(rsp) = uc.reg_read(unicorn_engine::RegisterX86::RSP as i32) {
                    let ret_slot = rsp.saturating_sub(if is_64 { 8 } else { 4 });
                    let _ = uc.mem_write(
                        ret_slot,
                        &ENTRY_RETURN_ADDR.to_le_bytes()[..if is_64 { 8 } else { 4 }],
                    );
                    let _ = uc.reg_write(unicorn_engine::RegisterX86::RSP as i32, ret_slot);
                }
            }
        }

        let cfg = DevirtConfig {
            max_insns,
            ..DevirtConfig::default()
        };

        println!("\n=== Trace Devirtualization from {start:#x} (max_insns={max_insns}) ===");
        match eng.devirtualize_trace(start, cfg) {
            Ok(rep) => {
                println!(
                    "Raw insns: {} -> Simplified ops: {} (reduction: {:.1}%) | Exit IP: {:#x} | Harvested PEs: {}",
                    rep.raw_insn_count,
                    rep.kept_insn_count,
                    rep.reduction_pct,
                    rep.end_addr,
                    rep.harvested_pes
                );
                if !rep.dispatcher_ips.is_empty() {
                    println!("Detected VM dispatchers:");
                    for &(ip, hits) in &rep.dispatcher_ips {
                        println!("  dispatcher @ {ip:#x}: {hits} hops");
                    }
                }
                if !rep.api_calls.is_empty() {
                    println!("API calls ({}):", rep.api_calls.len());
                    for c in rep.api_calls.iter().take(25) {
                        println!("  {}({}) -> {:#x}", c.api, c.args.join(", "), c.ret);
                    }
                }
                if !rep.mem_writes.is_empty() {
                    println!(
                        "Non-stack coalesced memory writes ({}):",
                        rep.mem_writes.len()
                    );
                    for w in rep.mem_writes.iter().take(16) {
                        println!(
                            "  addr={:#x} len={} is_pe={} preview=[{}] strings={:?}",
                            w.addr, w.len, w.is_pe, w.preview_hex, w.ascii_strings
                        );
                    }
                }
                if !rep.decrypted_strings.is_empty() {
                    println!("Decrypted strings ({}):", rep.decrypted_strings.len());
                    for s in rep.decrypted_strings.iter().take(25) {
                        println!("  {s:?}");
                    }
                }
                println!("\nSimplified trace (first 60 ops):");
                for op in rep.simplified_ops.iter().take(60) {
                    println!(
                        "  [{:05}] {:#014x} [{:?}] {}",
                        op.index, op.ip, op.kind, op.text
                    );
                }
                if let Some(out_path) = dump_path.as_deref() {
                    println!("\n=== Image Dump: {out_path} ===");
                    if let Err(e) = eng.dump(out_path) {
                        eprintln!("dump failed ({out_path}): {e}");
                        process::exit(1);
                    }
                    let payloads = eng.harvest_written_payloads();
                    let strings = eng.extract_written_strings();
                    println!(
                        "Dumped PE image -> {out_path} | Harvested payloads: {} | Extracted written strings: {}",
                        payloads.len(),
                        strings.len()
                    );
                    for (idx, p) in payloads.iter().enumerate() {
                        println!(
                            "  payload[{idx}]: base={:#x} size={} in_image={} is_pe={}",
                            p.base, p.size, p.in_image, p.is_pe
                        );
                        if !p.in_image {
                            let alloc_path = format!("{out_path}.alloc_{idx}_{:#x}.bin", p.base);
                            if let Err(e) = fs::write(&alloc_path, &p.data) {
                                eprintln!("failed to write payload {alloc_path}: {e}");
                                process::exit(1);
                            }
                            println!("    wrote non-image payload -> {alloc_path}");
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!("devirtualize_trace stopped with error: {e}");
                process::exit(1);
            }
        }
    }

    if devirt_pe_path.is_some() || diagnose_bailouts {
        let input_for_devirt = if let Some(dp) = dump_path.as_deref() {
            fs::read(dp).unwrap_or(bytes)
        } else {
            bytes
        };
        run_binary_devirt(
            &input_for_devirt,
            devirt_pe_path.as_deref(),
            max_entries,
            diagnose_bailouts,
            concolic,
            max_blocks,
            max_entry_insns,
            max_code_growth,
            min_vm_insns,
            rebuild_runnable_pe,
            allow_vm_exits,
            patch_vm_sections_only,
            oep_rva,
            asm_dir.as_deref(),
        );
    }
}
