//! Bisect helper: restore a section's raw bytes from the baseline (unpatched
//! rebuild) inside a devirt output, re-run the VMP CRC repair for the resulting
//! byte image, fix the PE checksum, and write the result.
//!
//! Usage: crc_repair_only <devirt_out.exe> <baseline.exe> <SectionName...> <out.exe>
//!   Section names given after the two inputs are restored from <baseline.exe>;
//!   remaining sections keep the devirt patches. CRC repair then updates the
//!   tables for the merged image so no stale CRC remains.

use hydradragonunicorn::unpacker::engine::parse_pe_bytes;
use hydradragonunicorn::unpacker::imagedump;
use hydradragonunicorn::unpacker::vmp_rebuild::repair_vmp_crc_tables;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 4 {
        eprintln!(
            "usage: crc_repair_only <devirt_out.exe> <baseline.exe> <SectionName...> <out.exe>"
        );
        std::process::exit(2);
    }
    let out_path = args.last().unwrap();
    let mut pe = std::fs::read(&args[0]).expect("read devirt out");
    let baseline = std::fs::read(&args[1]).expect("read baseline");

    let (_d, _p, _opt, secs) = parse_pe_bytes(&pe).expect("parse out");
    let (_bd, _bp, _bopt, bsecs) = parse_pe_bytes(&baseline).expect("parse base");

    for name in &args[2..args.len() - 1] {
        let dst = secs
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(name))
            .unwrap_or_else(|| panic!("section {name} not found in devirt out"));
        let src = bsecs
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(name))
            .unwrap_or_else(|| panic!("section {name} not found in baseline"));
        let n = dst.size_of_raw_data.min(src.size_of_raw_data);
        let (dro, sro) = (dst.pointer_to_raw_data, src.pointer_to_raw_data);
        // Restore only bytes that differ, keeping the section table untouched.
        let mut restored = 0usize;
        for i in 0..n as usize {
            if pe[dro as usize + i] != baseline[sro as usize + i] {
                pe[dro as usize + i] = baseline[sro as usize + i];
                restored += 1;
            }
        }
        println!("restored section {name}: {restored} bytes");
    }

    let rep = repair_vmp_crc_tables(&mut pe, &baseline).expect("crc repair");
    println!(
        "VMP CRC repair: table1={} ({} entries, {} updated) | table2={} ({} entries, {} updated) | outer_crc_slots={}",
        rep.table1_found,
        rep.table1_entries_total,
        rep.table1_entries_updated,
        rep.table2_found,
        rep.table2_entries_total,
        rep.table2_entries_updated,
        rep.outer_crc_slots_updated,
    );
    let _ = imagedump::fix_checksum(&mut pe);
    std::fs::write(out_path, &pe).expect("write out");
    println!("wrote {out_path}");
}
