use std::env;
use std::fs;
use std::process;

use hydradragonunicorn::unpacker::vmp_rebuild::repair_vmp_crc_tables;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: crc_repair <patched_pe> <packed_pe> <out_pe>");
        process::exit(2);
    }
    let mut patched = match fs::read(&args[1]) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("read {}: {e}", args[1]);
            process::exit(1);
        }
    };
    let packed = match fs::read(&args[2]) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("read {}: {e}", args[2]);
            process::exit(1);
        }
    };
    let unpacked = if vmpunpacker::detect(&packed) {
        match vmpunpacker::unpack(&packed) {
            Ok(u) => u,
            Err(e) => {
                eprintln!("vmpunpacker: {e}");
                process::exit(1);
            }
        }
    } else {
        packed.clone()
    };
    match repair_vmp_crc_tables(&mut patched, &unpacked) {
        Ok(rep) => {
            println!(
                "table1={} ({} entries, {} updated) table2={} ({} entries, {} updated) outer={} key={:?}",
                rep.table1_found,
                rep.table1_entries_total,
                rep.table1_entries_updated,
                rep.table2_found,
                rep.table2_entries_total,
                rep.table2_entries_updated,
                rep.outer_crc_slots_updated,
                rep.crc_key.map(|k| format!("{k:#x}")),
            );
        }
        Err(e) => {
            eprintln!("repair failed: {e}");
            process::exit(1);
        }
    }
    if let Err(e) = fs::write(&args[3], &patched) {
        eprintln!("write {}: {e}", args[3]);
        process::exit(1);
    }
    println!("ok: {}", args[3]);
}
