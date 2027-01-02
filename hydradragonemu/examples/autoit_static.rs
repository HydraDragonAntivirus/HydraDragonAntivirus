//! Static AutoIt / AutoHotkey script extraction (`unpacker::autoit`) of every
//! file given (or every file of a folder): no emulation, no .NET, no ML.
//!
//! `autoit_static [--out <dir>] [--ea EA05|EA06|JB01] <file-or-folder>...`

use hydradragonemu::unpacker::autoit::{self, AutoItVersion};
use std::time::Instant;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut out_dir: Option<String> = None;
    let mut version: Option<AutoItVersion> = None;
    let mut files: Vec<std::path::PathBuf> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" | "-o" => {
                i += 1;
                out_dir = args.get(i).cloned();
            }
            "--ea" => {
                i += 1;
                version = match args.get(i).map(|s| s.to_ascii_uppercase()).as_deref() {
                    Some("EA05") => Some(AutoItVersion::Ea05),
                    Some("EA06") => Some(AutoItVersion::Ea06),
                    Some("JB01") => Some(AutoItVersion::Jb01),
                    other => {
                        eprintln!("unknown --ea value {other:?} (EA05, EA06, JB01)");
                        std::process::exit(2);
                    }
                };
            }
            other if other.starts_with('-') => {
                eprintln!("unknown option {other}");
                std::process::exit(2);
            }
            other => {
                let p = std::path::Path::new(other);
                if p.is_dir() {
                    files.extend(std::fs::read_dir(p).unwrap().flatten().map(|e| e.path()));
                } else {
                    files.push(p.to_path_buf());
                }
            }
        }
        i += 1;
    }
    if files.is_empty() {
        eprintln!("usage: autoit_static [--out <dir>] [--ea EA05|EA06|JB01] <file-or-folder>...");
        std::process::exit(2);
    }

    let (mut hits, mut written) = (0usize, 0usize);
    for f in files {
        if !f.is_file() {
            continue;
        }
        let Ok(bytes) = std::fs::read(&f) else {
            continue;
        };
        let t = Instant::now();
        let items = match version {
            Some(v) => autoit::extract_version(&bytes, v),
            None => autoit::extract(&bytes),
        };
        if items.is_empty() {
            continue;
        }
        hits += 1;
        let name = f.file_name().unwrap().to_string_lossy().to_string();
        println!("{name}: {} item(s) in {}ms", items.len(), t.elapsed().as_millis());
        for it in &items {
            println!("  {} ({} B)", it.name, it.data.len());
        }
        let Some(dir) = out_dir.as_deref() else {
            continue;
        };
        let dir = std::path::Path::new(dir).join(f.file_stem().unwrap_or_default());
        if std::fs::create_dir_all(&dir).is_err() {
            continue;
        }
        for it in &items {
            // Windows paths inside the payload: keep only the base name.
            let base = it
                .name
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or("output.bin")
                .to_string();
            let path = dir.join(&base);
            if std::fs::write(&path, &it.data).is_ok() {
                written += 1;
                println!("    -> {}", path.display());
            }
        }
    }
    println!("autoit_files={hits} items_written={written}");
}
