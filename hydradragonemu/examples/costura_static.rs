//! Static Fody/Costura extraction (`unpacker::costura`) of every file given (or
//! every file of a folder): no emulation, no .NET runtime. Reports the bundled
//! members and, with `--out <dir>`, writes them next to each other.
//!
//! `costura_static [--list] [--all] [--out <dir>] <file-or-folder>...`

use hydradragonemu::unpacker::costura;
use std::time::Instant;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut out_dir: Option<String> = None;
    let mut list_only = false;
    let mut all = false;
    let mut files: Vec<std::path::PathBuf> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--list" | "-l" => list_only = true,
            "--all" | "-a" => all = true,
            "--out" | "-o" => {
                i += 1;
                out_dir = args.get(i).cloned();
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
        eprintln!("usage: costura_static [--list] [--all] [--out <dir>] <file-or-folder>...");
        std::process::exit(2);
    }

    let (mut hits, mut written, mut total) = (0usize, 0usize, 0usize);
    for f in files {
        if !f.is_file() {
            continue;
        }
        let Ok(data) = std::fs::read(&f) else {
            continue;
        };
        total += 1;
        let m = costura::manifest(&data);
        if !m.is_costura() {
            if all {
                println!("{}: no costura resources", f.display());
            }
            continue;
        }
        hits += 1;
        let name = f.file_name().unwrap().to_string_lossy().to_string();
        let t = Instant::now();
        let members = if list_only {
            m.members
                .iter()
                .filter_map(|n| {
                    let (file, compressed) = costura::classify(n)?;
                    Some(costura::Member {
                        name: file,
                        data: Vec::new(),
                        compressed,
                    })
                })
                .collect()
        } else {
            costura::unpack(&data)
        };
        println!(
            "{name} costura members={} ({} other resources) in {}ms",
            m.members.len(),
            m.others.len(),
            t.elapsed().as_millis()
        );
        for mem in &members {
            println!(
                "  {} {} ({} B)",
                if mem.compressed { "packed" } else { "stored" },
                mem.name,
                mem.data.len()
            );
        }
        if list_only {
            continue;
        }
        let Some(dir) = out_dir.as_deref() else {
            continue;
        };
        let dir = std::path::Path::new(dir).join(f.file_stem().unwrap_or_default());
        if std::fs::create_dir_all(&dir).is_err() {
            continue;
        }
        for mem in &members {
            let path = dir.join(&mem.name);
            if std::fs::write(&path, &mem.data).is_ok() {
                written += 1;
                println!("    -> {}", path.display());
            }
        }
    }
    println!("files={total} costura_files={hits} members_written={written}");
}
