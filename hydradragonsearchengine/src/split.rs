//! File splitter (port of `splitfile.py`): splits a large CSV into numbered
//! parts that each stay below a byte budget, never cutting a line in half and
//! repeating the header in every part.

use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;

struct Part {
    path: String,
    bytes: usize,
    lines: usize,
}

pub fn split_file(path: &Path, chunk_size_mb: f64) -> Result<String, String> {
    if !path.exists() {
        return Err(format!("file not found: {}", path.display()));
    }
    let budget = (chunk_size_mb * 1024.0 * 1024.0) as usize;
    let size = std::fs::metadata(path).map_err(|e| e.to_string())?.len() as usize;
    if size <= budget {
        return Ok(format!(
            "{} is {:.2} MB, below the {:.1} MB limit - nothing to do",
            path.display(),
            size as f64 / (1024.0 * 1024.0),
            chunk_size_mb
        ));
    }

    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut reader = BufReader::with_capacity(1 << 20, file);

    let mut header = String::new();
    reader.read_line(&mut header).map_err(|e| e.to_string())?;
    let header_len = header.len();
    if header_len >= budget {
        return Err("the header alone is larger than the chunk size".to_string());
    }

    let stem = path.with_extension("");
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{e}"))
        .unwrap_or_default();

    let part_path = |n: usize| format!("{}_{}{}", stem.display(), n, ext);

    let mut part = 1usize;
    let mut out_path = part_path(part);
    let mut w = BufWriter::with_capacity(
        1 << 20,
        std::fs::File::create(&out_path).map_err(|e| e.to_string())?,
    );
    w.write_all(header.as_bytes()).map_err(|e| e.to_string())?;
    let mut written = header_len;
    let mut lines_in_part = 0usize;
    let mut parts: Vec<Part> = Vec::new();
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        if written + n > budget {
            if lines_in_part == 0 {
                return Err("a single line is larger than the chunk size".to_string());
            }
            w.flush().map_err(|e| e.to_string())?;
            drop(w);
            parts.push(Part {
                path: out_path.clone(),
                bytes: written,
                lines: lines_in_part,
            });
            part += 1;
            out_path = part_path(part);
            w = BufWriter::with_capacity(
                1 << 20,
                std::fs::File::create(&out_path).map_err(|e| e.to_string())?,
            );
            w.write_all(header.as_bytes()).map_err(|e| e.to_string())?;
            written = header_len;
            lines_in_part = 0;
        }
        w.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
        written += n;
        lines_in_part += 1;
    }
    w.flush().map_err(|e| e.to_string())?;
    drop(w);
    if lines_in_part > 0 {
        parts.push(Part {
            path: out_path.clone(),
            bytes: written,
            lines: lines_in_part,
        });
    } else {
        let _ = std::fs::remove_file(&out_path);
    }

    let mut out = format!("wrote {} part(s):\n", parts.len());
    for p in &parts {
        out.push_str(&format!(
            "  {} ({:.2} MB, {} lines)\n",
            p.path,
            p.bytes as f64 / (1024.0 * 1024.0),
            p.lines
        ));
    }
    Ok(out)
}
