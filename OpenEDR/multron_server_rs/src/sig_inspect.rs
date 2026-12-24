//! Human-readable ClamAV signature inspector.
//!
//! Searches the loaded rules directory (`<rules_dir>/database` and
//! `analyst_signatures/clamav`) for a signature by name, parses `.ndb`/`.ndu`,
//! `.ldb`/`.ldu`, `.hdb`/`.hdu`/`.hsb`/`.hsu`, `.mdb`/`.mdu`/`.msb`/`.msu`,
//! `.cdb` and `.cbc`, and translates offsets, targets, target-block conditions,
//! logical expressions, and hex patterns into readable explanations + ASCII previews.

use serde::Serialize;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct DecodedSubsig {
    pub index: usize,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset_desc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modifiers: Option<String>,
    pub raw: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hex_pretty: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ascii: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub strings: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SigInspection {
    pub name: String,
    pub format: String,
    pub source: String,
    pub line: usize,
    pub raw: String,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logic: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logic_explained: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub subsigs: Vec<DecodedSubsig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash_info: Option<String>,
}

/// Inspect a ClamAV signature by exact name (case-sensitive first, then case-insensitive)
/// across `<rules_dir>/database` and `analyst_signatures/clamav`.
pub fn inspect(rules_dir: &Path, name: &str) -> Result<SigInspection, String> {
    let want = name.trim();
    if want.is_empty() {
        return Err("signature name is required".into());
    }

    let mut dirs = vec![rules_dir.join("database")];
    dirs.push(PathBuf::from("analyst_signatures").join("clamav"));
    if let Some(parent) = rules_dir.parent() {
        let p = parent.join("analyst_signatures").join("clamav");
        if p != dirs[1] {
            dirs.push(p);
        }
    }

    let mut files = Vec::new();
    for d in &dirs {
        if let Ok(rd) = fs::read_dir(d) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_file() {
                    if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                        let ext_l = ext.to_ascii_lowercase();
                        if matches!(
                            ext_l.as_str(),
                            "ndb"
                                | "ndu"
                                | "ldb"
                                | "ldu"
                                | "hdb"
                                | "hdu"
                                | "hsb"
                                | "hsu"
                                | "mdb"
                                | "mdu"
                                | "msb"
                                | "msu"
                                | "cdb"
                                | "cbc"
                        ) {
                            files.push((ext_l, p));
                        }
                    }
                }
            }
        }
    }
    files.sort_by(|a, b| a.1.cmp(&b.1));

    // Exact match first, remember a case-insensitive fallback.
    let want_lower = want.to_ascii_lowercase();
    let mut ci_hit: Option<(String, PathBuf, usize, String)> = None;

    for (ext, path) in &files {
        if ext == "cbc" {
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            if stem == want {
                return Ok(build_cbc_info(want, path));
            }
            if ci_hit.is_none() && stem.to_ascii_lowercase() == want_lower {
                ci_hit = Some((ext.clone(), path.clone(), 1, String::new()));
            }
            continue;
        }
        let Ok(file) = File::open(path) else {
            continue;
        };
        let reader = BufReader::with_capacity(128 * 1024, file);
        for (idx, line_res) in reader.lines().enumerate() {
            let Ok(line) = line_res else { break };
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some(sig_name) = extract_sig_name(ext, trimmed) else {
                continue;
            };
            if sig_name == want {
                return Ok(parse_signature(ext, path, idx + 1, trimmed));
            }
            if ci_hit.is_none() && sig_name.to_ascii_lowercase() == want_lower {
                ci_hit = Some((ext.clone(), path.clone(), idx + 1, trimmed.to_string()));
            }
        }
    }

    if let Some((ext, path, line_no, raw)) = ci_hit {
        if ext == "cbc" {
            return Ok(build_cbc_info(want, &path));
        }
        return Ok(parse_signature(&ext, &path, line_no, &raw));
    }

    Err(format!(
        "signature '{want}' not found in ClamAV database files under {}",
        rules_dir.join("database").display()
    ))
}

fn build_cbc_info(name: &str, path: &Path) -> SigInspection {
    let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let src = display_source(path);
    SigInspection {
        name: name.to_string(),
        format: "cbc".into(),
        source: src,
        line: 1,
        raw: format!("(compiled ClamAV bytecode file, {size} bytes)"),
        summary: format!(
            "ClamAV bytecode signature ({size} bytes). Bytecode rules are compiled logic rather than plain hex."
        ),
        target: None,
        offset: None,
        logic: None,
        logic_explained: None,
        conditions: Vec::new(),
        subsigs: Vec::new(),
        hash_info: None,
    }
}

fn display_source(path: &Path) -> String {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    if let Some(parent) = path.parent().and_then(|p| p.file_name()) {
        format!("{}/{name}", parent.to_string_lossy())
    } else {
        name
    }
}

fn extract_sig_name<'a>(ext: &str, line: &'a str) -> Option<&'a str> {
    match ext {
        "ndb" | "ndu" => line.split(':').next().map(str::trim),
        "ldb" | "ldu" | "cdb" => line.split(';').next().map(str::trim),
        "hdb" | "hdu" | "hsb" | "hsu" | "mdb" | "mdu" | "msb" | "msu" => {
            line.split(':').nth(2).map(str::trim)
        }
        _ => None,
    }
}

fn parse_signature(ext: &str, path: &Path, line: usize, raw: &str) -> SigInspection {
    let source = display_source(path);
    match ext {
        "ndb" | "ndu" => parse_ndb(ext, &source, line, raw),
        "ldb" | "ldu" => parse_ldb(ext, &source, line, raw),
        "hdb" | "hdu" | "hsb" | "hsu" | "mdb" | "mdu" | "msb" | "msu" => {
            parse_hash(ext, &source, line, raw)
        }
        "cdb" => parse_cdb(&source, line, raw),
        _ => SigInspection {
            name: raw.to_string(),
            format: ext.to_string(),
            source,
            line,
            raw: raw.to_string(),
            summary: format!("Raw ClamAV .{ext} entry."),
            target: None,
            offset: None,
            logic: None,
            logic_explained: None,
            conditions: Vec::new(),
            subsigs: Vec::new(),
            hash_info: None,
        },
    }
}

fn parse_ndb(ext: &str, source: &str, line: usize, raw: &str) -> SigInspection {
    let parts: Vec<&str> = raw.splitn(6, ':').collect();
    let name = parts.first().copied().unwrap_or("").trim().to_string();
    let target_code = parts.get(1).copied().unwrap_or("0").trim();
    let offset = parts.get(2).copied().unwrap_or("*").trim();
    let hex_pat = parts.get(3).copied().unwrap_or("").trim();
    let min_fl = parts.get(4).map(|s| s.trim()).filter(|s| !s.is_empty());
    let max_fl = parts.get(5).map(|s| s.trim()).filter(|s| !s.is_empty());

    let target_desc = target_name(target_code);
    let offset_desc = explain_offset(offset);
    let dec = decode_hex_pattern(hex_pat);
    let mut conditions = Vec::new();
    if let Some(m) = min_fl {
        conditions.push(format!("Minimum engine FLEVEL: {m}"));
    }
    if let Some(m) = max_fl {
        conditions.push(format!("Maximum engine FLEVEL: {m}"));
    }
    let summary = format!(
        "Matches {} when {} contains the hex pattern below.",
        target_desc, offset_desc
    );

    SigInspection {
        name,
        format: ext.to_string(),
        source: source.to_string(),
        line,
        raw: raw.to_string(),
        summary,
        target: Some(format!("{target_code} ({target_desc})")),
        offset: Some(format!("{offset} ({offset_desc})")),
        logic: None,
        logic_explained: None,
        conditions,
        subsigs: vec![DecodedSubsig {
            index: 0,
            kind: "hex".into(),
            offset: Some(offset.to_string()),
            offset_desc: Some(offset_desc),
            modifiers: None,
            raw: hex_pat.to_string(),
            hex_pretty: Some(dec.hex_pretty),
            ascii: Some(dec.ascii),
            strings: dec.strings,
            notes: dec.notes,
        }],
        hash_info: None,
    }
}

fn parse_ldb(ext: &str, source: &str, line: usize, raw: &str) -> SigInspection {
    let parts: Vec<&str> = raw.split(';').collect();
    let name = parts.first().copied().unwrap_or("").trim().to_string();
    let target_block = parts.get(1).copied().unwrap_or("").trim();
    let logic_expr = parts.get(2).copied().unwrap_or("").trim();

    let (target, conditions) = explain_target_block(target_block);
    let logic_explained = explain_logic(logic_expr);

    let mut subsigs = Vec::new();
    for (i, sub) in parts.iter().skip(3).enumerate() {
        subsigs.push(decode_ldb_subsig(i, sub.trim()));
    }

    let summary = format!(
        "Logical signature with {} subsignature(s). {}",
        subsigs.len(),
        logic_explained
    );

    SigInspection {
        name,
        format: ext.to_string(),
        source: source.to_string(),
        line,
        raw: raw.to_string(),
        summary,
        target,
        offset: None,
        logic: Some(logic_expr.to_string()),
        logic_explained: Some(logic_explained),
        conditions,
        subsigs,
        hash_info: None,
    }
}

fn parse_hash(ext: &str, source: &str, line: usize, raw: &str) -> SigInspection {
    let parts: Vec<&str> = raw.split(':').collect();
    let hash = parts.first().copied().unwrap_or("").trim();
    let size = parts.get(1).copied().unwrap_or("*").trim();
    let name = parts.get(2).copied().unwrap_or("").trim().to_string();
    let algo = match hash.len() {
        32 => "MD5",
        40 => "SHA-1",
        64 => "SHA-256",
        _ => "Hash",
    };
    let scope = if ext.starts_with('m') {
        "PE section"
    } else {
        "file"
    };
    let size_txt = if size == "*" {
        "any size".to_string()
    } else {
        format!("{size} bytes")
    };
    let hash_info = format!("{algo}: {hash} ({scope}, {size_txt})");
    let summary = format!("Exact {algo} {scope} hash match ({size_txt}).");

    SigInspection {
        name,
        format: ext.to_string(),
        source: source.to_string(),
        line,
        raw: raw.to_string(),
        summary,
        target: None,
        offset: None,
        logic: None,
        logic_explained: None,
        conditions: Vec::new(),
        subsigs: Vec::new(),
        hash_info: Some(hash_info),
    }
}

fn parse_cdb(source: &str, line: usize, raw: &str) -> SigInspection {
    let parts: Vec<&str> = raw.split(';').collect();
    let name = parts.first().copied().unwrap_or("").trim().to_string();
    let ctype = parts.get(1).copied().unwrap_or("*").trim();
    let fsize = parts.get(2).copied().unwrap_or("*").trim();
    let fname = parts.get(3).copied().unwrap_or("*").trim();
    let conditions = vec![
        format!("Container type: {ctype}"),
        format!("Container size: {fsize}"),
        format!("Member filename pattern: {fname}"),
    ];
    SigInspection {
        name,
        format: "cdb".into(),
        source: source.to_string(),
        line,
        raw: raw.to_string(),
        summary: format!("Archive/container metadata rule (container={ctype}, member={fname})."),
        target: None,
        offset: None,
        logic: None,
        logic_explained: None,
        conditions,
        subsigs: Vec::new(),
        hash_info: None,
    }
}

fn target_name(code: &str) -> &'static str {
    match code.trim() {
        "0" => "any file type",
        "1" => "Windows PE (exe/dll/sys)",
        "2" => "OLE2 (MS Office / MSI)",
        "3" => "HTML",
        "4" => "Mail (EML/MIME)",
        "5" => "Graphics (image)",
        "6" => "ELF (Linux executable)",
        "7" => "ASCII text",
        "9" => "Mach-O (macOS executable)",
        "10" => "PDF",
        "11" => "Flash (SWF)",
        "12" => "Java class",
        _ => "unknown target type",
    }
}

fn explain_offset(offset: &str) -> String {
    let o = offset.trim();
    if o.is_empty() || o == "*" {
        return "anywhere in the file".into();
    }
    let (base, shift) = match o.split_once(',') {
        Some((b, s)) => (b.trim(), Some(s.trim())),
        None => (o, None),
    };
    let desc = if let Some(rest) = base.strip_prefix("EP+") {
        format!("{rest} bytes after Entry Point")
    } else if let Some(rest) = base.strip_prefix("EP-") {
        format!("{rest} bytes before Entry Point")
    } else if base == "EP" {
        "at Entry Point".into()
    } else if let Some(rest) = base.strip_prefix("EOF-") {
        format!("{rest} bytes before end of file")
    } else if let Some(rest) = base.strip_prefix("SE") {
        format!("entire PE/ELF section #{rest}")
    } else if let Some(rest) = base.strip_prefix("SL+") {
        format!("{rest} bytes after last section start")
    } else if let Some(rest) = base.strip_prefix('S') {
        if let Some((sec, plus)) = rest.split_once('+') {
            format!("{plus} bytes after section #{sec} start")
        } else {
            format!("in section #{rest}")
        }
    } else if base.chars().all(|c| c.is_ascii_digit()) {
        format!("at byte offset {base}")
    } else {
        format!("offset '{base}'")
    };
    match shift {
        Some(s) => format!("{desc} (max shift {s} bytes)"),
        None => desc,
    }
}

fn explain_target_block(block: &str) -> (Option<String>, Vec<String>) {
    let mut target = None;
    let mut conditions = Vec::new();
    for item in block.split(',') {
        let it = item.trim();
        if it.is_empty() {
            continue;
        }
        let Some((k, v)) = it.split_once(':') else {
            conditions.push(it.to_string());
            continue;
        };
        match k.trim() {
            "Target" => {
                let desc = target_name(v);
                target = Some(format!("{} ({desc})", v.trim()));
            }
            "Engine" => conditions.push(format!("Engine FLEVEL range: {v}")),
            "FileSize" => conditions.push(format!("File size range: {v} bytes")),
            "EntryPoint" => conditions.push(format!("EntryPoint range: {v}")),
            "NumberOfSections" => conditions.push(format!("PE/ELF sections: {v}")),
            "Container" => conditions.push(format!("Container type: {v}")),
            "Intermediates" => conditions.push(format!("Intermediate container: {v}")),
            "IconGroup1" | "IconGroup2" => conditions.push(format!("{k}: {v}")),
            other => conditions.push(format!("{other}: {v}")),
        }
    }
    (target, conditions)
}

fn explain_logic(expr: &str) -> String {
    let e = expr.trim();
    if e.is_empty() {
        return "No logical expression.".into();
    }
    let mut out = String::new();
    let chars: Vec<char> = e.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_ascii_digit() {
            let start = i;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            let num: String = chars[start..i].iter().collect();
            // After '>' or '=', treat numbers as thresholds rather than subsig indices.
            let prev = if start > 0 {
                Some(chars[start - 1])
            } else {
                None
            };
            if matches!(prev, Some('>' | '=' | ',')) {
                out.push_str(&num);
            } else {
                out.push('S');
                out.push_str(&num);
            }
            continue;
        }
        match c {
            '&' => out.push_str(" AND "),
            '|' => out.push_str(" OR "),
            '(' | ')' => out.push(c),
            '>' => out.push_str(" [count > "),
            '=' => out.push_str(" [count = "),
            ',' => out.push_str(", unique "),
            _ => out.push(c),
        }
        i += 1;
        // Close bracket if we opened one for '>' or '=' after reading its right-hand side.
        if (c == '>' || c == '=') && i < chars.len() {
            let rhs_start = i;
            while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == ',') {
                i += 1;
            }
            let rhs: String = chars[rhs_start..i].iter().collect();
            out.push_str(&rhs.replace(',', " / unique "));
            out.push(']');
        }
    }
    format!("Matches when: {out}")
}

fn decode_ldb_subsig(index: usize, sub: &str) -> DecodedSubsig {
    // Check for special prefixes like "0,0:..." (offset:pattern), or "::..." modifiers
    if sub.contains("pcre:") || sub.starts_with('/') {
        return DecodedSubsig {
            index,
            kind: "pcre".into(),
            offset: None,
            offset_desc: None,
            modifiers: None,
            raw: sub.to_string(),
            hex_pretty: None,
            ascii: None,
            strings: Vec::new(),
            notes: vec!["Regular expression (PCRE) subsignature.".into()],
        };
    }

    let (body_no_mod, modifiers) = match sub.split_once("::") {
        Some((b, m)) => (b, Some(m.to_string())),
        None => (sub, None),
    };

    let (offset, pattern) = match body_no_mod.split_once(':') {
        Some((off, pat)) => (Some(off.trim().to_string()), pat.trim()),
        None => (None, body_no_mod.trim()),
    };

    let dec = decode_hex_pattern(pattern);
    let mut notes = dec.notes;
    if let Some(ref m) = modifiers {
        let mut flags = Vec::new();
        for ch in m.chars() {
            match ch {
                'i' => flags.push("case-insensitive"),
                'w' => flags.push("wide (UTF-16)"),
                'a' => flags.push("ASCII"),
                'f' => flags.push("fullword"),
                _ => {}
            }
        }
        if !flags.is_empty() {
            notes.push(format!("Modifiers ({m}): {}", flags.join(", ")));
        }
    }

    let offset_desc = offset.as_deref().map(explain_offset);
    DecodedSubsig {
        index,
        kind: "hex".into(),
        offset,
        offset_desc,
        modifiers,
        raw: sub.to_string(),
        hex_pretty: Some(dec.hex_pretty),
        ascii: Some(dec.ascii),
        strings: dec.strings,
        notes,
    }
}

struct HexDecoded {
    hex_pretty: String,
    ascii: String,
    strings: Vec<String>,
    notes: Vec<String>,
}

fn decode_hex_pattern(pat: &str) -> HexDecoded {
    let chars: Vec<char> = pat.chars().collect();
    let mut i = 0;
    let mut hex_tokens: Vec<String> = Vec::new();
    let mut ascii = String::new();
    let mut cur_str = String::new();
    let mut strings: Vec<String> = Vec::new();
    let mut wildcards = 0usize;
    let mut gaps = 0usize;
    let mut alts = 0usize;

    let flush_str = |cur: &mut String, out: &mut Vec<String>| {
        if cur.len() >= 4 {
            out.push(cur.clone());
        }
        cur.clear();
    };

    while i < chars.len() {
        let c = chars[i];
        match c {
            '{' => {
                flush_str(&mut cur_str, &mut strings);
                if let Some(end) = chars[i..].iter().position(|&x| x == '}') {
                    let tok: String = chars[i..=i + end].iter().collect();
                    hex_tokens.push(tok);
                    ascii.push_str("…");
                    gaps += 1;
                    i += end + 1;
                    continue;
                }
                i += 1;
            }
            '(' => {
                flush_str(&mut cur_str, &mut strings);
                if let Some(end) = chars[i..].iter().position(|&x| x == ')') {
                    let tok: String = chars[i..=i + end].iter().collect();
                    hex_tokens.push(tok);
                    ascii.push('*');
                    alts += 1;
                    i += end + 1;
                    continue;
                }
                i += 1;
            }
            '[' => {
                flush_str(&mut cur_str, &mut strings);
                if let Some(end) = chars[i..].iter().position(|&x| x == ']') {
                    let tok: String = chars[i..=i + end].iter().collect();
                    hex_tokens.push(tok);
                    ascii.push('…');
                    gaps += 1;
                    i += end + 1;
                    continue;
                }
                i += 1;
            }
            '*' => {
                flush_str(&mut cur_str, &mut strings);
                hex_tokens.push("*".into());
                ascii.push_str("…");
                gaps += 1;
                i += 1;
            }
            ' ' | '\t' | '\r' | '\n' => {
                i += 1;
            }
            _ if i + 1 < chars.len() => {
                let a = chars[i];
                let b = chars[i + 1];
                if a == '?' && b == '?' {
                    flush_str(&mut cur_str, &mut strings);
                    hex_tokens.push("??".into());
                    ascii.push('.');
                    wildcards += 1;
                    i += 2;
                } else if a.is_ascii_hexdigit() && b.is_ascii_hexdigit() {
                    let byte = u8::from_str_radix(&format!("{a}{b}"), 16).unwrap_or(0);
                    hex_tokens.push(format!("{a}{b}").to_ascii_lowercase());
                    if (0x20..=0x7E).contains(&byte) {
                        let ch = byte as char;
                        ascii.push(ch);
                        cur_str.push(ch);
                    } else {
                        flush_str(&mut cur_str, &mut strings);
                        ascii.push('.');
                    }
                    i += 2;
                } else if (a == '?' && b.is_ascii_hexdigit()) || (a.is_ascii_hexdigit() && b == '?')
                {
                    flush_str(&mut cur_str, &mut strings);
                    hex_tokens.push(format!("{a}{b}"));
                    ascii.push('?');
                    wildcards += 1;
                    i += 2;
                } else {
                    flush_str(&mut cur_str, &mut strings);
                    hex_tokens.push(a.to_string());
                    ascii.push('.');
                    i += 1;
                }
            }
            _ => {
                flush_str(&mut cur_str, &mut strings);
                hex_tokens.push(c.to_string());
                i += 1;
            }
        }
    }
    flush_str(&mut cur_str, &mut strings);

    let mut notes = Vec::new();
    if wildcards > 0 {
        notes.push(format!("{wildcards} wildcard byte(s) (?? / nibble ?)"));
    }
    if gaps > 0 {
        notes.push(format!("{gaps} variable gap(s) (* / {{n-m}} / [n-m])"));
    }
    if alts > 0 {
        notes.push(format!("{alts} alternation group(s) (a|b)"));
    }

    HexDecoded {
        hex_pretty: hex_tokens.join(" "),
        ascii,
        strings,
        notes,
    }
}
