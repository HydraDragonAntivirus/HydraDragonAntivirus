//! AutoIt script token stream -> source text (the `.au3` the tool writes out).

use super::data::{FUNCTIONS, KEYWORDS, MACROS};
use super::utils::ByteStream;
use std::collections::HashMap;
use std::sync::OnceLock;

fn inv(table: &'static [&'static str]) -> HashMap<String, &'static str> {
    table
        .iter()
        .map(|s| (s.to_ascii_uppercase(), *s))
        .collect()
}

fn keywords_inv() -> &'static HashMap<String, &'static str> {
    static C: OnceLock<HashMap<String, &'static str>> = OnceLock::new();
    C.get_or_init(|| inv(KEYWORDS))
}
fn functions_inv() -> &'static HashMap<String, &'static str> {
    static C: OnceLock<HashMap<String, &'static str>> = OnceLock::new();
    C.get_or_init(|| inv(FUNCTIONS))
}
fn macros_inv() -> &'static HashMap<String, &'static str> {
    static C: OnceLock<HashMap<String, &'static str>> = OnceLock::new();
    C.get_or_init(|| inv(MACROS))
}

pub struct TokenStream<'a> {
    s: ByteStream<'a>,
    indent: usize,
    next_indent: usize,
}

impl<'a> TokenStream<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        TokenStream {
            s: ByteStream::new(data),
            indent: 0,
            next_indent: 0,
        }
    }

    fn get_xored_string(&mut self) -> Result<String, String> {
        let key = self.s.u32();
        if key as usize > self.s.remaining() / 2 {
            return Err("Read xor string out of bounds".into());
        }
        let mut buf = Vec::with_capacity(key as usize * 2);
        for _ in 0..key {
            let c = self.s.u16() ^ key as u16;
            buf.push((c & 0xFF) as u8);
            buf.push((c >> 8) as u8);
        }
        Ok(String::from_utf16_lossy(
            &buf.chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<u16>>(),
        ))
    }

    fn peek_next_opcode(&self) -> Option<u8> {
        self.s.peek_u8()
    }

    fn apply_keyword_indent(&mut self, keyword: &str) {
        if matches!(
            keyword,
            "While" | "Do" | "For" | "Select" | "Switch" | "Func" | "If"
        ) {
            self.next_indent += 1;
        }
        if matches!(keyword, "Case" | "Else" | "ElseIf") {
            self.indent = self.indent.saturating_sub(1);
        }
        if matches!(
            keyword,
            "WEnd" | "Until" | "Next" | "EndSelect" | "EndSwitch" | "EndFunc" | "EndIf"
        ) {
            self.next_indent = self.next_indent.saturating_sub(1);
            self.indent = self.indent.saturating_sub(1);
        }
        if keyword == "Then" && self.peek_next_opcode() != Some(0x7F) {
            self.next_indent = self.next_indent.saturating_sub(1);
        }
        if keyword == "EndFunc" {
            self.next_indent = 0;
        }
    }

    fn read_keyword_id(&mut self) -> Result<String, String> {
        let keyword_no = self.s.i32();
        if keyword_no < 0 || keyword_no as usize >= KEYWORDS.len() {
            return Err("Token not found".into());
        }
        let kw = KEYWORDS[keyword_no as usize];
        self.apply_keyword_indent(kw);
        Ok(kw.to_string())
    }

    fn read_keyword(&mut self) -> Result<String, String> {
        let name = self.get_xored_string()?;
        let kw = keywords_inv()
            .get(&name.to_ascii_uppercase())
            .copied()
            .ok_or_else(|| format!("unknown keyword {name}"))?;
        self.apply_keyword_indent(kw);
        Ok(kw.to_string())
    }
}

/// `str(float)` in Python: a whole number keeps its `.0`.
fn py_float(v: f64) -> String {
    if v.is_finite() && v.fract() == 0.0 && v.abs() < 1e16 {
        format!("{v:.1}")
    } else {
        v.to_string()
    }
}

fn escape_string(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

fn capitalize_function(data: &str) -> String {
    functions_inv()
        .get(&data.to_ascii_uppercase())
        .map(|s| s.to_string())
        .unwrap_or_else(|| data.to_string())
}

fn capitalize_macro(data: &str) -> String {
    macros_inv()
        .get(&data.to_ascii_uppercase())
        .map(|s| s.to_string())
        .unwrap_or_else(|| data.to_string())
}

/// Disassemble the script token stream into AutoIt source text.
pub fn deassemble_script(script_data: &[u8], indent_lines: bool) -> Result<String, String> {
    let mut st = TokenStream::new(script_data);
    let lines_no = st.s.u32();
    let mut current_line = 0u32;
    let indent_str = if indent_lines { "\t" } else { "" };
    let mut out = String::new();
    let mut line_items: Vec<String> = Vec::new();

    while current_line < lines_no {
        let opcode = st.s.u8();
        let item: Option<String> = match opcode {
            0x00 => Some(st.read_keyword_id()?),
            0x01 => {
                let i = st.s.i32();
                if i < 0 || i as usize >= FUNCTIONS.len() {
                    return Err("Token not found".into());
                }
                FUNCTIONS[i as usize].to_string().into()
            }
            0x05 => st.s.u32().to_string().into(),
            0x10 => st.s.u64().to_string().into(),
            0x20 => py_float(st.s.f64()).into(),
            0x30 => Some(st.read_keyword()?),
            0x31 => Some(capitalize_function(&st.get_xored_string()?)),
            0x32 => Some(format!("@{}", capitalize_macro(&st.get_xored_string()?))),
            0x33 => Some(format!("${}", st.get_xored_string()?)),
            0x34 => Some(st.get_xored_string()?),
            0x35 => Some(format!(".{}", st.get_xored_string()?)),
            0x36 => Some(escape_string(&st.get_xored_string()?)),
            0x37 => Some(st.get_xored_string()?),
            0x40 => ",".to_string().into(),
            0x41 => "=".to_string().into(),
            0x42 => ">".to_string().into(),
            0x43 => "<".to_string().into(),
            0x44 => "<>".to_string().into(),
            0x45 => ">=".to_string().into(),
            0x46 => "<=".to_string().into(),
            0x47 => "(".to_string().into(),
            0x48 => ")".to_string().into(),
            0x49 => "+".to_string().into(),
            0x4A => "-".to_string().into(),
            0x4B => "/".to_string().into(),
            0x4C => "*".to_string().into(),
            0x4D => "&".to_string().into(),
            0x4E => "[".to_string().into(),
            0x4F => "]".to_string().into(),
            0x50 => "==".to_string().into(),
            0x51 => "^".to_string().into(),
            0x52 => "+=".to_string().into(),
            0x53 => "-=".to_string().into(),
            0x54 => "/=".to_string().into(),
            0x55 => "*=".to_string().into(),
            0x56 => "&=".to_string().into(),
            0x57 => "?".to_string().into(),
            0x58 => ":".to_string().into(),
            0x7F => {
                current_line += 1;
                out.push_str(&indent_str.repeat(st.indent));
                out.push_str(&line_items.join(" "));
                out.push_str("\r\n");
                line_items.clear();
                st.indent = st.next_indent;
                None
            }
            other => return Err(format!("Unsupported opcode: 0x{other:x}")),
        };
        if let Some(item) = item {
            line_items.push(item);
        }
    }
    Ok(out)
}
