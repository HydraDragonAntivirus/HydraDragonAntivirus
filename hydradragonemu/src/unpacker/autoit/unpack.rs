//! EA05 / EA06 / JB01 header walking: decrypt the FILE records and decompress
//! the script / embedded payloads.

use super::decompress::decompress;
use super::opcodes::deassemble_script;
use super::pe;
use super::utils::{
    adler32, AutoItVersion, ByteStream, Decryptor, Ea05Decryptor, Ea06Decryptor, Jb01Decryptor,
    JB01_RES_CRC_SIZE,
};

const EA05_MAGIC: [u8; 20] = [
    0xA3, 0x48, 0x4B, 0xBE, 0x98, 0x6C, 0x4A, 0xA9, 0x99, 0x4C, 0x53, 0x0A, 0x86, 0xD6, 0x48, 0x7D,
    0x41, 0x55, 0x33, 0x21,
];
const JB01_MAGIC: [u8; 16] = [
    0xA3, 0x48, 0x4B, 0xBE, 0x98, 0x6C, 0x4A, 0xA9, 0x99, 0x4C, 0x53, 0x0A, 0x86, 0xD6, 0x48, 0x7D,
];

#[derive(Clone, Debug)]
pub struct Extracted {
    pub name: String,
    pub data: Vec<u8>,
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// UTF-16LE text with a leading BOM dropped (Python's `"utf-16"` codec).
fn decode_utf16(raw: &[u8]) -> String {
    let mut units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    if units.first() == Some(&0xFEFF) {
        units.remove(0);
    }
    String::from_utf16_lossy(&units)
}

/// Decrypt a length-prefixed AutoIt string.
fn read_string(
    stream: &mut ByteStream<'_>,
    dec: &dyn Decryptor,
    keys: (u32, u32),
) -> Option<String> {
    let length = stream.u32() ^ keys.0;
    let enc_key = length.wrapping_add(keys.1);
    let (nbytes, unicode) = if dec.unicode() {
        ((length as usize).checked_mul(2)?, true)
    } else {
        (length as usize, false)
    };
    let raw = dec.decrypt(stream.get(nbytes), enc_key);
    if unicode {
        Some(decode_utf16(&raw))
    } else {
        String::from_utf8(raw).ok()
    }
}

/// Walk the FILE records of an EA05 / EA06 header block.
fn parse_au3_header(
    stream: &mut ByteStream<'_>,
    checksum: u32,
    dec: &dyn Decryptor,
    out: &mut Vec<Extracted>,
) {
    loop {
        let file_str = dec.decrypt(stream.get(4), dec.res_type());
        if file_str != b"FILE" {
            return;
        }
        let sub_type = match read_string(stream, dec, (dec.res_sub_type().0, dec.res_sub_type().1)) {
            Some(s) => s,
            None => return,
        };
        let name = match read_string(stream, dec, (dec.res_name().0, dec.res_name().1)) {
            Some(s) => s,
            None => return,
        };
        if sub_type.is_empty() || name.is_empty() {
            return;
        }

        if sub_type == ">>>AUTOIT NO CMDEXECUTE<<<" {
            stream.skip(1);
            let next_blob = (stream.u32() ^ dec.res_size()).wrapping_add(0x18);
            stream.skip(next_blob as usize);
            continue;
        }

        let is_compressed = stream.u8();
        let size_compressed = stream.u32() ^ dec.res_size();
        let _size = stream.u32() ^ dec.res_size();
        let crc_compressed = stream.u32() ^ dec.res_crc();
        // CreationTime / LastWriteTime (FILETIME) - not needed for the output.
        let _ = stream.u32();
        let _ = stream.u32();
        let _ = stream.u32();
        let _ = stream.u32();

        let mut dec_data = dec.decrypt(
            stream.get(size_compressed as usize),
            checksum.wrapping_add(dec.res_content()),
        );
        if crc_compressed != adler32(&dec_data) {
            return;
        }
        if is_compressed == 1 {
            let mut inner = ByteStream::new(&dec_data);
            match decompress(&mut inner) {
                Some(d) => dec_data = d,
                None => return,
            }
        }

        let (file_name, content) = match sub_type.as_str() {
            ">>>AUTOIT SCRIPT<<<" => match deassemble_script(&dec_data, true) {
                Ok(text) => ("script.au3".to_string(), text.into_bytes()),
                Err(_) => return,
            },
            ">AUTOIT UNICODE SCRIPT<" => ("script.au3".to_string(), decode_utf16(&dec_data).into_bytes()),
            ">AUTOIT SCRIPT<" => ("script.au3".to_string(), dec_data),
            _ => (sub_type.clone(), dec_data),
        };
        out.push(Extracted {
            name: file_name,
            data: content,
        });
    }
}

fn parse_all(stream: &mut ByteStream<'_>, version: AutoItVersion) -> Vec<Extracted> {
    let mut out = Vec::new();
    // Both versions skip the 16 checksum bytes; only EA05 uses their sum as the key.
    let checksum: u32 = stream.get(16).iter().map(|b| *b as u32).sum();
    match version {
        AutoItVersion::Ea05 => {
            let dec = Ea05Decryptor;
            parse_au3_header(stream, checksum, &dec, &mut out);
        }
        AutoItVersion::Ea06 => {
            let dec = Ea06Decryptor;
            parse_au3_header(stream, 0, &dec, &mut out);
        }
        _ => {}
    }
    out
}

/// EA05 (AutoIt 3.00) / EA06 (3.26): the marker sits in the file body.
pub fn unpack_ea05(data: &[u8]) -> Option<Vec<Extracted>> {
    let au_off = find(data, &EA05_MAGIC)?;
    let mut stream = ByteStream::new(data.get(au_off + 20..)?);
    let version = match stream.get(4) {
        b"EA05" => AutoItVersion::Ea05,
        b"EA06" => AutoItVersion::Ea06,
        _ => return None,
    };
    let parsed = parse_all(&mut stream, version);
    (!parsed.is_empty()).then_some(parsed)
}

/// EA06: the script lives in the `RT_RCDATA` / `SCRIPT` resource, or - when the
/// file has no resource (or no `SCRIPT` entry) - past the last section, in the
/// overlay (AutoIt-Ripper PR #17).
pub fn unpack_ea06(data: &[u8]) -> Option<Vec<Extracted>> {
    let script = match pe::script_resource(data) {
        Some(s) => s,
        None => {
            // No resource: the compiled script may be in the overlay.
            pe::overlay(data)?.to_vec()
        }
    };
    if script.len() <= 0x18 {
        return None;
    }
    let mut stream = ByteStream::new(&script[0x18..]);
    let parsed = parse_all(&mut stream, AutoItVersion::Ea06);
    (!parsed.is_empty()).then_some(parsed)
}

/// JB01 (AutoHotkey v1).
pub fn unpack_jb01(data: &[u8]) -> Option<Vec<Extracted>> {
    let au_off = find(data, &JB01_MAGIC)?;
    let mut stream = ByteStream::new(data.get(au_off + JB01_MAGIC.len()..)?);
    if stream.i8() != 3 {
        return None;
    }
    let dec = Jb01Decryptor;
    let length = stream.u32() ^ JB01_RES_CRC_SIZE;
    let res_crc_compressed = stream.get(length as usize).to_vec();
    let res_crc = dec.decrypt(&res_crc_compressed, length.wrapping_add(dec.res_crc()));
    let checksum: u32 = res_crc.iter().map(|b| *b as u32).sum();

    let mut out = Vec::new();
    loop {
        let file_str = dec.decrypt(stream.get(4), dec.res_type());
        if file_str != b"FILE" {
            break;
        }
        let sub_type = read_string(&mut stream, &dec, (dec.res_sub_type().0, dec.res_sub_type().1))?;
        let _name = read_string(&mut stream, &dec, (dec.res_name().0, dec.res_name().1))?;
        let is_compressed = stream.u8();
        let size_compressed = stream.u32() ^ dec.res_size();
        let _size = stream.u32() ^ dec.res_size();
        stream.skip(0x10);

        let mut dec_data = dec.decrypt(
            stream.get(size_compressed as usize),
            checksum.wrapping_add(dec.res_content()),
        );
        if is_compressed == 1 {
            let mut inner = ByteStream::new(&dec_data);
            dec_data = decompress(&mut inner)?;
        }
        let name = match sub_type.as_str() {
            ">AUTOHOTKEY SCRIPT<" => "script.ahk".to_string(),
            ">AHK WITH ICON<" => "script-icon.ahk".to_string(),
            other => other.to_string(),
        };
        out.push(Extracted {
            name,
            data: dec_data,
        });
    }
    (!out.is_empty()).then_some(out)
}

/// Try the requested version, or all of them in the original order.
pub fn extract(data: &[u8], version: Option<AutoItVersion>) -> Option<Vec<Extracted>> {
    match version {
        Some(AutoItVersion::Ea05) => unpack_ea05(data),
        Some(AutoItVersion::Ea06) => unpack_ea06(data),
        Some(AutoItVersion::Jb01) => unpack_jb01(data),
        Some(AutoItVersion::Jb00) => None,
        None => unpack_ea05(data).or_else(|| unpack_ea06(data)).or_else(|| unpack_jb01(data)),
    }
}
