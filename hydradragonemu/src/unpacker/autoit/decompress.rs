//! AutoIt compressed-script (LZSS-ish) decoder for EA05 / EA06 / JB00 / JB01.

use super::huffman::{HuffmanBitStream, JB01_HUFF_LITERAL_LENSTART, JB01_MINMATCHLEN};
use super::utils::{AutoItVersion, BitStream, ByteStream};

/// 10 MB, the same cap as the Python tool.
pub const MAX_SCRIPT_SIZE: u32 = 10 * 1000 * 1000;

const MAGIC_EA05: &[u8] = b"EA05";
const MAGIC_EA06: &[u8] = b"EA06";
const MAGIC_JB00: &[u8] = b"JB00";
const MAGIC_JB01: &[u8] = b"JB01";

fn read_match_len(bits: &mut BitStream) -> u32 {
    let func_vec: [(u32, usize, u64); 5] = [
        (3, 2, 0b11),
        (6, 3, 0b111),
        (13, 5, 0b11111),
        (44, 8, 255),
        (299, 8, 255),
    ];

    let mut length = 0u32;
    let mut bits_n = 8usize;
    let mut more = 255u64;
    let mut length_add;
    let mut broke = false;

    for (len, nbits, m) in func_vec {
        length = len;
        bits_n = nbits;
        more = m;
        length_add = bits.get_bits(nbits);
        if length_add != m {
            return length + length_add as u32;
        }
        broke = true;
    }
    // Every step matched: keep adding 255 until the value differs.
    if broke {
        loop {
            length += more as u32;
            length_add = bits.get_bits(bits_n);
            if length_add != more {
                break;
            }
            if length > u32::MAX / 2 {
                break;
            }
        }
        return length + length_add as u32;
    }
    length
}

pub fn decompress_jb01(data: &[u8], uncompressed_size: u32) -> Option<Vec<u8>> {
    let mut huffman = HuffmanBitStream::new(data);
    let mut out = vec![0u8; uncompressed_size as usize];
    let mut pos = 0usize;

    while pos < uncompressed_size as usize {
        let ntemp = huffman.read_literal();
        if ntemp < JB01_HUFF_LITERAL_LENSTART {
            out[pos] = ntemp as u8;
            pos += 1;
        } else {
            let nlen = huffman.read_len(ntemp) + JB01_MINMATCHLEN;
            let noffset = huffman.read_offset();
            if noffset as usize > pos {
                return None;
            }
            let copy_offset = pos - noffset as usize;
            for i in 0..nlen as usize {
                if pos >= out.len() {
                    break;
                }
                out[pos] = out[copy_offset + i];
                pos += 1;
            }
        }
    }
    Some(out)
}

fn decompress_default(data: &[u8], uncompressed_size: u32, version: AutoItVersion) -> Vec<u8> {
    let literal_symbol = if version == AutoItVersion::Ea06 {
        1u64
    } else {
        0u64
    };
    let mut bin = BitStream::new(data);
    let mut out: Vec<u8> = Vec::with_capacity(uncompressed_size as usize);

    while out.len() < uncompressed_size as usize {
        if bin.get_bits(1) == literal_symbol {
            out.push(bin.get_bits(8) as u8);
            continue;
        }
        let (offset, match_len) = match version {
            AutoItVersion::Ea05 | AutoItVersion::Ea06 => {
                (bin.get_bits(0xF) as usize, read_match_len(&mut bin) as usize)
            }
            _ => (
                bin.get_bits(0xD) as usize + 3,
                bin.get_bits(0x4) as usize + 3,
            ),
        };
        if offset == 0 || offset > out.len() {
            break;
        }
        let start = out.len() - offset;
        let mut append: Vec<u8> = out[start..start + match_len.min(offset)].to_vec();
        let fillup = match_len.saturating_sub(offset);
        if fillup > 0 {
            if fillup == 1 {
                if let Some(&b) = append.first() {
                    append.push(b);
                }
            } else if !append.is_empty() {
                let base = append.clone();
                let repeat = fillup / base.len() + 1;
                for i in 0..(base.len() * repeat).min(fillup) {
                    append.push(base[i % base.len()]);
                }
            }
        }
        out.extend_from_slice(&append);
    }
    out
}

/// Decode a compressed AutoIt script blob (`EA05`, `EA06`, `JB00`, `JB01`).
pub fn decompress(stream: &mut ByteStream<'_>) -> Option<Vec<u8>> {
    let magic = stream.get(4).to_vec();
    let version = match magic.as_slice() {
        MAGIC_EA05 => AutoItVersion::Ea05,
        MAGIC_EA06 => AutoItVersion::Ea06,
        MAGIC_JB00 => AutoItVersion::Jb00,
        MAGIC_JB01 => AutoItVersion::Jb01,
        _ => return None,
    };

    let uncompressed_size = stream.u32be();
    if uncompressed_size > MAX_SCRIPT_SIZE {
        return None;
    }

    if version == AutoItVersion::Jb01 {
        let data = stream.get(usize::MAX / 2).to_vec();
        decompress_jb01(&data, uncompressed_size)
    } else {
        let data = stream.get(usize::MAX / 2).to_vec();
        Some(decompress_default(&data, uncompressed_size, version))
    }
}
