//! Compiled AutoIt (EA05 / EA06) and AutoHotkey (JB01) script extraction.
//!
//! Rust port of nazywam/AutoIt-Ripper (including PR #17, the overlay fallback):
//! the script is decrypted with the AutoIt keystream (Mersenne Twister for EA05 /
//! JB01, the "LAME" float PRNG for EA06), the decompressed block is either the
//! token stream of a compiled script (disassembled back to `.au3` source) or an
//! embedded payload file.
//!
//! Nothing here runs the sample: pure static extraction, no emulator, no ML.
//! The module is self-contained so it never touches the feature extraction.

pub mod data;
pub mod decompress;
pub mod huffman;
pub mod lame;
pub mod mt;
pub mod opcodes;
pub mod pe;
pub mod unpack;
pub mod utils;

pub use unpack::Extracted;
pub use utils::AutoItVersion;

/// Extract every script / payload from a binary, trying EA05, EA06 and JB01.
///
/// Returns an empty list when the file is not an AutoIt/AutoHotkey sample, so it
/// is safe to call on any file.
pub fn extract(data: &[u8]) -> Vec<Extracted> {
    unpack::extract(data, None).unwrap_or_default()
}

/// Extract with a specific version only.
pub fn extract_version(data: &[u8], version: AutoItVersion) -> Vec<Extracted> {
    unpack::extract(data, Some(version)).unwrap_or_default()
}

/// Cheap check: does this file carry AutoIt / AutoHotkey script data?
pub fn is_autoit(data: &[u8]) -> bool {
    !extract(data).is_empty()
}

/// Marker-only check (no decryption): does the AutoIt / AutoHotkey magic appear
/// in the file? For callers that only need to know whether the sample is one
/// before spending work on it.
pub fn looks_like_autoit(data: &[u8]) -> bool {
    let ea05: [u8; 20] = [
        0xA3, 0x48, 0x4B, 0xBE, 0x98, 0x6C, 0x4A, 0xA9, 0x99, 0x4C, 0x53, 0x0A, 0x86, 0xD6, 0x48,
        0x7D, 0x41, 0x55, 0x33, 0x21,
    ];
    data.windows(ea05.len()).any(|w| w == ea05)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_autoit_is_ignored() {
        assert!(extract(b"not a pe at all").is_empty());
        assert!(extract(b"MZ").is_empty());
    }

    #[test]
    fn mt_keystream_matches_the_python_reference() {
        // MT(0x16FA).get_bytes(4) from autoit_ripper.utils
        let key = mt::Mt::new(0x16FA).bytes(4);
        assert_eq!(key, vec![0xb9, 0x24, 0xfc, 0x8b]);
    }

    #[test]
    fn lame_keystream_matches_the_python_reference() {
        // LAME().srand(0x18EE).get_n_next(8) from autoit_ripper.utils
        let mut lame = lame::Lame::new();
        lame.srand(0x18EE);
        assert_eq!(lame.n_next(8).as_slice(), [0x2d, 0x0a, 0x86, 0x17, 0xb6, 0xb3, 0x71, 0xa0]);
    }
}
