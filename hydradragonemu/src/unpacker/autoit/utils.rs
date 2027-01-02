//! Streams, PRNG-based decryptors and small helpers shared by the unpackers.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AutoItVersion {
    Ea05,
    Ea06,
    Jb00,
    Jb01,
}

/// A cursor over a byte slice. Reads past the end return what is left instead
/// of panicking, the way the Python original slices.
pub struct ByteStream<'a> {
    data: &'a [u8],
    off: usize,
}

impl<'a> ByteStream<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        ByteStream { data, off: 0 }
    }

    pub fn skip(&mut self, n: usize) {
        self.off = self.off.saturating_add(n).min(self.data.len());
    }

    pub fn get(&mut self, n: usize) -> &'a [u8] {
        let end = self.off.saturating_add(n).min(self.data.len());
        let s = &self.data[self.off.min(self.data.len())..end];
        self.off = end;
        s
    }

    pub fn rest(&mut self) -> &'a [u8] {
        let s = &self.data[self.off.min(self.data.len())..];
        self.off = self.data.len();
        s
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.off)
    }

    pub fn peek_u8(&self) -> Option<u8> {
        self.data.get(self.off).copied()
    }

    pub fn u8(&mut self) -> u8 {
        self.get(1).first().copied().unwrap_or(0)
    }

    pub fn i8(&mut self) -> i8 {
        self.u8() as i8
    }

    pub fn u16(&mut self) -> u16 {
        le(self.get(2)) as u16
    }

    pub fn u32(&mut self) -> u32 {
        le(self.get(4)) as u32
    }

    pub fn i32(&mut self) -> i32 {
        self.u32() as i32
    }

    pub fn u32be(&mut self) -> u32 {
        let b = self.get(4);
        if b.len() < 4 {
            return 0;
        }
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    }

    pub fn u64(&mut self) -> u64 {
        le(self.get(8))
    }

    pub fn f64(&mut self) -> f64 {
        f64::from_bits(self.u64())
    }
}

fn le(b: &[u8]) -> u64 {
    let mut v = 0u64;
    for (i, x) in b.iter().take(8).enumerate() {
        v |= (*x as u64) << (8 * i);
    }
    v
}

/// MSB-first bit reader (the Python original turns the data into a bit string).
pub struct BitStream<'a> {
    data: &'a [u8],
    bit: usize,
}

impl<'a> BitStream<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        BitStream { data, bit: 0 }
    }

    pub fn get_bits(&mut self, n: usize) -> u64 {
        let mut v = 0u64;
        for _ in 0..n {
            let byte = self.bit / 8;
            let v_bit = if byte < self.data.len() {
                (self.data[byte] >> (7 - (self.bit % 8))) & 1
            } else {
                0
            };
            v = (v << 1) | v_bit as u64;
            self.bit += 1;
        }
        v
    }
}

pub fn xor_cycle(data: &[u8], key: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return data.to_vec();
    }
    data.iter()
        .enumerate()
        .map(|(i, b)| b ^ key[i % key.len()])
        .collect()
}

/// zlib adler32, used as the compressed-content checksum.
pub fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let (mut a, mut b) = (1u32, 0u32);
    for x in data {
        a = (a + *x as u32) % MOD;
        b = (b + a) % MOD;
    }
    (b << 16) | a
}

pub fn decrypt_mt(data: &[u8], seed: u32) -> Vec<u8> {
    let key = super::mt::Mt::new(seed).bytes(data.len());
    xor_cycle(data, &key)
}

pub fn decrypt_lame(data: &[u8], seed: u32) -> Vec<u8> {
    let mut lame = super::lame::Lame::new();
    lame.srand(seed);
    let key = lame.n_next(data.len());
    xor_cycle(data, &key)
}

// --- version specific constants -------------------------------------------

pub struct KeyPair(pub u32, pub u32);

pub trait Decryptor {
    fn unicode(&self) -> bool;
    fn res_type(&self) -> u32;
    fn res_sub_type(&self) -> KeyPair;
    fn res_name(&self) -> KeyPair;
    fn res_size(&self) -> u32;
    fn res_crc(&self) -> u32;
    fn res_content(&self) -> u32;
    fn decrypt(&self, data: &[u8], key: u32) -> Vec<u8>;
}

pub struct Ea05Decryptor;
impl Decryptor for Ea05Decryptor {
    fn unicode(&self) -> bool {
        false
    }
    fn res_type(&self) -> u32 {
        0x16FA
    }
    fn res_sub_type(&self) -> KeyPair {
        KeyPair(0x29BC, 0xA25E)
    }
    fn res_name(&self) -> KeyPair {
        KeyPair(0x29AC, 0xF25E)
    }
    fn res_size(&self) -> u32 {
        0x45AA
    }
    fn res_crc(&self) -> u32 {
        0xC3D2
    }
    fn res_content(&self) -> u32 {
        0x22AF
    }
    fn decrypt(&self, data: &[u8], key: u32) -> Vec<u8> {
        decrypt_mt(data, key)
    }
}

pub struct Ea06Decryptor;
impl Decryptor for Ea06Decryptor {
    fn unicode(&self) -> bool {
        true
    }
    fn res_type(&self) -> u32 {
        0x18EE
    }
    fn res_sub_type(&self) -> KeyPair {
        KeyPair(0xADBC, 0xB33F)
    }
    fn res_name(&self) -> KeyPair {
        KeyPair(0xF820, 0xF479)
    }
    fn res_size(&self) -> u32 {
        0x87BC
    }
    fn res_crc(&self) -> u32 {
        0xA685
    }
    fn res_content(&self) -> u32 {
        0x2477
    }
    fn decrypt(&self, data: &[u8], key: u32) -> Vec<u8> {
        decrypt_lame(data, key)
    }
}

pub struct Jb01Decryptor;
impl Decryptor for Jb01Decryptor {
    fn unicode(&self) -> bool {
        false
    }
    fn res_type(&self) -> u32 {
        0x16FA
    }
    fn res_sub_type(&self) -> KeyPair {
        KeyPair(0x29BC, 0xA25E)
    }
    fn res_name(&self) -> KeyPair {
        KeyPair(0x29AC, 0xF25E)
    }
    fn res_size(&self) -> u32 {
        0x45AA
    }
    fn res_crc(&self) -> u32 {
        0xC3D2
    }
    fn res_content(&self) -> u32 {
        0x22AF
    }
    fn decrypt(&self, data: &[u8], key: u32) -> Vec<u8> {
        decrypt_mt(data, key)
    }
}

/// The JB01 CRC-size key, only used by the JB01 header reader.
pub const JB01_RES_CRC_SIZE: u32 = 0xFAC1;
