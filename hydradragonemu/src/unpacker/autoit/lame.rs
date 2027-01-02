//! The "LAME" float PRNG AutoIt 3.26 (EA06) uses as its XOR keystream.

pub struct Lame {
    grp1: [u32; 17],
    c0: usize,
    c1: usize,
}

fn rol(x: u32, y: u32) -> u32 {
    let y = y & 31;
    if y == 0 {
        x
    } else {
        x.rotate_left(y)
    }
}

impl Lame {
    pub fn new() -> Self {
        Lame {
            grp1: [0; 17],
            c0: 0,
            c1: 0,
        }
    }

    fn fpusht(&mut self) -> f64 {
        let rolled = rol(self.grp1[self.c0], 9).wrapping_add(rol(self.grp1[self.c1], 13));
        self.grp1[self.c0] = rolled;
        self.c0 = if self.c0 == 0 { 16 } else { self.c0 - 1 };
        self.c1 = if self.c1 == 0 { 16 } else { self.c1 - 1 };
        let low = (rolled << 20) as u64;
        let high = ((rolled >> 12) | 0x3FF00000) as u64;
        f64::from_bits((high << 32) | low) - 1.0
    }

    pub fn srand(&mut self, seed: u32) {
        let mut s = seed;
        for i in 0..17 {
            s = 1u32.wrapping_sub(s.wrapping_mul(0x53A9B4FB));
            self.grp1[i] = s;
        }
        self.c0 = 0;
        self.c1 = 10;
        for _ in 0..9 {
            self.fpusht();
        }
    }

    pub fn next_byte(&mut self) -> u8 {
        self.fpusht();
        ((self.fpusht() * 256.0) as i64 & 0xFF) as u8
    }

    pub fn n_next(&mut self, num: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(num);
        for _ in 0..num {
            self.fpusht();
            out.push(((self.fpusht() * 256.0) as i64 & 0xFF) as u8);
        }
        out
    }
}
