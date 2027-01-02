//! Mersenne Twister keystream used by the EA05 / JB01 string decryptors.

pub struct Mt {
    state: [u32; 624],
    i: usize,
}

impl Mt {
    pub fn new(seed: u32) -> Self {
        let mut state = [0u32; 624];
        state[0] = seed;
        for i in 1..624 {
            let last = state[i - 1];
            state[i] = (i as u32).wrapping_add(0x6C078965u32.wrapping_mul(last ^ (last >> 30)));
        }
        Mt { state, i: 0 }
    }

    fn twist(&mut self) {
        for i in 0..227 {
            let mut new_val = self.state[i + 397];
            new_val ^= (self.state[i] ^ ((self.state[i + 1] ^ self.state[i]) & 0x7FFFFFFE)) >> 1;
            if self.state[i + 1] & 1 != 0 {
                new_val ^= 0x9908B0DF;
            }
            self.state[i] = new_val;
        }
        for i in 0..396 {
            let mut new_val = self.state[i];
            new_val ^=
                (self.state[i + 227] ^ ((self.state[i + 228] ^ self.state[i + 227]) & 0x7FFFFFFE))
                    >> 1;
            if self.state[i + 228] & 1 != 0 {
                new_val ^= 0x9908B0DF;
            }
            self.state[227 + i] = new_val;
        }
        let mut new_val = self.state[396];
        new_val ^= (self.state[623] ^ ((self.state[0] ^ self.state[623]) & 0x7FFFFFFE)) >> 1;
        if self.state[0] & 1 != 0 {
            new_val ^= 0x9908B0DF;
        }
        self.state[623] = new_val;
    }

    pub fn bytes(&mut self, length: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(length);
        for _ in 0..length {
            if self.i % 624 == 0 {
                self.twist();
            }
            let rnd = self.state[self.i % 624];
            let mut rnd = ((((rnd >> 11) ^ rnd) & 0xFF3A58AD) << 7) ^ (rnd >> 11) ^ rnd;
            // Python: (x ^ ((x & M) << 15) ^ ((x ^ ((x & M) << 15)) >> 18)) >> 1
            // The whole XOR chain is shifted, not just the inner term.
            let t = ((rnd & 0xFFFFDF8C) << 15) ^ rnd;
            rnd = (t ^ (t >> 18)) >> 1;
            out.push((rnd & 0xFF) as u8);
            self.i += 1;
        }
        out
    }
}
