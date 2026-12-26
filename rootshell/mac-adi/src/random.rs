//! ChaCha20's key stream, from a seed the host's own generator made.

pub struct Random {
    state: [u32; 16],
    block: [u32; 16],
    at: usize,
}

impl Random {
    pub fn new(seed: &[u8; 32]) -> Self {
        let mut state = [0u32; 16];
        state[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
        for (word, b) in state[4..12].iter_mut().zip(seed.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*b);
        }
        Random { state, block: [0; 16], at: 16 }
    }

    fn refill(&mut self) {
        let mut x = self.state;
        let mut quarter = |a: usize, b: usize, c: usize, d: usize| {
            for (to, with) in [(16, 12), (8, 7)] {
                x[a] = x[a].wrapping_add(x[b]);
                x[d] = (x[d] ^ x[a]).rotate_left(to);
                x[c] = x[c].wrapping_add(x[d]);
                x[b] = (x[b] ^ x[c]).rotate_left(with);
            }
        };
        for _ in 0..10 {
            quarter(0, 4, 8, 12);
            quarter(1, 5, 9, 13);
            quarter(2, 6, 10, 14);
            quarter(3, 7, 11, 15);
            quarter(0, 5, 10, 15);
            quarter(1, 6, 11, 12);
            quarter(2, 7, 8, 13);
            quarter(3, 4, 9, 14);
        }
        for (o, (a, b)) in self.block.iter_mut().zip(x.iter().zip(self.state)) {
            *o = a.wrapping_add(b);
        }
        self.state[12] = self.state[12].wrapping_add(1);
        self.at = 0;
    }

    pub fn u64(&mut self) -> u64 {
        if self.at + 2 > 16 {
            self.refill();
        }
        self.at += 2;
        self.block[self.at - 2] as u64 | (self.block[self.at - 1] as u64) << 32
    }
}

#[cfg(test)]
mod tests {
    use super::Random;

    /// RFC 8439, A.1, test vector 1: a zero key, nonce and counter.
    #[test]
    fn it_is_chacha20() {
        let mut r = Random::new(&[0; 32]);
        assert_eq!(r.u64().to_le_bytes(), [0x76, 0xb8, 0xe0, 0xad, 0xa0, 0xf1, 0x3d, 0x90]);
        for _ in 0..7 {
            r.u64();
        }
        // Vector 2: the second block.
        assert_eq!(r.u64().to_le_bytes(), [0x9f, 0x07, 0xe7, 0xbe, 0x55, 0x51, 0x38, 0x7a]);
    }
}
