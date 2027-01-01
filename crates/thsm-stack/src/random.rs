//! Randomness given to the engine by its owner: the operating system's generator in the
//! program, a seeded generator in tests (so a test run repeats exactly).

/// A source of random bytes.
pub trait Random: Send {
    fn fill(&mut self, buf: &mut [u8]);

    fn u8(&mut self) -> u8 {
        let mut b = [0u8; 1];
        self.fill(&mut b);
        b[0]
    }

    fn u16(&mut self) -> u16 {
        let mut b = [0u8; 2];
        self.fill(&mut b);
        u16::from_le_bytes(b)
    }

    fn u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill(&mut b);
        u32::from_le_bytes(b)
    }

    /// A value in `lo..=hi` (uniform enough for timer jitter).
    fn range(&mut self, lo: u64, hi: u64) -> u64 {
        if hi <= lo {
            return lo;
        }
        let mut b = [0u8; 8];
        self.fill(&mut b);
        lo + u64::from_le_bytes(b) % (hi - lo + 1)
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N]
    where
        Self: Sized,
    {
        let mut b = [0u8; N];
        self.fill(&mut b);
        b
    }
}

/// A deterministic generator for tests (SplitMix64). Not for keys.
#[derive(Clone, Debug)]
pub struct TestRandom(u64);

impl TestRandom {
    pub fn new(seed: u64) -> Self {
        TestRandom(seed)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl Random for TestRandom {
    fn fill(&mut self, buf: &mut [u8]) {
        for c in buf.chunks_mut(8) {
            let v = self.next().to_le_bytes();
            c.copy_from_slice(&v[..c.len()]);
        }
    }
}

/// Fills `buf` from the trait object (helpers that cannot use the generic `bytes`).
pub fn array<const N: usize>(r: &mut dyn Random) -> [u8; N] {
    let mut b = [0u8; N];
    r.fill(&mut b);
    b
}
