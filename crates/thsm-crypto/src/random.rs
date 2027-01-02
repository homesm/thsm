//! Randomness: the [`Random`] trait the engines take, the operating system's source and a
//! deterministic source for tests.

use crate::Error;
use crate::hash::HmacSha256;

/// A source of random bytes. The engines never create one themselves: the caller passes it
/// in, so tests run with [`TestRandom`] and production with [`OsRandom`].
pub trait Random {
    /// Fills `buf` with random bytes. It cannot fail: a source that can fail at run time
    /// (the operating system's) is wrapped in a generator that keeps working, as [`OsRandom`]
    /// does.
    fn fill(&mut self, buf: &mut [u8]);
}

/// The operating system's random source (`getrandom`), through an HMAC-SHA256 generator in
/// the form of SP 800-90A's HMAC_DRBG.
///
/// [`OsRandom::new`] seeds the generator with 48 bytes from the operating system; every
/// [`fill`](Random::fill) mixes 32 fresh bytes from the operating system in as additional
/// input before generating. If a later read of the operating system fails, `fill` still
/// produces output from the seeded generator, so it never fails and never panics.
pub struct OsRandom {
    drbg: HmacDrbg,
}

impl OsRandom {
    /// Seeds a generator from the operating system.
    ///
    /// # Errors
    /// [`Error::RandomUnavailable`] if the operating system's source cannot be read.
    pub fn new() -> Result<Self, Error> {
        let mut seed = [0u8; 48];
        getrandom::fill(&mut seed).map_err(|_| Error::RandomUnavailable)?;
        Ok(OsRandom {
            drbg: HmacDrbg::new(&seed),
        })
    }
}

impl Random for OsRandom {
    fn fill(&mut self, buf: &mut [u8]) {
        let mut fresh = [0u8; 32];
        let additional: &[u8] = if getrandom::fill(&mut fresh).is_ok() {
            &fresh
        } else {
            &[]
        };
        self.drbg.generate(buf, additional);
    }
}

impl core::fmt::Debug for OsRandom {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("OsRandom")
    }
}

/// A deterministic source for tests (SplitMix64). Not for production: its output is
/// predictable from the seed.
#[derive(Debug, Clone)]
pub struct TestRandom {
    state: u64,
}

impl TestRandom {
    /// A source whose output depends only on `seed`.
    pub fn new(seed: u64) -> Self {
        TestRandom { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl Random for TestRandom {
    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

/// HMAC_DRBG with SHA-256 (NIST SP 800-90A section 10.1.2), without reseeding: the state is
/// the key `k` and the value `v`, 64 bytes in all.
struct HmacDrbg {
    k: [u8; 32],
    v: [u8; 32],
}

impl HmacDrbg {
    fn new(seed_material: &[u8]) -> Self {
        let mut drbg = HmacDrbg {
            k: [0; 32],
            v: [1; 32],
        };
        drbg.update(seed_material);
        drbg
    }

    fn hmac(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
        let mut mac = HmacSha256::new(key);
        for part in parts {
            mac.update(part);
        }
        mac.finalize()
    }

    fn update(&mut self, provided: &[u8]) {
        self.k = Self::hmac(&self.k, &[&self.v, &[0x00], provided]);
        self.v = Self::hmac(&self.k, &[&self.v]);
        if !provided.is_empty() {
            self.k = Self::hmac(&self.k, &[&self.v, &[0x01], provided]);
            self.v = Self::hmac(&self.k, &[&self.v]);
        }
    }

    fn generate(&mut self, out: &mut [u8], additional: &[u8]) {
        if !additional.is_empty() {
            self.update(additional);
        }
        for chunk in out.chunks_mut(32) {
            self.v = Self::hmac(&self.k, &[&self.v]);
            chunk.copy_from_slice(&self.v[..chunk.len()]);
        }
        self.update(additional);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::hex;

    // NIST CAVS 14.3 HMAC_DRBG no-reseed vector (SHA-256, 256-bit entropy + 128-bit nonce, no
    // personalization, no additional input) #0, as in mbedTLS's test_suite_hmac_drbg: the
    // second 128-byte output is the expected one.
    #[test]
    fn hmac_drbg_nist_vector() {
        let seed = hex(
            "ca851911349384bffe89de1cbdc46e6831e44d34a4fb935ee285dd14b71a7488659ba96c601dc69fc902940805ec0ca8",
        );
        let mut drbg = HmacDrbg::new(&seed);
        let mut out = [0u8; 128];
        drbg.generate(&mut out, &[]);
        drbg.generate(&mut out, &[]);
        assert_eq!(
            out.to_vec(),
            hex(
                "e528e9abf2dece54d47c7e75e5fe302149f817ea9fb4bee6f4199697d04d5b89d54fbb978a15b5c443c9ec21036d2460\
                 b6f73ebad0dc2aba6e624abf07745bc107694bb7547bb0995f70de25d6b29e2d3011bb19d27676c07162c8b5ccde06\
                 68961df86803482cb37ed6d5c0bb8d50cf1f50d476aa0458bdaba806f48be9dcb8"
            )
        );
    }

    #[test]
    fn test_random_is_deterministic() {
        let mut a = TestRandom::new(7);
        let mut b = TestRandom::new(7);
        let mut c = TestRandom::new(8);
        let (mut x, mut y, mut z) = ([0u8; 13], [0u8; 13], [0u8; 13]);
        a.fill(&mut x);
        b.fill(&mut y);
        c.fill(&mut z);
        assert_eq!(x, y);
        assert_ne!(x, z);
    }

    #[test]
    fn os_random_produces_different_output() {
        let mut rng = OsRandom::new().unwrap();
        let (mut x, mut y) = ([0u8; 32], [0u8; 32]);
        rng.fill(&mut x);
        rng.fill(&mut y);
        assert_ne!(x, y);
        assert_ne!(x, [0u8; 32]);
    }
}
