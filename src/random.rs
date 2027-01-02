//! The operating system's randomness for the engine (through thsm-crypto's HMAC_DRBG).

pub struct OsRng(Option<thsm_crypto::OsRandom>);

impl OsRng {
    pub fn new() -> Self {
        OsRng(thsm_crypto::OsRandom::new().ok())
    }
}

impl Default for OsRng {
    fn default() -> Self {
        Self::new()
    }
}

impl thsm_stack::Random for OsRng {
    fn fill(&mut self, buf: &mut [u8]) {
        match &mut self.0 {
            Some(r) => thsm_crypto::Random::fill(r, buf),
            None => {
                // No generator could be made: the system's getrandom directly.
                let _ = getrandom::fill(buf);
            }
        }
    }
}

impl thsm_crypto::Random for OsRng {
    fn fill(&mut self, buf: &mut [u8]) {
        thsm_stack::Random::fill(self, buf);
    }
}

/// Random bytes from the operating system.
pub fn bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    let _ = getrandom::fill(&mut b);
    b
}
