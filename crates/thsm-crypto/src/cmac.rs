//! AES-CMAC (RFC 4493) and AES-CMAC-PRF-128 (RFC 4615), which the PSKc derivation uses.

use aes::Aes128Enc;
use aes::cipher::{BlockCipherEncrypt, KeyInit};

const BLOCK: usize = 16;

/// AES-CMAC with a fixed key; the subkeys are computed once.
pub(crate) struct AesCmac {
    cipher: Aes128Enc,
    k1: [u8; BLOCK],
    k2: [u8; BLOCK],
}

/// Doubling in GF(2^128) as RFC 4493 generates subkeys.
fn dbl(block: &[u8; BLOCK]) -> [u8; BLOCK] {
    let v = u128::from_be_bytes(*block);
    let mut d = v << 1;
    if v >> 127 == 1 {
        d ^= 0x87;
    }
    d.to_be_bytes()
}

impl AesCmac {
    pub(crate) fn new(key: &[u8; 16]) -> Self {
        let cipher = Aes128Enc::new(key.into());
        let mut l = [0u8; BLOCK];
        cipher.encrypt_block((&mut l).into());
        let k1 = dbl(&l);
        let k2 = dbl(&k1);
        AesCmac { cipher, k1, k2 }
    }

    /// The CMAC of the concatenation of `parts`.
    pub(crate) fn mac(&self, parts: &[&[u8]]) -> [u8; BLOCK] {
        let total: usize = parts.iter().map(|p| p.len()).sum();
        let mut x = [0u8; BLOCK];
        let mut buf = [0u8; BLOCK];
        let mut filled = 0;
        let mut seen = 0;
        for &byte in parts.iter().flat_map(|p| p.iter()) {
            buf[filled] = byte;
            filled += 1;
            seen += 1;
            // A full block is processed now unless it is the last one, which takes a subkey.
            if filled == BLOCK && seen < total {
                for (a, b) in x.iter_mut().zip(buf.iter()) {
                    *a ^= b;
                }
                self.cipher.encrypt_block((&mut x).into());
                filled = 0;
            }
        }
        let subkey = if filled == BLOCK && total > 0 {
            &self.k1
        } else {
            buf[filled..].fill(0);
            buf[filled] = 0x80;
            &self.k2
        };
        for ((a, b), k) in x.iter_mut().zip(buf.iter()).zip(subkey.iter()) {
            *a ^= b ^ k;
        }
        self.cipher.encrypt_block((&mut x).into());
        x
    }
}

/// The 128-bit key AES-CMAC-PRF-128 uses for a variable-length `key`: the key itself if it is
/// 16 bytes, otherwise AES-CMAC of it under the all-zero key (RFC 4615 section 3).
pub(crate) fn prf_key(key: &[u8]) -> [u8; 16] {
    match <[u8; 16]>::try_from(key) {
        Ok(k) => k,
        Err(_) => AesCmac::new(&[0u8; 16]).mac(&[key]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::hex;

    // RFC 4493 section 4.
    #[test]
    fn rfc4493_examples() {
        let key: [u8; 16] = hex("2b7e151628aed2a6abf7158809cf4f3c").try_into().unwrap();
        let cmac = AesCmac::new(&key);
        let msg = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
             30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
        assert_eq!(cmac.mac(&[]).to_vec(), hex("bb1d6929e95937287fa37d129b756746"));
        assert_eq!(
            cmac.mac(&[&msg[..16]]).to_vec(),
            hex("070a16b46b4d4144f79bdd9dd04a287c")
        );
        assert_eq!(
            cmac.mac(&[&msg[..40]]).to_vec(),
            hex("dfa66747de9ae63030ca32611497c827")
        );
        assert_eq!(
            cmac.mac(&[&msg]).to_vec(),
            hex("51f0bebf7e3b9d92fc49741779363cfe")
        );
        // The same message split into parts at odd places.
        assert_eq!(
            cmac.mac(&[&msg[..3], &msg[3..33], &[], &msg[33..]]),
            cmac.mac(&[&msg])
        );
    }

    // RFC 4615 section 4.
    #[test]
    fn rfc4615_prf() {
        let msg = hex("000102030405060708090a0b0c0d0e0f10111213");
        let prf = |key: &[u8]| AesCmac::new(&prf_key(key)).mac(&[&msg]).to_vec();
        assert_eq!(
            prf(&hex("000102030405060708090a0b0c0d0e0fedcb")),
            hex("84a348a4a45d235babfffc0d2b4da09a")
        );
        assert_eq!(
            prf(&hex("000102030405060708090a0b0c0d0e0f")),
            hex("980ae87b5f4c9c5214f5b6a8455e4c2d")
        );
        assert_eq!(
            prf(&hex("00010203040506070809")),
            hex("290d9e112edb09ee141fcf64c0b72f3d")
        );
    }
}
