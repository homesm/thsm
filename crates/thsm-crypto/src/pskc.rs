//! The PSKc: the commissioning credential derived from a passphrase (Thread 1.4 section
//! 8.4.1.2.2).

use crate::cmac::{AesCmac, prf_key};

/// PBKDF2's iteration count for the PSKc.
const ITERATIONS: u32 = 16_384;

/// The PSKc of a network: PBKDF2 (RFC 8018) with AES-CMAC-PRF-128 (RFC 4615) as the PRF,
/// the passphrase as the password, "Thread" ‖ extended PAN ID ‖ network name as the salt,
/// 16,384 iterations, 16 bytes of output.
///
/// Thread passphrases are 6 to 255 bytes of UTF-8 and network names at most 16 bytes; the
/// caller checks that, as OpenThread's `GeneratePskc` does. The work is 16,384 AES block
/// encryptions and needs no memory beyond a few blocks.
pub fn pskc(passphrase: &[u8], network_name: &[u8], ext_pan_id: &[u8; 8]) -> [u8; 16] {
    let prf = AesCmac::new(&prf_key(passphrase));
    // One output block: U_1 = PRF(salt ‖ INT(1)), U_i = PRF(U_{i-1}), T = U_1 ^ … ^ U_c.
    let mut u = prf.mac(&[b"Thread", ext_pan_id, network_name, &1u32.to_be_bytes()]);
    let mut t = u;
    for _ in 1..ITERATIONS {
        u = prf.mac(&[&u]);
        for (a, b) in t.iter_mut().zip(u.iter()) {
            *a ^= b;
        }
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::hex;

    // OpenThread tests/unit/test_pskc.cpp.
    #[test]
    fn minimum_passphrase() {
        let pskc = pskc(b"123456", b"OpenThread", &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(pskc.to_vec(), hex("44988e22cf652eeeccd1e4c01d0154f8"));
    }

    #[test]
    fn maximum_passphrase() {
        let mut passphrase = b"12345678".repeat(32);
        passphrase.pop();
        assert_eq!(passphrase.len(), 255);
        let pskc = pskc(&passphrase, b"OpenThread", &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(pskc.to_vec(), hex("9e81bd35a253762f80ee04ff2fa285e9"));
    }

    #[test]
    fn example_in_specification() {
        let pskc = pskc(b"12SECRETPASSWORD34", b"Test Network", &[0, 1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(pskc.to_vec(), hex("c3f59368445a1b6106be420a706d4cc9"));
    }
}
