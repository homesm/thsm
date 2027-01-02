//! Thread key derivation: the MLE and MAC keys from the network key, the key-encryption key
//! from a DTLS session, and the joiner ID from an EUI-64.

use crate::hash::{HmacSha256, sha256};

/// The length of the DTLS key block of `TLS_ECJPAKE_WITH_AES_128_CCM_8`: two 16-byte write
/// keys and two 4-byte implicit IVs.
pub const KEY_BLOCK_LEN: usize = 40;

/// The two keys a key sequence gives (Thread 1.4 section 7.1.4).
#[derive(Clone, PartialEq, Eq)]
pub struct ThreadKeys {
    /// The key that protects MLE messages.
    pub mle: [u8; 16],
    /// The key that protects IEEE 802.15.4 frames.
    pub mac: [u8; 16],
}

impl core::fmt::Debug for ThreadKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ThreadKeys { .. }")
    }
}

/// HMAC-SHA256 under the network key of the key sequence (big endian) followed by "Thread":
/// the first 16 bytes are the MLE key, the last 16 the MAC key.
pub fn derive_keys(network_key: &[u8; 16], key_sequence: u32) -> ThreadKeys {
    let mut mac = HmacSha256::new(network_key);
    mac.update(&key_sequence.to_be_bytes());
    mac.update(b"Thread");
    let hash = mac.finalize();
    let mut keys = ThreadKeys {
        mle: [0; 16],
        mac: [0; 16],
    };
    keys.mle.copy_from_slice(&hash[..16]);
    keys.mac.copy_from_slice(&hash[16..]);
    keys
}

/// The key-encryption key (KEK) that the commissioner and the joiner share after their DTLS
/// handshake: the first 16 bytes of SHA-256 of the DTLS key block, as OpenThread's
/// `SecureTransport::HandleMbedtlsExportKeys` computes it. Pass [`crate::Dtls::key_block`].
pub fn kek_from_key_block(key_block: &[u8]) -> [u8; 16] {
    let hash = sha256(key_block);
    let mut kek = [0u8; 16];
    kek.copy_from_slice(&hash[..16]);
    kek
}

/// The joiner ID of a device: the first 8 bytes of SHA-256 of its EUI-64, with the
/// locally-administered bit (0x02 of the first byte) set.
pub fn joiner_id(eui64: &[u8; 8]) -> [u8; 8] {
    let hash = sha256(eui64);
    let mut id = [0u8; 8];
    id.copy_from_slice(&hash[..8]);
    id[0] |= 0x02;
    id
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::hex;

    // Thread specification 7.1.4 test vectors 1 to 3 (OpenThread
    // tests/scripts/thread-cert/test_crypto.py).
    #[test]
    fn thread_key_vectors() {
        let network_key: [u8; 16] = hex("00112233445566778899aabbccddeeff").try_into().unwrap();
        let cases = [
            (
                0,
                "5445f4158fd75912175809f8b57a66a4",
                "de89c53af382b421e0fde5a9bae3bef0",
            ),
            (
                1,
                "8f4cd1a27d95c07d12db8974bd615c13",
                "9be0d1af7bd87350deabcdd07febb9d5",
            ),
            (
                2,
                "016e2ab8ec88879687a72e0a357ecf2a",
                "564109e9d2aad7f723ec3b96110eefa3",
            ),
        ];
        for (sequence, mle, mac) in cases {
            let keys = derive_keys(&network_key, sequence);
            assert_eq!(keys.mle.to_vec(), hex(mle), "MLE key, sequence {sequence}");
            assert_eq!(keys.mac.to_vec(), hex(mac), "MAC key, sequence {sequence}");
        }
    }

    #[test]
    fn joiner_id_sets_the_local_bit() {
        let eui64 = [0x18, 0xb4, 0x30, 0x00, 0x00, 0x00, 0x00, 0x01];
        let id = joiner_id(&eui64);
        let hash = sha256(&eui64);
        assert_eq!(id[0], hash[0] | 0x02);
        assert_eq!(id[1..], hash[1..8]);
    }

    #[test]
    fn kek_is_the_hash_prefix() {
        let block = [0x42u8; KEY_BLOCK_LEN];
        assert_eq!(kek_from_key_block(&block)[..], sha256(&block)[..16]);
    }
}
