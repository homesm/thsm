//! AES-128-CCM* (IEEE 802.15.4 annex B, NIST SP 800-38C with the encryption-only case of
//! CCM*), in place.
//!
//! Thread uses it with a 13-byte nonce (two-byte length field) for MAC frames and MLE
//! messages; the DTLS record layer uses the same code with a 12-byte nonce and an 8-byte tag.

use crate::Error;
use crate::codec::ct_eq;
use aes::Aes128Enc;
use aes::cipher::{BlockCipherEncrypt, KeyInit};

/// The longest tag CCM* produces; [`ccm_encrypt`] returns this many bytes of which the first
/// `tag_len` are the tag.
pub const MAX_TAG_LEN: usize = 16;

const BLOCK: usize = 16;

/// The IEEE 802.15.4 CCM* nonce: the sender's extended address, the frame counter (big
/// endian) and the security level.
pub fn nonce(ext_addr: &[u8; 8], frame_counter: u32, security_level: u8) -> [u8; 13] {
    let mut n = [0u8; 13];
    n[..8].copy_from_slice(ext_addr);
    n[8..12].copy_from_slice(&frame_counter.to_be_bytes());
    n[12] = security_level;
    n
}

/// Encrypts `data` in place with AES-128-CCM* and returns the tag; the first `tag_len` bytes
/// of the returned array are the tag, the rest are zero. `aad` is authenticated, not
/// encrypted. A `tag_len` of 0 is CCM*'s encryption-only mode (802.15.4 security level 4).
///
/// # Errors
/// [`Error::InvalidInput`] if `tag_len` is not 0, 4, 6, 8, 10, 12, 14 or 16, or `data` is
/// 65,536 bytes or longer (the two-byte length field of a 13-byte nonce).
pub fn ccm_encrypt(
    key: &[u8; 16],
    nonce: &[u8; 13],
    aad: &[u8],
    data: &mut [u8],
    tag_len: usize,
) -> Result<[u8; MAX_TAG_LEN], Error> {
    let cipher = Aes128Enc::new(key.into());
    seal(&cipher, nonce, aad, data, tag_len)
}

/// Decrypts `data` in place with AES-128-CCM* and checks `tag` (0, 4, 6, 8, 10, 12, 14 or
/// 16 bytes; empty for 802.15.4 security level 4, which has no tag).
///
/// # Errors
/// [`Error::AuthenticationFailed`] if the tag does not match; `data` is then zeroed so that
/// unauthenticated plaintext is never left behind. [`Error::InvalidInput`] for a bad tag
/// length or a `data` of 65,536 bytes or more.
pub fn ccm_decrypt(
    key: &[u8; 16],
    nonce: &[u8; 13],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8],
) -> Result<(), Error> {
    let cipher = Aes128Enc::new(key.into());
    open(&cipher, nonce, aad, data, tag)
}

fn valid_tag_len(tag_len: usize) -> bool {
    tag_len == 0 || (4..=MAX_TAG_LEN).contains(&tag_len) && tag_len.is_multiple_of(2)
}

/// The length field size `L` for a nonce of `nonce_len` bytes (7 to 13 bytes), and whether a
/// message of `len` bytes fits in it.
fn length_field(nonce_len: usize, len: usize) -> Result<usize, Error> {
    if !(7..=13).contains(&nonce_len) {
        return Err(Error::InvalidInput);
    }
    let l = 15 - nonce_len;
    if l < 8 && (len as u64) >> (8 * l) != 0 {
        return Err(Error::InvalidInput);
    }
    Ok(l)
}

fn encrypt_block(cipher: &Aes128Enc, block: &mut [u8; BLOCK]) {
    cipher.encrypt_block(block.into());
}

/// The counter block `A_i`: flags `L - 1`, the nonce, the counter in `L` bytes.
fn counter_block(nonce: &[u8], l: usize, i: u32) -> [u8; BLOCK] {
    let mut a = [0u8; BLOCK];
    a[0] = (l - 1) as u8;
    a[1..1 + nonce.len()].copy_from_slice(nonce);
    let counter = u64::from(i).to_be_bytes();
    a[BLOCK - l..].copy_from_slice(&counter[8 - l..]);
    a
}

/// XORs `data` with the key stream `S_1, S_2, …`.
fn ctr(cipher: &Aes128Enc, nonce: &[u8], l: usize, data: &mut [u8]) {
    for (i, chunk) in (1u32..).zip(data.chunks_mut(BLOCK)) {
        let mut s = counter_block(nonce, l, i);
        encrypt_block(cipher, &mut s);
        for (d, k) in chunk.iter_mut().zip(s.iter()) {
            *d ^= k;
        }
    }
}

/// CBC-MAC over `B_0`, the encoded additional data and the message, encrypted with `S_0`.
fn tag(cipher: &Aes128Enc, nonce: &[u8], l: usize, aad: &[u8], msg: &[u8], tag_len: usize) -> [u8; BLOCK] {
    let mut x = [0u8; BLOCK];
    let adata = if aad.is_empty() { 0 } else { 0x40 };
    x[0] = adata | (((tag_len as u8).saturating_sub(2) / 2) << 3) | (l - 1) as u8;
    x[1..1 + nonce.len()].copy_from_slice(nonce);
    let len = (msg.len() as u64).to_be_bytes();
    x[BLOCK - l..].copy_from_slice(&len[8 - l..]);
    encrypt_block(cipher, &mut x);

    if !aad.is_empty() {
        // The length of the additional data, as SP 800-38C A.2.2 encodes it.
        let mut prefix = [0u8; 6];
        let prefix: &[u8] = if aad.len() < 0xff00 {
            prefix[..2].copy_from_slice(&(aad.len() as u16).to_be_bytes());
            &prefix[..2]
        } else {
            prefix[0] = 0xff;
            prefix[1] = 0xfe;
            prefix[2..].copy_from_slice(&(aad.len() as u32).to_be_bytes());
            &prefix[..]
        };
        absorb(cipher, &mut x, &[prefix, aad]);
    }
    absorb(cipher, &mut x, &[msg]);

    let mut s0 = counter_block(nonce, l, 0);
    encrypt_block(cipher, &mut s0);
    for (t, s) in x.iter_mut().zip(s0.iter()) {
        *t ^= s;
    }
    x
}

/// CBC-MAC absorption of the concatenation of `parts`, zero-padded to whole blocks.
fn absorb(cipher: &Aes128Enc, x: &mut [u8; BLOCK], parts: &[&[u8]]) {
    let mut filled = 0;
    for &byte in parts.iter().flat_map(|p| p.iter()) {
        x[filled] ^= byte;
        filled += 1;
        if filled == BLOCK {
            encrypt_block(cipher, x);
            filled = 0;
        }
    }
    if filled != 0 {
        encrypt_block(cipher, x);
    }
}

/// CCM* encryption with any nonce length from 7 to 13 bytes.
pub(crate) fn seal(
    cipher: &Aes128Enc,
    nonce: &[u8],
    aad: &[u8],
    data: &mut [u8],
    tag_len: usize,
) -> Result<[u8; MAX_TAG_LEN], Error> {
    if !valid_tag_len(tag_len) {
        return Err(Error::InvalidInput);
    }
    let l = length_field(nonce.len(), data.len())?;
    let mut out = [0u8; MAX_TAG_LEN];
    if tag_len > 0 {
        let t = tag(cipher, nonce, l, aad, data, tag_len);
        out[..tag_len].copy_from_slice(&t[..tag_len]);
    }
    ctr(cipher, nonce, l, data);
    Ok(out)
}

/// CCM* decryption with any nonce length from 7 to 13 bytes.
pub(crate) fn open(
    cipher: &Aes128Enc,
    nonce: &[u8],
    aad: &[u8],
    data: &mut [u8],
    tag_in: &[u8],
) -> Result<(), Error> {
    let tag_len = tag_in.len();
    if !valid_tag_len(tag_len) {
        return Err(Error::InvalidInput);
    }
    let l = length_field(nonce.len(), data.len())?;
    ctr(cipher, nonce, l, data);
    if tag_len > 0 {
        let t = tag(cipher, nonce, l, aad, data, tag_len);
        if !ct_eq(&t[..tag_len], tag_in) {
            data.fill(0);
            return Err(Error::AuthenticationFailed);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::hex;

    const KEY: [u8; 16] = [
        0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf,
    ];
    const SOURCE: [u8; 8] = [0xac, 0xde, 0x48, 0x00, 0x00, 0x00, 0x00, 0x01];

    // IEEE 802.15.4-2006 annex C.2.1: beacon frame, MIC-64 only (OpenThread
    // tests/unit/test_aes.cpp TestMacBeaconFrame).
    #[test]
    fn beacon_frame_mic64() {
        let header = hex("08D0842143010000000048DEAC020500000055CF000051525354");
        let nonce = nonce(&SOURCE, 5, 2);
        let tag = ccm_encrypt(&KEY, &nonce, &header, &mut [], 8).unwrap();
        assert_eq!(tag[..8].to_vec(), hex("223BC1EC841AB553"));
        ccm_decrypt(&KEY, &nonce, &header, &mut [], &tag[..8]).unwrap();
    }

    // IEEE 802.15.4-2006 annex C.2.3: MAC command frame, ENC-MIC-64 (OpenThread
    // TestMacCommandFrame).
    #[test]
    fn command_frame_enc_mic64() {
        let header = hex("2BDC 84 2143 020000000048DEAC FFFF 010000000048DEAC 06 05000000 01");
        assert_eq!(header.len(), 29);
        let nonce = nonce(&SOURCE, 5, 6);
        let mut payload = [0xce];
        let tag = ccm_encrypt(&KEY, &nonce, &header, &mut payload, 8).unwrap();
        assert_eq!(payload, [0xd8]);
        assert_eq!(tag[..8].to_vec(), hex("4FDE529061F9C6F1"));
        ccm_decrypt(&KEY, &nonce, &header, &mut payload, &tag[..8]).unwrap();
        assert_eq!(payload, [0xce]);
    }

    // IEEE 802.15.4-2006 annex C.2.2: data frame, ENC only (security level 4, no tag).
    #[test]
    fn data_frame_enc_only() {
        let header = hex("69DC842143020000000048DEAC010000000048DEAC0405000000");
        let nonce = nonce(&SOURCE, 5, 4);
        let mut payload = *b"abcd";
        let tag = ccm_encrypt(&KEY, &nonce, &header, &mut payload, 0).unwrap();
        assert_eq!(tag, [0; MAX_TAG_LEN]);
        assert_eq!(payload.to_vec(), hex("D43E022B"));
        ccm_decrypt(&KEY, &nonce, &header, &mut payload, &[]).unwrap();
        assert_eq!(&payload, b"abcd");
    }

    // RFC 3610 packet vector #1 (13-byte nonce, 8-byte header, 8-byte tag).
    #[test]
    fn rfc3610_vector1() {
        let nonce: [u8; 13] = hex("00000003020100A0A1A2A3A4A5").try_into().unwrap();
        let aad = hex("0001020304050607");
        let mut data = hex("08090A0B0C0D0E0F101112131415161718191A1B1C1D1E");
        let tag = ccm_encrypt(&KEY, &nonce, &aad, &mut data, 8).unwrap();
        assert_eq!(data, hex("588C979A61C663D2F066D0C2C0F989806D5F6B61DAC384"));
        assert_eq!(tag[..8].to_vec(), hex("17E8D12CFDF926E0"));
    }

    // An MLE message encrypted with the MLE key of key sequence 0 (OpenThread
    // tests/scripts/thread-cert/test_crypto.py): key derivation, the nonce and a 4-byte tag.
    #[test]
    fn mle_message() {
        let network_key: [u8; 16] = hex("00112233445566778899aabbccddeeff").try_into().unwrap();
        let keys = crate::derive_keys(&network_key, 0);
        let source: [u8; 8] = hex("0035cc94d77a07e8").try_into().unwrap();
        let nonce = nonce(&source, 262_165, 5);
        let mut aad = hex("fe800000000000000235cc94d77a07e8 ff020000000000000000000000000002");
        aad.extend_from_slice(&[0x15, 0x15, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let mut msg = hex("0400020000090b8f80000000000040 0001f10b08655e0f8340c78331");
        let tag = ccm_encrypt(&keys.mle, &nonce, &aad, &mut msg, 4).unwrap();
        assert_eq!(
            msg,
            hex("9a5a9a5bba259c5e58a27e7574ef79bc4fa3f9aea834f6f23721 9360")
        );
        assert_eq!(tag[..4].to_vec(), hex("e1b5a253"));
        ccm_decrypt(&keys.mle, &nonce, &aad, &mut msg, &tag[..4]).unwrap();
        assert_eq!(
            msg,
            hex("0400020000090b8f800000000000400001f10b08655e0f8340c78331")
        );
    }

    #[test]
    fn tampering_is_detected_and_plaintext_wiped() {
        let nonce = nonce(&SOURCE, 1, 5);
        for tag_len in [4usize, 8, 16] {
            let mut data = vec![0x5a; 100];
            let tag = ccm_encrypt(&KEY, &nonce, b"header", &mut data, tag_len).unwrap();
            let mut bad = data.clone();
            bad[37] ^= 1;
            assert_eq!(
                ccm_decrypt(&KEY, &nonce, b"header", &mut bad, &tag[..tag_len]),
                Err(Error::AuthenticationFailed)
            );
            assert!(bad.iter().all(|&b| b == 0));
            let mut bad_tag = tag;
            bad_tag[tag_len - 1] ^= 0x80;
            let mut copy = data.clone();
            assert!(ccm_decrypt(&KEY, &nonce, b"header", &mut copy, &bad_tag[..tag_len]).is_err());
            assert!(ccm_decrypt(&KEY, &nonce, b"headex", &mut data.clone(), &tag[..tag_len]).is_err());
            ccm_decrypt(&KEY, &nonce, b"header", &mut data, &tag[..tag_len]).unwrap();
            assert!(data.iter().all(|&b| b == 0x5a));
        }
    }

    #[test]
    fn rejects_bad_parameters() {
        let nonce = nonce(&SOURCE, 1, 5);
        assert_eq!(
            ccm_encrypt(&KEY, &nonce, &[], &mut [0; 4], 5),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            ccm_encrypt(&KEY, &nonce, &[], &mut [0; 4], 18),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            ccm_decrypt(&KEY, &nonce, &[], &mut [0; 4], &[0; 2]),
            Err(Error::InvalidInput)
        );
        let mut big = vec![0u8; 65_536];
        assert_eq!(
            ccm_encrypt(&KEY, &nonce, &[], &mut big, 4),
            Err(Error::InvalidInput)
        );
    }

    #[test]
    fn long_additional_data_uses_the_six_byte_length() {
        let nonce = nonce(&SOURCE, 1, 5);
        let aad = vec![7u8; 0xff10];
        let mut data = [1u8; 20];
        let tag = ccm_encrypt(&KEY, &nonce, &aad, &mut data, 8).unwrap();
        ccm_decrypt(&KEY, &nonce, &aad, &mut data, &tag[..8]).unwrap();
        assert_eq!(data, [1u8; 20]);
    }
}
