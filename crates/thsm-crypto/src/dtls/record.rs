//! The DTLS 1.2 record layer: headers, AES-128-CCM-8 protection (RFC 6655 with the
//! explicit nonce mbedTLS uses: the record's epoch and sequence number) and the anti-replay
//! window (RFC 6347 section 4.1.2.6).

use crate::aes_ccm;
use crate::codec::{Reader, put_u48};
use aes::Aes128Enc;
use aes::cipher::KeyInit;

/// Record header: type, version, epoch, sequence number, length.
pub(crate) const HEADER_LEN: usize = 13;
/// The explicit part of the CCM nonce carried in each protected record.
pub(crate) const EXPLICIT_NONCE_LEN: usize = 8;
/// AES-128-CCM-8's tag.
pub(crate) const TAG_LEN: usize = 8;
/// What protection adds to a record's payload.
pub(crate) const AEAD_OVERHEAD: usize = EXPLICIT_NONCE_LEN + TAG_LEN;
/// DTLS 1.2 on the wire.
pub(crate) const VERSION: [u8; 2] = [0xfe, 0xfd];
/// The largest sequence number in an epoch (48 bits).
pub(crate) const MAX_SEQUENCE: u64 = (1 << 48) - 1;

pub(crate) const CHANGE_CIPHER_SPEC: u8 = 20;
pub(crate) const ALERT: u8 = 21;
pub(crate) const HANDSHAKE: u8 = 22;
pub(crate) const APPLICATION_DATA: u8 = 23;

/// A parsed record header.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Header {
    pub(crate) content_type: u8,
    pub(crate) version: [u8; 2],
    pub(crate) epoch: u16,
    pub(crate) seq: u64,
}

/// The first record of a datagram and what follows it.
pub(crate) struct Split<'a> {
    pub(crate) header: Header,
    /// The whole record, header included.
    pub(crate) whole: &'a [u8],
    pub(crate) payload: &'a [u8],
    /// The rest of the datagram.
    pub(crate) rest: &'a [u8],
}

/// Splits the first record off a datagram. `None` if the datagram is too short for the
/// header or the stated length.
pub(crate) fn split(datagram: &[u8]) -> Option<Split<'_>> {
    let mut r = Reader::new(datagram);
    let content_type = r.u8()?;
    let version = r.array::<2>()?;
    let epoch = r.u16()?;
    let seq = r.u48()?;
    let payload = r.vec16()?;
    let whole = datagram.get(..HEADER_LEN + payload.len())?;
    Some(Split {
        header: Header {
            content_type,
            version,
            epoch,
            seq,
        },
        whole,
        payload,
        rest: r.rest(),
    })
}

fn put_header(out: &mut Vec<u8>, content_type: u8, epoch: u16, seq: u64, len: usize) {
    out.push(content_type);
    out.extend_from_slice(&VERSION);
    out.extend_from_slice(&epoch.to_be_bytes());
    put_u48(out, seq);
    out.extend_from_slice(&(len as u16).to_be_bytes());
}

/// Appends an unprotected record (epoch 0).
pub(crate) fn plain(out: &mut Vec<u8>, content_type: u8, seq: u64, payload: &[u8]) {
    put_header(out, content_type, 0, seq, payload.len());
    out.extend_from_slice(payload);
}

/// The key and implicit IV of one direction.
#[derive(Clone)]
pub(crate) struct DirectionKeys {
    pub(crate) key: [u8; 16],
    pub(crate) iv: [u8; 4],
}

fn nonce(iv: &[u8; 4], explicit: &[u8; EXPLICIT_NONCE_LEN]) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..4].copy_from_slice(iv);
    n[4..].copy_from_slice(explicit);
    n
}

/// The additional data: sequence number with epoch, type, version, plaintext length.
fn additional_data(epoch_seq: &[u8; 8], content_type: u8, version: [u8; 2], len: usize) -> [u8; 13] {
    let mut aad = [0u8; 13];
    aad[..8].copy_from_slice(epoch_seq);
    aad[8] = content_type;
    aad[9..11].copy_from_slice(&version);
    aad[11..].copy_from_slice(&(len as u16).to_be_bytes());
    aad
}

fn epoch_seq(epoch: u16, seq: u64) -> [u8; 8] {
    (u64::from(epoch) << 48 | (seq & MAX_SEQUENCE)).to_be_bytes()
}

/// Appends a protected record. The key schedule is expanded per record and not kept: the
/// session holds 20 bytes per direction instead of an expanded AES key.
pub(crate) fn seal(
    out: &mut Vec<u8>,
    keys: &DirectionKeys,
    content_type: u8,
    epoch: u16,
    seq: u64,
    payload: &[u8],
) {
    let explicit = epoch_seq(epoch, seq);
    put_header(out, content_type, epoch, seq, payload.len() + AEAD_OVERHEAD);
    out.extend_from_slice(&explicit);
    let start = out.len();
    out.extend_from_slice(payload);
    let cipher = Aes128Enc::new((&keys.key).into());
    let aad = additional_data(&explicit, content_type, VERSION, payload.len());
    let Some(body) = out.get_mut(start..) else {
        return;
    };
    // A 12-byte nonce and an 8-byte tag are always valid parameters, and payloads are far
    // below CCM's 2^24-byte limit for this nonce.
    match aes_ccm::seal(&cipher, &nonce(&keys.iv, &explicit), &aad, body, TAG_LEN) {
        Ok(tag) => out.extend_from_slice(&tag[..TAG_LEN]),
        Err(_) => out.truncate(start),
    }
}

/// Decrypts a protected record's payload. `None` if it is too short or does not
/// authenticate.
pub(crate) fn open(keys: &DirectionKeys, header: &Header, payload: &[u8]) -> Option<Vec<u8>> {
    let mut r = Reader::new(payload);
    let explicit = r.array::<EXPLICIT_NONCE_LEN>()?;
    let rest = r.rest();
    let text_len = rest.len().checked_sub(TAG_LEN)?;
    let (ciphertext, tag) = rest.split_at(text_len);
    let mut text = ciphertext.to_vec();
    let cipher = Aes128Enc::new((&keys.key).into());
    let aad = additional_data(
        &epoch_seq(header.epoch, header.seq),
        header.content_type,
        header.version,
        text_len,
    );
    aes_ccm::open(&cipher, &nonce(&keys.iv, &explicit), &aad, &mut text, tag).ok()?;
    Some(text)
}

/// The anti-replay window of the current read epoch: the highest sequence number seen and
/// a bit for each of the 63 below it (64 records in all).
#[derive(Debug, Default, Clone)]
pub(crate) struct ReplayWindow {
    top: u64,
    bits: u64,
}

impl ReplayWindow {
    /// Whether a record with this sequence number may be accepted.
    pub(crate) fn check(&self, seq: u64) -> bool {
        if seq > self.top {
            return true;
        }
        let back = self.top - seq;
        back < 64 && self.bits & (1 << back) == 0
    }

    /// Marks a sequence number as seen, after its record authenticated.
    pub(crate) fn update(&mut self, seq: u64) {
        if seq > self.top {
            let shift = seq - self.top;
            self.bits = if shift >= 64 { 1 } else { self.bits << shift | 1 };
            self.top = seq;
        } else {
            let back = self.top - seq;
            if back < 64 {
                self.bits |= 1 << back;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_window() {
        let mut w = ReplayWindow::default();
        assert!(w.check(0));
        w.update(0);
        assert!(!w.check(0));
        assert!(w.check(5));
        w.update(5);
        assert!(w.check(3));
        w.update(3);
        assert!(!w.check(3));
        assert!(!w.check(5));
        w.update(100);
        assert!(!w.check(36), "older than the window");
        assert!(w.check(37));
        assert!(!w.check(100));
        assert!(w.check(101));
    }

    #[test]
    fn seal_and_open() {
        let keys = DirectionKeys {
            key: [7; 16],
            iv: [1, 2, 3, 4],
        };
        let mut rec = Vec::new();
        seal(&mut rec, &keys, APPLICATION_DATA, 1, 42, b"hello");
        assert_eq!(rec.len(), HEADER_LEN + 5 + AEAD_OVERHEAD);
        let Split {
            header,
            whole,
            payload,
            rest,
        } = split(&rec).unwrap();
        assert_eq!(whole.len(), rec.len());
        assert!(rest.is_empty());
        assert_eq!((header.epoch, header.seq), (1, 42));
        assert_eq!(open(&keys, &header, payload).unwrap(), b"hello");
        let mut tampered = rec.clone();
        tampered[HEADER_LEN + 9] ^= 1;
        let Split { header, payload, .. } = split(&tampered).unwrap();
        assert!(open(&keys, &header, payload).is_none());
        // The header is authenticated too.
        let mut wrong_seq = rec.clone();
        wrong_seq[10] ^= 1;
        let Split { header, payload, .. } = split(&wrong_seq).unwrap();
        assert!(open(&keys, &header, payload).is_none());
    }

    #[test]
    fn split_rejects_short_input() {
        assert!(split(&[22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 1, 2]).is_none());
        assert!(split(&[22, 0xfe]).is_none());
    }
}
