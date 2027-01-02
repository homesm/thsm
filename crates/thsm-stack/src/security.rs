//! Keys and frame counters: AES-CCM* for MAC and MLE, Thread's key derivation, the key
//! sequence with its switch guard, and the outgoing frame counters kept ahead on disk.

use aes::Aes128;
use ccm::aead::{AeadInOut, KeyInit};
use ccm::consts::{U4, U13};
use hmac::{Hmac, Mac as _};
use sha2::Sha256;
use thsm_proto::mac::ExtAddr;

type Ccm32 = ccm::Ccm<Aes128, U4, U13>;

/// Security level 5: encryption and a 32-bit MIC, Thread's level for MAC and MLE.
pub const LEVEL_ENC_MIC_32: u8 = 5;
pub const MIC_LEN: usize = 4;

pub fn nonce(src: &ExtAddr, frame_counter: u32, level: u8) -> [u8; 13] {
    let mut n = [0u8; 13];
    n[..8].copy_from_slice(&src.0);
    n[8..12].copy_from_slice(&frame_counter.to_be_bytes());
    n[12] = level;
    n
}

/// Encrypts `data` in place and returns the 4-byte MIC.
pub fn ccm_encrypt(key: &[u8; 16], nonce: &[u8; 13], aad: &[u8], data: &mut [u8]) -> Option<[u8; 4]> {
    let c = Ccm32::new(&(*key).into());
    let tag = c
        .encrypt_inout_detached(&(*nonce).into(), aad, data.into())
        .ok()?;
    let mut t = [0u8; 4];
    t.copy_from_slice(tag.as_slice());
    Some(t)
}

/// Decrypts `data` in place, checking the MIC; false when it does not match.
pub fn ccm_decrypt(key: &[u8; 16], nonce: &[u8; 13], aad: &[u8], data: &mut [u8], mic: &[u8]) -> bool {
    let c = Ccm32::new(&(*key).into());
    let Ok(tag) = <[u8; 4]>::try_from(mic) else {
        return false;
    };
    c.decrypt_inout_detached(&(*nonce).into(), aad, data.into(), &tag.into())
        .is_ok()
}

/// The MLE and MAC keys of one key sequence.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Keys {
    pub sequence: u32,
    pub mle: [u8; 16],
    pub mac: [u8; 16],
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Keys(sequence {})", self.sequence)
    }
}

/// HMAC-SHA256(network key, key sequence ‖ "Thread"): MLE key first, MAC key second.
pub fn derive(network_key: &[u8; 16], sequence: u32) -> Keys {
    let mut h = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(network_key)
        .unwrap_or_else(|_| <Hmac<Sha256> as hmac::KeyInit>::new(&Default::default()));
    h.update(&sequence.to_be_bytes());
    h.update(b"Thread");
    let out = h.finalize().into_bytes();
    let mut mle = [0u8; 16];
    let mut mac = [0u8; 16];
    mle.copy_from_slice(&out[..16]);
    mac.copy_from_slice(&out[16..32]);
    Keys { sequence, mle, mac }
}

/// The key index carried in frames for a key sequence (key ID mode 1 and 2).
pub fn key_index(sequence: u32) -> u8 {
    ((sequence & 0x7f) + 1) as u8
}

/// How far ahead of use the outgoing frame counters are written to disk.
pub const COUNTER_STORE_AHEAD: u32 = 1000;

/// The network key, the current key sequence and its neighbours, the guard against switching
/// too soon, and the outgoing frame counters.
#[derive(Clone, Debug)]
pub struct KeyManager {
    network_key: [u8; 16],
    current: Keys,
    prev: Keys,
    next: Keys,
    /// Milliseconds since start when the key sequence last changed (for the guard time).
    switched_at: u64,
    /// Hours a key sequence lasts before rotation (security policy).
    pub rotation_hours: u16,
    /// The guard time as a percentage of the rotation time (OpenThread: 93 %).
    pub guard_percent: u32,
    /// The next outgoing MAC frame counter (also what the radio continues from).
    pub mac_counter: u32,
    /// The next outgoing MLE frame counter.
    pub mle_counter: u32,
    /// The highest counter values written to disk: counters must stay below them.
    pub stored_mac: u32,
    pub stored_mle: u32,
    /// Values asked to be written and not yet confirmed.
    pub stored_pending: Option<(u32, u32)>,
}

impl KeyManager {
    pub fn new(network_key: [u8; 16], sequence: u32) -> Self {
        let current = derive(&network_key, sequence);
        KeyManager {
            network_key,
            current,
            prev: derive(&network_key, sequence.wrapping_sub(1)),
            next: derive(&network_key, sequence.wrapping_add(1)),
            switched_at: 0,
            rotation_hours: thsm_proto::meshcop::DEFAULT_KEY_ROTATION_HOURS,
            guard_percent: 93,
            mac_counter: 0,
            mle_counter: 0,
            stored_mac: 0,
            stored_mle: 0,
            stored_pending: None,
        }
    }

    pub fn network_key(&self) -> &[u8; 16] {
        &self.network_key
    }

    pub fn sequence(&self) -> u32 {
        self.current.sequence
    }

    pub fn current(&self) -> &Keys {
        &self.current
    }
    pub fn prev(&self) -> &Keys {
        &self.prev
    }
    pub fn next(&self) -> &Keys {
        &self.next
    }

    /// Keys for any sequence (current, adjacent, or derived for a check).
    pub fn keys_for(&self, sequence: u32) -> Keys {
        if sequence == self.current.sequence {
            self.current
        } else if sequence == self.next.sequence {
            self.next
        } else if sequence == self.prev.sequence {
            self.prev
        } else {
            derive(&self.network_key, sequence)
        }
    }

    /// The key sequence a received MAC key index (mode 1) stands for, near the current one.
    pub fn sequence_for_index(&self, index: u8) -> Option<u32> {
        [self.current.sequence, self.next.sequence, self.prev.sequence]
            .into_iter()
            .find(|s| key_index(*s) == index)
    }

    /// Whether switching to a higher sequence is allowed now (the guard time has passed).
    pub fn may_switch(&self, now: u64) -> bool {
        let guard_ms = u64::from(self.rotation_hours) * 3_600_000 * u64::from(self.guard_percent) / 100;
        now >= self.switched_at + guard_ms || self.switched_at == 0
    }

    /// Moves to a key sequence; the frame counters restart at zero, as Thread requires.
    pub fn set_sequence(&mut self, sequence: u32, now: u64) {
        if sequence == self.current.sequence {
            return;
        }
        self.current = derive(&self.network_key, sequence);
        self.prev = derive(&self.network_key, sequence.wrapping_sub(1));
        self.next = derive(&self.network_key, sequence.wrapping_add(1));
        self.switched_at = now.max(1);
        self.mac_counter = 0;
        self.mle_counter = 0;
        self.stored_mac = 0;
        self.stored_mle = 0;
    }

    /// A new network key (a dataset change): sequence 0 unless given.
    pub fn set_network_key(&mut self, key: [u8; 16], sequence: u32, now: u64) {
        self.network_key = key;
        self.current = derive(&key, sequence);
        self.prev = derive(&key, sequence.wrapping_sub(1));
        self.next = derive(&key, sequence.wrapping_add(1));
        self.switched_at = now.max(1);
        self.mac_counter = 0;
        self.mle_counter = 0;
        self.stored_mac = 0;
        self.stored_mle = 0;
    }

    /// Takes the next MLE frame counter. Returns `None` when it would pass the stored value:
    /// the caller must persist first (see [`KeyManager::needs_store`]).
    pub fn take_mle_counter(&mut self) -> Option<u32> {
        if self.mle_counter >= self.stored_mle {
            return None;
        }
        let c = self.mle_counter;
        self.mle_counter = self.mle_counter.wrapping_add(1);
        Some(c)
    }

    /// Takes the next MAC frame counter for a frame this host secures itself.
    pub fn take_mac_counter(&mut self) -> Option<u32> {
        if self.mac_counter >= self.stored_mac {
            return None;
        }
        let c = self.mac_counter;
        self.mac_counter = self.mac_counter.wrapping_add(1);
        Some(c)
    }

    /// Whether frames may go out: the counters stay a safe distance below the stored values,
    /// also counting what the radio may use for acknowledgements meanwhile.
    pub fn may_transmit(&self) -> bool {
        self.mac_counter + 32 < self.stored_mac && self.mle_counter + 8 < self.stored_mle
    }

    /// Records a MAC frame counter the radio (or this host) used.
    pub fn mac_counter_used(&mut self, used: u32) {
        if used >= self.mac_counter {
            self.mac_counter = used.saturating_add(1);
        }
    }

    /// Moves the MAC frame counter to the stored value, which is above anything used.
    pub fn continue_from_stored(&mut self) {
        self.mac_counter = self.mac_counter.max(self.stored_mac);
    }

    /// Whether the counters come close enough to the stored values that new ones must be
    /// written before more frames go out.
    pub fn needs_store(&self) -> bool {
        self.mac_counter + COUNTER_STORE_AHEAD / 2 >= self.stored_mac
            || self.mle_counter + COUNTER_STORE_AHEAD / 2 >= self.stored_mle
    }

    /// The values to write: the counters plus the margin. Call [`KeyManager::stored`] once
    /// they are on disk.
    pub fn store_values(&self) -> (u32, u32) {
        (
            self.mac_counter.saturating_add(COUNTER_STORE_AHEAD),
            self.mle_counter.saturating_add(COUNTER_STORE_AHEAD),
        )
    }

    pub fn stored(&mut self, mac: u32, mle: u32) {
        self.stored_mac = self.stored_mac.max(mac);
        self.stored_mle = self.stored_mle.max(mle);
    }

    /// After a restart: continue from the stored values, which are above anything used.
    pub fn restore_counters(&mut self, mac: u32, mle: u32) {
        self.mac_counter = mac;
        self.mle_counter = mle;
        self.stored_mac = mac;
        self.stored_mle = mle;
    }
}

/// Builds the MLE security header: security control (key ID mode 2, level 5), frame counter,
/// key source (the key sequence) and key index.
pub fn mle_security_header(frame_counter: u32, key_sequence: u32) -> [u8; 10] {
    let mut h = [0u8; 10];
    h[0] = 0x15;
    h[1..5].copy_from_slice(&frame_counter.to_le_bytes());
    h[5..9].copy_from_slice(&key_sequence.to_be_bytes());
    h[9] = key_index(key_sequence);
    h
}

/// The MLE authenticated data: sender address, receiver address, security header.
pub fn mle_aad(sender: &std::net::Ipv6Addr, receiver: &std::net::Ipv6Addr, header: &[u8; 10]) -> [u8; 42] {
    let mut a = [0u8; 42];
    a[..16].copy_from_slice(&sender.octets());
    a[16..32].copy_from_slice(&receiver.octets());
    a[32..].copy_from_slice(header);
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_derivation_matches_hmac_sha256() {
        // Expected values computed independently with Python's hmac module:
        // HMAC-SHA256(00112233445566778899aabbccddeeff, 00000000 ‖ "Thread").
        let k = derive(
            &[
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
                0xff,
            ],
            0,
        );
        assert_eq!(
            thsm_proto::hex::encode(&k.mle),
            "5445f4158fd75912175809f8b57a66a4"
        );
        assert_eq!(
            thsm_proto::hex::encode(&k.mac),
            "de89c53af382b421e0fde5a9bae3bef0"
        );
    }

    #[test]
    fn ccm_round_trip() {
        let key = [7u8; 16];
        let n = nonce(&ExtAddr([1; 8]), 5, LEVEL_ENC_MIC_32);
        let mut data = *b"hello thread";
        let mic = ccm_encrypt(&key, &n, b"aad", &mut data).unwrap();
        assert_ne!(&data, b"hello thread");
        assert!(ccm_decrypt(&key, &n, b"aad", &mut data, &mic));
        assert_eq!(&data, b"hello thread");
        let mut bad = data;
        let mic2 = ccm_encrypt(&key, &n, b"aad", &mut bad).unwrap();
        assert!(!ccm_decrypt(&key, &n, b"aaX", &mut bad, &mic2));
    }

    #[test]
    fn counters_need_storing_first() {
        let mut k = KeyManager::new([1; 16], 0);
        assert_eq!(k.take_mle_counter(), None);
        let (mac, mle) = k.store_values();
        k.stored(mac, mle);
        assert_eq!(k.take_mle_counter(), Some(0));
        k.restore_counters(5000, 7000);
        assert_eq!(k.take_mle_counter(), None);
    }
}
