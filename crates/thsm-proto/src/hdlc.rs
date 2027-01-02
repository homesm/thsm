//! HDLC-lite framing of Spinel frames on a byte stream (UART or TCP), as OpenThread's RCP uses
//! it: flag `0x7E`, escape `0x7D` with the next byte XOR `0x20`, and a 16-bit FCS (CRC-16/X-25,
//! little-endian) after the payload.

/// The largest frame accepted or produced, payload without FCS. Spinel frames from an RCP are
/// at most a radio frame plus metadata (about 160 bytes); larger frames are refused.
pub const MAX_FRAME: usize = 2048;

const FLAG: u8 = 0x7e;
const ESCAPE: u8 = 0x7d;
const XON: u8 = 0x11;
const XOFF: u8 = 0x13;
const VENDOR: u8 = 0xf8;

fn needs_escape(b: u8) -> bool {
    matches!(b, FLAG | ESCAPE | XON | XOFF | VENDOR)
}

/// CRC-16/X-25 (the HDLC FCS) of `data`, starting from `crc` (initially `0xFFFF`), not yet
/// complemented.
pub fn fcs_update(mut crc: u16, data: &[u8]) -> u16 {
    for &b in data {
        crc ^= u16::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x8408
            } else {
                crc >> 1
            };
        }
    }
    crc
}

/// The FCS of a frame: complemented CRC.
pub fn fcs(data: &[u8]) -> u16 {
    !fcs_update(0xffff, data)
}

/// Appends one encoded frame (flag, escaped payload and FCS, flag) to `out`.
pub fn encode_into(payload: &[u8], out: &mut Vec<u8>) {
    let f = fcs(payload).to_le_bytes();
    out.reserve(payload.len() + 8);
    out.push(FLAG);
    for &b in payload.iter().chain(f.iter()) {
        if needs_escape(b) {
            out.push(ESCAPE);
            out.push(b ^ 0x20);
        } else {
            out.push(b);
        }
    }
    out.push(FLAG);
}

/// One encoded frame.
pub fn encode(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(payload, &mut out);
    out
}

/// What the decoder found at the end of a frame.
#[derive(Debug, PartialEq, Eq)]
pub enum Decoded<'a> {
    /// A frame with a correct FCS; the payload without the FCS.
    Frame(&'a [u8]),
    /// A frame whose FCS did not match, or that was too long or had a bad escape.
    Error,
}

/// A streaming decoder: feed bytes one at a time; a complete frame is returned at its closing
/// flag. It holds at most [`MAX_FRAME`] + 2 bytes.
#[derive(Debug, Default)]
pub struct Decoder {
    buf: Vec<u8>,
    escaped: bool,
    overflow: bool,
    in_frame: bool,
    /// The last frame was handed out; the buffer is cleared before the next byte is stored.
    delivered: bool,
}

impl Decoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Drops a partial frame (after a reset of the radio or the link).
    pub fn clear(&mut self) {
        self.buf.clear();
        self.escaped = false;
        self.overflow = false;
        self.in_frame = false;
        self.delivered = false;
    }

    /// Feeds one byte. Empty frames (two flags in a row) are skipped silently.
    pub fn push(&mut self, byte: u8) -> Option<Decoded<'_>> {
        if self.delivered {
            self.delivered = false;
            self.buf.clear();
        }
        if byte == FLAG {
            let had = self.in_frame && (!self.buf.is_empty() || self.overflow);
            let bad = self.escaped || self.overflow;
            self.escaped = false;
            self.overflow = false;
            self.in_frame = true;
            if !had {
                self.buf.clear();
                return None;
            }
            if bad || self.buf.len() < 2 {
                self.buf.clear();
                return Some(Decoded::Error);
            }
            let n = self.buf.len() - 2;
            let got = u16::from_le_bytes([self.buf[n], self.buf[n + 1]]);
            if fcs(&self.buf[..n]) != got {
                self.buf.clear();
                return Some(Decoded::Error);
            }
            self.buf.truncate(n);
            self.delivered = true;
            return Some(Decoded::Frame(&self.buf));
        }
        if !self.in_frame {
            // Bytes before the first flag are noise (a boot message of the radio).
            return None;
        }
        if self.overflow {
            return None;
        }
        let b = if self.escaped {
            self.escaped = false;
            byte ^ 0x20
        } else if byte == ESCAPE {
            self.escaped = true;
            return None;
        } else {
            byte
        };
        if self.buf.len() >= MAX_FRAME + 2 {
            self.overflow = true;
            self.buf.clear();
            return None;
        }
        self.buf.push(b);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_frame_matches_openthread() {
        // PROP_VALUE_GET NCP_VERSION as sent to a real RCP.
        assert_eq!(
            encode(&[0x81, 0x02, 0x02]),
            [0x7e, 0x81, 0x02, 0x02, 0x5e, 0x80, 0x7e]
        );
        assert_eq!(
            encode(&[0x81, 0x02, 0x01]),
            [0x7e, 0x81, 0x02, 0x01, 0xc5, 0xb2, 0x7e]
        );
    }

    #[test]
    fn round_trip_with_escapes_and_noise() {
        let payload: Vec<u8> = (0..=255u8).collect();
        let mut stream = b"boot text\r\n".to_vec();
        stream.extend(encode(&payload));
        stream.extend([FLAG, FLAG]);
        stream.extend(encode(&[1, 2, 3]));
        let mut d = Decoder::new();
        let mut frames = vec![];
        for b in stream {
            if let Some(Decoded::Frame(f)) = d.push(b) {
                frames.push(f.to_vec());
            }
        }
        assert_eq!(frames, vec![payload, vec![1, 2, 3]]);
    }

    #[test]
    fn bad_fcs_and_overflow_are_errors() {
        let mut enc = encode(&[1, 2, 3]);
        enc[2] ^= 1;
        let mut d = Decoder::new();
        let mut out = vec![];
        for b in enc {
            if let Some(r) = d.push(b) {
                out.push(matches!(r, Decoded::Error));
            }
        }
        assert_eq!(out, vec![true]);
        let mut d = Decoder::new();
        d.push(FLAG);
        for _ in 0..MAX_FRAME + 10 {
            assert!(d.push(0x55).is_none());
        }
        assert_eq!(d.push(FLAG), Some(Decoded::Error));
        // The decoder recovers for the next frame.
        let mut ok = false;
        for b in encode(&[9]) {
            if let Some(Decoded::Frame(f)) = d.push(b) {
                ok = f == [9];
            }
        }
        assert!(ok);
    }
}
