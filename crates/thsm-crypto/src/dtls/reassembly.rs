//! Handshake message fragments (RFC 6347 section 4.2.3): fragments are kept until a whole
//! message can be assembled, in order of message sequence number. Fragments of later
//! messages are kept too, so a reordered flight does not cost a retransmission.

use crate::codec::{Reader, put_u24};

/// The handshake message header: type, length, message sequence, fragment offset and
/// length.
pub(crate) const HS_HEADER_LEN: usize = 12;

/// The bytes of fragment data kept at once (2 KiB). No handshake message of this cipher
/// suite comes near it: the largest, a ClientHello or ServerHello, is under 700 bytes.
pub(crate) const REASSEMBLY_LIMIT: usize = 2048;

/// The number of fragments kept at once.
pub(crate) const MAX_FRAGMENTS: usize = 16;

/// A parsed handshake (fragment) header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HsHeader {
    pub(crate) msg_type: u8,
    pub(crate) length: u32,
    pub(crate) seq: u16,
    pub(crate) offset: u32,
    pub(crate) frag_len: u32,
}

impl HsHeader {
    pub(crate) fn read(r: &mut Reader<'_>) -> Option<HsHeader> {
        Some(HsHeader {
            msg_type: r.u8()?,
            length: r.u24()?,
            seq: r.u16()?,
            offset: r.u24()?,
            frag_len: r.u24()?,
        })
    }

    /// Whether the fragment lies inside its message.
    pub(crate) fn is_consistent(&self) -> bool {
        self.offset
            .checked_add(self.frag_len)
            .is_some_and(|end| end <= self.length)
    }

    /// Whether the fragment is the whole message.
    pub(crate) fn is_whole(&self) -> bool {
        self.offset == 0 && self.frag_len == self.length
    }
}

/// Writes a handshake header for a whole message (offset 0, fragment length = length), as
/// the handshake hash covers it.
pub(crate) fn put_header(out: &mut Vec<u8>, msg_type: u8, seq: u16, length: u32) {
    out.push(msg_type);
    put_u24(out, length);
    out.extend_from_slice(&seq.to_be_bytes());
    put_u24(out, 0);
    put_u24(out, length);
}

struct Fragment {
    header: HsHeader,
    epoch: u16,
    data: Vec<u8>,
}

/// What [`Reassembly::take`] found for a message sequence number.
pub(crate) enum Taken {
    /// Not all of the message has arrived.
    Incomplete,
    /// Fragments of the message disagree on its type, length or epoch.
    Inconsistent,
    /// The whole message, with a header as if it had been sent in one fragment.
    Message {
        msg_type: u8,
        epoch: u16,
        bytes: Vec<u8>,
    },
}

/// Fragments waiting for assembly: at most [`MAX_FRAGMENTS`] fragments and
/// [`REASSEMBLY_LIMIT`] bytes of data.
#[derive(Default)]
pub(crate) struct Reassembly {
    fragments: Vec<Fragment>,
    bytes: usize,
}

impl Reassembly {
    /// Keeps a fragment. `next_seq` is the message wanted next: when space runs out,
    /// fragments of later messages give way to it, and later messages find no space.
    pub(crate) fn add(&mut self, header: HsHeader, data: &[u8], epoch: u16, next_seq: u16) {
        let duplicate = self.fragments.iter().any(|f| {
            f.header.seq == header.seq
                && f.header.offset == header.offset
                && f.header.frag_len == header.frag_len
        });
        if duplicate || data.len() > REASSEMBLY_LIMIT {
            return;
        }
        while self.bytes + data.len() > REASSEMBLY_LIMIT || self.fragments.len() >= MAX_FRAGMENTS {
            if header.seq != next_seq {
                return;
            }
            let victim = self
                .fragments
                .iter()
                .enumerate()
                .filter(|(_, f)| f.header.seq != next_seq)
                .max_by_key(|(_, f)| f.header.seq)
                .map(|(i, _)| i);
            match victim {
                Some(i) => {
                    let f = self.fragments.swap_remove(i);
                    self.bytes -= f.data.len();
                }
                None => return,
            }
        }
        self.bytes += data.len();
        self.fragments.push(Fragment {
            header,
            epoch,
            data: data.to_vec(),
        });
    }

    /// Assembles message `seq` if all of it has arrived, removing its fragments.
    pub(crate) fn take(&mut self, seq: u16) -> Taken {
        let mut parts: Vec<&Fragment> = self.fragments.iter().filter(|f| f.header.seq == seq).collect();
        let Some(first) = parts.first() else {
            return Taken::Incomplete;
        };
        let (msg_type, length, epoch) = (first.header.msg_type, first.header.length, first.epoch);
        if parts
            .iter()
            .any(|f| f.header.msg_type != msg_type || f.header.length != length || f.epoch != epoch)
        {
            self.remove(seq);
            return Taken::Inconsistent;
        }
        parts.sort_by_key(|f| f.header.offset);
        let mut covered = 0u32;
        for f in &parts {
            if f.header.offset > covered {
                return Taken::Incomplete;
            }
            covered = covered.max(f.header.offset + f.header.frag_len);
        }
        if covered < length {
            return Taken::Incomplete;
        }
        let total = length as usize;
        let mut bytes = Vec::with_capacity(HS_HEADER_LEN + total);
        put_header(&mut bytes, msg_type, seq, length);
        bytes.resize(HS_HEADER_LEN + total, 0);
        for f in &parts {
            let start = HS_HEADER_LEN + f.header.offset as usize;
            if let Some(dst) = bytes.get_mut(start..start + f.data.len()) {
                dst.copy_from_slice(&f.data);
            }
        }
        self.remove(seq);
        Taken::Message {
            msg_type,
            epoch,
            bytes,
        }
    }

    fn remove(&mut self, seq: u16) {
        let mut freed = 0;
        self.fragments.retain(|f| {
            let keep = f.header.seq != seq;
            if !keep {
                freed += f.data.len();
            }
            keep
        });
        self.bytes -= freed;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(seq: u16, length: u32, offset: u32, frag_len: u32) -> HsHeader {
        HsHeader {
            msg_type: 2,
            length,
            seq,
            offset,
            frag_len,
        }
    }

    fn message(r: &mut Reassembly, seq: u16) -> Option<Vec<u8>> {
        match r.take(seq) {
            Taken::Message { bytes, .. } => Some(bytes),
            _ => None,
        }
    }

    #[test]
    fn out_of_order_and_overlapping_fragments() {
        let body: Vec<u8> = (0..100u8).collect();
        let mut r = Reassembly::default();
        r.add(header(1, 100, 60, 40), &body[60..], 0, 1);
        assert!(message(&mut r, 1).is_none());
        r.add(header(1, 100, 0, 30), &body[..30], 0, 1);
        assert!(message(&mut r, 1).is_none());
        r.add(header(1, 100, 20, 45), &body[20..65], 0, 1);
        let m = message(&mut r, 1).unwrap();
        assert_eq!(&m[HS_HEADER_LEN..], &body[..]);
        assert_eq!(m[..HS_HEADER_LEN], [2, 0, 0, 100, 0, 1, 0, 0, 0, 0, 0, 100]);
        assert_eq!(r.bytes, 0);
        assert!(r.fragments.is_empty());
    }

    #[test]
    fn empty_message() {
        let mut r = Reassembly::default();
        r.add(header(3, 0, 0, 0), &[], 0, 3);
        assert_eq!(message(&mut r, 3).unwrap().len(), HS_HEADER_LEN);
    }

    #[test]
    fn inconsistent_fragments() {
        let mut r = Reassembly::default();
        r.add(header(1, 10, 0, 5), &[0; 5], 0, 1);
        r.add(header(1, 12, 5, 7), &[0; 7], 0, 1);
        assert!(matches!(r.take(1), Taken::Inconsistent));
        assert_eq!(r.bytes, 0);
    }

    #[test]
    fn limits_favour_the_next_message() {
        let mut r = Reassembly::default();
        // Later messages fill the space.
        for i in 0..4u16 {
            r.add(header(5 + i, 600, 0, 500), &[1; 500], 0, 1);
        }
        assert_eq!(r.bytes, 2000);
        // Another later message finds no space.
        r.add(header(9, 600, 0, 500), &[1; 500], 0, 1);
        assert_eq!(r.fragments.len(), 4);
        // The next message evicts the latest ones.
        r.add(header(1, 900, 0, 900), &[2; 900], 0, 1);
        assert!(r.bytes <= REASSEMBLY_LIMIT);
        assert!(message(&mut r, 1).is_some());
        assert!(r.fragments.iter().all(|f| f.header.seq <= 6));
        // Duplicates are not stored twice.
        r.add(header(5, 600, 0, 500), &[1; 500], 0, 1);
        r.add(header(5, 600, 0, 500), &[1; 500], 0, 1);
        assert_eq!(r.fragments.iter().filter(|f| f.header.seq == 5).count(), 1);
        for i in 0..20 {
            r.add(header(1, 100, i, 1), &[3], 0, 1);
        }
        assert!(r.fragments.len() <= MAX_FRAGMENTS);
    }
}
