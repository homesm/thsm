//! Type-length-value lists as Thread uses them: one-byte type and length; MeshCoP also has an
//! extended form (length `0xFF` followed by a 16-bit length).

/// One TLV: its type and value.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Tlv<'a> {
    pub kind: u8,
    pub value: &'a [u8],
}

/// Iterates the TLVs of a list. A malformed tail (a length past the end) ends the iteration and
/// is reported by [`Iter::is_malformed`].
#[derive(Clone, Debug)]
pub struct Iter<'a> {
    data: &'a [u8],
    extended: bool,
    malformed: bool,
}

impl<'a> Iter<'a> {
    /// TLVs with one-byte lengths (MLE, network data, TMF, diagnostics).
    pub fn new(data: &'a [u8]) -> Self {
        Iter {
            data,
            extended: false,
            malformed: false,
        }
    }

    /// TLVs where length `0xFF` introduces a 16-bit length (MeshCoP).
    pub fn meshcop(data: &'a [u8]) -> Self {
        Iter {
            data,
            extended: true,
            malformed: false,
        }
    }

    pub fn is_malformed(&self) -> bool {
        self.malformed
    }
}

impl<'a> Iterator for Iter<'a> {
    type Item = Tlv<'a>;

    fn next(&mut self) -> Option<Tlv<'a>> {
        if self.data.is_empty() {
            return None;
        }
        let fail = |s: &mut Self| {
            s.malformed = true;
            s.data = &[];
            None
        };
        if self.data.len() < 2 {
            return fail(self);
        }
        let kind = self.data[0];
        let mut len = usize::from(self.data[1]);
        let mut hdr = 2;
        if self.extended && len == 0xff {
            if self.data.len() < 4 {
                return fail(self);
            }
            len = usize::from(u16::from_be_bytes([self.data[2], self.data[3]]));
            hdr = 4;
        }
        let Some(value) = self.data.get(hdr..hdr + len) else {
            return fail(self);
        };
        self.data = &self.data[hdr + len..];
        Some(Tlv { kind, value })
    }
}

/// The first TLV of a type in a list.
pub fn find(data: &[u8], kind: u8) -> Option<&[u8]> {
    Iter::new(data).find(|t| t.kind == kind).map(|t| t.value)
}

/// The first TLV of a type in a MeshCoP list.
pub fn find_meshcop(data: &[u8], kind: u8) -> Option<&[u8]> {
    Iter::meshcop(data).find(|t| t.kind == kind).map(|t| t.value)
}

/// Whether a list is well formed to its end.
pub fn well_formed(data: &[u8], meshcop: bool) -> bool {
    let mut it = if meshcop {
        Iter::meshcop(data)
    } else {
        Iter::new(data)
    };
    for _ in it.by_ref() {}
    !it.is_malformed()
}

/// Appends TLVs to a buffer.
#[derive(Clone, Debug, Default)]
pub struct Writer {
    pub buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    /// A TLV with a one-byte length; values longer than 254 bytes are written in the MeshCoP
    /// extended form (callers of non-MeshCoP lists never write such values).
    pub fn tlv(&mut self, kind: u8, value: &[u8]) -> &mut Self {
        self.buf.push(kind);
        if value.len() < 0xff {
            self.buf.push(value.len() as u8);
        } else {
            self.buf.push(0xff);
            self.buf
                .extend_from_slice(&(value.len().min(usize::from(u16::MAX)) as u16).to_be_bytes());
        }
        self.buf
            .extend_from_slice(&value[..value.len().min(usize::from(u16::MAX))]);
        self
    }

    pub fn u8(&mut self, kind: u8, v: u8) -> &mut Self {
        self.tlv(kind, &[v])
    }

    pub fn u16(&mut self, kind: u8, v: u16) -> &mut Self {
        self.tlv(kind, &v.to_be_bytes())
    }

    pub fn u32(&mut self, kind: u8, v: u32) -> &mut Self {
        self.tlv(kind, &v.to_be_bytes())
    }

    pub fn raw(&mut self, bytes: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(bytes);
        self
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

pub fn be_u16(v: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(v.get(..2)?.try_into().ok()?))
}

pub fn be_u32(v: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(v.get(..4)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iterate_and_extended() {
        let mut w = Writer::new();
        w.u8(1, 9).u16(2, 0x1234).tlv(3, &[7; 300]);
        let v = w.finish();
        let got: Vec<(u8, usize)> = Iter::meshcop(&v).map(|t| (t.kind, t.value.len())).collect();
        assert_eq!(got, vec![(1, 1), (2, 2), (3, 300)]);
        assert!(well_formed(&v, true));
        assert!(!well_formed(&v[..v.len() - 1], true));
        assert_eq!(find(&v, 2), Some(&[0x12, 0x34][..]));
    }
}
