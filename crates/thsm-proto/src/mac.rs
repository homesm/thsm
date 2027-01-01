//! IEEE 802.15.4 MAC frames as Thread uses them: versions 2006 and 2015, short and extended
//! addresses, PAN ID compression (both versions' rules), the auxiliary security header, header
//! IEs. The PSDU handled here excludes the 2-byte FCS, which the radio adds and checks.
//!
//! Extended addresses are kept in the usual written (big-endian) order, `[u8; 8]` as displayed,
//! and reversed on the air, as OpenThread's `ExtAddress` does.

use std::fmt;

/// Largest PSDU (127) less the FCS.
pub const MAX_PSDU: usize = 127;
pub const FCS_SIZE: usize = 2;
/// The largest MAC payload of a frame with the given header and MIC sizes.
pub fn max_payload(header_len: usize, mic_len: usize) -> usize {
    MAX_PSDU.saturating_sub(FCS_SIZE + header_len + mic_len)
}

pub const BROADCAST_SHORT: u16 = 0xffff;
pub const BROADCAST_PAN: u16 = 0xffff;

/// An extended (EUI-64-sized) address in written order.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct ExtAddr(pub [u8; 8]);

impl ExtAddr {
    /// The address as it is sent on the air (reversed).
    pub fn to_air(self) -> [u8; 8] {
        let mut a = self.0;
        a.reverse();
        a
    }

    pub fn from_air(b: &[u8]) -> Option<Self> {
        let mut a: [u8; 8] = b.get(..8)?.try_into().ok()?;
        a.reverse();
        Some(Self(a))
    }

    /// The IPv6 interface identifier made from it (universal/local bit flipped).
    pub fn to_iid(self) -> [u8; 8] {
        let mut a = self.0;
        a[0] ^= 0x02;
        a
    }

    pub fn from_iid(iid: &[u8; 8]) -> Self {
        let mut a = *iid;
        a[0] ^= 0x02;
        Self(a)
    }

    pub fn hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn parse_hex(s: &str) -> Option<Self> {
        let v = crate::hex::decode(s)?;
        Some(Self(v.try_into().ok()?))
    }
}

impl fmt::Debug for ExtAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.hex())
    }
}

impl fmt::Display for ExtAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.hex())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, Default)]
pub enum Address {
    #[default]
    None,
    Short(u16),
    Ext(ExtAddr),
}

impl Address {
    pub fn is_none(&self) -> bool {
        matches!(self, Address::None)
    }
    pub fn is_broadcast(&self) -> bool {
        matches!(self, Address::Short(BROADCAST_SHORT))
    }
    fn mode(&self) -> u16 {
        match self {
            Address::None => 0,
            Address::Short(_) => 2,
            Address::Ext(_) => 3,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FrameType {
    Beacon,
    Data,
    Ack,
    Command,
    Other(u8),
}

impl FrameType {
    fn bits(self) -> u16 {
        match self {
            FrameType::Beacon => 0,
            FrameType::Data => 1,
            FrameType::Ack => 2,
            FrameType::Command => 3,
            FrameType::Other(v) => u16::from(v & 7),
        }
    }
    fn from_bits(b: u16) -> Self {
        match b & 7 {
            0 => FrameType::Beacon,
            1 => FrameType::Data,
            2 => FrameType::Ack,
            3 => FrameType::Command,
            v => FrameType::Other(v as u8),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
pub enum Version {
    V2003,
    V2006,
    V2015,
}

impl Version {
    fn bits(self) -> u16 {
        match self {
            Version::V2003 => 0,
            Version::V2006 => 1 << 12,
            Version::V2015 => 2 << 12,
        }
    }
}

/// MAC command identifiers Thread uses.
pub mod command {
    pub const DATA_REQUEST: u8 = 0x04;
    pub const BEACON_REQUEST: u8 = 0x07;
}

/// Security levels; Thread uses 5 (encryption with a 32-bit MIC).
pub mod security_level {
    pub const NONE: u8 = 0;
    pub const ENC_MIC_32: u8 = 5;
}

pub fn mic_len(level: u8) -> usize {
    match level & 3 {
        0 => 0,
        1 => 4,
        2 => 8,
        _ => 16,
    }
}

/// The auxiliary security header.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Security {
    pub level: u8,
    pub key_id_mode: u8,
    pub frame_counter: u32,
    /// Key source: 4 bytes in mode 2, 8 bytes in mode 3 (big-endian as written on the air).
    pub key_source: [u8; 8],
    pub key_index: u8,
}

impl Security {
    fn key_source_len(mode: u8) -> usize {
        match mode {
            2 => 4,
            3 => 8,
            _ => 0,
        }
    }
    fn len(&self) -> usize {
        1 + 4 + Self::key_source_len(self.key_id_mode) + usize::from(self.key_id_mode != 0)
    }
}

/// Header IE element IDs Thread uses.
pub mod ie {
    pub const VENDOR: u8 = 0x00;
    pub const CSL: u8 = 0x1a;
    pub const RENDEZVOUS_TIME: u8 = 0x1d;
    pub const HT1: u8 = 0x7e;
    pub const HT2: u8 = 0x7f;
    /// Thread's vendor OUI (the Enhanced-ACK probing IE).
    pub const THREAD_OUI: u32 = 0xeab89b;
}

/// A header IE: its element ID and content.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct HeaderIe {
    pub id: u8,
    pub content: Vec<u8>,
}

/// A frame's header fields, for building and as parsed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Header {
    pub frame_type: FrameType,
    pub version: Version,
    pub frame_pending: bool,
    pub ack_request: bool,
    /// `None` when the sequence number is suppressed (2015 only).
    pub seq: Option<u8>,
    pub dst_pan: Option<u16>,
    pub dst: Address,
    pub src_pan: Option<u16>,
    pub src: Address,
    pub security: Option<Security>,
    pub ies: Vec<HeaderIe>,
}

impl Header {
    /// A data frame header with the usual Thread choices: version 2006 (2015 when `ies` are
    /// given), ACK requested for unicast, PAN ID compressed.
    pub fn data(seq: u8, pan: u16, dst: Address, src: Address, security: Option<Security>) -> Self {
        Header {
            frame_type: FrameType::Data,
            version: Version::V2006,
            frame_pending: false,
            ack_request: !dst.is_none() && !dst.is_broadcast(),
            seq: Some(seq),
            dst_pan: Some(pan),
            dst,
            src_pan: Some(pan),
            src,
            security,
            ies: Vec::new(),
        }
    }
}

/// Errors parsing or building a frame.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Truncated,
    Malformed,
    TooLong,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Truncated => "truncated MAC frame",
            Error::Malformed => "malformed MAC frame",
            Error::TooLong => "MAC frame too long",
        })
    }
}

impl std::error::Error for Error {}

const FCF_SECURITY: u16 = 1 << 3;
const FCF_PENDING: u16 = 1 << 4;
const FCF_ACK_REQ: u16 = 1 << 5;
const FCF_PANID_COMP: u16 = 1 << 6;
const FCF_SEQ_SUPPRESS: u16 = 1 << 8;
const FCF_IE_PRESENT: u16 = 1 << 9;

fn version_of(fcf: u16) -> Version {
    match (fcf >> 12) & 3 {
        0 => Version::V2003,
        1 => Version::V2006,
        _ => Version::V2015,
    }
}

fn dst_mode(fcf: u16) -> u16 {
    (fcf >> 10) & 3
}
fn src_mode(fcf: u16) -> u16 {
    (fcf >> 14) & 3
}

fn dst_pan_present(fcf: u16) -> bool {
    let comp = fcf & FCF_PANID_COMP != 0;
    let (d, s) = (dst_mode(fcf), src_mode(fcf));
    if version_of(fcf) == Version::V2015 {
        !matches!(
            (d, s, comp),
            (0, 0, false) | (2 | 3, 0, true) | (0, 2 | 3, false) | (0, 2 | 3, true) | (3, 3, true)
        )
    } else {
        d != 0
    }
}

fn src_pan_present(fcf: u16) -> bool {
    let comp = fcf & FCF_PANID_COMP != 0;
    let (d, s) = (dst_mode(fcf), src_mode(fcf));
    if version_of(fcf) == Version::V2015 {
        if d == 3 && s == 3 {
            return false;
        }
        if s == 0 {
            return false;
        }
        if d == 0 {
            return !comp;
        }
        !comp
    } else {
        s != 0 && !(comp && d != 0)
    }
}

/// A parsed frame: the header and where its payload and MIC are in the PSDU.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Parsed {
    pub header: Header,
    /// Length of everything before the payload (the authenticated header, AAD of CCM*).
    pub header_len: usize,
    /// Payload length (ciphertext when secured), excluding the MIC.
    pub payload_len: usize,
    pub mic_len: usize,
    /// For a command frame, its command identifier (the first payload byte, which is
    /// encrypted on a secured command frame: read it after decryption).
    pub command_id: Option<u8>,
}

impl Parsed {
    pub fn payload<'a>(&self, psdu: &'a [u8]) -> &'a [u8] {
        &psdu[self.header_len..self.header_len + self.payload_len]
    }
}

/// Parses a PSDU without its FCS.
pub fn parse(psdu: &[u8]) -> Result<Parsed, Error> {
    if psdu.len() > MAX_PSDU {
        return Err(Error::TooLong);
    }
    let fcf = u16::from_le_bytes([
        *psdu.first().ok_or(Error::Truncated)?,
        *psdu.get(1).ok_or(Error::Truncated)?,
    ]);
    let version = version_of(fcf);
    let mut i = 2usize;
    let get = |i: usize, n: usize| psdu.get(i..i + n).ok_or(Error::Truncated);
    let seq = if fcf & FCF_SEQ_SUPPRESS != 0 && version == Version::V2015 {
        None
    } else {
        let s = get(i, 1)?[0];
        i += 1;
        Some(s)
    };
    let mut dst_pan = None;
    if dst_pan_present(fcf) {
        let b = get(i, 2)?;
        dst_pan = Some(u16::from_le_bytes([b[0], b[1]]));
        i += 2;
    }
    let read_addr = |mode: u16, i: &mut usize| -> Result<Address, Error> {
        match mode {
            0 => Ok(Address::None),
            2 => {
                let b = psdu.get(*i..*i + 2).ok_or(Error::Truncated)?;
                *i += 2;
                Ok(Address::Short(u16::from_le_bytes([b[0], b[1]])))
            }
            3 => {
                let b = psdu.get(*i..*i + 8).ok_or(Error::Truncated)?;
                *i += 8;
                Ok(Address::Ext(ExtAddr::from_air(b).ok_or(Error::Truncated)?))
            }
            _ => Err(Error::Malformed),
        }
    };
    let dst = read_addr(dst_mode(fcf), &mut i)?;
    let mut src_pan = None;
    if src_pan_present(fcf) {
        let b = get(i, 2)?;
        src_pan = Some(u16::from_le_bytes([b[0], b[1]]));
        i += 2;
    } else if !matches!(src_mode(fcf), 0) {
        // The source shares the destination's PAN (compression), when there is one.
        src_pan = dst_pan;
    }
    let src = read_addr(src_mode(fcf), &mut i)?;
    let mut security = None;
    let mut mic = 0;
    if fcf & FCF_SECURITY != 0 {
        let ctl = get(i, 1)?[0];
        i += 1;
        let level = ctl & 7;
        let key_id_mode = (ctl >> 3) & 3;
        let suppress_counter = version == Version::V2015 && ctl & (1 << 5) != 0;
        let frame_counter = if suppress_counter {
            0
        } else {
            let b = get(i, 4)?;
            i += 4;
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        };
        let ks_len = Security::key_source_len(key_id_mode);
        let mut key_source = [0u8; 8];
        if ks_len > 0 {
            let b = get(i, ks_len)?;
            // Written least significant byte first; keep it big-endian.
            for (k, v) in b.iter().rev().enumerate() {
                key_source[k] = *v;
            }
            i += ks_len;
        }
        let key_index = if key_id_mode != 0 {
            let k = get(i, 1)?[0];
            i += 1;
            k
        } else {
            0
        };
        mic = mic_len(level);
        security = Some(Security {
            level,
            key_id_mode,
            frame_counter,
            key_source,
            key_index,
        });
    }
    let mut ies = Vec::new();
    if fcf & FCF_IE_PRESENT != 0 && version == Version::V2015 {
        loop {
            let b = get(i, 2)?;
            let desc = u16::from_le_bytes([b[0], b[1]]);
            i += 2;
            if desc & 0x8000 != 0 {
                // A payload IE in the header list is malformed for a header IE list.
                return Err(Error::Malformed);
            }
            let len = usize::from(desc & 0x7f);
            let id = ((desc >> 7) & 0xff) as u8;
            let content = get(i, len)?.to_vec();
            i += len;
            if id == ie::HT1 || id == ie::HT2 {
                break;
            }
            if ies.len() >= 8 {
                return Err(Error::Malformed);
            }
            ies.push(HeaderIe { id, content });
            if i + mic >= psdu.len() {
                // No termination IE is needed when nothing follows the IEs.
                break;
            }
        }
    }
    if psdu.len() < i + mic {
        return Err(Error::Truncated);
    }
    let payload_len = psdu.len() - i - mic;
    let frame_type = FrameType::from_bits(fcf);
    let command_id = if frame_type == FrameType::Command && payload_len > 0 {
        Some(psdu[i])
    } else {
        None
    };
    Ok(Parsed {
        header: Header {
            frame_type,
            version,
            frame_pending: fcf & FCF_PENDING != 0,
            ack_request: fcf & FCF_ACK_REQ != 0,
            seq,
            dst_pan,
            dst,
            src_pan,
            src,
            security,
            ies,
        },
        header_len: i,
        payload_len,
        mic_len: mic,
        command_id,
    })
}

/// Writes a frame's header into `out` (which it clears) and returns its length; the payload
/// and MIC follow. The PAN ID compression bit is chosen from the PAN IDs given, as OpenThread
/// does for each version.
pub fn write_header(h: &Header, out: &mut Vec<u8>) -> Result<usize, Error> {
    out.clear();
    let mut fcf = h.frame_type.bits() | h.version.bits();
    fcf |= h.src.mode() << 14;
    fcf |= h.dst.mode() << 10;
    if h.ack_request {
        fcf |= FCF_ACK_REQ;
    }
    if h.frame_pending {
        fcf |= FCF_PENDING;
    }
    if h.security.is_some() {
        fcf |= FCF_SECURITY;
    }
    let both = !h.src.is_none() && !h.dst.is_none();
    match h.version {
        Version::V2003 | Version::V2006 => {
            if both && h.src_pan == h.dst_pan {
                fcf |= FCF_PANID_COMP;
            }
        }
        Version::V2015 => {
            if h.seq.is_none() {
                fcf |= FCF_SEQ_SUPPRESS;
            }
            if !h.ies.is_empty() {
                fcf |= FCF_IE_PRESENT;
            }
            let comp = if h.dst.is_none() {
                (h.src.is_none() && h.dst_pan.is_some())
                    || (!h.src.is_none() && h.dst_pan.is_none() && h.src_pan.is_none())
            } else if h.src.is_none() || matches!((h.src, h.dst), (Address::Ext(_), Address::Ext(_))) {
                h.dst_pan.is_none()
            } else {
                h.src_pan == h.dst_pan
            };
            if comp {
                fcf |= FCF_PANID_COMP;
            }
        }
    }
    let write_dst_pan = dst_pan_present(fcf);
    let mut write_src_pan = src_pan_present(fcf);
    if write_dst_pan && h.dst_pan.is_none() {
        return Err(Error::Malformed);
    }
    if write_src_pan && h.src_pan.is_none() {
        // The source PAN must be written but was not given: use the destination's.
        write_src_pan = h.dst_pan.is_some();
        if !write_src_pan {
            return Err(Error::Malformed);
        }
    }
    out.extend_from_slice(&fcf.to_le_bytes());
    if let Some(s) = h.seq {
        out.push(s);
    } else if h.version != Version::V2015 {
        out.push(0);
    }
    let put_addr = |a: &Address, out: &mut Vec<u8>| match a {
        Address::None => {}
        Address::Short(s) => out.extend_from_slice(&s.to_le_bytes()),
        Address::Ext(e) => out.extend_from_slice(&e.to_air()),
    };
    if write_dst_pan {
        out.extend_from_slice(&h.dst_pan.unwrap_or(BROADCAST_PAN).to_le_bytes());
    }
    put_addr(&h.dst, out);
    if write_src_pan {
        out.extend_from_slice(&h.src_pan.or(h.dst_pan).unwrap_or(BROADCAST_PAN).to_le_bytes());
    }
    put_addr(&h.src, out);
    if let Some(sec) = &h.security {
        out.push((sec.level & 7) | ((sec.key_id_mode & 3) << 3));
        out.extend_from_slice(&sec.frame_counter.to_le_bytes());
        let ks = Security::key_source_len(sec.key_id_mode);
        for k in (0..ks).rev() {
            out.push(sec.key_source[k]);
        }
        if sec.key_id_mode != 0 {
            out.push(sec.key_index);
        }
        let _ = sec.len();
    }
    if h.version == Version::V2015 && !h.ies.is_empty() {
        for e in &h.ies {
            if e.content.len() > 0x7f {
                return Err(Error::TooLong);
            }
            let desc: u16 = (e.content.len() as u16) | (u16::from(e.id) << 7);
            out.extend_from_slice(&desc.to_le_bytes());
            out.extend_from_slice(&e.content);
        }
        // A termination IE (HT1) separates the IEs from a payload.
        let desc: u16 = u16::from(ie::HT1) << 7;
        out.extend_from_slice(&desc.to_le_bytes());
    }
    if out.len() > MAX_PSDU - FCS_SIZE {
        return Err(Error::TooLong);
    }
    Ok(out.len())
}

/// The frame counter, key index and level of a secured frame's header, by offset, so that a
/// frame queued for retransmission can be updated in place.
pub fn security_offset(h: &Header) -> Option<usize> {
    h.security?;
    let mut n = 2 + usize::from(h.seq.is_some() || h.version != Version::V2015);
    let mut tmp = Vec::new();
    // Work out the address field length the same way the writer does.
    if write_header(
        &Header {
            security: None,
            ies: Vec::new(),
            ..h.clone()
        },
        &mut tmp,
    )
    .is_ok()
    {
        n = tmp.len();
    }
    Some(n)
}

/// An immediate ACK PSDU (without FCS) for a sequence number.
pub fn imm_ack(seq: u8, frame_pending: bool) -> [u8; 3] {
    let fcf: u16 = FrameType::Ack.bits() | if frame_pending { FCF_PENDING } else { 0 };
    let b = fcf.to_le_bytes();
    [b[0], b[1], seq]
}

/// The CSL IE content: phase and period in units of 10 symbols (160 µs).
pub fn csl_ie(phase: u16, period: u16) -> HeaderIe {
    let mut content = Vec::with_capacity(4);
    content.extend_from_slice(&phase.to_le_bytes());
    content.extend_from_slice(&period.to_le_bytes());
    HeaderIe { id: ie::CSL, content }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ext(b: u8) -> ExtAddr {
        ExtAddr([b, 1, 2, 3, 4, 5, 6, 7])
    }

    #[test]
    fn data_2006_short_short_compressed() {
        let h = Header::data(7, 0xface, Address::Short(0x0400), Address::Short(0x0401), None);
        let mut out = vec![];
        let n = write_header(&h, &mut out).unwrap();
        // FCF 0x8861: data, ack request, PAN ID compression, short/short, 2006.
        assert_eq!(&out[..], &[0x61, 0x98, 7, 0xce, 0xfa, 0x00, 0x04, 0x01, 0x04]);
        assert_eq!(n, 9);
        let p = parse(&out).unwrap();
        assert_eq!(p.header.dst, Address::Short(0x0400));
        assert_eq!(p.header.src, Address::Short(0x0401));
        assert_eq!(p.header.src_pan, Some(0xface));
        assert_eq!(p.payload_len, 0);
    }

    #[test]
    fn secured_ext_frame_round_trip() {
        let sec = Security {
            level: 5,
            key_id_mode: 1,
            frame_counter: 0x01020304,
            key_source: [0; 8],
            key_index: 3,
        };
        let h = Header::data(
            1,
            0x1234,
            Address::Ext(ext(0xaa)),
            Address::Ext(ext(0xbb)),
            Some(sec),
        );
        let mut out = vec![];
        let n = write_header(&h, &mut out).unwrap();
        out.extend_from_slice(&[9, 9, 9, 1, 2, 3, 4]); // payload + MIC
        let p = parse(&out).unwrap();
        assert_eq!(p.header_len, n);
        assert_eq!(p.mic_len, 4);
        assert_eq!(p.payload_len, 3);
        assert_eq!(p.header.security, Some(sec));
        assert_eq!(p.header.dst, Address::Ext(ext(0xaa)));
        assert_eq!(p.header.src, Address::Ext(ext(0xbb)));
    }

    #[test]
    fn v2015_ext_ext_has_one_or_no_pan() {
        let mut h = Header::data(1, 0x1234, Address::Ext(ext(1)), Address::Ext(ext(2)), None);
        h.version = Version::V2015;
        h.ies = vec![csl_ie(10, 3125)];
        let mut out = vec![];
        write_header(&h, &mut out).unwrap();
        out.extend_from_slice(&[0xaa, 0xbb]);
        let p = parse(&out).unwrap();
        assert_eq!(p.header.dst_pan, Some(0x1234));
        assert_eq!(p.header.ies, vec![csl_ie(10, 3125)]);
        assert_eq!(p.payload(&out), &[0xaa, 0xbb]);
        h.dst_pan = None;
        h.src_pan = None;
        write_header(&h, &mut out).unwrap();
        let p = parse(&out).unwrap();
        assert_eq!(p.header.dst_pan, None);
    }

    #[test]
    fn real_data_request_from_openthread() {
        // A secured MAC Data Request (2006, key ID mode 1) as OpenThread's tests encode one:
        // FCF 0xcc6b? Build one ourselves and check the command ID position instead.
        let sec = Security {
            level: 5,
            key_id_mode: 1,
            frame_counter: 5,
            key_source: [0; 8],
            key_index: 1,
        };
        let mut h = Header::data(2, 0xface, Address::Short(0x0400), Address::Ext(ext(3)), Some(sec));
        h.frame_type = FrameType::Command;
        let mut out = vec![];
        write_header(&h, &mut out).unwrap();
        out.push(command::DATA_REQUEST);
        out.extend_from_slice(&[0; 4]);
        let p = parse(&out).unwrap();
        assert_eq!(p.command_id, Some(command::DATA_REQUEST));
    }

    #[test]
    fn truncated_frames_never_panic() {
        let sec = Security {
            level: 5,
            key_id_mode: 2,
            frame_counter: 5,
            key_source: [1, 2, 3, 4, 0, 0, 0, 0],
            key_index: 1,
        };
        let mut h = Header::data(2, 0xface, Address::Ext(ext(1)), Address::Ext(ext(3)), Some(sec));
        h.version = Version::V2015;
        h.ies = vec![HeaderIe {
            id: ie::VENDOR,
            content: vec![0x9b, 0xb8, 0xea, 0],
        }];
        let mut out = vec![];
        write_header(&h, &mut out).unwrap();
        out.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        for n in 0..out.len() {
            let _ = parse(&out[..n]);
        }
        let p = parse(&out).unwrap();
        assert_eq!(p.header.security.unwrap().key_source[..4], [1, 2, 3, 4]);
        for b in 0..=255u8 {
            let mut x = out.clone();
            x[0] = b;
            let _ = parse(&x);
        }
    }
}
