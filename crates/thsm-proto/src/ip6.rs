//! IPv6, UDP and ICMPv6 headers, the checksum, prefixes and the addresses Thread derives
//! (RLOC, ALOC, link-local, the mesh-local multicast groups).

use std::fmt;
use std::net::Ipv6Addr;

pub const HEADER_LEN: usize = 40;
pub const UDP_HEADER_LEN: usize = 8;
/// The IPv6 minimum MTU, Thread's MTU.
pub const MTU: usize = 1280;

pub mod proto {
    pub const HOP_BY_HOP: u8 = 0;
    pub const TCP: u8 = 6;
    pub const UDP: u8 = 17;
    pub const IPV6: u8 = 41;
    pub const ROUTING: u8 = 43;
    pub const FRAGMENT: u8 = 44;
    pub const ICMPV6: u8 = 58;
    pub const NONE: u8 = 59;
    pub const DEST_OPTS: u8 = 60;
}

pub mod icmp {
    pub const DST_UNREACHABLE: u8 = 1;
    pub const PACKET_TOO_BIG: u8 = 2;
    pub const TIME_EXCEEDED: u8 = 3;
    pub const PARAM_PROBLEM: u8 = 4;
    pub const ECHO_REQUEST: u8 = 128;
    pub const ECHO_REPLY: u8 = 129;
    pub const ROUTER_SOLICIT: u8 = 133;
    pub const ROUTER_ADVERT: u8 = 134;
    pub const NEIGHBOR_SOLICIT: u8 = 135;
    pub const NEIGHBOR_ADVERT: u8 = 136;
}

/// The Hop-by-Hop option type of MPL (RFC 7731), as Thread uses it.
pub const OPTION_MPL: u8 = 0x6d;
pub const OPTION_PAD1: u8 = 0;
pub const OPTION_PADN: u8 = 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Truncated,
    Malformed,
    BadChecksum,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Truncated => "truncated IPv6 packet",
            Error::Malformed => "malformed IPv6 packet",
            Error::BadChecksum => "bad checksum",
        })
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    pub traffic_class: u8,
    pub flow_label: u32,
    pub payload_len: u16,
    pub next_header: u8,
    pub hop_limit: u8,
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,
}

impl Header {
    pub fn new(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, hop_limit: u8, payload_len: u16) -> Self {
        Header {
            traffic_class: 0,
            flow_label: 0,
            payload_len,
            next_header,
            hop_limit,
            src,
            dst,
        }
    }

    pub fn parse(b: &[u8]) -> Result<Self, Error> {
        if b.len() < HEADER_LEN {
            return Err(Error::Truncated);
        }
        if b[0] >> 4 != 6 {
            return Err(Error::Malformed);
        }
        let w = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        let src: [u8; 16] = b[8..24].try_into().map_err(|_| Error::Truncated)?;
        let dst: [u8; 16] = b[24..40].try_into().map_err(|_| Error::Truncated)?;
        Ok(Header {
            traffic_class: ((w >> 20) & 0xff) as u8,
            flow_label: w & 0xf_ffff,
            payload_len: u16::from_be_bytes([b[4], b[5]]),
            next_header: b[6],
            hop_limit: b[7],
            src: Ipv6Addr::from(src),
            dst: Ipv6Addr::from(dst),
        })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        let w = (6u32 << 28) | (u32::from(self.traffic_class) << 20) | (self.flow_label & 0xf_ffff);
        out.extend_from_slice(&w.to_be_bytes());
        out.extend_from_slice(&self.payload_len.to_be_bytes());
        out.push(self.next_header);
        out.push(self.hop_limit);
        out.extend_from_slice(&self.src.octets());
        out.extend_from_slice(&self.dst.octets());
    }

    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut v = Vec::with_capacity(HEADER_LEN);
        self.write(&mut v);
        let mut a = [0u8; HEADER_LEN];
        a.copy_from_slice(&v);
        a
    }
}

/// A whole IPv6 packet checked for length: header and payload (which starts with any
/// extension headers).
pub fn split(packet: &[u8]) -> Result<(Header, &[u8]), Error> {
    let h = Header::parse(packet)?;
    let end = HEADER_LEN + usize::from(h.payload_len);
    let payload = packet.get(HEADER_LEN..end).ok_or(Error::Truncated)?;
    Ok((h, payload))
}

/// The upper-layer protocol and its data after skipping extension headers; also the MPL
/// option of a Hop-by-Hop header when present.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Upper<'a> {
    pub protocol: u8,
    pub data: &'a [u8],
    /// `data` is a later piece of a fragmented packet: it has no upper-layer header.
    pub later_fragment: bool,
    /// Offset of `data` within the IPv6 payload.
    pub offset: usize,
    pub mpl: Option<Mpl>,
}

/// The MPL option: seed ID (when present), sequence, and the M flag.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Mpl {
    /// `None` when the seed is the packet's source (S = 0).
    pub seed: Option<u16>,
    pub sequence: u8,
}

pub fn upper(next_header: u8, payload: &[u8]) -> Result<Upper<'_>, Error> {
    let mut nh = next_header;
    let mut off = 0usize;
    let mut mpl = None;
    let mut later_fragment = false;
    for _ in 0..8 {
        match nh {
            proto::HOP_BY_HOP | proto::DEST_OPTS | proto::ROUTING => {
                let b = payload.get(off..off + 2).ok_or(Error::Truncated)?;
                let len = (usize::from(b[1]) + 1) * 8;
                let ext = payload.get(off..off + len).ok_or(Error::Truncated)?;
                if nh == proto::HOP_BY_HOP {
                    mpl = parse_mpl(&ext[2..]).or(mpl);
                }
                nh = b[0];
                off += len;
            }
            proto::FRAGMENT => {
                let b = payload.get(off..off + 8).ok_or(Error::Truncated)?;
                nh = b[0];
                later_fragment |= u16::from_be_bytes([b[2], b[3]]) >> 3 != 0;
                off += 8;
            }
            _ => {
                return Ok(Upper {
                    protocol: nh,
                    data: &payload[off..],
                    offset: off,
                    mpl,
                    later_fragment,
                });
            }
        }
    }
    Err(Error::Malformed)
}

fn parse_mpl(opts: &[u8]) -> Option<Mpl> {
    let mut i = 0;
    while i < opts.len() {
        let t = opts[i];
        if t == OPTION_PAD1 {
            i += 1;
            continue;
        }
        let len = usize::from(*opts.get(i + 1)?);
        let data = opts.get(i + 2..i + 2 + len)?;
        if t == OPTION_MPL && !data.is_empty() {
            let flags = data[0];
            let s = flags >> 6;
            let sequence = *data.get(1)?;
            let seed = match s {
                0 => None,
                1 => Some(u16::from_be_bytes([*data.get(2)?, *data.get(3)?])),
                _ => return None,
            };
            return Some(Mpl { seed, sequence });
        }
        i += 2 + len;
    }
    None
}

/// A Hop-by-Hop header carrying the MPL option, padded to 8 bytes, with `next` after it.
pub fn hop_by_hop_mpl(next: u8, mpl: Mpl) -> Vec<u8> {
    let mut v = vec![next, 0];
    match mpl.seed {
        None => {
            v.extend_from_slice(&[OPTION_MPL, 2, 0x00, mpl.sequence]);
            v.extend_from_slice(&[OPTION_PADN, 0]);
        }
        Some(seed) => {
            v.extend_from_slice(&[OPTION_MPL, 4, 0x40, mpl.sequence]);
            v.extend_from_slice(&seed.to_be_bytes());
        }
    }
    v
}

/// The Internet checksum over the IPv6 pseudo-header and `data` (with its checksum field
/// zeroed or included, as the caller wants).
pub fn checksum(src: &Ipv6Addr, dst: &Ipv6Addr, protocol: u8, data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut add = |b: &[u8]| {
        let (pairs, rest) = b.as_chunks::<2>();
        for c in pairs {
            sum += u32::from(u16::from_be_bytes(*c));
        }
        if let [last] = rest {
            sum += u32::from(*last) << 8;
        }
    };
    add(&src.octets());
    add(&dst.octets());
    let len = data.len() as u32;
    add(&len.to_be_bytes());
    add(&[0, 0, 0, protocol]);
    add(data);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct UdpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub length: u16,
    pub checksum: u16,
}

impl UdpHeader {
    pub fn parse(b: &[u8]) -> Result<Self, Error> {
        let b = b.get(..UDP_HEADER_LEN).ok_or(Error::Truncated)?;
        Ok(UdpHeader {
            src_port: u16::from_be_bytes([b[0], b[1]]),
            dst_port: u16::from_be_bytes([b[2], b[3]]),
            length: u16::from_be_bytes([b[4], b[5]]),
            checksum: u16::from_be_bytes([b[6], b[7]]),
        })
    }
}

/// A complete IPv6 packet carrying a UDP datagram, checksum computed.
pub fn build_udp(
    src: Ipv6Addr,
    src_port: u16,
    dst: Ipv6Addr,
    dst_port: u16,
    hop_limit: u8,
    data: &[u8],
) -> Vec<u8> {
    let ulen = (UDP_HEADER_LEN + data.len()) as u16;
    let mut udp = Vec::with_capacity(usize::from(ulen));
    udp.extend_from_slice(&src_port.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&ulen.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(data);
    let mut c = checksum(&src, &dst, proto::UDP, &udp);
    if c == 0 {
        c = 0xffff;
    }
    udp[6..8].copy_from_slice(&c.to_be_bytes());
    let mut p = Vec::with_capacity(HEADER_LEN + udp.len());
    Header::new(src, dst, proto::UDP, hop_limit, ulen).write(&mut p);
    p.extend_from_slice(&udp);
    p
}

/// A complete IPv6 packet carrying an ICMPv6 message (`body` after type, code, checksum).
pub fn build_icmp(src: Ipv6Addr, dst: Ipv6Addr, hop_limit: u8, kind: u8, code: u8, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(4 + body.len());
    m.extend_from_slice(&[kind, code, 0, 0]);
    m.extend_from_slice(body);
    let c = checksum(&src, &dst, proto::ICMPV6, &m);
    m[2..4].copy_from_slice(&c.to_be_bytes());
    let mut p = Vec::with_capacity(HEADER_LEN + m.len());
    Header::new(src, dst, proto::ICMPV6, hop_limit, m.len() as u16).write(&mut p);
    p.extend_from_slice(&m);
    p
}

/// Checks a UDP or ICMPv6 checksum in place.
pub fn verify_checksum(src: &Ipv6Addr, dst: &Ipv6Addr, protocol: u8, data: &[u8]) -> bool {
    checksum(src, dst, protocol, data) == 0
}

/// An IPv6 prefix of up to 128 bits.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Prefix {
    pub addr: Ipv6Addr,
    pub len: u8,
}

impl Prefix {
    /// A prefix with the bits past `len` cleared.
    pub fn new(addr: Ipv6Addr, len: u8) -> Self {
        let len = len.min(128);
        let mut o = addr.octets();
        for (i, b) in o.iter_mut().enumerate() {
            let bit = i * 8;
            if bit >= usize::from(len) {
                *b = 0;
            } else if bit + 8 > usize::from(len) {
                let keep = len as usize - bit;
                *b &= 0xffu8 << (8 - keep);
            }
        }
        Prefix {
            addr: Ipv6Addr::from(o),
            len,
        }
    }

    pub fn from_bytes(bytes: &[u8], len: u8) -> Option<Self> {
        let n = usize::from(len).div_ceil(8);
        if bytes.len() < n || len > 128 {
            return None;
        }
        let mut o = [0u8; 16];
        o[..n].copy_from_slice(&bytes[..n]);
        Some(Prefix::new(Ipv6Addr::from(o), len))
    }

    /// The prefix bytes that hold its bits (`len` rounded up to whole bytes).
    pub fn bytes(&self) -> Vec<u8> {
        self.addr.octets()[..usize::from(self.len).div_ceil(8)].to_vec()
    }

    pub fn contains(&self, a: &Ipv6Addr) -> bool {
        Prefix::new(*a, self.len).addr == self.addr
    }

    /// The first 8 bytes, for a /64.
    pub fn prefix64(&self) -> [u8; 8] {
        let mut p = [0u8; 8];
        p.copy_from_slice(&self.addr.octets()[..8]);
        p
    }

    pub fn is_ula(&self) -> bool {
        self.len >= 7 && self.addr.octets()[0] & 0xfe == 0xfc
    }

    pub fn parse(s: &str) -> Option<Self> {
        let (a, l) = s.split_once('/')?;
        Some(Prefix::new(a.parse().ok()?, l.parse().ok()?))
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

impl fmt::Debug for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// An address made of a /64 prefix and an interface identifier.
pub fn from_parts(prefix64: &[u8; 8], iid: &[u8; 8]) -> Ipv6Addr {
    let mut o = [0u8; 16];
    o[..8].copy_from_slice(prefix64);
    o[8..].copy_from_slice(iid);
    Ipv6Addr::from(o)
}

pub fn iid(a: &Ipv6Addr) -> [u8; 8] {
    let mut i = [0u8; 8];
    i.copy_from_slice(&a.octets()[8..]);
    i
}

/// The locator IID `0000:00ff:fe00:<rloc16>` (RLOC and ALOC).
pub fn locator_iid(rloc16: u16) -> [u8; 8] {
    let r = rloc16.to_be_bytes();
    [0, 0, 0, 0xff, 0xfe, 0, r[0], r[1]]
}

/// The RLOC16 of an address whose IID is a locator, `None` otherwise.
pub fn locator_of(a: &Ipv6Addr) -> Option<u16> {
    let o = a.octets();
    (o[8..14] == [0, 0, 0, 0xff, 0xfe, 0]).then(|| u16::from_be_bytes([o[14], o[15]]))
}

pub const LINK_LOCAL_PREFIX: [u8; 8] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0];

pub fn link_local(iid: &[u8; 8]) -> Ipv6Addr {
    from_parts(&LINK_LOCAL_PREFIX, iid)
}

pub fn is_link_local(a: &Ipv6Addr) -> bool {
    a.segments()[0] & 0xffc0 == 0xfe80
}

pub fn multicast_scope(a: &Ipv6Addr) -> Option<u8> {
    let o = a.octets();
    (o[0] == 0xff).then_some(o[1] & 0x0f)
}

pub const LINK_LOCAL_ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
pub const LINK_LOCAL_ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
pub const REALM_LOCAL_ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff03, 0, 0, 0, 0, 0, 0, 1);
pub const REALM_LOCAL_ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff03, 0, 0, 0, 0, 0, 0, 2);
pub const REALM_LOCAL_ALL_MPL_FORWARDERS: Ipv6Addr = Ipv6Addr::new(0xff03, 0, 0, 0, 0, 0, 0, 0xfc);

/// Thread's link-local all Thread nodes group, `ff32:40:<mesh-local prefix>::1`.
pub fn link_local_all_thread_nodes(ml_prefix: &[u8; 8]) -> Ipv6Addr {
    all_thread_nodes(0x32, ml_prefix)
}

/// Thread's realm-local all Thread nodes group, `ff33:40:<mesh-local prefix>::1`.
pub fn realm_local_all_thread_nodes(ml_prefix: &[u8; 8]) -> Ipv6Addr {
    all_thread_nodes(0x33, ml_prefix)
}

fn all_thread_nodes(scope: u8, p: &[u8; 8]) -> Ipv6Addr {
    let mut o = [0u8; 16];
    o[0] = 0xff;
    o[1] = scope;
    o[2] = 0;
    o[3] = 0x40;
    o[4..12].copy_from_slice(p);
    o[15] = 1;
    Ipv6Addr::from(o)
}

/// The anycast locators Thread defines (`0xfcXX`).
pub mod aloc {
    pub const LEADER: u16 = 0xfc00;
    pub const DHCP_AGENT_BEGIN: u16 = 0xfc01;
    pub const SERVICE_BEGIN: u16 = 0xfc10;
    pub const SERVICE_END: u16 = 0xfc2f;
    pub const COMMISSIONER_BEGIN: u16 = 0xfc30;
    pub const COMMISSIONER_END: u16 = 0xfc37;
    pub const BACKBONE_ROUTER_PRIMARY: u16 = 0xfc38;
    pub const NEIGHBOR_DISCOVERY_AGENT_BEGIN: u16 = 0xfc40;
    pub const NEIGHBOR_DISCOVERY_AGENT_END: u16 = 0xfc4e;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_checksum_verifies() {
        let a: Ipv6Addr = "fe80::1".parse().unwrap();
        let b: Ipv6Addr = "fe80::2".parse().unwrap();
        let p = build_udp(a, 19788, b, 19788, 255, b"hello");
        let (h, payload) = split(&p).unwrap();
        assert_eq!(h.next_header, proto::UDP);
        assert!(verify_checksum(&h.src, &h.dst, proto::UDP, payload));
        let u = UdpHeader::parse(payload).unwrap();
        assert_eq!((u.src_port, u.dst_port, u.length), (19788, 19788, 13));
    }

    #[test]
    fn prefixes() {
        let p = Prefix::parse("fd11:22:33:44::/64").unwrap();
        assert!(p.contains(&"fd11:22:33:44::ff:fe00:fc00".parse().unwrap()));
        assert!(!p.contains(&"fd11:22:33:45::1".parse().unwrap()));
        assert!(p.is_ula());
        assert_eq!(
            Prefix::new("2001:db8:ffff::".parse().unwrap(), 33).to_string(),
            "2001:db8:8000::/33"
        );
        assert_eq!(
            locator_of(&from_parts(&p.prefix64(), &locator_iid(0x0400))),
            Some(0x0400)
        );
    }

    #[test]
    fn mpl_option_round_trip() {
        for mpl in [
            Mpl {
                seed: None,
                sequence: 7,
            },
            Mpl {
                seed: Some(0x0400),
                sequence: 9,
            },
        ] {
            let mut payload = hop_by_hop_mpl(proto::UDP, mpl);
            assert_eq!(payload.len(), 8);
            payload.extend_from_slice(&[0, 1, 0, 2, 0, 8, 0, 0]);
            let u = upper(proto::HOP_BY_HOP, &payload).unwrap();
            assert_eq!(u.protocol, proto::UDP);
            assert_eq!(u.offset, 8);
            assert_eq!(u.mpl, Some(mpl));
        }
    }

    #[test]
    fn thread_multicast_groups() {
        let p = [0xfd, 0xde, 0xad, 0, 0xbe, 0xef, 0, 0];
        assert_eq!(
            realm_local_all_thread_nodes(&p).to_string(),
            "ff33:40:fdde:ad00:beef::1"
        );
    }
}
