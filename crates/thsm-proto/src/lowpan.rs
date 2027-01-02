//! 6LoWPAN (RFC 4944, RFC 6282) as Thread uses it: IPHC with stateful contexts from network
//! data, UDP and extension-header NHC, IPv6-in-IPv6, the fragmentation headers and the mesh
//! header. Compression follows OpenThread's choices so frames look the same on the air.

use crate::ip6::{self, Prefix, proto};
use crate::mac::Address;
use std::net::Ipv6Addr;

/// A 6LoWPAN context: an ID 0..=15 and its prefix. Context 0 is the mesh-local prefix.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Context {
    pub id: u8,
    pub prefix: Prefix,
    /// The context may be used to compress (it may still be used to decompress when false,
    /// while it is being retired).
    pub compress: bool,
}

/// Where compression and decompression find contexts.
pub trait Contexts {
    fn by_id(&self, id: u8) -> Option<Context>;
    /// The longest compressing context whose prefix covers `addr`.
    fn for_address(&self, addr: &Ipv6Addr) -> Option<Context>;
}

/// A fixed list of contexts (tests, and the engine's view of network data).
#[derive(Clone, Debug, Default)]
pub struct ContextList(pub Vec<Context>);

impl Contexts for ContextList {
    fn by_id(&self, id: u8) -> Option<Context> {
        self.0.iter().find(|c| c.id == id).copied()
    }
    fn for_address(&self, addr: &Ipv6Addr) -> Option<Context> {
        self.0
            .iter()
            .filter(|c| c.compress && c.prefix.contains(addr))
            .max_by_key(|c| c.prefix.len)
            .copied()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Truncated,
    Malformed,
    /// A context ID the network data does not hold.
    UnknownContext,
    TooDeep,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::Truncated => "truncated 6LoWPAN frame",
            Error::Malformed => "malformed 6LoWPAN frame",
            Error::UnknownContext => "unknown 6LoWPAN context",
            Error::TooDeep => "6LoWPAN nesting too deep",
        })
    }
}

impl std::error::Error for Error {}

const MAX_DEPTH: u8 = 4;

const HC_DISPATCH: u16 = 3 << 13;
const HC_DISPATCH_MASK: u16 = 7 << 13;
const HC_TF_TC: u16 = 1 << 11;
const HC_TF_FL: u16 = 2 << 11;
const HC_TF_MASK: u16 = 3 << 11;
const HC_NH: u16 = 1 << 10;
const HC_HLIM_1: u16 = 1 << 8;
const HC_HLIM_64: u16 = 2 << 8;
const HC_HLIM_255: u16 = 3 << 8;
const HC_HLIM_MASK: u16 = 3 << 8;
const HC_CID: u16 = 1 << 7;
const HC_SAC: u16 = 1 << 6;
const HC_SAM_SHIFT: u16 = 4;
const HC_M: u16 = 1 << 3;
const HC_DAC: u16 = 1 << 2;

const EXT_DISPATCH: u8 = 0xe0;
const EXT_DISPATCH_MASK: u8 = 0xf0;
const EXT_EID_HBH: u8 = 0x00;
const EXT_EID_ROUTING: u8 = 0x02;
const EXT_EID_FRAGMENT: u8 = 0x04;
const EXT_EID_DST: u8 = 0x06;
const EXT_EID_IP6: u8 = 0x0e;
const EXT_EID_MASK: u8 = 0x0e;
const EXT_NH: u8 = 0x01;
const UDP_DISPATCH: u8 = 0xf0;
const UDP_DISPATCH_MASK: u8 = 0xf8;
const UDP_CHECKSUM_ELIDED: u8 = 1 << 2;

/// True when the first byte starts an IPHC header.
pub fn is_iphc(b: u8) -> bool {
    u16::from(b) << 8 & HC_DISPATCH_MASK == HC_DISPATCH
}

fn iid_from_mac(mac: &Address) -> Option<[u8; 8]> {
    match mac {
        Address::Short(s) => Some(ip6::locator_iid(*s)),
        Address::Ext(e) => Some(e.to_iid()),
        Address::None => None,
    }
}

/// The IID a MAC address implies under a context: the MAC-derived IID with the context's
/// prefix bits beyond 64 applied (for a prefix longer than /64).
fn implied_iid(mac: &Address, ctx: Option<&Context>) -> Option<[u8; 8]> {
    let mut iid = iid_from_mac(mac)?;
    if let Some(c) = ctx
        && c.prefix.len > 64
    {
        let p = c.prefix.addr.octets();
        for bit in 64..usize::from(c.prefix.len) {
            let byte = bit / 8;
            let mask = 0x80u8 >> (bit % 8);
            iid[byte - 8] = (iid[byte - 8] & !mask) | (p[byte] & mask);
        }
    }
    Some(iid)
}

fn set_prefix(addr: &mut [u8; 16], p: &Prefix) {
    let po = p.addr.octets();
    for bit in 0..usize::from(p.len) {
        let byte = bit / 8;
        let mask = 0x80u8 >> (bit % 8);
        addr[byte] = (addr[byte] & !mask) | (po[byte] & mask);
    }
}

fn compress_iid(mac: &Address, addr: &Ipv6Addr, ctx: Option<&Context>, out: &mut Vec<u8>) -> u16 {
    let iid = ip6::iid(addr);
    if implied_iid(mac, ctx) == Some(iid) {
        3
    } else if let Some(r) = ip6::locator_of(addr) {
        out.extend_from_slice(&r.to_be_bytes());
        2
    } else {
        out.extend_from_slice(&iid);
        1
    }
}

fn compress_multicast(addr: &Ipv6Addr, ctx: &impl Contexts, out: &mut Vec<u8>) -> u16 {
    let o = addr.octets();
    let first_nonzero = (2..16).find(|&i| o[i] != 0).unwrap_or(15);
    if o[1] == 0x02 && first_nonzero >= 15 {
        out.push(o[15]);
        HC_M | 3
    } else if first_nonzero >= 13 {
        out.push(o[1]);
        out.extend_from_slice(&o[13..16]);
        HC_M | 2
    } else if first_nonzero >= 11 {
        out.push(o[1]);
        out.extend_from_slice(&o[11..16]);
        HC_M | 1
    } else {
        if let Some(c0) = ctx.by_id(0)
            && c0.prefix.len == o[3]
            && c0.prefix.addr.octets()[..8] == o[4..12]
        {
            out.extend_from_slice(&o[1..3]);
            out.extend_from_slice(&o[12..16]);
            return HC_M | HC_DAC;
        }
        out.extend_from_slice(&o);
        HC_M
    }
}

/// The result of compressing the headers of an IPv6 packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Compressed {
    /// The compressed headers.
    pub header: Vec<u8>,
    /// How many bytes of the IPv6 packet they replace; the rest is sent as it is.
    pub consumed: usize,
}

/// Compresses the IPv6 header and the headers OpenThread compresses after it (Hop-by-Hop,
/// UDP, IPv6-in-IPv6), for a frame from `mac_src` to `mac_dst`.
pub fn compress(
    packet: &[u8],
    mac_src: &Address,
    mac_dst: &Address,
    ctx: &impl Contexts,
) -> Result<Compressed, Error> {
    let mut out = Vec::with_capacity(48);
    let consumed = compress_level(packet, mac_src, mac_dst, ctx, &mut out, 0)?;
    Ok(Compressed {
        header: out,
        consumed,
    })
}

fn compress_level(
    packet: &[u8],
    mac_src: &Address,
    mac_dst: &Address,
    ctx: &impl Contexts,
    out: &mut Vec<u8>,
    depth: u8,
) -> Result<usize, Error> {
    if depth > MAX_DEPTH {
        return Err(Error::TooDeep);
    }
    let h = ip6::Header::parse(packet).map_err(|_| Error::Malformed)?;
    let start = out.len();
    out.extend_from_slice(&[0, 0]);
    let mut hc = HC_DISPATCH;
    let src_ctx = ctx.for_address(&h.src);
    let dst_ctx = if h.dst.is_multicast() {
        None
    } else {
        ctx.for_address(&h.dst)
    };
    let sid = src_ctx.map_or(0, |c| c.id);
    let did = dst_ctx.map_or(0, |c| c.id);
    if sid != 0 || did != 0 {
        hc |= HC_CID;
        out.push((sid << 4) | (did & 0x0f));
    }
    // Traffic class (DSCP and ECN) and flow label, as RFC 6282 orders them.
    let tc = h.traffic_class;
    let dscp = tc >> 2;
    let ecn = tc & 3;
    if h.flow_label == 0 {
        if tc == 0 {
            hc |= HC_TF_TC | HC_TF_FL;
        } else {
            hc |= HC_TF_FL;
            out.push((ecn << 6) | dscp);
        }
    } else if dscp == 0 {
        hc |= HC_TF_TC;
        out.push((ecn << 6) | ((h.flow_label >> 16) as u8 & 0x0f));
        out.extend_from_slice(&(h.flow_label as u16).to_be_bytes());
    } else {
        out.push((ecn << 6) | dscp);
        out.push((h.flow_label >> 16) as u8 & 0x0f);
        out.extend_from_slice(&(h.flow_label as u16).to_be_bytes());
    }
    let compress_nh = matches!(h.next_header, proto::HOP_BY_HOP | proto::UDP | proto::IPV6);
    if compress_nh {
        hc |= HC_NH;
    } else {
        out.push(h.next_header);
    }
    match h.hop_limit {
        1 => hc |= HC_HLIM_1,
        64 => hc |= HC_HLIM_64,
        255 => hc |= HC_HLIM_255,
        n => out.push(n),
    }
    if h.src.is_unspecified() {
        hc |= HC_SAC;
    } else if ip6::is_link_local(&h.src) {
        hc |= compress_iid(mac_src, &h.src, None, out) << HC_SAM_SHIFT;
    } else if let Some(c) = &src_ctx {
        hc |= HC_SAC;
        hc |= compress_iid(mac_src, &h.src, Some(c), out) << HC_SAM_SHIFT;
    } else {
        out.extend_from_slice(&h.src.octets());
    }
    if h.dst.is_multicast() {
        hc |= compress_multicast(&h.dst, ctx, out);
    } else if ip6::is_link_local(&h.dst) {
        hc |= compress_iid(mac_dst, &h.dst, None, out);
    } else if let Some(c) = &dst_ctx {
        hc |= HC_DAC;
        hc |= compress_iid(mac_dst, &h.dst, Some(c), out);
    } else {
        out.extend_from_slice(&h.dst.octets());
    }
    out[start..start + 2].copy_from_slice(&hc.to_be_bytes());
    let payload = packet.get(ip6::HEADER_LEN..).ok_or(Error::Truncated)?;
    let mut off = ip6::HEADER_LEN;
    let mut nh = h.next_header;
    if !compress_nh {
        return Ok(off);
    }
    let mut p = payload;
    loop {
        match nh {
            proto::HOP_BY_HOP => {
                let len = (usize::from(*p.get(1).ok_or(Error::Truncated)?) + 1) * 8;
                let ext = p.get(..len).ok_or(Error::Truncated)?;
                let next = ext[0];
                let mut body = &ext[2..];
                // Elide a single trailing Pad1/PadN, as OpenThread does.
                if let Some(pad) = trailing_pad(body) {
                    body = &body[..body.len() - pad];
                }
                if body.len() > 255 {
                    return Err(Error::Malformed);
                }
                let mut ctl = EXT_DISPATCH | EXT_EID_HBH;
                if matches!(next, proto::UDP | proto::IPV6) {
                    ctl |= EXT_NH;
                    out.push(ctl);
                } else {
                    out.push(ctl);
                    out.push(next);
                }
                out.push(body.len() as u8);
                out.extend_from_slice(body);
                off += len;
                p = &p[len..];
                nh = next;
                if ctl & EXT_NH == 0 {
                    return Ok(off);
                }
            }
            proto::UDP => {
                let u = ip6::UdpHeader::parse(p).map_err(|_| Error::Truncated)?;
                let (s, d) = (u.src_port, u.dst_port);
                if s & 0xfff0 == 0xf0b0 && d & 0xfff0 == 0xf0b0 {
                    out.push(UDP_DISPATCH | 3);
                    out.push((((s & 0xf) << 4) | (d & 0xf)) as u8);
                } else if s & 0xff00 == 0xf000 {
                    out.push(UDP_DISPATCH | 2);
                    out.push((s & 0xff) as u8);
                    out.extend_from_slice(&d.to_be_bytes());
                } else if d & 0xff00 == 0xf000 {
                    out.push(UDP_DISPATCH | 1);
                    out.extend_from_slice(&s.to_be_bytes());
                    out.push((d & 0xff) as u8);
                } else {
                    out.push(UDP_DISPATCH);
                    out.extend_from_slice(&s.to_be_bytes());
                    out.extend_from_slice(&d.to_be_bytes());
                }
                out.extend_from_slice(&u.checksum.to_be_bytes());
                return Ok(off + ip6::UDP_HEADER_LEN);
            }
            proto::IPV6 => {
                out.push(EXT_DISPATCH | EXT_EID_IP6);
                let inner = compress_level(p, mac_src, mac_dst, ctx, out, depth + 1)?;
                return Ok(off + inner);
            }
            _ => return Ok(off),
        }
    }
}

fn trailing_pad(opts: &[u8]) -> Option<usize> {
    let mut i = 0;
    let mut last: Option<(usize, bool)> = None;
    while i < opts.len() {
        if opts[i] == ip6::OPTION_PAD1 {
            last = Some((1, true));
            i += 1;
            continue;
        }
        let len = usize::from(*opts.get(i + 1)?) + 2;
        last = Some((len, opts[i] == ip6::OPTION_PADN));
        i += len;
    }
    match last {
        Some((n, true)) if n <= 7 && i == opts.len() => Some(n),
        _ => None,
    }
}

fn dispatch_to_next_header(b: u8) -> Result<u8, Error> {
    if b & EXT_DISPATCH_MASK == EXT_DISPATCH {
        return match b & EXT_EID_MASK {
            EXT_EID_HBH => Ok(proto::HOP_BY_HOP),
            EXT_EID_ROUTING => Ok(proto::ROUTING),
            EXT_EID_FRAGMENT => Ok(proto::FRAGMENT),
            EXT_EID_DST => Ok(proto::DEST_OPTS),
            EXT_EID_IP6 => Ok(proto::IPV6),
            _ => Err(Error::Malformed),
        };
    }
    if b & UDP_DISPATCH_MASK == UDP_DISPATCH {
        return Ok(proto::UDP);
    }
    Err(Error::Malformed)
}

struct In<'a> {
    d: &'a [u8],
    i: usize,
}

impl<'a> In<'a> {
    fn u8(&mut self) -> Result<u8, Error> {
        let b = *self.d.get(self.i).ok_or(Error::Truncated)?;
        self.i += 1;
        Ok(b)
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let b = self.d.get(self.i..self.i + n).ok_or(Error::Truncated)?;
        self.i += n;
        Ok(b)
    }
    fn peek(&self) -> Result<u8, Error> {
        self.d.get(self.i).copied().ok_or(Error::Truncated)
    }
}

/// Decompresses the 6LoWPAN headers at the start of `data` into uncompressed IPv6 headers,
/// appended to `out`. `datagram_len` is the whole datagram's size from a FRAG1 header, or
/// `None` when the frame holds the whole datagram (the payload lengths then come from what
/// follows). Returns how many bytes of `data` were read; the rest is the payload. For an
/// unfragmented frame the payload lengths are set by [`decompress_packet`].
pub fn decompress_header(
    data: &[u8],
    mac_src: &Address,
    mac_dst: &Address,
    ctx: &impl Contexts,
    datagram_len: Option<u16>,
    out: &mut Vec<u8>,
) -> Result<usize, Error> {
    let mut input = In { d: data, i: 0 };
    let mut fixups = Vec::new();
    decompress_level(&mut input, mac_src, mac_dst, ctx, out, 0, &mut fixups)?;
    let total = match datagram_len {
        Some(n) => usize::from(n),
        None => out.len() + (data.len() - input.i),
    };
    for f in fixups {
        match f {
            Fixup::Ip(start) => {
                let len = total
                    .checked_sub(start + ip6::HEADER_LEN)
                    .ok_or(Error::Malformed)?;
                out[start + 4..start + 6].copy_from_slice(&(len as u16).to_be_bytes());
            }
            Fixup::Udp(start) => {
                let len = total.checked_sub(start).ok_or(Error::Malformed)?;
                out[start + 4..start + 6].copy_from_slice(&(len as u16).to_be_bytes());
            }
        }
    }
    Ok(input.i)
}

/// Decompresses a whole unfragmented frame payload into an IPv6 packet.
pub fn decompress_packet(
    data: &[u8],
    mac_src: &Address,
    mac_dst: &Address,
    ctx: &impl Contexts,
) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(data.len() + 48);
    let used = decompress_header(data, mac_src, mac_dst, ctx, None, &mut out)?;
    out.extend_from_slice(&data[used..]);
    Ok(out)
}

enum Fixup {
    Ip(usize),
    Udp(usize),
}

fn decompress_level(
    input: &mut In<'_>,
    mac_src: &Address,
    mac_dst: &Address,
    ctx: &impl Contexts,
    out: &mut Vec<u8>,
    depth: u8,
    fixups: &mut Vec<Fixup>,
) -> Result<(), Error> {
    if depth > MAX_DEPTH {
        return Err(Error::TooDeep);
    }
    let hc = u16::from_be_bytes([input.u8()?, input.u8()?]);
    if hc & HC_DISPATCH_MASK != HC_DISPATCH {
        return Err(Error::Malformed);
    }
    let (mut sid, mut did) = (0u8, 0u8);
    if hc & HC_CID != 0 {
        let b = input.u8()?;
        sid = b >> 4;
        did = b & 0x0f;
    }
    let mut tc: u8 = 0;
    let mut fl: u32 = 0;
    match hc & HC_TF_MASK {
        0 => {
            let b = input.u8()?;
            tc = ((b & 0x3f) << 2) | (b >> 6);
            let f = input.bytes(3)?;
            fl = (u32::from(f[0] & 0x0f) << 16) | (u32::from(f[1]) << 8) | u32::from(f[2]);
        }
        HC_TF_TC => {
            let f = input.bytes(3)?;
            tc = f[0] >> 6;
            fl = (u32::from(f[0] & 0x0f) << 16) | (u32::from(f[1]) << 8) | u32::from(f[2]);
        }
        HC_TF_FL => {
            let b = input.u8()?;
            tc = ((b & 0x3f) << 2) | (b >> 6);
        }
        _ => {}
    }
    let compressed_nh = hc & HC_NH != 0;
    let mut next_header = 0u8;
    if !compressed_nh {
        next_header = input.u8()?;
    }
    let hop_limit = match hc & HC_HLIM_MASK {
        HC_HLIM_1 => 1,
        HC_HLIM_64 => 64,
        HC_HLIM_255 => 255,
        _ => input.u8()?,
    };
    // Source.
    let mut src = [0u8; 16];
    let sam = (hc >> HC_SAM_SHIFT) & 3;
    let sac = hc & HC_SAC != 0;
    let sctx = if sac { ctx.by_id(sid) } else { None };
    match sam {
        0 => {
            if !sac {
                src.copy_from_slice(input.bytes(16)?);
            }
        }
        1 => src[8..].copy_from_slice(input.bytes(8)?),
        2 => {
            src[11] = 0xff;
            src[12] = 0xfe;
            src[14..].copy_from_slice(input.bytes(2)?);
        }
        _ => {
            if let Some(iid) = implied_iid(mac_src, sctx.as_ref()) {
                src[8..].copy_from_slice(&iid);
            }
        }
    }
    if sam != 0 {
        if !sac {
            src[0] = 0xfe;
            src[1] = 0x80;
        } else {
            let c = sctx.ok_or(Error::UnknownContext)?;
            set_prefix(&mut src, &c.prefix);
        }
    }
    // Destination.
    let mut dst = [0u8; 16];
    let dam = hc & 3;
    let dac = hc & HC_DAC != 0;
    if hc & HC_M == 0 {
        let dctx = if dac {
            Some(ctx.by_id(did).ok_or(Error::UnknownContext)?)
        } else {
            None
        };
        match dam {
            0 => {
                if dac {
                    return Err(Error::Malformed);
                }
                dst.copy_from_slice(input.bytes(16)?);
            }
            1 => dst[8..].copy_from_slice(input.bytes(8)?),
            2 => {
                dst[11] = 0xff;
                dst[12] = 0xfe;
                dst[14..].copy_from_slice(input.bytes(2)?);
            }
            _ => {
                let iid = implied_iid(mac_dst, dctx.as_ref()).ok_or(Error::Malformed)?;
                dst[8..].copy_from_slice(&iid);
            }
        }
        if let Some(c) = dctx {
            set_prefix(&mut dst, &c.prefix);
        } else if dam != 0 {
            dst[0] = 0xfe;
            dst[1] = 0x80;
        }
    } else {
        dst[0] = 0xff;
        if !dac {
            match dam {
                0 => dst.copy_from_slice(input.bytes(16)?),
                1 => {
                    dst[1] = input.u8()?;
                    dst[11..].copy_from_slice(input.bytes(5)?);
                }
                2 => {
                    dst[1] = input.u8()?;
                    dst[13..].copy_from_slice(input.bytes(3)?);
                }
                _ => {
                    dst[1] = 0x02;
                    dst[15] = input.u8()?;
                }
            }
        } else {
            if dam != 0 {
                return Err(Error::Malformed);
            }
            let c = ctx.by_id(did).ok_or(Error::UnknownContext)?;
            dst[1..3].copy_from_slice(input.bytes(2)?);
            dst[3] = c.prefix.len;
            dst[4..12].copy_from_slice(&c.prefix.addr.octets()[..8]);
            dst[12..].copy_from_slice(input.bytes(4)?);
        }
    }
    if compressed_nh {
        next_header = dispatch_to_next_header(input.peek()?)?;
    }
    let start = out.len();
    let mut h = ip6::Header::new(
        Ipv6Addr::from(src),
        Ipv6Addr::from(dst),
        next_header,
        hop_limit,
        0,
    );
    h.traffic_class = tc;
    h.flow_label = fl;
    h.write(out);
    fixups.push(Fixup::Ip(start));
    let mut compressed = compressed_nh;
    while compressed {
        let b = input.peek()?;
        if b & EXT_DISPATCH_MASK == EXT_DISPATCH {
            if b & EXT_EID_MASK == EXT_EID_IP6 {
                input.u8()?;
                return decompress_level(input, mac_src, mac_dst, ctx, out, depth + 1, fixups);
            }
            let ctl = input.u8()?;
            let (next, len) = if ctl & EXT_NH != 0 {
                let len = usize::from(input.u8()?);
                let nb = *input.d.get(input.i + len).ok_or(Error::Truncated)?;
                (dispatch_to_next_header(nb)?, len)
            } else {
                let next = input.u8()?;
                let len = usize::from(input.u8()?);
                (next, len)
            };
            let body = input.bytes(len)?;
            let total = 2 + len;
            let padded = total.div_ceil(8) * 8;
            out.push(next);
            out.push((padded / 8 - 1) as u8);
            out.extend_from_slice(body);
            let pad = padded - total;
            match pad {
                0 => {}
                1 => out.push(ip6::OPTION_PAD1),
                n => {
                    out.push(ip6::OPTION_PADN);
                    out.push((n - 2) as u8);
                    out.extend(std::iter::repeat_n(0u8, n - 2));
                }
            }
            compressed = ctl & EXT_NH != 0;
        } else if b & UDP_DISPATCH_MASK == UDP_DISPATCH {
            let ctl = input.u8()?;
            let (sp, dp) = match ctl & 3 {
                0 => {
                    let s = input.bytes(2)?;
                    let d = input.bytes(2)?;
                    (u16::from_be_bytes([s[0], s[1]]), u16::from_be_bytes([d[0], d[1]]))
                }
                1 => {
                    let s = input.bytes(2)?;
                    (u16::from_be_bytes([s[0], s[1]]), 0xf000 | u16::from(input.u8()?))
                }
                2 => {
                    let s = 0xf000 | u16::from(input.u8()?);
                    let d = input.bytes(2)?;
                    (s, u16::from_be_bytes([d[0], d[1]]))
                }
                _ => {
                    let b = input.u8()?;
                    (0xf0b0 | u16::from(b >> 4), 0xf0b0 | u16::from(b & 0x0f))
                }
            };
            if ctl & UDP_CHECKSUM_ELIDED != 0 {
                // Thread requires the checksum; OpenThread refuses an elided one too.
                return Err(Error::Malformed);
            }
            let c = input.bytes(2)?;
            let ustart = out.len();
            out.extend_from_slice(&sp.to_be_bytes());
            out.extend_from_slice(&dp.to_be_bytes());
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(c);
            fixups.push(Fixup::Udp(ustart));
            compressed = false;
        } else {
            return Err(Error::Malformed);
        }
    }
    Ok(())
}

/// Fragment headers (RFC 4944 §5.3).
pub mod frag {
    pub const FRAG1_LEN: usize = 4;
    pub const FRAGN_LEN: usize = 5;

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct Header {
        /// The whole datagram's size (uncompressed).
        pub size: u16,
        pub tag: u16,
        /// Offset in the uncompressed datagram, a multiple of 8; 0 for the first fragment.
        pub offset: u16,
        pub first: bool,
    }

    pub fn is_frag(b: u8) -> bool {
        b & 0xd8 == 0xc0
    }

    pub fn parse(d: &[u8]) -> Option<(Header, usize)> {
        let b0 = *d.first()?;
        if !is_frag(b0) {
            return None;
        }
        let size = u16::from_be_bytes([b0, *d.get(1)?]) & 0x07ff;
        let tag = u16::from_be_bytes([*d.get(2)?, *d.get(3)?]);
        if b0 & 0x20 == 0 {
            Some((
                Header {
                    size,
                    tag,
                    offset: 0,
                    first: true,
                },
                FRAG1_LEN,
            ))
        } else {
            let offset = u16::from(*d.get(4)?) * 8;
            Some((
                Header {
                    size,
                    tag,
                    offset,
                    first: false,
                },
                FRAGN_LEN,
            ))
        }
    }

    pub fn write(h: &Header, out: &mut Vec<u8>) {
        let s = h.size & 0x07ff;
        let first = if h.first { 0xc0u8 } else { 0xe0u8 };
        out.push(first | (s >> 8) as u8);
        out.push(s as u8);
        out.extend_from_slice(&h.tag.to_be_bytes());
        if !h.first {
            out.push((h.offset / 8) as u8);
        }
    }
}

/// The mesh header (RFC 4944 §5.2) with short addresses, as Thread routes over several hops.
pub mod mesh {
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct Header {
        pub hops_left: u8,
        pub source: u16,
        pub destination: u16,
    }

    pub fn is_mesh(b: u8) -> bool {
        b & 0xc0 == 0x80
    }

    /// Parses a mesh header with short addresses; extended ones are refused (Thread never
    /// sends them).
    pub fn parse(d: &[u8]) -> Option<(Header, usize)> {
        let b0 = *d.first()?;
        if !is_mesh(b0) || b0 & 0x30 != 0x30 {
            return None;
        }
        let mut i = 1;
        let mut hops = b0 & 0x0f;
        if hops == 0x0f {
            hops = *d.get(1)?;
            i = 2;
        }
        let s = u16::from_be_bytes([*d.get(i)?, *d.get(i + 1)?]);
        let t = u16::from_be_bytes([*d.get(i + 2)?, *d.get(i + 3)?]);
        Some((
            Header {
                hops_left: hops,
                source: s,
                destination: t,
            },
            i + 4,
        ))
    }

    pub fn write(h: &Header, out: &mut Vec<u8>) {
        if h.hops_left >= 0x0f {
            out.push(0x80 | 0x30 | 0x0f);
            out.push(h.hops_left);
        } else {
            out.push(0x80 | 0x30 | h.hops_left);
        }
        out.extend_from_slice(&h.source.to_be_bytes());
        out.extend_from_slice(&h.destination.to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mac::ExtAddr;

    fn ctxs() -> ContextList {
        ContextList(vec![
            Context {
                id: 0,
                prefix: Prefix::parse("fdde:ad00:beef:0::/64").unwrap(),
                compress: true,
            },
            Context {
                id: 1,
                prefix: Prefix::parse("fd11:2222:3333:1::/64").unwrap(),
                compress: true,
            },
        ])
    }

    fn round_trip(packet: &[u8], src: Address, dst: Address) -> usize {
        let c = ctxs();
        let comp = compress(packet, &src, &dst, &c).unwrap();
        let mut frame = comp.header.clone();
        frame.extend_from_slice(&packet[comp.consumed..]);
        let back = decompress_packet(&frame, &src, &dst, &c).unwrap();
        assert_eq!(back, packet, "round trip");
        comp.header.len()
    }

    #[test]
    fn mle_link_local_with_ext_macs_compresses_to_a_few_bytes() {
        let a = ExtAddr([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0]);
        let b = ExtAddr([0x02, 0, 0, 0, 0, 0, 0, 1]);
        let src = ip6::link_local(&a.to_iid());
        let dst = ip6::link_local(&b.to_iid());
        let p = ip6::build_udp(src, 19788, dst, 19788, 255, &[1, 2, 3]);
        let n = round_trip(&p, Address::Ext(a), Address::Ext(b));
        // IPHC (2) + UDP NHC (1) + ports (4) + checksum (2).
        assert_eq!(n, 9);
    }

    #[test]
    fn mesh_local_rloc_and_contexts() {
        let ml = Prefix::parse("fdde:ad00:beef:0::/64").unwrap().prefix64();
        let src = ip6::from_parts(&ml, &ip6::locator_iid(0x0400));
        let dst = ip6::from_parts(&ml, &ip6::locator_iid(0x0401));
        let p = ip6::build_udp(src, 61631, dst, 61631, 64, b"coap");
        let n = round_trip(&p, Address::Short(0x0400), Address::Short(0x0401));
        assert!(n <= 9, "{n}");
        // An OMR address under context 1, from an ML-EID source.
        let omr: Ipv6Addr = "fd11:2222:3333:1:1122:3344:5566:7788".parse().unwrap();
        let mleid: Ipv6Addr = "fdde:ad00:beef:0:aaaa:bbbb:cccc:dddd".parse().unwrap();
        let p = ip6::build_udp(mleid, 5540, omr, 5540, 63, &[0; 20]);
        round_trip(&p, Address::Short(0x0400), Address::Short(0x0401));
    }

    #[test]
    fn multicast_forms() {
        let ll: Ipv6Addr = "fe80::1".parse().unwrap();
        for g in [
            "ff02::1",
            "ff02::2",
            "ff03::fc",
            "ff05::1:3",
            "ff33:40:fdde:ad00:beef:0:0:1",
            "ff0e::1234:5678:9abc",
        ] {
            let p = ip6::build_udp(ll, 1000, g.parse().unwrap(), 1000, 255, &[9]);
            round_trip(&p, Address::Short(0x0400), Address::Short(0xffff));
        }
    }

    #[test]
    fn global_addresses_and_flow_label() {
        let mut p = ip6::build_udp(
            "2001:db8::1".parse().unwrap(),
            1,
            "2001:db8::2".parse().unwrap(),
            2,
            17,
            &[1],
        );
        p[1] = 0x23;
        p[2] = 0x45;
        p[3] = 0x67;
        round_trip(&p, Address::Short(1), Address::Short(2));
        // ICMPv6 (next header carried in-line).
        let p = ip6::build_icmp(
            "fe80::1".parse().unwrap(),
            "fe80::2".parse().unwrap(),
            255,
            128,
            0,
            &[0, 1, 0, 1],
        );
        round_trip(&p, Address::Short(1), Address::Short(2));
    }

    #[test]
    fn hop_by_hop_mpl_and_ip_in_ip() {
        let ml = Prefix::parse("fdde:ad00:beef:0::/64").unwrap().prefix64();
        let src = ip6::from_parts(&ml, &ip6::locator_iid(0x0400));
        let inner = ip6::build_udp(src, 5683, "ff03::1".parse().unwrap(), 5683, 255, &[1, 2, 3]);
        let mut payload = ip6::hop_by_hop_mpl(
            proto::IPV6,
            ip6::Mpl {
                seed: None,
                sequence: 3,
            },
        );
        payload.extend_from_slice(&inner);
        let mut p = Vec::new();
        ip6::Header::new(
            src,
            "ff03::fc".parse().unwrap(),
            proto::HOP_BY_HOP,
            255,
            payload.len() as u16,
        )
        .write(&mut p);
        p.extend_from_slice(&payload);
        round_trip(&p, Address::Short(0x0400), Address::Short(0xffff));
    }

    #[test]
    fn fragment_and_mesh_headers() {
        let h = frag::Header {
            size: 1280,
            tag: 0xbeef,
            offset: 0,
            first: true,
        };
        let mut v = vec![];
        frag::write(&h, &mut v);
        assert_eq!(frag::parse(&v), Some((h, 4)));
        let h = frag::Header {
            size: 300,
            tag: 7,
            offset: 96,
            first: false,
        };
        v.clear();
        frag::write(&h, &mut v);
        assert_eq!(frag::parse(&v), Some((h, 5)));
        let m = mesh::Header {
            hops_left: 14,
            source: 0x0400,
            destination: 0x2c01,
        };
        v.clear();
        mesh::write(&m, &mut v);
        assert_eq!(mesh::parse(&v), Some((m, 5)));
        let m = mesh::Header {
            hops_left: 32,
            source: 1,
            destination: 2,
        };
        v.clear();
        mesh::write(&m, &mut v);
        assert_eq!(mesh::parse(&v), Some((m, 6)));
    }

    #[test]
    fn garbage_never_panics() {
        let c = ctxs();
        let mut seed = 0x1234_5678u32;
        for len in 0..80 {
            for _ in 0..50 {
                let mut d = vec![0u8; len];
                for b in d.iter_mut() {
                    seed ^= seed << 13;
                    seed ^= seed >> 17;
                    seed ^= seed << 5;
                    *b = seed as u8;
                }
                if let Some(b) = d.first_mut() {
                    *b = 0x60 | (*b & 0x1f);
                }
                let _ = decompress_packet(&d, &Address::Short(1), &Address::Ext(ExtAddr([1; 8])), &c);
                let mut out = vec![];
                let _ = decompress_header(
                    &d,
                    &Address::Short(1),
                    &Address::Short(2),
                    &c,
                    Some(1280),
                    &mut out,
                );
            }
        }
    }
}
