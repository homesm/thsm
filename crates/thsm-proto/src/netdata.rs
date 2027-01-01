//! Thread network data: prefixes (with border router, route and 6LoWPAN context entries),
//! services (with their servers) and the commissioning data, as the leader keeps and
//! distributes them. A TLV's first byte is `type << 1 | stable`.

use crate::ip6::Prefix;
use std::net::Ipv6Addr;

pub mod tlv_type {
    pub const HAS_ROUTE: u8 = 0;
    pub const PREFIX: u8 = 1;
    pub const BORDER_ROUTER: u8 = 2;
    pub const CONTEXT: u8 = 3;
    pub const COMMISSIONING_DATA: u8 = 4;
    pub const SERVICE: u8 = 5;
    pub const SERVER: u8 = 6;
}

/// The largest network data (Thread's limit).
pub const MAX_LEN: usize = 254;
pub const THREAD_ENTERPRISE_NUMBER: u32 = 44970;

/// Thread service numbers (the first byte of a Thread service's data).
pub mod service {
    pub const BACKBONE_ROUTER: u8 = 0x01;
    pub const DNS_SRP_ANYCAST: u8 = 0x5c;
    pub const DNS_SRP_UNICAST: u8 = 0x5d;
}

/// Route preference: -1 low, 0 medium, 1 high.
pub fn preference_from_bits(b: u8) -> i8 {
    match b & 3 {
        1 => 1,
        3 => -1,
        _ => 0,
    }
}

pub fn preference_bits(p: i8) -> u8 {
    match p {
        1 => 1,
        -1 => 3,
        _ => 0,
    }
}

/// A border router entry of a prefix: an on-mesh prefix served by `rloc16`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BorderRouter {
    pub rloc16: u16,
    pub preference: i8,
    pub preferred: bool,
    pub slaac: bool,
    pub dhcp: bool,
    pub configure: bool,
    pub default_route: bool,
    pub on_mesh: bool,
    pub nd_dns: bool,
    pub domain_prefix: bool,
}

impl BorderRouter {
    fn parse(b: &[u8]) -> Self {
        let flags = u16::from_be_bytes([b[2], b[3]]);
        BorderRouter {
            rloc16: u16::from_be_bytes([b[0], b[1]]),
            preference: preference_from_bits((flags >> 14) as u8),
            preferred: flags & (1 << 13) != 0,
            slaac: flags & (1 << 12) != 0,
            dhcp: flags & (1 << 11) != 0,
            configure: flags & (1 << 10) != 0,
            default_route: flags & (1 << 9) != 0,
            on_mesh: flags & (1 << 8) != 0,
            nd_dns: flags & (1 << 7) != 0,
            domain_prefix: flags & (1 << 6) != 0,
        }
    }

    fn flags(&self) -> u16 {
        let mut f = u16::from(preference_bits(self.preference)) << 14;
        for (on, bit) in [
            (self.preferred, 13),
            (self.slaac, 12),
            (self.dhcp, 11),
            (self.configure, 10),
            (self.default_route, 9),
            (self.on_mesh, 8),
            (self.nd_dns, 7),
            (self.domain_prefix, 6),
        ] {
            if on {
                f |= 1 << bit;
            }
        }
        f
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.rloc16.to_be_bytes());
        out.extend_from_slice(&self.flags().to_be_bytes());
    }
}

/// A route entry of a prefix: an off-mesh route through `rloc16`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HasRoute {
    pub rloc16: u16,
    pub preference: i8,
    pub nat64: bool,
    pub adv_pio: bool,
}

impl HasRoute {
    fn parse(b: &[u8]) -> Self {
        HasRoute {
            rloc16: u16::from_be_bytes([b[0], b[1]]),
            preference: preference_from_bits(b[2] >> 6),
            nat64: b[2] & (1 << 5) != 0,
            adv_pio: b[2] & (1 << 4) != 0,
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.rloc16.to_be_bytes());
        let mut f = preference_bits(self.preference) << 6;
        if self.nat64 {
            f |= 1 << 5;
        }
        if self.adv_pio {
            f |= 1 << 4;
        }
        out.push(f);
    }
}

/// A 6LoWPAN context of a prefix.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Context {
    pub stable: bool,
    pub compress: bool,
    pub id: u8,
    pub length: u8,
}

/// A Prefix TLV and what it holds. Each list of entries comes in a stable and a temporary
/// sub-TLV.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PrefixEntry {
    pub stable: bool,
    pub domain_id: u8,
    pub prefix: Prefix,
    pub border_routers: Vec<(bool, BorderRouter)>,
    pub routes: Vec<(bool, HasRoute)>,
    pub context: Option<Context>,
}

/// A server of a service.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Server {
    pub stable: bool,
    pub rloc16: u16,
    pub data: Vec<u8>,
}

/// A Service TLV.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ServiceEntry {
    pub stable: bool,
    pub service_id: u8,
    pub enterprise: u32,
    pub data: Vec<u8>,
    pub servers: Vec<Server>,
}

/// Network data, structured.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct NetworkData {
    pub prefixes: Vec<PrefixEntry>,
    pub services: Vec<ServiceEntry>,
    /// The commissioning data TLV's content (MeshCoP TLVs), when present.
    pub commissioning: Option<Vec<u8>>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Malformed,
    TooLong,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::Malformed => "malformed network data",
            Error::TooLong => "network data longer than 254 bytes",
        })
    }
}

impl std::error::Error for Error {}

/// A TLV of a network data list: its type, stable flag and value.
type Item<'a> = (u8, bool, &'a [u8]);

fn iter(data: &[u8]) -> Result<Vec<Item<'_>>, Error> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let t = data[i];
        let len = usize::from(*data.get(i + 1).ok_or(Error::Malformed)?);
        let v = data.get(i + 2..i + 2 + len).ok_or(Error::Malformed)?;
        out.push((t >> 1, t & 1 != 0, v));
        i += 2 + len;
        if out.len() > 128 {
            return Err(Error::Malformed);
        }
    }
    Ok(out)
}

impl NetworkData {
    pub fn parse(data: &[u8]) -> Result<Self, Error> {
        if data.len() > MAX_LEN {
            return Err(Error::TooLong);
        }
        let mut nd = NetworkData::default();
        for (t, stable, v) in iter(data)? {
            match t {
                tlv_type::PREFIX => {
                    if v.len() < 2 {
                        return Err(Error::Malformed);
                    }
                    let domain_id = v[0];
                    let plen = v[1];
                    let nbytes = usize::from(plen).div_ceil(8);
                    let pb = v.get(2..2 + nbytes).ok_or(Error::Malformed)?;
                    let prefix = Prefix::from_bytes(pb, plen).ok_or(Error::Malformed)?;
                    let mut e = PrefixEntry {
                        stable,
                        domain_id,
                        prefix,
                        border_routers: Vec::new(),
                        routes: Vec::new(),
                        context: None,
                    };
                    for (st, sstable, sv) in iter(&v[2 + nbytes..])? {
                        match st {
                            tlv_type::BORDER_ROUTER => {
                                if sv.len() % 4 != 0 {
                                    return Err(Error::Malformed);
                                }
                                for c in sv.as_chunks::<4>().0 {
                                    e.border_routers.push((sstable, BorderRouter::parse(c)));
                                }
                            }
                            tlv_type::HAS_ROUTE => {
                                if sv.len() % 3 != 0 {
                                    return Err(Error::Malformed);
                                }
                                for c in sv.as_chunks::<3>().0 {
                                    e.routes.push((sstable, HasRoute::parse(c)));
                                }
                            }
                            tlv_type::CONTEXT => {
                                if sv.len() < 2 {
                                    return Err(Error::Malformed);
                                }
                                e.context = Some(Context {
                                    stable: sstable,
                                    compress: sv[0] & 0x10 != 0,
                                    id: sv[0] & 0x0f,
                                    length: sv[1],
                                });
                            }
                            _ => {}
                        }
                    }
                    nd.prefixes.push(e);
                }
                tlv_type::SERVICE => {
                    let f = *v.first().ok_or(Error::Malformed)?;
                    let mut i = 1;
                    let enterprise = if f & 0x80 != 0 {
                        THREAD_ENTERPRISE_NUMBER
                    } else {
                        let b = v.get(1..5).ok_or(Error::Malformed)?;
                        i = 5;
                        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
                    };
                    let dlen = usize::from(*v.get(i).ok_or(Error::Malformed)?);
                    let data = v.get(i + 1..i + 1 + dlen).ok_or(Error::Malformed)?.to_vec();
                    let mut s = ServiceEntry {
                        stable,
                        service_id: f & 0x0f,
                        enterprise,
                        data,
                        servers: Vec::new(),
                    };
                    for (st, sstable, sv) in iter(&v[i + 1 + dlen..])? {
                        if st == tlv_type::SERVER {
                            if sv.len() < 2 {
                                return Err(Error::Malformed);
                            }
                            s.servers.push(Server {
                                stable: sstable,
                                rloc16: u16::from_be_bytes([sv[0], sv[1]]),
                                data: sv[2..].to_vec(),
                            });
                        }
                    }
                    nd.services.push(s);
                }
                tlv_type::COMMISSIONING_DATA => nd.commissioning = Some(v.to_vec()),
                _ => {}
            }
        }
        Ok(nd)
    }

    /// The TLVs; with `stable_only`, only stable data (the subset sleepy children ask for),
    /// with the server RLOC16s of border router and route entries kept.
    pub fn bytes(&self, stable_only: bool) -> Vec<u8> {
        let mut out = Vec::new();
        for p in &self.prefixes {
            if stable_only && !p.stable {
                continue;
            }
            let mut v = vec![p.domain_id, p.prefix.len];
            v.extend_from_slice(&p.prefix.bytes());
            for st in [true, false] {
                if stable_only && !st {
                    continue;
                }
                let brs: Vec<&BorderRouter> = p
                    .border_routers
                    .iter()
                    .filter(|(s, _)| *s == st)
                    .map(|(_, b)| b)
                    .collect();
                if !brs.is_empty() {
                    let mut sv = Vec::new();
                    for b in brs {
                        b.write(&mut sv);
                    }
                    push_tlv(&mut v, tlv_type::BORDER_ROUTER, st, &sv);
                }
                let rs: Vec<&HasRoute> = p
                    .routes
                    .iter()
                    .filter(|(s, _)| *s == st)
                    .map(|(_, r)| r)
                    .collect();
                if !rs.is_empty() {
                    let mut sv = Vec::new();
                    for r in rs {
                        r.write(&mut sv);
                    }
                    push_tlv(&mut v, tlv_type::HAS_ROUTE, st, &sv);
                }
            }
            if let Some(c) = &p.context
                && (!stable_only || c.stable)
            {
                let b0 = (if c.compress { 0x10 } else { 0 }) | (c.id & 0x0f);
                push_tlv(&mut v, tlv_type::CONTEXT, c.stable, &[b0, c.length]);
            }
            push_tlv(&mut out, tlv_type::PREFIX, p.stable, &v);
        }
        for s in &self.services {
            if stable_only && !s.stable {
                continue;
            }
            let mut v = Vec::new();
            if s.enterprise == THREAD_ENTERPRISE_NUMBER {
                v.push(0x80 | (s.service_id & 0x0f));
            } else {
                v.push(s.service_id & 0x0f);
                v.extend_from_slice(&s.enterprise.to_be_bytes());
            }
            v.push(s.data.len() as u8);
            v.extend_from_slice(&s.data);
            for sv in &s.servers {
                if stable_only && !sv.stable {
                    continue;
                }
                let mut d = sv.rloc16.to_be_bytes().to_vec();
                d.extend_from_slice(&sv.data);
                push_tlv(&mut v, tlv_type::SERVER, sv.stable, &d);
            }
            push_tlv(&mut out, tlv_type::SERVICE, s.stable, &v);
        }
        if let Some(c) = &self.commissioning
            && !stable_only
        {
            push_tlv(&mut out, tlv_type::COMMISSIONING_DATA, false, c);
        }
        out
    }

    /// The 6LoWPAN contexts it defines, as the compressor uses them.
    pub fn contexts(&self) -> Vec<crate::lowpan::Context> {
        self.prefixes
            .iter()
            .filter_map(|p| {
                let c = p.context?;
                Some(crate::lowpan::Context {
                    id: c.id,
                    prefix: Prefix::new(p.prefix.addr, c.length),
                    compress: c.compress,
                })
            })
            .collect()
    }

    /// The SRP servers it announces: unicast (address and port) entries first.
    pub fn srp_servers(&self) -> Vec<SrpServer> {
        let mut out = Vec::new();
        for s in &self.services {
            if s.enterprise != THREAD_ENTERPRISE_NUMBER {
                continue;
            }
            match s.data.first() {
                Some(&service::DNS_SRP_UNICAST) => {
                    if s.data.len() >= 19 {
                        let a: [u8; 16] = s.data[1..17].try_into().unwrap_or([0; 16]);
                        let port = u16::from_be_bytes([s.data[17], s.data[18]]);
                        out.push(SrpServer::Unicast {
                            address: Ipv6Addr::from(a),
                            port,
                            rloc16: None,
                        });
                    }
                    for sv in &s.servers {
                        if sv.data.len() >= 18 {
                            let a: [u8; 16] = sv.data[..16].try_into().unwrap_or([0; 16]);
                            let port = u16::from_be_bytes([sv.data[16], sv.data[17]]);
                            out.push(SrpServer::Unicast {
                                address: Ipv6Addr::from(a),
                                port,
                                rloc16: Some(sv.rloc16),
                            });
                        }
                    }
                }
                Some(&service::DNS_SRP_ANYCAST) => {
                    if let Some(&seq) = s.data.get(1) {
                        out.push(SrpServer::Anycast {
                            service_id: s.service_id,
                            sequence: seq,
                        });
                    }
                }
                _ => {}
            }
        }
        out
    }
}

/// An SRP server as network data announces it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SrpServer {
    Unicast {
        address: Ipv6Addr,
        port: u16,
        rloc16: Option<u16>,
    },
    Anycast {
        service_id: u8,
        sequence: u8,
    },
}

fn push_tlv(out: &mut Vec<u8>, t: u8, stable: bool, v: &[u8]) {
    out.push((t << 1) | u8::from(stable));
    out.push(v.len().min(255) as u8);
    out.extend_from_slice(&v[..v.len().min(255)]);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> NetworkData {
        NetworkData {
            prefixes: vec![PrefixEntry {
                stable: true,
                domain_id: 0,
                prefix: Prefix::parse("fd11:22:33:1::/64").unwrap(),
                border_routers: vec![(
                    true,
                    BorderRouter {
                        rloc16: 0x0400,
                        preference: 0,
                        preferred: true,
                        slaac: true,
                        dhcp: false,
                        configure: false,
                        default_route: false,
                        on_mesh: true,
                        nd_dns: false,
                        domain_prefix: false,
                    },
                )],
                routes: vec![(
                    false,
                    HasRoute {
                        rloc16: 0x0400,
                        preference: 0,
                        nat64: false,
                        adv_pio: true,
                    },
                )],
                context: Some(Context {
                    stable: true,
                    compress: true,
                    id: 1,
                    length: 64,
                }),
            }],
            services: vec![ServiceEntry {
                stable: true,
                service_id: 0,
                enterprise: THREAD_ENTERPRISE_NUMBER,
                data: vec![service::DNS_SRP_UNICAST],
                servers: vec![Server {
                    stable: true,
                    rloc16: 0x0400,
                    data: {
                        let mut d = "fdde:ad00:beef:0:1:2:3:4"
                            .parse::<Ipv6Addr>()
                            .unwrap()
                            .octets()
                            .to_vec();
                        d.extend_from_slice(&53535u16.to_be_bytes());
                        d
                    },
                }],
            }],
            commissioning: Some(vec![11, 2, 0, 1]),
        }
    }

    #[test]
    fn round_trip_and_stable_subset() {
        let nd = sample();
        let b = nd.bytes(false);
        assert_eq!(NetworkData::parse(&b).unwrap(), nd);
        let s = NetworkData::parse(&nd.bytes(true)).unwrap();
        assert!(s.commissioning.is_none());
        assert!(s.prefixes[0].routes.is_empty());
        assert_eq!(s.prefixes[0].border_routers.len(), 1);
        assert_eq!(nd.contexts()[0].id, 1);
        assert!(matches!(
            nd.srp_servers()[0],
            SrpServer::Unicast { port: 53535, .. }
        ));
    }

    #[test]
    fn malformed_never_panics() {
        let b = sample().bytes(false);
        for n in 0..b.len() {
            let _ = NetworkData::parse(&b[..n]);
        }
        for i in 0..b.len() {
            let mut x = b.clone();
            x[i] ^= 0xff;
            let _ = NetworkData::parse(&x);
        }
    }
}
