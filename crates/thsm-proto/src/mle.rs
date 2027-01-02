//! Mesh Link Establishment (MLE) messages: commands, TLV types and the structured TLVs.
//! MLE runs on UDP port 19788.

use crate::tlv;

pub const PORT: u16 = 19788;

/// The security suite byte that starts an MLE message.
pub const SUITE_SECURED: u8 = 0;
pub const SUITE_NONE: u8 = 255;

pub mod command {
    pub const LINK_REQUEST: u8 = 0;
    pub const LINK_ACCEPT: u8 = 1;
    pub const LINK_ACCEPT_AND_REQUEST: u8 = 2;
    pub const LINK_REJECT: u8 = 3;
    pub const ADVERTISEMENT: u8 = 4;
    pub const UPDATE: u8 = 5;
    pub const UPDATE_REQUEST: u8 = 6;
    pub const DATA_REQUEST: u8 = 7;
    pub const DATA_RESPONSE: u8 = 8;
    pub const PARENT_REQUEST: u8 = 9;
    pub const PARENT_RESPONSE: u8 = 10;
    pub const CHILD_ID_REQUEST: u8 = 11;
    pub const CHILD_ID_RESPONSE: u8 = 12;
    pub const CHILD_UPDATE_REQUEST: u8 = 13;
    pub const CHILD_UPDATE_RESPONSE: u8 = 14;
    pub const ANNOUNCE: u8 = 15;
    pub const DISCOVERY_REQUEST: u8 = 16;
    pub const DISCOVERY_RESPONSE: u8 = 17;
    pub const LINK_METRICS_MGMT_REQUEST: u8 = 18;
    pub const LINK_METRICS_MGMT_RESPONSE: u8 = 19;
    pub const LINK_PROBE: u8 = 20;

    pub fn name(c: u8) -> &'static str {
        match c {
            LINK_REQUEST => "Link Request",
            LINK_ACCEPT => "Link Accept",
            LINK_ACCEPT_AND_REQUEST => "Link Accept and Request",
            LINK_REJECT => "Link Reject",
            ADVERTISEMENT => "Advertisement",
            UPDATE => "Update",
            UPDATE_REQUEST => "Update Request",
            DATA_REQUEST => "Data Request",
            DATA_RESPONSE => "Data Response",
            PARENT_REQUEST => "Parent Request",
            PARENT_RESPONSE => "Parent Response",
            CHILD_ID_REQUEST => "Child ID Request",
            CHILD_ID_RESPONSE => "Child ID Response",
            CHILD_UPDATE_REQUEST => "Child Update Request",
            CHILD_UPDATE_RESPONSE => "Child Update Response",
            ANNOUNCE => "Announce",
            DISCOVERY_REQUEST => "Discovery Request",
            DISCOVERY_RESPONSE => "Discovery Response",
            LINK_METRICS_MGMT_REQUEST => "Link Metrics Management Request",
            LINK_METRICS_MGMT_RESPONSE => "Link Metrics Management Response",
            LINK_PROBE => "Link Probe",
            _ => "unknown",
        }
    }
}

pub mod tlv_type {
    pub const SOURCE_ADDRESS: u8 = 0;
    pub const MODE: u8 = 1;
    pub const TIMEOUT: u8 = 2;
    pub const CHALLENGE: u8 = 3;
    pub const RESPONSE: u8 = 4;
    pub const LINK_FRAME_COUNTER: u8 = 5;
    pub const LINK_QUALITY: u8 = 6;
    pub const NETWORK_PARAMETER: u8 = 7;
    pub const MLE_FRAME_COUNTER: u8 = 8;
    pub const ROUTE: u8 = 9;
    pub const ADDRESS16: u8 = 10;
    pub const LEADER_DATA: u8 = 11;
    pub const NETWORK_DATA: u8 = 12;
    pub const TLV_REQUEST: u8 = 13;
    pub const SCAN_MASK: u8 = 14;
    pub const CONNECTIVITY: u8 = 15;
    pub const LINK_MARGIN: u8 = 16;
    pub const STATUS: u8 = 17;
    pub const VERSION: u8 = 18;
    pub const ADDRESS_REGISTRATION: u8 = 19;
    pub const CHANNEL: u8 = 20;
    pub const PAN_ID: u8 = 21;
    pub const ACTIVE_TIMESTAMP: u8 = 22;
    pub const PENDING_TIMESTAMP: u8 = 23;
    pub const ACTIVE_DATASET: u8 = 24;
    pub const PENDING_DATASET: u8 = 25;
    pub const DISCOVERY: u8 = 26;
    pub const SUPERVISION_INTERVAL: u8 = 27;
    pub const WAKEUP_CHANNEL: u8 = 74;
    pub const CSL_CHANNEL: u8 = 80;
    pub const CSL_TIMEOUT: u8 = 85;
    pub const CSL_CLOCK_ACCURACY: u8 = 86;
    pub const LINK_METRICS_QUERY: u8 = 87;
    pub const LINK_METRICS_MANAGEMENT: u8 = 88;
    pub const LINK_METRICS_REPORT: u8 = 89;
    pub const LINK_PROBE: u8 = 90;
}

/// Thread versions as the Version TLV carries them.
pub mod version {
    pub const V1_1: u16 = 2;
    pub const V1_2: u16 = 3;
    pub const V1_3: u16 = 4;
    pub const V1_4: u16 = 5;
    /// The version this border router reports.
    pub const OURS: u16 = V1_4;
}

/// The device mode (Mode TLV).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Mode(pub u8);

impl Mode {
    pub const RX_ON_WHEN_IDLE: u8 = 1 << 3;
    pub const RESERVED: u8 = 1 << 2;
    pub const FULL_THREAD_DEVICE: u8 = 1 << 1;
    pub const FULL_NETWORK_DATA: u8 = 1 << 0;

    pub fn new(rx_on_when_idle: bool, ftd: bool, full_network_data: bool) -> Self {
        let mut m = 0;
        if rx_on_when_idle {
            m |= Self::RX_ON_WHEN_IDLE;
        }
        if ftd {
            m |= Self::FULL_THREAD_DEVICE;
        }
        if full_network_data {
            m |= Self::FULL_NETWORK_DATA;
        }
        Mode(m)
    }
    pub fn rx_on_when_idle(self) -> bool {
        self.0 & Self::RX_ON_WHEN_IDLE != 0
    }
    pub fn ftd(self) -> bool {
        self.0 & Self::FULL_THREAD_DEVICE != 0
    }
    pub fn full_network_data(self) -> bool {
        self.0 & Self::FULL_NETWORK_DATA != 0
    }
    /// The byte as sent (the reserved bit set, as OpenThread does).
    pub fn wire(self) -> u8 {
        self.0 | Self::RESERVED
    }
    /// A short description: "r", "d", "n" flags as OpenThread's CLI shows them.
    pub fn flags(self) -> String {
        let mut s = String::new();
        if self.rx_on_when_idle() {
            s.push('r');
        }
        if self.ftd() {
            s.push('d');
        }
        if self.full_network_data() {
            s.push('n');
        }
        if s.is_empty() {
            s.push('-');
        }
        s
    }
}

/// The Leader Data TLV.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct LeaderData {
    pub partition_id: u32,
    pub weighting: u8,
    pub data_version: u8,
    pub stable_data_version: u8,
    pub leader_router_id: u8,
}

impl LeaderData {
    pub fn parse(v: &[u8]) -> Option<Self> {
        if v.len() < 8 {
            return None;
        }
        Some(LeaderData {
            partition_id: tlv::be_u32(v)?,
            weighting: v[4],
            data_version: v[5],
            stable_data_version: v[6],
            leader_router_id: v[7],
        })
    }
    pub fn bytes(&self) -> [u8; 8] {
        let p = self.partition_id.to_be_bytes();
        [
            p[0],
            p[1],
            p[2],
            p[3],
            self.weighting,
            self.data_version,
            self.stable_data_version,
            self.leader_router_id,
        ]
    }
}

/// The highest router ID.
pub const MAX_ROUTER_ID: u8 = 62;
/// Route costs of 16 or more mean "no route" in the Route TLV (4 bits).
pub const MAX_ROUTE_COST: u8 = 16;

/// One router's entry in the Route TLV.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RouteEntry {
    pub router_id: u8,
    /// Link quality of the link from the sender to this router (0..=3).
    pub lq_out: u8,
    /// Link quality of the link from this router to the sender (0..=3).
    pub lq_in: u8,
    /// Cost of the sender's route to this router, 0 for none (and for the sender itself).
    pub cost: u8,
}

/// The Route TLV ("route64"): the ID sequence, the set of allocated router IDs and one entry
/// per allocated ID.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Route64 {
    pub id_sequence: u8,
    pub entries: Vec<RouteEntry>,
}

impl Route64 {
    pub fn parse(v: &[u8]) -> Option<Self> {
        if v.len() < 9 {
            return None;
        }
        let id_sequence = v[0];
        let mask = &v[1..9];
        let mut entries = Vec::new();
        let mut i = 9;
        for id in 0..=MAX_ROUTER_ID {
            if mask[usize::from(id / 8)] & (0x80 >> (id % 8)) != 0 {
                let b = *v.get(i)?;
                i += 1;
                entries.push(RouteEntry {
                    router_id: id,
                    lq_out: b >> 6,
                    lq_in: (b >> 4) & 3,
                    cost: b & 0x0f,
                });
            }
        }
        Some(Route64 { id_sequence, entries })
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut mask = [0u8; 8];
        for e in &self.entries {
            mask[usize::from(e.router_id / 8)] |= 0x80 >> (e.router_id % 8);
        }
        let mut v = vec![self.id_sequence];
        v.extend_from_slice(&mask);
        let mut sorted: Vec<&RouteEntry> = self.entries.iter().collect();
        sorted.sort_by_key(|e| e.router_id);
        for e in sorted {
            v.push(((e.lq_out & 3) << 6) | ((e.lq_in & 3) << 4) | (e.cost & 0x0f));
        }
        v
    }

    pub fn has(&self, id: u8) -> bool {
        self.entries.iter().any(|e| e.router_id == id)
    }
}

/// The Connectivity TLV.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Connectivity {
    /// -1 (low) to 1 (high), 0 medium; -2 (reserved) is read as 0.
    pub parent_priority: i8,
    pub link_quality_3: u8,
    pub link_quality_2: u8,
    pub link_quality_1: u8,
    pub leader_cost: u8,
    pub id_sequence: u8,
    pub active_routers: u8,
    pub sed_buffer_size: Option<u16>,
    pub sed_datagram_count: Option<u8>,
}

impl Connectivity {
    pub fn parse(v: &[u8]) -> Option<Self> {
        if v.len() < 7 {
            return None;
        }
        let pp = (v[0] >> 6) & 3;
        let parent_priority = match pp {
            1 => 1,
            3 => -1,
            _ => 0,
        };
        let (sed_buffer_size, sed_datagram_count) = if v.len() >= 10 {
            (tlv::be_u16(&v[7..]), Some(v[9]))
        } else {
            (None, None)
        };
        Some(Connectivity {
            parent_priority,
            link_quality_3: v[1],
            link_quality_2: v[2],
            link_quality_1: v[3],
            leader_cost: v[4],
            id_sequence: v[5],
            active_routers: v[6],
            sed_buffer_size,
            sed_datagram_count,
        })
    }

    pub fn bytes(&self) -> Vec<u8> {
        let pp: u8 = match self.parent_priority {
            1 => 1,
            -1 => 3,
            _ => 0,
        };
        let mut v = vec![
            pp << 6,
            self.link_quality_3,
            self.link_quality_2,
            self.link_quality_1,
            self.leader_cost,
            self.id_sequence,
            self.active_routers,
        ];
        if let (Some(s), Some(c)) = (self.sed_buffer_size, self.sed_datagram_count) {
            v.extend_from_slice(&s.to_be_bytes());
            v.push(c);
        }
        v
    }
}

/// One entry of the Address Registration TLV.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AddressEntry {
    /// An IID under a 6LoWPAN context.
    Compressed {
        context_id: u8,
        iid: [u8; 8],
    },
    Full(std::net::Ipv6Addr),
}

pub fn parse_address_registration(v: &[u8]) -> Option<Vec<AddressEntry>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < v.len() {
        let ctl = v[i];
        i += 1;
        if ctl & 0x80 != 0 {
            let iid: [u8; 8] = v.get(i..i + 8)?.try_into().ok()?;
            i += 8;
            out.push(AddressEntry::Compressed {
                context_id: ctl & 0x0f,
                iid,
            });
        } else {
            let a: [u8; 16] = v.get(i..i + 16)?.try_into().ok()?;
            i += 16;
            out.push(AddressEntry::Full(a.into()));
        }
        if out.len() > 16 {
            return None;
        }
    }
    Some(out)
}

pub fn address_registration_bytes(entries: &[AddressEntry]) -> Vec<u8> {
    let mut v = Vec::new();
    for e in entries {
        match e {
            AddressEntry::Compressed { context_id, iid } => {
                v.push(0x80 | (context_id & 0x0f));
                v.extend_from_slice(iid);
            }
            AddressEntry::Full(a) => {
                v.push(0);
                v.extend_from_slice(&a.octets());
            }
        }
    }
    v
}

/// A MeshCoP/MLE timestamp: seconds (48 bits), ticks (15 bits, 1/32768 s) and the
/// authoritative bit.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, PartialOrd, Ord, Hash)]
pub struct Timestamp {
    pub seconds: u64,
    pub ticks: u16,
    pub authoritative: bool,
}

impl Timestamp {
    pub fn parse(v: &[u8]) -> Option<Self> {
        let b: [u8; 8] = v.get(..8)?.try_into().ok()?;
        let w = u64::from_be_bytes(b);
        Some(Timestamp {
            seconds: w >> 16,
            ticks: ((w >> 1) & 0x7fff) as u16,
            authoritative: w & 1 != 0,
        })
    }
    pub fn bytes(&self) -> [u8; 8] {
        let w = (self.seconds << 16) | (u64::from(self.ticks & 0x7fff) << 1) | u64::from(self.authoritative);
        w.to_be_bytes()
    }
    /// Ordering as Thread compares timestamps: seconds, then ticks, then the authoritative bit.
    pub fn key(&self) -> (u64, u16, bool) {
        (self.seconds, self.ticks, self.authoritative)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route64_round_trip() {
        let r = Route64 {
            id_sequence: 7,
            entries: vec![
                RouteEntry {
                    router_id: 1,
                    lq_out: 3,
                    lq_in: 3,
                    cost: 1,
                },
                RouteEntry {
                    router_id: 62,
                    lq_out: 0,
                    lq_in: 0,
                    cost: 2,
                },
            ],
        };
        let b = r.bytes();
        assert_eq!(b.len(), 11);
        assert_eq!(Route64::parse(&b), Some(r));
    }

    #[test]
    fn small_tlvs() {
        let l = LeaderData {
            partition_id: 0xdeadbeef,
            weighting: 64,
            data_version: 3,
            stable_data_version: 2,
            leader_router_id: 5,
        };
        assert_eq!(LeaderData::parse(&l.bytes()), Some(l));
        let c = Connectivity {
            parent_priority: -1,
            link_quality_3: 2,
            active_routers: 3,
            ..Default::default()
        };
        assert_eq!(Connectivity::parse(&c.bytes()), Some(c));
        let t = Timestamp {
            seconds: 0x1234_5678_9abc,
            ticks: 0x7fff,
            authoritative: true,
        };
        assert_eq!(Timestamp::parse(&t.bytes()), Some(t));
        let e = vec![
            AddressEntry::Compressed {
                context_id: 0,
                iid: [1; 8],
            },
            AddressEntry::Full("fd00::1".parse().unwrap()),
        ];
        assert_eq!(
            parse_address_registration(&address_registration_bytes(&e)),
            Some(e)
        );
        assert_eq!(Mode::new(true, true, true).wire(), 0x0f);
        assert_eq!(Mode(0).flags(), "-");
    }
}
