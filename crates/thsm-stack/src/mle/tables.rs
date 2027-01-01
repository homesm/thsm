//! Neighbours: the parent, children and routers, with what is kept about each link.

use crate::mesh::OutMsg;
use std::collections::VecDeque;
use std::net::Ipv6Addr;
use thsm_proto::mac::ExtAddr;
use thsm_proto::mle::Mode;

/// Thread's link quality from a link margin (dB above the noise floor), with OpenThread's
/// thresholds (hysteresis is applied by [`LinkInfo`]).
pub fn link_quality(margin: i16) -> u8 {
    if margin > 20 {
        3
    } else if margin > 10 {
        2
    } else if margin > 2 {
        1
    } else {
        0
    }
}

/// The route cost of a link of a given quality (Thread's table).
pub fn link_cost(lq: u8) -> u8 {
    match lq {
        3 => 1,
        2 => 2,
        1 => 4,
        _ => crate::mle::MAX_ROUTE_COST,
    }
}

/// Signal of a link, averaged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkInfo {
    /// Average RSSI × 8 (exponential, weight 1/8), dBm; `None` before the first frame.
    rssi_x8: Option<i32>,
    pub last_rssi: i8,
    pub last_lqi: u8,
    /// The current link quality, kept with 2 dB of hysteresis.
    pub lq: u8,
    pub frames: u32,
}

impl LinkInfo {
    pub fn add(&mut self, rssi: Option<i8>, lqi: u8, noise_floor: i8) {
        let Some(r) = rssi else {
            self.last_lqi = lqi;
            return;
        };
        self.frames = self.frames.saturating_add(1);
        self.last_rssi = r;
        self.last_lqi = lqi;
        let x8 = i32::from(r) * 8;
        self.rssi_x8 = Some(match self.rssi_x8 {
            None => x8,
            Some(a) => a + (x8 - a) / 8,
        });
        let margin = self.margin(noise_floor);
        let new = link_quality(margin);
        // Hysteresis: move up only when clearly above the threshold.
        self.lq = if new > self.lq {
            if link_quality(margin - 2) > self.lq {
                link_quality(margin - 2)
            } else {
                self.lq
            }
        } else {
            new
        };
    }

    pub fn average_rssi(&self) -> Option<i8> {
        self.rssi_x8.map(|a| (a / 8).clamp(-128, 127) as i8)
    }

    pub fn margin(&self, noise_floor: i8) -> i16 {
        match self.average_rssi() {
            Some(r) => (i16::from(r) - i16::from(noise_floor)).max(0),
            None => 0,
        }
    }
}

/// What every neighbour has.
#[derive(Clone, Debug)]
pub struct Neighbor {
    pub ext: ExtAddr,
    pub rloc16: u16,
    pub mode: Mode,
    pub version: u16,
    /// The key sequence its frames last used, and the next counters accepted from it.
    pub key_sequence: u32,
    pub mac_fc_rx: u32,
    pub mle_fc_rx: u32,
    pub last_heard: u64,
    pub link: LinkInfo,
    /// The link quality it reports for its link to us (Route TLV), 0..=3.
    pub lq_out: u8,
    /// Unicast frames to it that were not acknowledged in a row.
    pub tx_failures: u8,
}

impl Neighbor {
    pub fn new(ext: ExtAddr, rloc16: u16, now: u64) -> Self {
        Neighbor {
            ext,
            rloc16,
            mode: Mode::default(),
            version: 0,
            key_sequence: 0,
            mac_fc_rx: 0,
            mle_fc_rx: 0,
            last_heard: now,
            link: LinkInfo::default(),
            lq_out: 0,
            tx_failures: 0,
        }
    }

    /// The quality of the link both ways, as routes use it.
    pub fn two_way_lq(&self) -> u8 {
        self.link.lq.min(self.lq_out)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildState {
    /// Restored from storage after a restart; not yet heard (it answers a Child Update).
    Restored,
    /// Sent a Parent Response; waiting for its Child ID Request.
    ParentResponse,
    /// Accepted its Child ID Request; the Child ID Response is on its way (a sleepy child
    /// polls for it).
    ChildIdResponse,
    Valid,
}

/// At most this many IPv6 addresses registered per child (OpenThread: 4 by default; Matter
/// devices register their ML-EID and an OMR address).
pub const MAX_CHILD_ADDRESSES: usize = 8;
/// Messages held for one sleepy child.
pub const MAX_INDIRECT_PER_CHILD: usize = 4;

#[derive(Clone, Debug)]
pub struct Child {
    pub nb: Neighbor,
    pub state: ChildState,
    pub timeout_s: u32,
    /// When it is removed unless heard (ms).
    pub expires: u64,
    pub addresses: Vec<Ipv6Addr>,
    pub queue: VecDeque<OutMsg>,
    pub netdata_version: u8,
    pub stable_netdata_version: u8,
    pub supervision_interval_s: u16,
    /// The challenge it must answer, or we answered (child ID, link).
    pub challenge: [u8; 8],
    /// TLVs it asked for in its Child ID Request.
    pub request_tlvs: Vec<u8>,
    pub polls: u32,
    /// When the Parent Response or Child ID Response was sent, for its own timeout.
    pub state_since: u64,
    /// When something was last sent to it (supervision).
    pub last_tx: u64,
}

impl Child {
    pub fn is_sleepy(&self) -> bool {
        !self.nb.mode.rx_on_when_idle()
    }
    pub fn is_valid(&self) -> bool {
        matches!(self.state, ChildState::Valid | ChildState::Restored)
    }
    pub fn has_address(&self, a: &Ipv6Addr) -> bool {
        self.addresses.contains(a)
    }
}

/// One router ID's entry in the router table.
#[derive(Clone, Debug, Default)]
pub struct RouterEntry {
    /// The leader allocated this ID (it is in the Route TLV's mask).
    pub allocated: bool,
    /// A link to this router, once established (Link Request/Accept).
    pub link: Option<Neighbor>,
    /// The next hop's router ID on the best multi-hop route, and that route's cost from the
    /// next hop on (as the next hop announced it).
    pub next_hop: Option<u8>,
    pub cost: u8,
    /// The leader's view: when a released ID may be given out again (ms).
    pub reuse_until: u64,
    /// The leader's view: when this router was last known reachable (ms).
    pub last_seen: u64,
}

impl RouterEntry {
    pub fn has_link(&self) -> bool {
        self.link.is_some()
    }
}
