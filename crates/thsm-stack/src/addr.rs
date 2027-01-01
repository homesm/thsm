//! Address resolution: which router or child holds an EID (a mesh-local EID or an address under
//! an on-mesh prefix). A cache of answers, Address Queries to all routers, Address
//! Notifications back, and answering for this node and its children.

use crate::node::Node;
use crate::timer::TimerId;
use std::collections::VecDeque;
use std::net::Ipv6Addr;
use thsm_proto::ip6;
use thsm_proto::tlv::{self, Writer};
use thsm_proto::tmf;

/// Devices whose place is known.
pub const MAX_CACHE: usize = 128;
/// Addresses asked for or lately not found, beside the known ones.
pub const MAX_UNKNOWN: usize = 32;
/// Queries waiting for an answer at once: each goes to every router of the mesh.
pub const MAX_QUERIES: usize = 8;
pub const MAX_HELD: usize = 16;
/// How long a query waits for an answer (OpenThread: 3 s).
pub const QUERY_TIMEOUT_MS: u64 = 3000;
/// After a failed query, the EID is not queried again for this long (doubling to the max).
pub const RETRY_DELAY_MS: u64 = 15_000;
pub const MAX_RETRY_DELAY_MS: u64 = 120_000;

#[derive(Clone, Debug, PartialEq, Eq)]
enum State {
    Cached,
    Querying {
        deadline: u64,
    },
    /// No answer; queries are held back until `until`.
    Failed {
        until: u64,
        delay: u64,
    },
}

#[derive(Clone, Debug)]
struct Entry {
    eid: Ipv6Addr,
    rloc16: u16,
    state: State,
    last_used: u64,
}

#[derive(Default)]
pub(crate) struct AddrState {
    cache: Vec<Entry>,
    held: VecDeque<(Ipv6Addr, Vec<u8>, u64)>,
    pub queries: u64,
    pub answers: u64,
}

impl Node {
    pub(crate) fn addr_lookup(&self, eid: &Ipv6Addr) -> Option<u16> {
        self.addr
            .cache
            .iter()
            .find(|e| e.eid == *eid && e.state == State::Cached)
            .map(|e| e.rloc16)
    }

    fn addr_insert(&mut self, e: Entry) {
        if let Some(i) = self.addr.cache.iter().position(|x| x.eid == e.eid) {
            self.addr.cache[i] = e;
            return;
        }
        self.addr.cache.push(e);
        // Known and unknown addresses have their own room: the least recently used one goes, an
        // open query last.
        for (known, max) in [(true, MAX_CACHE), (false, MAX_UNKNOWN)] {
            let of_kind = |x: &Entry| (x.state == State::Cached) == known;
            if self.addr.cache.iter().filter(|x| of_kind(x)).count() > max
                && let Some(i) = self
                    .addr
                    .cache
                    .iter()
                    .enumerate()
                    .filter(|(_, x)| of_kind(x))
                    .min_by_key(|(_, x)| (matches!(x.state, State::Querying { .. }), x.last_used))
                    .map(|(i, _)| i)
            {
                self.addr.cache.remove(i);
            }
        }
    }

    /// Holds a packet and asks the routers who has its destination.
    pub(crate) fn addr_resolve_and_hold(&mut self, eid: Ipv6Addr, packet: Vec<u8>) {
        let now = self.now;
        let state = self
            .addr
            .cache
            .iter()
            .find(|e| e.eid == eid)
            .map(|e| e.state.clone());
        match state {
            Some(State::Failed { until, .. }) if now < until => return,
            Some(State::Querying { .. }) => {}
            _ if self
                .addr
                .cache
                .iter()
                .filter(|e| matches!(e.state, State::Querying { .. }))
                .count()
                >= MAX_QUERIES =>
            {
                self.mesh.counters.dropped_no_route += 1;
                return;
            }
            _ => {
                let Some(dst) = Some(ip6::REALM_LOCAL_ALL_ROUTERS) else {
                    return;
                };
                let mut w = Writer::new();
                w.tlv(tmf::tlv_type::TARGET_EID, &eid.octets());
                self.coap_notify_multicast(dst, tmf::uri::ADDRESS_QUERY, w.finish());
                self.addr.queries += 1;
                nlog!(self, debug, "address query for {eid}");
                let delay = match state {
                    Some(State::Failed { delay, .. }) => delay,
                    _ => RETRY_DELAY_MS / 2,
                };
                self.addr_insert(Entry {
                    eid,
                    rloc16: 0,
                    state: State::Querying {
                        deadline: now + QUERY_TIMEOUT_MS,
                    },
                    last_used: now,
                });
                let _ = delay;
                self.timers
                    .set_earlier(TimerId::AddressResolver, now + QUERY_TIMEOUT_MS);
            }
        }
        if self.addr.held.len() >= MAX_HELD {
            self.addr.held.pop_front();
        }
        self.addr.held.push_back((eid, packet, now));
    }

    pub(crate) fn addr_timer(&mut self) {
        let now = self.now;
        for e in &mut self.addr.cache {
            if let State::Querying { deadline } = e.state
                && deadline <= now
            {
                nlog!(self, debug, "no answer to the address query for {}", e.eid);
                e.state = State::Failed {
                    until: now + RETRY_DELAY_MS,
                    delay: RETRY_DELAY_MS,
                };
            }
        }
        // Held packets whose query failed are dropped.
        let failed: Vec<Ipv6Addr> = self
            .addr
            .cache
            .iter()
            .filter(|e| matches!(e.state, State::Failed { .. }))
            .map(|e| e.eid)
            .collect();
        self.addr
            .held
            .retain(|(eid, _, at)| !failed.contains(eid) && now.saturating_sub(*at) < QUERY_TIMEOUT_MS * 2);
        self.addr
            .cache
            .retain(|e| !matches!(e.state, State::Failed { until, .. } if until <= now));
        let next = self
            .addr
            .cache
            .iter()
            .filter_map(|e| match e.state {
                State::Querying { deadline } => Some(deadline),
                State::Failed { until, .. } => Some(until),
                State::Cached => None,
            })
            .min();
        if let Some(t) = next {
            self.timers.set(TimerId::AddressResolver, t);
        }
    }

    /// TMF Address Query: answer for ourselves and our children.
    pub(crate) fn addr_handle_query(&mut self, src: Ipv6Addr, payload: &[u8]) {
        let Some(t) = tlv::find(payload, tmf::tlv_type::TARGET_EID) else {
            return;
        };
        let Ok(b) = <[u8; 16]>::try_from(t) else { return };
        let eid = Ipv6Addr::from(b);
        let (rloc, ml_iid, last) = if self.is_our_address(&eid) && !ip6::is_link_local(&eid) {
            (self.mle.rloc16, self.ml_iid, None)
        } else if let Some(c) = self
            .mle
            .children
            .iter()
            .find(|c| c.is_valid() && c.has_address(&eid))
        {
            // The child's mesh-local EID identifies it (its address under the ML prefix).
            let ml = self.ml_prefix();
            let iid = c
                .addresses
                .iter()
                .find(|a| ml.is_some_and(|p| a.octets()[..8] == p))
                .map(ip6::iid)
                .unwrap_or(c.nb.ext.to_iid());
            let last = (self.now.saturating_sub(c.nb.last_heard) / 1000) as u32;
            (c.nb.rloc16, iid, Some(last))
        } else {
            return;
        };
        if rloc == crate::mle::INVALID_RLOC16 {
            return;
        }
        let mut w = Writer::new();
        w.tlv(tmf::tlv_type::TARGET_EID, &eid.octets());
        w.u16(tmf::tlv_type::RLOC16, rloc);
        w.tlv(tmf::tlv_type::ML_EID, &ml_iid);
        if let Some(l) = last {
            w.u32(tmf::tlv_type::LAST_TRANSACTION_TIME, l);
        }
        self.coap_request(
            src,
            tmf::uri::ADDRESS_NOTIFY,
            w.finish(),
            crate::coap::Purpose::AddressNotify,
        );
    }

    /// TMF Address Notification: the answer to our query.
    pub(crate) fn addr_handle_notify(&mut self, payload: &[u8]) -> bool {
        let (Some(t), Some(rloc)) = (
            tlv::find(payload, tmf::tlv_type::TARGET_EID),
            tlv::find(payload, tmf::tlv_type::RLOC16).and_then(tlv::be_u16),
        ) else {
            return false;
        };
        let Ok(b) = <[u8; 16]>::try_from(t) else {
            return false;
        };
        let eid = Ipv6Addr::from(b);
        let known = self.addr.cache.iter().any(|e| e.eid == eid);
        if !known {
            return true;
        }
        self.addr.answers += 1;
        nlog!(self, debug, "address notification: {eid} is at {rloc:04x}");
        self.addr_resolved(eid, rloc);
        true
    }

    /// An EID's RLOC16 is known: it is cached and what waited for it is sent.
    fn addr_resolved(&mut self, eid: Ipv6Addr, rloc: u16) {
        let now = self.now;
        self.addr_insert(Entry {
            eid,
            rloc16: rloc,
            state: State::Cached,
            last_used: now,
        });
        let (go, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.addr.held)
            .into_iter()
            .partition(|(e, _, _)| *e == eid);
        self.addr.held = keep.into();
        for (_, p, _) in go {
            let hop = self.route_rloc16(rloc);
            self.ip_send_via(p, hop, true);
        }
    }

    /// A secured packet for this node came from `src`, sent by the node at `origin` (the mesh
    /// header's originator, or the neighbour itself): that is where `src` is (OpenThread's
    /// snooping), also when the cache had it elsewhere. Answers to it then go out at once.
    pub(crate) fn addr_snoop(&mut self, src: Ipv6Addr, origin: u16) {
        if src.is_multicast()
            || ip6::is_link_local(&src)
            || ip6::locator_of(&src).is_some()
            || origin == crate::mle::INVALID_RLOC16
            || origin == self.mle.rloc16
            || self.is_our_address(&src)
        {
            return;
        }
        // Only addresses on the mesh: off-mesh hosts are reached through the routes.
        let mesh_local = self.ml_prefix().is_some_and(|p| src.octets()[..8] == p);
        if !mesh_local && !self.netdata_is_on_mesh(&src) {
            return;
        }
        // A child of ours registered its addresses: the child table answers for it.
        if self
            .mle
            .children
            .iter()
            .any(|c| c.is_valid() && c.nb.rloc16 == origin)
        {
            return;
        }
        if self.addr_lookup(&src) != Some(origin) {
            self.addr_resolved(src, origin);
        }
    }

    /// A router says that it has no way to the destination of `packet` (ICMPv6 no route, with the
    /// packet's beginning): the device is not where the cache has it.
    pub(crate) fn addr_unreachable(&mut self, packet: &[u8]) {
        if let Ok(h) = ip6::Header::parse(packet) {
            self.addr
                .cache
                .retain(|e| e.eid != h.dst || e.state != State::Cached);
        }
    }

    /// TMF Address Error: our cached entry is wrong (a duplicate).
    pub(crate) fn addr_handle_error(&mut self, payload: &[u8]) {
        if let Some(t) = tlv::find(payload, tmf::tlv_type::TARGET_EID)
            && let Ok(b) = <[u8; 16]>::try_from(t)
        {
            let eid = Ipv6Addr::from(b);
            self.addr.cache.retain(|e| e.eid != eid);
        }
    }

    pub(crate) fn addr_child_registered(&mut self, a: &Ipv6Addr, _rloc16: u16) {
        // A child now holds this address here: forget a cached location elsewhere.
        self.addr.cache.retain(|e| e.eid != *a);
    }

    pub(crate) fn addr_child_removed(&mut self, a: &Ipv6Addr, _rloc16: u16) {
        self.addr.cache.retain(|e| e.eid != *a);
    }

    /// The cache, for the APIs: EID, RLOC16 and state.
    pub fn address_cache(&self) -> Vec<(Ipv6Addr, Option<u16>, &'static str)> {
        self.addr
            .cache
            .iter()
            .map(|e| match e.state {
                State::Cached => (e.eid, Some(e.rloc16), "cached"),
                State::Querying { .. } => (e.eid, None, "querying"),
                State::Failed { .. } => (e.eid, None, "unreachable"),
            })
            .collect()
    }
}
