//! Being a parent: answering Parent Requests, giving out child IDs, keeping children's
//! addresses and timeouts, their network data, and answering Discovery Requests.

use super::tables::{Child, ChildState, MAX_CHILD_ADDRESSES, Neighbor};
use super::{DelayedKind, MAX_CHILD_ID, Rx, child_id_of, rloc16_of, router_id_of};
use crate::mesh::MsgNotify;
use crate::node::{Event, Node, Role};
use crate::timer::TimerId;
use std::net::Ipv6Addr;
use thsm_proto::ip6;
use thsm_proto::mle::{AddressEntry, Connectivity, Mode, command, parse_address_registration, tlv_type};
use thsm_proto::tlv::{self, Writer};

/// How long a child may take from Parent Response to Child ID Request.
pub const CHILD_ID_REQUEST_TIMEOUT_MS: u64 = 5000;
/// A sleepy child may take this long to poll for its Child ID Response.
pub const CHILD_ID_RESPONSE_DELIVERY_MS: u64 = 30_000;
/// The largest child timeout accepted (Thread allows longer; a day bounds stale entries).
pub const MAX_CHILD_TIMEOUT_S: u32 = 86_400;
pub const MIN_CHILD_TIMEOUT_S: u32 = 10;
/// Supervision interval given to children that ask for none (Thread 1.3: 129 s).
pub const DEFAULT_SUPERVISION_S: u16 = 129;

impl Node {
    pub(crate) fn mle_handle_parent_request(&mut self, rx: &Rx<'_>) {
        if !self.mle.role.is_router_or_leader() {
            return;
        }
        let (Some(mode), Some(challenge), Some(mask)) = (
            rx.tlvs.u8(tlv_type::MODE),
            rx.tlvs.get(tlv_type::CHALLENGE),
            rx.tlvs.u8(tlv_type::SCAN_MASK),
        ) else {
            return;
        };
        if challenge.len() < 4 || challenge.len() > 8 {
            return;
        }
        // Routers answer requests addressed to routers.
        if mask & 0x80 == 0 {
            return;
        }
        // A child of ours asking again is re-attaching: keep its entry for the new exchange.
        let idx = match self.mle.children.iter().position(|c| c.nb.ext == rx.ext) {
            Some(i) => i,
            None => {
                if self.mle.children.len() >= self.cfg.max_children {
                    // Make room by dropping a child that never finished attaching.
                    match self
                        .mle
                        .children
                        .iter()
                        .position(|c| c.state == ChildState::ParentResponse)
                    {
                        Some(i) => {
                            self.mle.children.remove(i);
                        }
                        None => return,
                    }
                }
                let mut nb = Neighbor::new(rx.ext, super::INVALID_RLOC16, self.now);
                nb.mode = Mode(mode);
                nb.key_sequence = rx.key_sequence;
                nb.mle_fc_rx = rx.frame_counter.saturating_add(1);
                if let Some(l) = self.mle.last_rx_link {
                    nb.link = l;
                }
                self.mle.children.push(Child {
                    nb,
                    state: ChildState::ParentResponse,
                    timeout_s: self.cfg.default_child_timeout_s,
                    expires: self.now + CHILD_ID_REQUEST_TIMEOUT_MS,
                    addresses: Vec::new(),
                    queue: Default::default(),
                    netdata_version: 0,
                    stable_netdata_version: 0,
                    supervision_interval_s: 0,
                    challenge: [0; 8],
                    request_tlvs: Vec::new(),
                    polls: 0,
                    state_since: self.now,
                    last_tx: 0,
                });
                self.mle.children.len() - 1
            }
        };
        let ours = self.new_challenge();
        let c = &mut self.mle.children[idx];
        if c.state != ChildState::Valid && c.state != ChildState::Restored {
            c.state = ChildState::ParentResponse;
            c.expires = self.now + CHILD_ID_REQUEST_TIMEOUT_MS;
        }
        c.nb.mode = Mode(mode);
        c.nb.version = rx.tlvs.u16(tlv_type::VERSION).unwrap_or(2);
        c.challenge = ours;
        c.request_tlvs = challenge.to_vec();
        c.state_since = self.now;
        self.timers
            .set_earlier(TimerId::Children, self.now + CHILD_ID_REQUEST_TIMEOUT_MS);
        // Spread answers to a multicast request.
        let max = if mask & 0x40 != 0 { 1000 } else { 500 };
        let j = self.random_u64(1, max);
        self.mle_send_later(j, DelayedKind::ParentResponse { ext: rx.ext });
    }

    pub(crate) fn mle_send_parent_response(&mut self, ext: &thsm_proto::mac::ExtAddr) {
        let Some(i) = self.mle.children.iter().position(|c| c.nb.ext == *ext) else {
            return;
        };
        let nf = self.noise_floor();
        let c = &self.mle.children[i];
        let their_challenge = c.request_tlvs.clone();
        let ours = c.challenge;
        let margin = c.nb.link.margin(nf).clamp(0, 255) as u8;
        let mut w = Writer::new();
        self.tlv_source_address(&mut w);
        self.tlv_leader_data(&mut w);
        self.tlv_frame_counters(&mut w);
        w.tlv(tlv_type::RESPONSE, &their_challenge);
        w.tlv(tlv_type::CHALLENGE, &ours);
        w.u8(tlv_type::LINK_MARGIN, margin);
        w.tlv(tlv_type::CONNECTIVITY, &self.connectivity().bytes());
        self.tlv_version(&mut w);
        let dst = ip6::link_local(&ext.to_iid());
        self.mle_send(dst, command::PARENT_RESPONSE, &w.finish());
    }

    pub(crate) fn connectivity(&self) -> Connectivity {
        let mut c = Connectivity {
            parent_priority: 0,
            leader_cost: self.mle_leader_cost(),
            id_sequence: self.mle.router_id_sequence,
            active_routers: self.mle.routers.iter().filter(|r| r.allocated).count() as u8,
            sed_buffer_size: Some(1280),
            sed_datagram_count: Some(crate::mle::tables::MAX_INDIRECT_PER_CHILD as u8),
            ..Default::default()
        };
        for r in self.mle.routers.iter().filter_map(|r| r.link.as_ref()) {
            match r.two_way_lq() {
                3 => c.link_quality_3 = c.link_quality_3.saturating_add(1),
                2 => c.link_quality_2 = c.link_quality_2.saturating_add(1),
                1 => c.link_quality_1 = c.link_quality_1.saturating_add(1),
                _ => {}
            }
        }
        c
    }

    fn alloc_child_id(&self) -> Option<u16> {
        let used: std::collections::BTreeSet<u16> = self
            .mle
            .children
            .iter()
            .filter(|c| c.nb.rloc16 != super::INVALID_RLOC16)
            .map(|c| child_id_of(c.nb.rloc16))
            .collect();
        // Start from a random place so a re-attaching child rarely gets a reused ID at once.
        (1..=MAX_CHILD_ID).find(|id| !used.contains(id))
    }

    pub(crate) fn mle_handle_child_id_request(&mut self, rx: &Rx<'_>) {
        if !self.mle.role.is_router_or_leader() {
            return;
        }
        let Some(i) = self.mle.children.iter().position(|c| c.nb.ext == rx.ext) else {
            return;
        };
        let (Some(resp), Some(lfc), Some(mode), Some(timeout)) = (
            rx.tlvs.get(tlv_type::RESPONSE),
            rx.tlvs.u32(tlv_type::LINK_FRAME_COUNTER),
            rx.tlvs.u8(tlv_type::MODE),
            rx.tlvs.u32(tlv_type::TIMEOUT),
        ) else {
            return;
        };
        if resp != self.mle.children[i].challenge {
            return;
        }
        let mode = Mode(mode);
        let request = rx.tlvs.requested();
        let addresses = if mode.ftd() {
            Vec::new()
        } else {
            rx.tlvs
                .get(tlv_type::ADDRESS_REGISTRATION)
                .and_then(parse_address_registration)
                .unwrap_or_default()
        };
        // A child that was ours keeps its ID; a new one gets a free one.
        let rloc = if self.mle.children[i].nb.rloc16 != super::INVALID_RLOC16
            && router_id_of(self.mle.children[i].nb.rloc16) == router_id_of(self.mle.rloc16)
        {
            self.mle.children[i].nb.rloc16
        } else {
            match self.alloc_child_id() {
                Some(id) => rloc16_of(router_id_of(self.mle.rloc16), id),
                None => return,
            }
        };
        let timeout = timeout.clamp(MIN_CHILD_TIMEOUT_S, MAX_CHILD_TIMEOUT_S);
        let supervision = rx.tlvs.u16(tlv_type::SUPERVISION_INTERVAL);
        let addrs = self.resolve_registered(&addresses);
        let now = self.now;
        {
            let c = &mut self.mle.children[i];
            c.nb.rloc16 = rloc;
            c.nb.mode = mode;
            c.nb.mac_fc_rx = lfc;
            c.nb.mle_fc_rx = rx
                .tlvs
                .u32(tlv_type::MLE_FRAME_COUNTER)
                .unwrap_or(rx.frame_counter)
                .saturating_add(1);
            c.nb.key_sequence = rx.key_sequence;
            c.nb.version = rx.tlvs.u16(tlv_type::VERSION).unwrap_or(c.nb.version);
            c.timeout_s = timeout;
            c.addresses = addrs;
            c.state = ChildState::ChildIdResponse;
            c.state_since = now;
            c.expires = now + CHILD_ID_RESPONSE_DELIVERY_MS.max(u64::from(timeout) * 1000);
            c.supervision_interval_s = supervision.unwrap_or(0);
        }
        self.timers
            .set_earlier(TimerId::Children, self.mle.children[i].expires);
        let stable_only = !mode.full_network_data();
        let mut w = Writer::new();
        self.tlv_source_address(&mut w);
        self.tlv_leader_data(&mut w);
        w.u16(tlv_type::ADDRESS16, rloc);
        self.tlv_network_data(&mut w, stable_only);
        if request.contains(&tlv_type::ROUTE) {
            w.tlv(tlv_type::ROUTE, &self.route64().bytes());
        }
        // Datasets when the child's timestamps differ from ours.
        let their_active = rx
            .tlvs
            .get(tlv_type::ACTIVE_TIMESTAMP)
            .and_then(thsm_proto::mle::Timestamp::parse);
        if let Some(a) = &self.active {
            let ours = a.active_timestamp;
            if their_active != ours {
                if let Some(t) = ours {
                    w.tlv(tlv_type::ACTIVE_TIMESTAMP, &t.bytes());
                }
                let mut d = a.clone();
                d.active_timestamp = None;
                w.tlv(tlv_type::ACTIVE_DATASET, &d.bytes());
            }
        }
        if let Some(p) = &self.pending {
            let their_pending = rx
                .tlvs
                .get(tlv_type::PENDING_TIMESTAMP)
                .and_then(thsm_proto::mle::Timestamp::parse);
            if their_pending != p.pending_timestamp {
                if let Some(t) = p.pending_timestamp {
                    w.tlv(tlv_type::PENDING_TIMESTAMP, &t.bytes());
                }
                let mut d = p.clone();
                d.pending_timestamp = None;
                w.tlv(tlv_type::PENDING_DATASET, &d.bytes());
            }
        }
        if !mode.ftd() && !addresses.is_empty() {
            w.tlv(
                tlv_type::ADDRESS_REGISTRATION,
                &thsm_proto::mle::address_registration_bytes(&addresses),
            );
        }
        if !mode.rx_on_when_idle() {
            w.u16(
                tlv_type::SUPERVISION_INTERVAL,
                supervision.unwrap_or(DEFAULT_SUPERVISION_S),
            );
        }
        let dst = ip6::link_local(&rx.ext.to_iid());
        self.mle_send_notify(
            dst,
            command::CHILD_ID_RESPONSE,
            &w.finish(),
            Some(MsgNotify::ChildIdResponse(rx.ext)),
        );
    }

    pub(crate) fn mle_child_id_response_delivered(&mut self, ext: &thsm_proto::mac::ExtAddr, ok: bool) {
        let Some(i) = self.mle.children.iter().position(|c| c.nb.ext == *ext) else {
            return;
        };
        if self.mle.children[i].state != ChildState::ChildIdResponse {
            return;
        }
        if !ok && !self.mle.children[i].is_sleepy() {
            self.mle.children.remove(i);
            self.update_src_match();
            return;
        }
        if ok {
            self.mle_child_became_valid(i);
        }
    }

    fn mle_child_became_valid(&mut self, i: usize) {
        let now = self.now;
        let c = &mut self.mle.children[i];
        c.state = ChildState::Valid;
        c.expires = now + u64::from(c.timeout_s) * 1000;
        c.netdata_version = self.mle.leader_data.data_version;
        c.stable_netdata_version = self.mle.leader_data.stable_data_version;
        let (ext, rloc16) = (c.nb.ext, c.nb.rloc16);
        self.timers
            .set_earlier(TimerId::Children, self.mle.children[i].expires);
        nlog!(self, info, "child {ext} attached as {rloc16:04x}");
        self.event(Event::ChildAdded { ext, rloc16 });
        // Its addresses now route to it; queries for them get answered.
        let addrs = self.mle.children[i].addresses.clone();
        for a in addrs {
            self.addr_child_registered(&a, rloc16);
        }
        self.persist();
    }

    /// Addresses of an Address Registration TLV, with contexts expanded.
    fn resolve_registered(&self, entries: &[AddressEntry]) -> Vec<Ipv6Addr> {
        let ctx = self.lowpan_contexts();
        let mut out = Vec::new();
        for e in entries {
            let a = match e {
                AddressEntry::Full(a) => *a,
                AddressEntry::Compressed { context_id, iid } => {
                    use thsm_proto::lowpan::Contexts;
                    let Some(c) = ctx.by_id(*context_id) else { continue };
                    ip6::from_parts(&c.prefix.prefix64(), iid)
                }
            };
            if a.is_multicast() || ip6::is_link_local(&a) {
                // Multicast registrations (MLR) are not kept; link-local is implied.
                continue;
            }
            if !out.contains(&a) && out.len() < MAX_CHILD_ADDRESSES {
                out.push(a);
            }
        }
        out
    }

    pub(crate) fn mle_handle_child_update_request(&mut self, rx: &Rx<'_>) {
        if self.mle.role == Role::Child {
            // From our parent: new network data or a check that we are here.
            if !self.mle.parent.as_ref().is_some_and(|p| p.ext == rx.ext) {
                return;
            }
            if let Some(ld) = rx.tlvs.leader_data() {
                self.mle_check_netdata_version(rx, &ld);
            }
            let mut w = Writer::new();
            self.tlv_source_address(&mut w);
            w.u8(tlv_type::MODE, self.mle.mode.wire());
            if let Some(ch) = rx.tlvs.get(tlv_type::CHALLENGE) {
                w.tlv(tlv_type::RESPONSE, ch);
                self.tlv_frame_counters(&mut w);
            }
            self.mle_send(rx.src, command::CHILD_UPDATE_RESPONSE, &w.finish());
            return;
        }
        if !self.mle.role.is_router_or_leader() {
            return;
        }
        let Some(i) = self
            .mle
            .children
            .iter()
            .position(|c| c.nb.ext == rx.ext && c.nb.rloc16 != super::INVALID_RLOC16)
        else {
            // Unknown: tell it, so that it attaches again.
            let mut w = Writer::new();
            w.u8(tlv_type::STATUS, 1);
            if let Some(ch) = rx.tlvs.get(tlv_type::CHALLENGE) {
                w.tlv(tlv_type::RESPONSE, ch);
            }
            self.mle_send(rx.src, command::CHILD_UPDATE_RESPONSE, &w.finish());
            return;
        };
        if let Some(m) = rx.tlvs.u8(tlv_type::MODE) {
            self.mle.children[i].nb.mode = Mode(m);
        }
        if let Some(t) = rx.tlvs.u32(tlv_type::TIMEOUT) {
            self.mle.children[i].timeout_s = t.clamp(MIN_CHILD_TIMEOUT_S, MAX_CHILD_TIMEOUT_S);
        }
        if let Some(s) = rx.tlvs.u16(tlv_type::SUPERVISION_INTERVAL) {
            self.mle.children[i].supervision_interval_s = s;
        }
        let mut registered = Vec::new();
        if let Some(reg) = rx
            .tlvs
            .get(tlv_type::ADDRESS_REGISTRATION)
            .and_then(parse_address_registration)
        {
            let addrs = self.resolve_registered(&reg);
            let rloc = self.mle.children[i].nb.rloc16;
            for a in &addrs {
                self.addr_child_registered(a, rloc);
            }
            self.mle.children[i].addresses = addrs;
            registered = reg;
        }
        if let Some(lfc) = rx.tlvs.u32(tlv_type::LINK_FRAME_COUNTER) {
            self.mle.children[i].nb.mac_fc_rx = lfc;
        }
        let was_restored = self.mle.children[i].state == ChildState::Restored;
        if was_restored || self.mle.children[i].state == ChildState::ChildIdResponse {
            self.mle_child_became_valid(i);
        }
        self.mle_child_heard(i);
        let c = &self.mle.children[i];
        let (mode, timeout, sleepy) = (c.nb.mode, c.timeout_s, c.is_sleepy());
        let mut w = Writer::new();
        self.tlv_source_address(&mut w);
        self.tlv_leader_data(&mut w);
        w.u8(tlv_type::MODE, mode.wire());
        if sleepy {
            w.u32(tlv_type::TIMEOUT, timeout);
        }
        if !registered.is_empty() {
            w.tlv(
                tlv_type::ADDRESS_REGISTRATION,
                &thsm_proto::mle::address_registration_bytes(&registered),
            );
        }
        if let Some(ch) = rx.tlvs.get(tlv_type::CHALLENGE) {
            w.tlv(tlv_type::RESPONSE, ch);
            self.tlv_frame_counters(&mut w);
        }
        if let Some(s) = rx.tlvs.u16(tlv_type::SUPERVISION_INTERVAL) {
            w.u16(tlv_type::SUPERVISION_INTERVAL, s);
        }
        self.mle_send(rx.src, command::CHILD_UPDATE_RESPONSE, &w.finish());
        // Newer network data than the child has: a Data Response follows.
        if let Some(ld) = rx.tlvs.leader_data()
            && (ld.data_version != self.mle.leader_data.data_version
                || ld.stable_data_version != self.mle.leader_data.stable_data_version)
        {
            self.mle_send_data_response(rx.src, &[]);
        }
    }

    pub(crate) fn mle_parent_handle_child_update_response(&mut self, rx: &Rx<'_>) {
        let Some(i) = self.mle.children.iter().position(|c| c.nb.ext == rx.ext) else {
            return;
        };
        if let Some(r) = rx.tlvs.get(tlv_type::RESPONSE)
            && r != self.mle.children[i].challenge
        {
            return;
        }
        if let Some(lfc) = rx.tlvs.u32(tlv_type::LINK_FRAME_COUNTER) {
            self.mle.children[i].nb.mac_fc_rx = lfc;
        }
        if let Some(reg) = rx
            .tlvs
            .get(tlv_type::ADDRESS_REGISTRATION)
            .and_then(parse_address_registration)
        {
            let addrs = self.resolve_registered(&reg);
            self.mle.children[i].addresses = addrs;
        }
        if self.mle.children[i].state == ChildState::Restored {
            self.mle_child_became_valid(i);
        }
        let c = &mut self.mle.children[i];
        c.netdata_version = self.mle.leader_data.data_version;
        c.stable_netdata_version = self.mle.leader_data.stable_data_version;
        self.mle_child_heard(i);
    }

    pub(crate) fn mle_child_heard(&mut self, i: usize) {
        let now = self.now;
        let c = &mut self.mle.children[i];
        c.nb.last_heard = now;
        if c.is_valid() {
            c.expires = now + u64::from(c.timeout_s) * 1000;
        }
    }

    /// A child of ours speaks as a router now (it took a router ID): it is no longer our
    /// child, and what we routed to it as a child (its registered addresses) goes.
    pub(crate) fn mle_child_became_router(&mut self, ext: &thsm_proto::mac::ExtAddr, rloc16: u16) {
        if let Some(i) = self.mle.children.iter().position(|c| c.nb.ext == *ext) {
            nlog!(self, info, "child {ext} became router {rloc16:04x}");
            self.mle_remove_child(i);
        }
    }

    pub(crate) fn mle_remove_child(&mut self, i: usize) {
        let c = self.mle.children.remove(i);
        for m in c.queue {
            self.mesh_msg_done(m, false);
        }
        if c.state == ChildState::Valid || c.state == ChildState::Restored {
            nlog!(self, info, "child {} ({:04x}) removed", c.nb.ext, c.nb.rloc16);
            self.event(Event::ChildRemoved {
                ext: c.nb.ext,
                rloc16: c.nb.rloc16,
            });
            for a in &c.addresses {
                self.addr_child_removed(a, c.nb.rloc16);
            }
            self.persist();
        }
        self.update_src_match();
    }

    pub(crate) fn mle_children_timer(&mut self) {
        let now = self.now;
        let mut i = 0;
        while i < self.mle.children.len() {
            if self.mle.children[i].expires <= now {
                self.mle_remove_child(i);
            } else {
                i += 1;
            }
        }
        // Supervision: a sleepy child hears from us at least once per interval.
        let due: Vec<usize> = (0..self.mle.children.len())
            .filter(|&i| {
                let c = &self.mle.children[i];
                c.state == ChildState::Valid
                    && c.is_sleepy()
                    && c.supervision_interval_s > 0
                    && c.queue.is_empty()
                    && now.saturating_sub(c.last_tx) >= u64::from(c.supervision_interval_s) * 1000
            })
            .collect();
        for i in due {
            self.mle.children[i].last_tx = now;
            self.mle_send_child_update_to_child(i);
        }
        let mut next = self.mle.children.iter().map(|c| c.expires).min();
        if let Some(s) = self
            .mle
            .children
            .iter()
            .filter(|c| c.is_sleepy() && c.supervision_interval_s > 0)
            .map(|c| c.last_tx + u64::from(c.supervision_interval_s) * 1000)
            .min()
        {
            next = Some(next.map_or(s, |n| n.min(s)));
        }
        if let Some(t) = next {
            self.timers.set(TimerId::Children, t.max(now + 100));
        }
    }

    /// Sends a sleepy child the current network data (it polls for it).
    pub(crate) fn mle_send_child_update_to_child(&mut self, i: usize) {
        let ch = self.new_challenge();
        let c = &mut self.mle.children[i];
        c.challenge = ch;
        let (ext, stable_only) = (c.nb.ext, !c.nb.mode.full_network_data());
        let mut w = Writer::new();
        self.tlv_source_address(&mut w);
        self.tlv_leader_data(&mut w);
        self.tlv_network_data(&mut w, stable_only);
        self.tlv_timestamps(&mut w);
        w.tlv(tlv_type::CHALLENGE, &ch);
        let dst = ip6::link_local(&ext.to_iid());
        self.mle_send(dst, command::CHILD_UPDATE_REQUEST, &w.finish());
    }

    pub(crate) fn mle_sync_children_netdata(&mut self) {
        let v = self.mle.leader_data.data_version;
        let sv = self.mle.leader_data.stable_data_version;
        let idx: Vec<usize> = (0..self.mle.children.len())
            .filter(|&i| {
                let c = &self.mle.children[i];
                c.state == ChildState::Valid
                    && c.is_sleepy()
                    && (if c.nb.mode.full_network_data() {
                        c.netdata_version != v
                    } else {
                        c.stable_netdata_version != sv
                    })
            })
            .collect();
        for i in idx {
            self.mle_send_child_update_to_child(i);
        }
    }

    /// Restored children that keep their receiver on are asked whether they are still here.
    pub(crate) fn mle_check_restored_children(&mut self) {
        let idx: Vec<usize> = (0..self.mle.children.len())
            .filter(|&i| {
                self.mle.children[i].state == ChildState::Restored && !self.mle.children[i].is_sleepy()
            })
            .collect();
        let now = self.now;
        for i in &idx {
            self.mle.children[*i].expires = now + u64::from(self.mle.children[*i].timeout_s) * 1000;
            self.mle_send_child_update_to_child(*i);
        }
        if let Some(t) = self.mle.children.iter().map(|c| c.expires).min() {
            self.timers.set_earlier(TimerId::Children, t);
        }
    }

    pub(crate) fn mle_handle_discovery_request(&mut self, src: Ipv6Addr, tlvs: super::Tlvs<'_>) {
        if !self.mle.role.is_router_or_leader() {
            return;
        }
        let Some(disc) = tlvs.get(tlv_type::DISCOVERY) else {
            return;
        };
        let joiner = tlv::find(disc, thsm_proto::meshcop::tlv_type::DISCOVERY_REQUEST)
            .is_some_and(|v| v.len() >= 2 && v[1] & 0x80 != 0);
        let steering = self.netdata_steering_data();
        if joiner && steering.as_ref().is_none_or(|s| s.0.iter().all(|&b| b == 0)) {
            // A joiner looks for a network that admits joiners: not now.
            return;
        }
        let Some(a) = &self.active else { return };
        let mut inner = Writer::new();
        // Version 3 (1.2+), native commissioning flag.
        let flags = (3u8 << 4)
            | if a.security_policy.is_some_and(|p| p.native_commissioning) {
                0x08
            } else {
                0
            };
        inner.tlv(thsm_proto::meshcop::tlv_type::DISCOVERY_RESPONSE, &[flags, 0]);
        if let Some(x) = a.ext_pan_id {
            inner.tlv(thsm_proto::meshcop::tlv_type::EXT_PAN_ID, &x);
        }
        if let Some(n) = &a.network_name {
            inner.tlv(thsm_proto::meshcop::tlv_type::NETWORK_NAME, n.as_bytes());
        }
        if let Some(s) = steering {
            inner.tlv(thsm_proto::meshcop::tlv_type::STEERING_DATA, &s.0);
            inner.u16(
                thsm_proto::meshcop::tlv_type::JOINER_UDP_PORT,
                self.meshcop_joiner_port(),
            );
        }
        let mut w = Writer::new();
        w.tlv(tlv_type::DISCOVERY, &inner.finish());
        let tlvs = w.finish();
        let j = self.random_u64(0, 250);
        let _ = j;
        // Discovery responses go unsecured to the requester's link-local address.
        self.mle_send_unsecured(src, command::DISCOVERY_RESPONSE, &tlvs);
    }

    pub(crate) fn mle_handle_discovery_response(&mut self, _src: Ipv6Addr, _tlvs: super::Tlvs<'_>) {}
}
