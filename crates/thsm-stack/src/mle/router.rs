//! Being a router and the leader: advertisements, links with other routers, routes, router
//! IDs, partitions.

use super::tables::Neighbor;
use super::{INVALID_RLOC16, MAX_ROUTE_COST, MAX_ROUTER_ID, Rx, is_router_rloc16, rloc16_of, router_id_of};
use crate::node::{Event, Node, Role};
use crate::timer::TimerId;
use thsm_proto::ip6;
use thsm_proto::mle::{LeaderData, Route64, RouteEntry, command, tlv_type};
use thsm_proto::tlv::Writer;
use thsm_proto::tmf;

/// Trickle bounds of advertisements (OpenThread).
pub const ADV_INTERVAL_MIN_MS: u64 = 1000;
pub const ADV_INTERVAL_MAX_LOWER_MS: u64 = 12_000;
pub const ADV_INTERVAL_MAX_UPPER_MS: u64 = 32_000;
pub const ADV_INTERVAL_PER_NEIGHBOR_MS: u64 = 4000;
/// How often router state is checked (ageing, the leader's router timeouts).
pub const ROUTERS_CHECK_MS: u64 = 5000;

impl Node {
    // ---- Becoming a router -------------------------------------------------------------

    /// Starts the router functions after becoming a router or the leader.
    pub(crate) fn mle_router_started(&mut self) {
        self.mle.leader_heard = self.now;
        self.mle.id_sequence_at = self.now;
        self.mle_trickle_start();
        // Links with the routers around: one multicast Link Request.
        self.mle_send_link_request(None);
        self.timers.set(TimerId::Routers, self.now + ROUTERS_CHECK_MS);
        self.mle_check_restored_children();
        self.netdata_publish_local();
    }

    pub(crate) fn mle_trickle_start(&mut self) {
        let neighbors = self.mle.routers.iter().filter(|r| r.has_link()).count() as u64;
        let imax = (neighbors * ADV_INTERVAL_PER_NEIGHBOR_MS)
            .clamp(ADV_INTERVAL_MAX_LOWER_MS, ADV_INTERVAL_MAX_UPPER_MS);
        let r = self.rng.u32().into();
        let now = self.now;
        self.mle.trickle.start(now, ADV_INTERVAL_MIN_MS, imax, r);
        self.timers
            .set(TimerId::Advertisement, self.mle.trickle.deadline());
    }

    pub(crate) fn mle_trickle_reset(&mut self) {
        if !self.mle.role.is_router_or_leader() {
            return;
        }
        let r = self.rng.u32().into();
        let now = self.now;
        self.mle.trickle.reset(now, r);
        self.timers
            .set(TimerId::Advertisement, self.mle.trickle.deadline());
    }

    pub(crate) fn mle_advertisement_timer(&mut self) {
        if !self.mle.role.is_router_or_leader() {
            return;
        }
        let r = self.rng.u32().into();
        let now = self.now;
        if self.mle.trickle.fire(now, r) {
            self.mle_send_advertisement();
        }
        self.timers
            .set(TimerId::Advertisement, self.mle.trickle.deadline().max(now + 1));
    }

    fn mle_send_advertisement(&mut self) {
        let mut w = Writer::new();
        self.tlv_source_address(&mut w);
        self.tlv_leader_data(&mut w);
        w.tlv(tlv_type::ROUTE, &self.route64().bytes());
        self.mle_send(ip6::LINK_LOCAL_ALL_NODES, command::ADVERTISEMENT, &w.finish());
    }

    /// The Route TLV this router sends.
    pub(crate) fn route64(&self) -> Route64 {
        let me = router_id_of(self.mle.rloc16);
        let mut entries = Vec::new();
        for (id, r) in self.mle.routers.iter().enumerate() {
            if !r.allocated {
                continue;
            }
            let id = id as u8;
            if id == me {
                entries.push(RouteEntry {
                    router_id: id,
                    lq_out: 0,
                    lq_in: 0,
                    cost: 1,
                });
                continue;
            }
            let (lq_out, lq_in) = match &r.link {
                Some(l) => (l.lq_out, l.link.lq),
                None => (0, 0),
            };
            let cost = self
                .mle_route_cost(id)
                .filter(|c| *c < MAX_ROUTE_COST)
                .unwrap_or(0);
            entries.push(RouteEntry {
                router_id: id,
                lq_out,
                lq_in,
                cost,
            });
        }
        Route64 {
            id_sequence: self.mle.router_id_sequence,
            entries,
        }
    }

    /// The cost from this router to router `id` (direct or through the best next hop).
    pub(crate) fn mle_route_cost(&self, id: u8) -> Option<u8> {
        let r = self.mle.routers.get(usize::from(id))?;
        let direct = r.link.as_ref().map(|l| super::tables::link_cost(l.two_way_lq()));
        let via = r.next_hop.and_then(|nh| {
            let l = self.mle.routers.get(usize::from(nh))?.link.as_ref()?;
            Some(super::tables::link_cost(l.two_way_lq()).saturating_add(r.cost))
        });
        match (direct, via) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// The next hop's router ID towards router `id`.
    pub(crate) fn mle_next_hop(&self, id: u8) -> Option<u8> {
        let r = self.mle.routers.get(usize::from(id))?;
        let direct = r.link.as_ref().map(|l| super::tables::link_cost(l.two_way_lq()));
        let via = r.next_hop.and_then(|nh| {
            let l = self.mle.routers.get(usize::from(nh))?.link.as_ref()?;
            Some((
                nh,
                super::tables::link_cost(l.two_way_lq()).saturating_add(r.cost),
            ))
        });
        match (direct, via) {
            (Some(d), Some((nh, v))) if v < d => Some(nh),
            (Some(d), _) if d < MAX_ROUTE_COST => Some(id),
            (None, Some((nh, v))) if v < MAX_ROUTE_COST => Some(nh),
            _ => None,
        }
    }

    pub(crate) fn mle_leader_cost(&self) -> u8 {
        if self.mle.role == Role::Leader {
            return 0;
        }
        self.mle_route_cost(self.mle.leader_data.leader_router_id)
            .unwrap_or(MAX_ROUTE_COST)
    }

    /// Routes changed (a link appeared or went): advertise again soon.
    pub(crate) fn mle_routes_changed(&mut self) {
        self.mle_trickle_reset();
    }

    /// The leader's router mask from a Route TLV: allocated IDs. Whether one came or went.
    pub(crate) fn mle_apply_router_mask(&mut self, r: &Route64) -> bool {
        if self.mle.role == Role::Leader {
            return false;
        }
        let seq_newer =
            super::serial_gt(r.id_sequence, self.mle.router_id_sequence) || self.mle.role != Role::Router;
        if !seq_newer && r.id_sequence != self.mle.router_id_sequence {
            return false;
        }
        self.mle.router_id_sequence = r.id_sequence;
        let mut changed = false;
        for (id, e) in self.mle.routers.iter_mut().enumerate() {
            let alloc = r.has(id as u8);
            if !alloc {
                e.link = None;
                e.next_hop = None;
            }
            changed |= e.allocated != alloc;
            e.allocated = alloc;
        }
        changed
    }

    // ---- Advertisements ----------------------------------------------------------------

    pub(crate) fn mle_handle_advertisement(&mut self, rx: &Rx<'_>) {
        let (Some(src), Some(ld)) = (rx.tlvs.u16(tlv_type::SOURCE_ADDRESS), rx.tlvs.leader_data()) else {
            return;
        };
        let route = rx.tlvs.get(tlv_type::ROUTE).and_then(Route64::parse);
        if ld.partition_id != self.mle.leader_data.partition_id {
            self.mle_other_partition(&ld, route.as_ref(), src);
            return;
        }
        match self.mle.role {
            Role::Child => {
                // A child keeps its parent's view of the network data current.
                if self.mle.parent.as_ref().is_some_and(|p| p.ext == rx.ext) {
                    self.mle_check_netdata_version(rx, &ld);
                    if let Some(r) = &route {
                        self.mle_apply_router_mask(r);
                    }
                }
            }
            Role::Router | Role::Leader => {
                if !is_router_rloc16(src) {
                    return;
                }
                self.mle_child_became_router(&rx.ext, src);
                let Some(r) = route else { return };
                let id = router_id_of(src);
                if self.mle.role == Role::Router {
                    let changed = self.mle_apply_router_mask(&r);
                    if !self
                        .mle
                        .routers
                        .get(usize::from(router_id_of(self.mle.rloc16)))
                        .is_some_and(|e| e.allocated)
                    {
                        // The leader no longer has our router ID.
                        nlog!(self, info, "our router ID was released by the leader");
                        self.mle_become_detached();
                        return;
                    }
                    if changed {
                        self.mle_routes_changed();
                    }
                }
                if id == ld.leader_router_id
                    || r.entries
                        .iter()
                        .any(|e| e.router_id == ld.leader_router_id && e.cost > 0)
                {
                    self.mle.leader_heard = self.now;
                }
                // The leader's view of who is alive: the advertiser and what it reaches.
                let now = self.now;
                if let Some(e) = self.mle.routers.get_mut(usize::from(id)) {
                    e.last_seen = now;
                }
                for e in r.entries.iter().filter(|e| e.cost > 0) {
                    if let Some(x) = self.mle.routers.get_mut(usize::from(e.router_id)) {
                        x.last_seen = now;
                    }
                }
                self.mle_check_netdata_version(rx, &ld);
                let me = router_id_of(self.mle.rloc16);
                let Some(entry) = self.mle.routers.get_mut(usize::from(id)) else {
                    return;
                };
                if !entry.allocated {
                    return;
                }
                let has_link = entry.link.as_ref().is_some_and(|l| l.ext == rx.ext);
                if has_link {
                    if let Some(l) = &mut entry.link {
                        l.last_heard = self.now;
                        l.lq_out = r
                            .entries
                            .iter()
                            .find(|e| e.router_id == me)
                            .map_or(0, |e| e.lq_in);
                    }
                } else if !self.mle.pending_link_ext.iter().any(|(rid, _)| *rid == id) {
                    // A router we have no link with: ask for one.
                    if self.mle.pending_link_ext.len() >= 16 {
                        self.mle.pending_link_ext.remove(0);
                    }
                    self.mle.pending_link_ext.push((id, rx.ext));
                    self.mle_send_link_request_later(id);
                }
                // Its routes: our multi-hop routes through it.
                let mut changed = false;
                for e in &r.entries {
                    if e.router_id == me || e.router_id == id {
                        continue;
                    }
                    let Some(dst) = self.mle.routers.get_mut(usize::from(e.router_id)) else {
                        continue;
                    };
                    let cost = if e.cost == 0 { MAX_ROUTE_COST } else { e.cost };
                    match dst.next_hop {
                        Some(nh) if nh == id => {
                            if dst.cost != cost {
                                dst.cost = cost;
                                changed = true;
                            }
                            if cost >= MAX_ROUTE_COST {
                                dst.next_hop = None;
                            }
                        }
                        _ => {
                            if cost < MAX_ROUTE_COST && (dst.next_hop.is_none() || cost < dst.cost) {
                                dst.next_hop = Some(id);
                                dst.cost = cost;
                                changed = true;
                            }
                        }
                    }
                }
                if changed {
                    self.mle_routes_changed();
                }
            }
            _ => {}
        }
    }

    /// An advertisement from another partition: merge into it when it is better.
    fn mle_other_partition(&mut self, ld: &LeaderData, route: Option<&Route64>, _src: u16) {
        if !self.mle.role.is_attached()
            || matches!(self.mle.attach, super::attach::Attach::ParentRequest { .. })
        {
            return;
        }
        let their_routers = route.map_or(1, |r| r.entries.len());
        let our_routers = self.mle.routers.iter().filter(|r| r.allocated).count();
        let ours = &self.mle.leader_data;
        // Thread's comparison: a partition of more than one router beats a singleton; then the
        // higher weighting; then the higher partition ID.
        let theirs_singleton = their_routers <= 1;
        let ours_singleton = our_routers <= 1;
        let better = if theirs_singleton != ours_singleton {
            !theirs_singleton
        } else if ld.weighting != ours.weighting {
            ld.weighting > ours.weighting
        } else {
            ld.partition_id > ours.partition_id
        };
        if better {
            self.mle_attach_to_partition(*ld);
        }
    }

    // ---- Links -------------------------------------------------------------------------

    pub(crate) fn mle_handle_link_request(&mut self, rx: &Rx<'_>) {
        let (Some(challenge), Some(_ver)) =
            (rx.tlvs.get(tlv_type::CHALLENGE), rx.tlvs.u16(tlv_type::VERSION))
        else {
            return;
        };
        let src = rx.tlvs.u16(tlv_type::SOURCE_ADDRESS);
        if !self.mle.role.is_router_or_leader() {
            return;
        }
        if let Some(s) = src.filter(|s| is_router_rloc16(*s)) {
            self.mle_child_became_router(&rx.ext, s);
        }
        let ld = rx.tlvs.leader_data();
        if let Some(l) = &ld
            && l.partition_id != self.mle.leader_data.partition_id
        {
            return;
        }
        let requested = rx.tlvs.requested();
        let restoring = ld.is_none();
        if let Some(s) = src {
            if !is_router_rloc16(s) {
                return;
            }
            let id = router_id_of(s);
            if !self.mle.routers.get(usize::from(id)).is_some_and(|r| r.allocated) {
                return;
            }
        }
        let nf = self.noise_floor();
        let margin = self
            .mle
            .last_rx_link
            .map_or(0, |l| l.margin(nf).clamp(0, 255) as u8);
        let ours = self.new_challenge();
        let mut w = Writer::new();
        self.tlv_source_address(&mut w);
        self.tlv_leader_data(&mut w);
        w.tlv(tlv_type::RESPONSE, challenge);
        w.u8(tlv_type::LINK_MARGIN, margin);
        self.tlv_frame_counters(&mut w);
        self.tlv_version(&mut w);
        if requested.contains(&tlv_type::ROUTE) || restoring {
            w.tlv(tlv_type::ROUTE, &self.route64().bytes());
        }
        if requested.contains(&tlv_type::ADDRESS16)
            && let Some(s) = src
        {
            w.u16(tlv_type::ADDRESS16, s);
        }
        let have_link = src.is_some_and(|s| {
            self.mle.routers[usize::from(router_id_of(s))]
                .link
                .as_ref()
                .is_some_and(|l| l.ext == rx.ext)
        });
        let cmd = if have_link {
            command::LINK_ACCEPT
        } else {
            w.tlv(tlv_type::CHALLENGE, &ours);
            if let Some(s) = src {
                let id = router_id_of(s);
                self.mle.pending_link_ext.retain(|(r, _)| *r != id);
                self.mle.pending_link_ext.push((id, rx.ext));
                self.mle.link_accept_challenges.retain(|(e, _)| *e != rx.ext);
                if self.mle.link_accept_challenges.len() >= 16 {
                    self.mle.link_accept_challenges.remove(0);
                }
                self.mle.link_accept_challenges.push((rx.ext, ours));
            }
            command::LINK_ACCEPT_AND_REQUEST
        };
        let tlvs = w.finish();
        if rx.dst.is_multicast() {
            let j = self.random_u64(0, 1000);
            self.mle_send_later(
                j,
                super::DelayedKind::Send {
                    dst: rx.src,
                    command: cmd,
                    tlvs,
                },
            );
        } else {
            self.mle_send(rx.src, cmd, &tlvs);
        }
    }

    pub(crate) fn mle_handle_link_accept(&mut self, rx: &Rx<'_>) {
        let Some(resp) = rx.tlvs.get(tlv_type::RESPONSE) else {
            return;
        };
        let ok_ours = resp == self.mle.link_challenge;
        let ok_accept = self
            .mle
            .link_accept_challenges
            .iter()
            .any(|(e, c)| *e == rx.ext && c == resp);
        if !ok_ours && !ok_accept {
            return;
        }
        let (Some(src), Some(ld), Some(lfc)) = (
            rx.tlvs.u16(tlv_type::SOURCE_ADDRESS),
            rx.tlvs.leader_data(),
            rx.tlvs.u32(tlv_type::LINK_FRAME_COUNTER),
        ) else {
            return;
        };
        if !is_router_rloc16(src) {
            return;
        }
        // Restoring after a restart: the network still has our router ID.
        if let super::attach::Attach::RestoreRouter { .. } = self.mle.attach {
            let Some(route) = rx.tlvs.get(tlv_type::ROUTE).and_then(Route64::parse) else {
                return;
            };
            let me = router_id_of(self.mle.rloc16);
            if !route.has(me) {
                return;
            }
            self.mle.attach = super::attach::Attach::Idle;
            self.timers.stop(TimerId::Attach);
            self.mle.leader_data = ld;
            if ld.leader_router_id == me {
                // We were the partition's leader and still are: take the role back with the
                // router IDs as the routers know them and the network data a router holds
                // (OpenThread does the same after a leader's reset).
                self.mle.router_id_sequence = route.id_sequence;
                self.mle_apply_router_mask(&route);
                self.mle.previous_partition_id = Some(ld.partition_id);
                self.netdata_leader_restore(rx.tlvs.get(tlv_type::NETWORK_DATA));
                self.event(Event::PartitionChanged {
                    partition_id: ld.partition_id,
                });
                self.mle_set_role(Role::Leader);
                nlog!(
                    self,
                    info,
                    "leader role restored as {:04x} in partition {:08x}",
                    self.mle.rloc16,
                    ld.partition_id
                );
                self.mle_router_started();
                if self.netdata_leader_syncing() {
                    let mut w = Writer::new();
                    w.tlv(tlv_type::TLV_REQUEST, &[tlv_type::NETWORK_DATA]);
                    self.mle_send(rx.src, command::DATA_REQUEST, &w.finish());
                }
                return;
            }
            self.mle.router_id_sequence = route.id_sequence.wrapping_sub(1);
            self.mle_apply_router_mask(&route);
            if let Some(nd) = rx.tlvs.get(tlv_type::NETWORK_DATA) {
                self.netdata_set_from_leader(nd, ld.data_version, ld.stable_data_version);
            } else {
                // Fetched with the next Data Request.
                self.mle.leader_data.data_version = ld.data_version.wrapping_sub(1);
            }
            self.event(Event::PartitionChanged {
                partition_id: ld.partition_id,
            });
            self.mle_set_role(Role::Router);
            nlog!(self, info, "router role restored as {:04x}", self.mle.rloc16);
            self.mle_router_started();
            let mut w = Writer::new();
            w.tlv(tlv_type::TLV_REQUEST, &[tlv_type::NETWORK_DATA]);
            self.mle_send(rx.src, command::DATA_REQUEST, &w.finish());
        }
        if !self.mle.role.is_router_or_leader() || ld.partition_id != self.mle.leader_data.partition_id {
            return;
        }
        let id = router_id_of(src);
        let nf = self.noise_floor();
        let now = self.now;
        let margin = rx.tlvs.u8(tlv_type::LINK_MARGIN).unwrap_or(0);
        let Some(entry) = self.mle.routers.get_mut(usize::from(id)) else {
            return;
        };
        if !entry.allocated {
            return;
        }
        let mut nb = Neighbor::new(rx.ext, src, now);
        nb.version = rx.tlvs.u16(tlv_type::VERSION).unwrap_or(2);
        nb.key_sequence = rx.key_sequence;
        nb.mac_fc_rx = lfc;
        nb.mle_fc_rx = rx
            .tlvs
            .u32(tlv_type::MLE_FRAME_COUNTER)
            .unwrap_or(rx.frame_counter)
            .saturating_add(1);
        nb.lq_out = super::tables::link_quality(i16::from(margin));
        if let Some(l) = self.mle.last_rx_link {
            nb.link = l;
        }
        if nb.link.lq == 0 {
            nb.link.lq = super::tables::link_quality(nb.link.margin(nf)).max(1);
        }
        let added = entry.link.is_none();
        entry.link = Some(nb);
        self.mle_child_became_router(&rx.ext, src);
        self.mle.pending_link_ext.retain(|(r, _)| *r != id);
        self.mle.link_accept_challenges.retain(|(e, _)| *e != rx.ext);
        if added {
            nlog!(self, info, "link with router {id} ({:04x})", src);
            self.event(Event::RouterAdded { router_id: id });
            self.mle_routes_changed();
        }
        if id == ld.leader_router_id {
            self.mle.leader_heard = now;
        }
        // A Link Accept And Request wants our answer too.
        if rx.command == command::LINK_ACCEPT_AND_REQUEST
            && let Some(ch) = rx.tlvs.get(tlv_type::CHALLENGE)
        {
            let mut w = Writer::new();
            self.tlv_source_address(&mut w);
            self.tlv_leader_data(&mut w);
            w.tlv(tlv_type::RESPONSE, ch);
            let m = self
                .mle
                .last_rx_link
                .map_or(0, |l| l.margin(nf).clamp(0, 255) as u8);
            w.u8(tlv_type::LINK_MARGIN, m);
            self.tlv_frame_counters(&mut w);
            self.tlv_version(&mut w);
            self.mle_send(rx.src, command::LINK_ACCEPT, &w.finish());
        }
        self.mle_check_netdata_version(rx, &ld);
    }

    // ---- Ageing ------------------------------------------------------------------------

    pub(crate) fn mle_routers_timer(&mut self) {
        if !self.mle.role.is_router_or_leader() {
            return;
        }
        let now = self.now;
        let mut changed = false;
        for (id, r) in self.mle.routers.iter_mut().enumerate() {
            if let Some(l) = &r.link
                && now.saturating_sub(l.last_heard) > super::MAX_NEIGHBOR_AGE_MS
            {
                nlog!(self, info, "router {id} not heard: link dropped");
                r.link = None;
                changed = true;
            }
        }
        if self.mle.role == Role::Leader {
            // Routers nobody hears from any more lose their IDs.
            let me = router_id_of(self.mle.rloc16);
            let mut released = Vec::new();
            for (id, r) in self.mle.routers.iter().enumerate() {
                let id = id as u8;
                if id == me || !r.allocated {
                    continue;
                }
                if now.saturating_sub(r.last_seen) > super::MAX_LEADER_TO_ROUTER_TIMEOUT_MS {
                    released.push(id);
                }
            }
            for id in released {
                self.mle_release_router_id(id);
            }
            // The sign that the leader is there: other routers (OpenThread) leave a leader whose
            // sequence stands still for 120 s.
            if now.saturating_sub(self.mle.id_sequence_at) >= super::ID_SEQUENCE_PERIOD_MS {
                self.mle.id_sequence_at = now;
                self.mle.router_id_sequence = self.mle.router_id_sequence.wrapping_add(1);
            }
        } else if now.saturating_sub(self.mle.leader_heard) > super::NETWORK_ID_TIMEOUT_MS {
            // The leader is gone: start a partition of our own.
            nlog!(
                self,
                info,
                "leader not heard for {} s: forming a partition",
                super::NETWORK_ID_TIMEOUT_MS / 1000
            );
            self.mle_become_leader();
            return;
        }
        if changed {
            self.mle_routes_changed();
        }
        self.timers.set(TimerId::Routers, now + ROUTERS_CHECK_MS);
    }

    // ---- Router IDs (the leader) -------------------------------------------------------

    /// The leader gives out a router ID: the requested one when free, else the lowest.
    pub(crate) fn mle_allocate_router_id(&mut self, requested: Option<u8>) -> Option<u8> {
        let now = self.now;
        let active = self.mle.routers.iter().filter(|r| r.allocated).count();
        if active >= 32 {
            return None;
        }
        let free = |r: &super::tables::RouterEntry| !r.allocated && r.reuse_until <= now;
        let id = match requested {
            Some(id) if id <= MAX_ROUTER_ID && free(&self.mle.routers[usize::from(id)]) => id,
            _ => (0..=MAX_ROUTER_ID).find(|&i| free(&self.mle.routers[usize::from(i)]))?,
        };
        let e = &mut self.mle.routers[usize::from(id)];
        e.allocated = true;
        e.reuse_until = now;
        e.last_seen = now;
        e.link = None;
        e.next_hop = None;
        self.mle.router_id_sequence = self.mle.router_id_sequence.wrapping_add(1);
        self.mle_routes_changed();
        Some(id)
    }

    pub(crate) fn mle_release_router_id(&mut self, id: u8) {
        let now = self.now;
        let Some(e) = self.mle.routers.get_mut(usize::from(id)) else {
            return;
        };
        if !e.allocated {
            return;
        }
        e.allocated = false;
        e.link = None;
        e.next_hop = None;
        e.reuse_until = now + super::ROUTER_ID_REUSE_DELAY_MS;
        self.mle.router_id_sequence = self.mle.router_id_sequence.wrapping_add(1);
        self.netdata_remove_router(rloc16_of(id, 0));
        self.event(Event::RouterRemoved { router_id: id });
        self.mle_routes_changed();
    }

    /// A REED asks the leader for a router ID (TMF Address Solicit).
    pub(crate) fn mle_send_address_solicit(&mut self) {
        let Some(leader) = self.aloc(ip6::aloc::LEADER) else {
            return;
        };
        let mut w = Writer::new();
        w.tlv(tmf::tlv_type::EXT_MAC_ADDRESS, &self.ext_addr.0);
        let reason = if self.cfg.border_router {
            tmf::address_solicit_reason::BORDER_ROUTER_REQUEST
        } else {
            2 // too few routers
        };
        w.u8(tmf::tlv_type::STATUS, reason);
        if let Some(r) = self.mle.restore_rloc16.filter(|r| is_router_rloc16(*r)) {
            w.u16(tmf::tlv_type::RLOC16, r);
        }
        self.mle.solicit_pending = true;
        self.coap_request(
            leader,
            tmf::uri::ADDRESS_SOLICIT,
            w.finish(),
            crate::coap::Purpose::AddressSolicit,
        );
    }

    /// The leader's answer to our Address Solicit.
    pub(crate) fn mle_handle_address_solicit_response(&mut self, payload: Option<&[u8]>) {
        self.mle.solicit_pending = false;
        let Some(p) = payload else { return };
        let status = thsm_proto::tlv::find(p, tmf::tlv_type::STATUS).and_then(|v| v.first().copied());
        if status != Some(tmf::address_solicit_status::SUCCESS) {
            return;
        }
        let (Some(rloc), Some(mask)) = (
            thsm_proto::tlv::find(p, tmf::tlv_type::RLOC16).and_then(thsm_proto::tlv::be_u16),
            thsm_proto::tlv::find(p, tmf::tlv_type::ROUTER_MASK),
        ) else {
            return;
        };
        if self.mle.role != Role::Child || mask.len() < 9 {
            return;
        }
        let mut r = Route64 {
            id_sequence: mask[0],
            entries: Vec::new(),
        };
        for id in 0..=MAX_ROUTER_ID {
            if mask[1 + usize::from(id / 8)] & (0x80 >> (id % 8)) != 0 {
                r.entries.push(RouteEntry {
                    router_id: id,
                    lq_out: 0,
                    lq_in: 0,
                    cost: 0,
                });
            }
        }
        // Keep the parent as our first router neighbour.
        let parent = self.mle.parent.take();
        self.mle.router_id_sequence = r.id_sequence.wrapping_sub(1);
        self.mle_apply_router_mask(&r);
        self.mle_set_rloc16(rloc);
        if let Some(p) = parent
            && is_router_rloc16(p.rloc16)
            && let Some(e) = self.mle.routers.get_mut(usize::from(router_id_of(p.rloc16)))
        {
            e.link = Some(p);
        }
        self.timers.stop(TimerId::KeepAlive);
        self.timers.stop(TimerId::RouterSelection);
        nlog!(self, info, "became router {:04x}", rloc);
        self.mle_set_role(Role::Router);
        self.mle_router_started();
    }

    /// The leader handles an Address Solicit: a router ID, its RLOC16 and the router mask.
    pub(crate) fn mle_leader_address_solicit(&mut self, payload: &[u8]) -> Vec<u8> {
        let ext = thsm_proto::tlv::find(payload, tmf::tlv_type::EXT_MAC_ADDRESS);
        let requested = thsm_proto::tlv::find(payload, tmf::tlv_type::RLOC16)
            .and_then(thsm_proto::tlv::be_u16)
            .map(router_id_of);
        let mut w = Writer::new();
        if self.mle.role != Role::Leader || ext.is_none() {
            w.u8(
                tmf::tlv_type::STATUS,
                tmf::address_solicit_status::NO_ADDRESS_AVAILABLE,
            );
            return w.finish();
        }
        match self.mle_allocate_router_id(requested) {
            Some(id) => {
                w.u8(tmf::tlv_type::STATUS, tmf::address_solicit_status::SUCCESS);
                w.u16(tmf::tlv_type::RLOC16, rloc16_of(id, 0));
                w.tlv(tmf::tlv_type::ROUTER_MASK, &self.router_mask_bytes());
                self.event(Event::RouterAdded { router_id: id });
            }
            None => {
                w.u8(
                    tmf::tlv_type::STATUS,
                    tmf::address_solicit_status::NO_ADDRESS_AVAILABLE,
                );
            }
        }
        w.finish()
    }

    pub(crate) fn router_mask_bytes(&self) -> Vec<u8> {
        let mut mask = [0u8; 9];
        mask[0] = self.mle.router_id_sequence;
        for (id, r) in self.mle.routers.iter().enumerate() {
            if r.allocated {
                mask[1 + id / 8] |= 0x80 >> (id % 8);
            }
        }
        mask.to_vec()
    }

    pub(crate) fn mle_leader_address_release(&mut self, payload: &[u8]) {
        if self.mle.role != Role::Leader {
            return;
        }
        if let Some(r) =
            thsm_proto::tlv::find(payload, tmf::tlv_type::RLOC16).and_then(thsm_proto::tlv::be_u16)
            && is_router_rloc16(r)
            && r != self.mle.rloc16
        {
            self.mle_release_router_id(router_id_of(r));
        }
    }

    /// Info about routers for the APIs.
    pub fn routers_info(&self) -> Vec<RouterInfo> {
        let me = router_id_of(self.mle.rloc16);
        self.mle
            .routers
            .iter()
            .enumerate()
            .filter(|(_, r)| r.allocated)
            .map(|(id, r)| {
                let id = id as u8;
                RouterInfo {
                    router_id: id,
                    rloc16: rloc16_of(id, 0),
                    ext_address: if id == me {
                        Some(self.ext_addr.hex())
                    } else {
                        r.link.as_ref().map(|l| l.ext.hex())
                    },
                    is_self: id == me && self.mle.rloc16 != INVALID_RLOC16,
                    link: r.link.is_some(),
                    next_hop: self.mle_next_hop(id).map(|n| rloc16_of(n, 0)),
                    path_cost: if id == me {
                        Some(0)
                    } else {
                        self.mle_route_cost(id)
                    },
                    lq_in: r.link.as_ref().map(|l| l.link.lq),
                    lq_out: r.link.as_ref().map(|l| l.lq_out),
                    rssi: r.link.as_ref().and_then(|l| l.link.average_rssi()),
                    age_s: r
                        .link
                        .as_ref()
                        .map(|l| self.now.saturating_sub(l.last_heard) / 1000),
                    version: r.link.as_ref().map(|l| l.version),
                }
            })
            .collect()
    }
}

/// A router as the APIs show it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct RouterInfo {
    pub router_id: u8,
    pub rloc16: u16,
    pub ext_address: Option<String>,
    pub is_self: bool,
    pub link: bool,
    pub next_hop: Option<u16>,
    pub path_cost: Option<u8>,
    pub lq_in: Option<u8>,
    pub lq_out: Option<u8>,
    pub rssi: Option<i8>,
    pub age_s: Option<u64>,
    pub version: Option<u16>,
}
