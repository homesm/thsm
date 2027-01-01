//! Attaching: taking back a router role after a restart, finding a parent (two rounds of
//! Parent Requests), the Child ID exchange, the child's keep-alive, and forming a partition
//! as its leader when nobody answers.

use super::tables::Neighbor;
use super::{DelayedKind, INVALID_RLOC16, MAX_ROUTER_ID, Rx, is_router_rloc16, rloc16_of, router_id_of};
use crate::node::{Event, Node, Role};
use crate::timer::TimerId;
use thsm_proto::ip6;
use thsm_proto::mle::{Connectivity, LeaderData, Mode, Route64, command, tlv_type};
use thsm_proto::tlv::Writer;

/// Parent Request to routers, then to routers and REEDs (OpenThread's timings).
pub const PARENT_REQUEST_ROUTER_TIMEOUT_MS: u64 = 750;
pub const PARENT_REQUEST_REED_TIMEOUT_MS: u64 = 1250;
pub const CHILD_ID_RESPONSE_TIMEOUT_MS: u64 = 1250;
pub const MAX_CHILD_ID_REQUESTS: u8 = 3;
/// Link Requests sent to take back a router role after a restart.
pub const RESTORE_LINK_REQUESTS: u8 = 3;
pub const LINK_REQUEST_TIMEOUT_MS: u64 = 2000;
/// A child's keep-alive to its parent (rx-on child), and attempts before re-attaching.
pub const CHILD_KEEP_ALIVE_MS: u64 = 60_000;
pub const MAX_KEEP_ALIVE_ATTEMPTS: u8 = 4;
/// Attach cycles without a parent before a router-eligible node forms its own partition.
pub const ATTACH_CYCLES_BEFORE_LEADER: u8 = 1;
/// Backoff between attach cycles once attached elsewhere fails (a non-forming node).
pub const ATTACH_BACKOFF_MS: u64 = 16_000;

#[derive(Clone, Debug)]
pub struct Candidate {
    pub nb: Neighbor,
    pub leader_data: LeaderData,
    pub connectivity: Connectivity,
    /// The link margin it measured for us.
    pub their_margin: u8,
    /// Its challenge, which the Child ID Request answers.
    pub challenge: Vec<u8>,
}

impl Candidate {
    fn two_way_margin(&self, ours: u8) -> u8 {
        ours.min(self.their_margin)
    }
}

#[derive(Clone, Debug)]
pub enum Attach {
    Idle,
    RestoreRouter {
        attempts: u8,
    },
    ParentRequest {
        round: u8,
        cycle: u8,
        best: Option<Box<Candidate>>,
        challenge: [u8; 8],
        better_partition: Option<LeaderData>,
    },
    ChildIdRequest {
        cand: Box<Candidate>,
        attempts: u8,
        cycle: u8,
        /// The partition being merged into, as in `ParentRequest`.
        better_partition: Option<LeaderData>,
    },
}

impl Node {
    pub(crate) fn mle_attach_start(&mut self, first: bool) {
        self.mle.counters.attach_attempts += 1;
        let restore = self.mle.restore_rloc16.filter(|r| *r != INVALID_RLOC16);
        if first
            && let Some(r) = restore
            && is_router_rloc16(r)
            && matches!(self.mle.restore_role.as_deref(), Some("router" | "leader"))
        {
            // Take the router ID back from the neighbours that still know us.
            self.mle_set_rloc16(r);
            self.mle.attach = Attach::RestoreRouter { attempts: 0 };
            self.mle_send_link_request(None);
            self.timers
                .set(TimerId::Attach, self.now + LINK_REQUEST_TIMEOUT_MS);
            return;
        }
        self.mle_set_rloc16(INVALID_RLOC16);
        let j = self.random_u64(0, 50);
        self.mle.attach = Attach::ParentRequest {
            round: 0,
            cycle: 0,
            best: None,
            challenge: [0; 8],
            better_partition: None,
        };
        self.timers.set(TimerId::Attach, self.now + j);
    }

    /// Attach to a better partition heard (partition merge).
    pub(crate) fn mle_attach_to_partition(&mut self, ld: LeaderData) {
        nlog!(
            self,
            info,
            "better partition {:08x} heard: attaching to it",
            ld.partition_id
        );
        self.timers.stop(TimerId::Advertisement);
        self.mle.attach = Attach::ParentRequest {
            round: 0,
            cycle: 0,
            best: None,
            challenge: [0; 8],
            better_partition: Some(ld),
        };
        self.timers.set(TimerId::Attach, self.now + 10);
    }

    pub(crate) fn mle_attach_timer(&mut self) {
        let state = std::mem::replace(&mut self.mle.attach, Attach::Idle);
        match state {
            Attach::Idle => {}
            Attach::RestoreRouter { attempts } => {
                if attempts + 1 < RESTORE_LINK_REQUESTS {
                    self.mle.attach = Attach::RestoreRouter {
                        attempts: attempts + 1,
                    };
                    self.mle_send_link_request(None);
                    self.timers
                        .set(TimerId::Attach, self.now + LINK_REQUEST_TIMEOUT_MS);
                } else {
                    // Nobody remembers us: find a parent, or form.
                    self.mle_set_rloc16(INVALID_RLOC16);
                    self.mle.attach = Attach::ParentRequest {
                        round: 0,
                        cycle: 0,
                        best: None,
                        challenge: [0; 8],
                        better_partition: None,
                    };
                    self.timers.set(TimerId::Attach, self.now + 1);
                }
            }
            Attach::ParentRequest {
                round,
                cycle,
                best,
                challenge: _,
                better_partition,
            } => {
                if round > 0
                    && let Some(c) = best.filter(|_| round >= 1)
                    && (round >= 2 || is_router_rloc16(c.nb.rloc16))
                {
                    self.mle_send_child_id_request(*c, 0, cycle, better_partition);
                    return;
                }
                if round >= 2 {
                    // No parent in either round.
                    let partitioned = better_partition.is_some();
                    if partitioned
                        && self.mle.leader_data.partition_id != 0
                        && self.mle.rloc16 != INVALID_RLOC16
                    {
                        // We were merging: stay where we are.
                        self.mle_resume_after_failed_merge();
                        return;
                    }
                    if self.cfg.router_eligible && cycle + 1 >= ATTACH_CYCLES_BEFORE_LEADER {
                        self.mle_become_leader();
                        return;
                    }
                    self.mle.attach = Attach::ParentRequest {
                        round: 0,
                        cycle: cycle + 1,
                        best: None,
                        challenge: [0; 8],
                        better_partition,
                    };
                    self.timers.set(TimerId::Attach, self.now + ATTACH_BACKOFF_MS);
                    return;
                }
                let challenge = self.new_challenge();
                let routers_only = round == 0;
                self.mle_send_parent_request(routers_only, &challenge);
                let wait = if routers_only {
                    PARENT_REQUEST_ROUTER_TIMEOUT_MS
                } else {
                    PARENT_REQUEST_REED_TIMEOUT_MS
                };
                self.mle.attach = Attach::ParentRequest {
                    round: round + 1,
                    cycle,
                    best: None,
                    challenge,
                    better_partition,
                };
                self.timers.set(TimerId::Attach, self.now + wait);
            }
            Attach::ChildIdRequest {
                cand,
                attempts,
                cycle,
                better_partition,
            } => {
                if attempts + 1 < MAX_CHILD_ID_REQUESTS {
                    self.mle_send_child_id_request(*cand, attempts + 1, cycle, better_partition);
                    return;
                }
                // The parent answered the Parent Request but never the Child ID Request (a
                // router-eligible child whose leader has gone cannot become a router to take
                // us): as when nobody answered, as OpenThread's reattach does.
                if better_partition.is_some()
                    && self.mle.leader_data.partition_id != 0
                    && self.mle.rloc16 != INVALID_RLOC16
                {
                    self.mle_resume_after_failed_merge();
                    return;
                }
                if self.cfg.router_eligible && cycle + 1 >= ATTACH_CYCLES_BEFORE_LEADER {
                    self.mle_become_leader();
                    return;
                }
                self.mle.attach = Attach::ParentRequest {
                    round: 0,
                    cycle: cycle + 1,
                    best: None,
                    challenge: [0; 8],
                    better_partition: None,
                };
                self.timers.set(TimerId::Attach, self.now + 100);
            }
        }
    }

    fn mle_resume_after_failed_merge(&mut self) {
        self.mle.attach = Attach::Idle;
        if self.mle.role.is_router_or_leader() {
            self.mle_trickle_start();
        }
    }

    fn mle_send_parent_request(&mut self, routers_only: bool, challenge: &[u8; 8]) {
        let mut w = Writer::new();
        w.u8(tlv_type::MODE, self.mle.mode.wire());
        w.tlv(tlv_type::CHALLENGE, challenge);
        w.u8(tlv_type::SCAN_MASK, if routers_only { 0x80 } else { 0xc0 });
        self.tlv_version(&mut w);
        self.mle_send(ip6::LINK_LOCAL_ALL_ROUTERS, command::PARENT_REQUEST, &w.finish());
    }

    pub(crate) fn mle_handle_parent_response(&mut self, rx: &Rx<'_>) {
        let Attach::ParentRequest {
            round,
            challenge,
            better_partition,
            ..
        } = &self.mle.attach
        else {
            return;
        };
        let (round, challenge, better) = (*round, *challenge, *better_partition);
        if rx.tlvs.get(tlv_type::RESPONSE) != Some(&challenge[..]) {
            return;
        }
        let (Some(src), Some(ld), Some(conn), Some(margin), Some(their_challenge), Some(lfc)) = (
            rx.tlvs.u16(tlv_type::SOURCE_ADDRESS),
            rx.tlvs.leader_data(),
            rx.tlvs.get(tlv_type::CONNECTIVITY).and_then(Connectivity::parse),
            rx.tlvs.u8(tlv_type::LINK_MARGIN),
            rx.tlvs.get(tlv_type::CHALLENGE),
            rx.tlvs.u32(tlv_type::LINK_FRAME_COUNTER),
        ) else {
            return;
        };
        if let Some(b) = better
            && ld.partition_id != b.partition_id
        {
            return;
        }
        if round == 1 && !is_router_rloc16(src) {
            return;
        }
        let nf = self.noise_floor();
        let mut nb = Neighbor::new(rx.ext, src, self.now);
        nb.version = rx.tlvs.u16(tlv_type::VERSION).unwrap_or(2);
        nb.key_sequence = rx.key_sequence;
        nb.mle_fc_rx = rx
            .tlvs
            .u32(tlv_type::MLE_FRAME_COUNTER)
            .unwrap_or(rx.frame_counter)
            .saturating_add(1);
        nb.mac_fc_rx = lfc;
        if let Some(l) = self.neighbor_link_snapshot(&rx.mac_src) {
            nb.link = l;
        }
        let our_margin = nb.link.margin(nf).clamp(0, 255) as u8;
        let cand = Candidate {
            nb,
            leader_data: ld,
            connectivity: conn,
            their_margin: margin,
            challenge: their_challenge.to_vec(),
        };
        let better_than = |a: &Candidate, b: &Candidate| -> bool {
            let ma = a.two_way_margin(a.nb.link.margin(nf).clamp(0, 255) as u8);
            let mb = b.two_way_margin(b.nb.link.margin(nf).clamp(0, 255) as u8);
            let la = super::tables::link_quality(i16::from(ma));
            let lb = super::tables::link_quality(i16::from(mb));
            let key = |c: &Candidate, lq: u8, m: u8| {
                (
                    lq,
                    is_router_rloc16(c.nb.rloc16),
                    c.connectivity.parent_priority,
                    c.connectivity.link_quality_3,
                    c.nb.version,
                    c.connectivity.sed_buffer_size.unwrap_or(0),
                    c.connectivity.sed_datagram_count.unwrap_or(0),
                    c.connectivity.link_quality_2,
                    c.connectivity.link_quality_1,
                    m,
                )
            };
            key(a, la, ma) > key(b, lb, mb)
        };
        let _ = our_margin;
        if let Attach::ParentRequest { best, .. } = &mut self.mle.attach {
            let take = match best.as_deref() {
                None => true,
                Some(b) => better_than(&cand, b),
            };
            if take {
                *best = Some(Box::new(cand));
            }
        }
    }

    /// The link the radio measured with a MAC source we do not have as neighbour yet.
    fn neighbor_link_snapshot(&self, _src: &thsm_proto::mac::Address) -> Option<super::tables::LinkInfo> {
        self.mle.last_rx_link
    }

    fn mle_send_child_id_request(
        &mut self,
        cand: super::attach::Candidate,
        attempts: u8,
        cycle: u8,
        better_partition: Option<LeaderData>,
    ) {
        let mut w = Writer::new();
        w.tlv(tlv_type::RESPONSE, &cand.challenge);
        self.tlv_frame_counters(&mut w);
        w.u8(tlv_type::MODE, self.mle.mode.wire());
        w.u32(tlv_type::TIMEOUT, self.cfg.default_child_timeout_s);
        self.tlv_version(&mut w);
        let mut req = vec![tlv_type::ADDRESS16, tlv_type::NETWORK_DATA];
        if self.mle.mode.ftd() {
            req.push(tlv_type::ROUTE);
        }
        w.tlv(tlv_type::TLV_REQUEST, &req);
        self.tlv_timestamps(&mut w);
        let dst = ip6::link_local(&cand.nb.ext.to_iid());
        self.mle_send(dst, command::CHILD_ID_REQUEST, &w.finish());
        self.mle.attach = Attach::ChildIdRequest {
            cand: Box::new(cand),
            attempts,
            cycle,
            better_partition,
        };
        self.timers
            .set(TimerId::Attach, self.now + CHILD_ID_RESPONSE_TIMEOUT_MS);
    }

    pub(crate) fn mle_handle_child_id_response(&mut self, rx: &Rx<'_>) {
        let Attach::ChildIdRequest { cand, .. } = &self.mle.attach else {
            return;
        };
        if cand.nb.ext != rx.ext {
            return;
        }
        let (Some(addr16), Some(ld), Some(nd)) = (
            rx.tlvs.u16(tlv_type::ADDRESS16),
            rx.tlvs.leader_data(),
            rx.tlvs.get(tlv_type::NETWORK_DATA),
        ) else {
            return;
        };
        let Attach::ChildIdRequest { cand, .. } =
            std::mem::replace(&mut self.mle.attach, super::attach::Attach::Idle)
        else {
            return;
        };
        self.timers.stop(TimerId::Attach);
        let mut parent = cand.nb;
        parent.last_heard = self.now;
        if self.mle.parent.as_ref().is_some_and(|p| p.ext != parent.ext) {
            self.mle.counters.parent_changes += 1;
        }
        // Becoming a child of a (maybe new) partition: drop the router state.
        for r in &mut self.mle.routers {
            r.link = None;
            r.next_hop = None;
        }
        self.mle.parent = Some(parent);
        let partition_changed = self.mle.leader_data.partition_id != ld.partition_id;
        self.mle.leader_data = ld;
        if partition_changed {
            self.mle.counters.partition_changes += 1;
            self.event(Event::PartitionChanged {
                partition_id: ld.partition_id,
            });
        }
        if let Some(r) = rx.tlvs.get(tlv_type::ROUTE).and_then(Route64::parse) {
            self.mle_apply_router_mask(&r);
        }
        self.mle_set_rloc16(addr16);
        self.netdata_set_from_leader(nd, ld.data_version, ld.stable_data_version);
        self.meshcop_handle_mle_datasets(rx);
        // Children of an old role re-attach to their new parents.
        if !self.mle.children.is_empty() {
            self.mle_clear_children();
        }
        self.mle_set_role(Role::Child);
        self.mle.keep_alive_attempts = 0;
        self.timers
            .set(TimerId::KeepAlive, self.now + CHILD_KEEP_ALIVE_MS);
        // A router-eligible child asks to become a router when the network needs routers.
        if self.cfg.router_eligible {
            self.mle_schedule_router_selection();
        }
    }

    pub(crate) fn mle_schedule_router_selection(&mut self) {
        let max_s = if self.cfg.border_router {
            10
        } else {
            super::ROUTER_SELECTION_JITTER_S
        };
        let j = self.random_u64(1000, max_s * 1000);
        self.timers.set(TimerId::RouterSelection, self.now + j);
    }

    pub(crate) fn mle_router_selection_timer(&mut self) {
        match self.mle.role {
            Role::Child if self.cfg.router_eligible && !self.mle.solicit_pending => {
                let active = self.mle.routers.iter().filter(|r| r.allocated).count();
                if active < usize::from(self.cfg.router_upgrade_threshold) || self.cfg.border_router {
                    self.mle_send_address_solicit();
                }
                // Look again later (the network may grow or lose routers).
                self.timers.set(TimerId::RouterSelection, self.now + 60_000);
            }
            _ => {}
        }
    }

    pub(crate) fn mle_keep_alive_timer(&mut self) {
        if self.mle.role != Role::Child {
            return;
        }
        let Some(p) = self.mle.parent.clone() else { return };
        if self.mle.keep_alive_attempts >= MAX_KEEP_ALIVE_ATTEMPTS {
            nlog!(self, info, "parent {} does not answer: attaching again", p.ext);
            self.mle_become_detached();
            return;
        }
        self.mle.keep_alive_attempts += 1;
        let challenge = self.new_challenge();
        self.mle.child_challenge = challenge;
        let mut w = Writer::new();
        w.u8(tlv_type::MODE, self.mle.mode.wire());
        w.tlv(tlv_type::CHALLENGE, &challenge);
        self.tlv_source_address(&mut w);
        self.tlv_leader_data(&mut w);
        w.u32(tlv_type::TIMEOUT, self.cfg.default_child_timeout_s);
        let dst = ip6::link_local(&p.ext.to_iid());
        self.mle_send(dst, command::CHILD_UPDATE_REQUEST, &w.finish());
        let next = if self.mle.keep_alive_attempts > 1 {
            1000
        } else {
            CHILD_KEEP_ALIVE_MS
        };
        self.timers.set(TimerId::KeepAlive, self.now + next);
    }

    pub(crate) fn mle_handle_child_update_response(&mut self, rx: &Rx<'_>) {
        match self.mle.role {
            Role::Child => {
                if !self.mle.parent.as_ref().is_some_and(|p| p.ext == rx.ext) {
                    return;
                }
                if rx.tlvs.u8(tlv_type::STATUS).is_some() {
                    // The parent does not know us any more.
                    self.mle_become_detached();
                    return;
                }
                if rx
                    .tlvs
                    .get(tlv_type::RESPONSE)
                    .is_some_and(|r| r != self.mle.child_challenge)
                {
                    return;
                }
                self.mle.keep_alive_attempts = 0;
                self.timers
                    .set(TimerId::KeepAlive, self.now + CHILD_KEEP_ALIVE_MS);
                if let Some(ld) = rx.tlvs.leader_data() {
                    if ld.partition_id != self.mle.leader_data.partition_id {
                        self.mle_become_detached();
                        return;
                    }
                    self.mle_check_netdata_version(rx, &ld);
                }
            }
            Role::Router | Role::Leader => self.mle_parent_handle_child_update_response(rx),
            _ => {}
        }
    }

    /// Forms a new partition with this node as its leader.
    pub(crate) fn mle_become_leader(&mut self) {
        let mut pid = self.rng.u32();
        if Some(pid) == self.mle.previous_partition_id {
            pid = pid.wrapping_add(1);
        }
        // Keep the router ID it had when it can.
        let previous = self
            .mle
            .restore_rloc16
            .filter(|r| is_router_rloc16(*r))
            .map(router_id_of);
        let id = previous.unwrap_or_else(|| (self.random_u64(0, u64::from(MAX_ROUTER_ID))) as u8);
        for r in &mut self.mle.routers {
            *r = Default::default();
        }
        self.mle.routers[usize::from(id)].allocated = true;
        self.mle.router_id_sequence = self.rng.u8();
        let data_version = self.rng.u8();
        let stable_version = self.rng.u8();
        self.mle.leader_data = LeaderData {
            partition_id: pid,
            weighting: self.cfg.leader_weight,
            data_version,
            stable_data_version: stable_version,
            leader_router_id: id,
        };
        self.mle.parent = None;
        self.mle.attach = Attach::Idle;
        self.timers.stop(TimerId::Attach);
        self.timers.stop(TimerId::KeepAlive);
        self.mle_set_rloc16(rloc16_of(id, 0));
        self.mle.previous_partition_id = Some(pid);
        self.mle.counters.partition_changes += 1;
        self.event(Event::PartitionChanged { partition_id: pid });
        self.netdata_leader_start();
        self.mle_set_role(Role::Leader);
        self.mle_router_started();
        nlog!(self, info, "formed partition {pid:08x} as leader, router {id}");
    }

    /// The mode this node announces (a border router is always rx-on, full).
    pub fn mode(&self) -> Mode {
        self.mle.mode
    }

    /// Sends a Link Request: to one router, or to all routers (after becoming a router, or to
    /// take back a router ID after a restart).
    pub(crate) fn mle_send_link_request(&mut self, router_id: Option<u8>) {
        let challenge = self.new_challenge();
        self.mle.link_challenge = challenge;
        let mut w = Writer::new();
        self.tlv_source_address(&mut w);
        if self.mle.role.is_attached() {
            self.tlv_leader_data(&mut w);
        }
        w.tlv(tlv_type::CHALLENGE, &challenge);
        self.tlv_version(&mut w);
        let mut req = vec![tlv_type::LINK_MARGIN];
        if !self.mle.role.is_router_or_leader() {
            // Restoring: we need the routes and our address back.
            req.push(tlv_type::ROUTE);
            req.push(tlv_type::ADDRESS16);
        }
        w.tlv(tlv_type::TLV_REQUEST, &req);
        let dst = match router_id {
            Some(id) => match self
                .mle
                .routers
                .get(usize::from(id))
                .and_then(|r| r.link.as_ref())
            {
                Some(l) => ip6::link_local(&l.ext.to_iid()),
                None => match self.mle.pending_link_ext.iter().find(|(r, _)| *r == id) {
                    Some((_, e)) => ip6::link_local(&e.to_iid()),
                    None => return,
                },
            },
            None => ip6::LINK_LOCAL_ALL_ROUTERS,
        };
        self.mle_send(dst, command::LINK_REQUEST, &w.finish());
    }

    pub(crate) fn mle_send_link_request_later(&mut self, router_id: u8) {
        let j = self.random_u64(0, 1000);
        self.mle_send_later(j, DelayedKind::LinkRequest { router_id });
    }
}
