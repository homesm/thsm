//! Mesh Link Establishment: roles, attaching and forming, children, router links,
//! advertisements and routes, router IDs, partitions, network data distribution, discovery.

pub mod attach;
pub mod parent;
pub mod router;
pub mod tables;

use crate::mesh::{MsgNotify, OutMsg};
use crate::node::{Event, Node, Role};
use crate::security;
use crate::timer::{TimerId, Trickle};
use std::net::Ipv6Addr;
use tables::{Child, ChildState, Neighbor, RouterEntry};
use thsm_proto::ip6;
use thsm_proto::mac::{Address, BROADCAST_SHORT, ExtAddr};
use thsm_proto::mle::{LeaderData, Mode, command, tlv_type};
use thsm_proto::tlv::{self, Writer};

pub const INVALID_RLOC16: u16 = 0xfffe;
pub const MAX_ROUTER_ID: u8 = 62;
pub const MAX_ROUTE_COST: u8 = 16;
pub const MAX_CHILD_ID: u16 = 511;
/// The MLE hop limit (all MLE messages are link-local and sent with 255).
pub const HOP_LIMIT: u8 = 255;
/// Delayed MLE messages waiting at once.
pub const MAX_DELAYED: usize = 32;
/// Seconds a released router ID is kept before it is given out again.
pub const ROUTER_ID_REUSE_DELAY_MS: u64 = 100_000;
/// A router not heard from for this long is dropped by the leader.
pub const MAX_LEADER_TO_ROUTER_TIMEOUT_MS: u64 = 90_000;
/// A router neighbour not heard from for this long is dropped.
pub const MAX_NEIGHBOR_AGE_MS: u64 = 100_000;
/// How often the leader counts up the router ID sequence.
pub const ID_SEQUENCE_PERIOD_MS: u64 = 10_000;
/// Without hearing the leader for this long a router starts its own partition.
pub const NETWORK_ID_TIMEOUT_MS: u64 = 120_000;
/// Random wait before a REED asks to become a router (Thread: up to 120 s).
pub const ROUTER_SELECTION_JITTER_S: u64 = 120;

pub fn router_id_of(rloc16: u16) -> u8 {
    (rloc16 >> 10) as u8
}

pub fn child_id_of(rloc16: u16) -> u16 {
    rloc16 & 0x01ff
}

pub fn rloc16_of(router_id: u8, child_id: u16) -> u16 {
    (u16::from(router_id) << 10) | (child_id & 0x01ff)
}

pub fn is_router_rloc16(r: u16) -> bool {
    child_id_of(r) == 0 && router_id_of(r) <= MAX_ROUTER_ID
}

/// A message to send later (responses to multicast requests are spread out; retries).
#[derive(Clone, Debug)]
pub(crate) struct Delayed {
    pub at: u64,
    pub kind: DelayedKind,
}

#[derive(Clone, Debug)]
pub(crate) enum DelayedKind {
    /// An MLE message already built: destination and command with TLVs.
    Send {
        dst: Ipv6Addr,
        command: u8,
        tlvs: Vec<u8>,
    },
    /// A Parent Response to a child that asked.
    ParentResponse { ext: ExtAddr },
    /// A multicast Data Response after a network data change.
    MulticastDataResponse,
    /// A Link Request to a router heard advertising.
    LinkRequest { router_id: u8 },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct MleCounters {
    pub rx: u64,
    pub rx_security_errors: u64,
    pub rx_duplicates: u64,
    pub tx: u64,
    pub tx_no_counter: u64,
    pub attach_attempts: u64,
    pub partition_changes: u64,
    pub parent_changes: u64,
    pub role_detached: u64,
    pub role_child: u64,
    pub role_router: u64,
    pub role_leader: u64,
}

pub(crate) struct MleState {
    pub role: Role,
    pub rloc16: u16,
    pub mode: Mode,
    pub leader_data: LeaderData,
    pub parent: Option<Neighbor>,
    pub children: Vec<Child>,
    pub routers: Vec<RouterEntry>,
    pub router_id_sequence: u8,
    /// When the leader counted it up by time last.
    pub id_sequence_at: u64,
    pub trickle: Trickle,
    pub delayed: Vec<Delayed>,
    pub attach: attach::Attach,
    pub previous_partition_id: Option<u32>,
    pub restore_rloc16: Option<u16>,
    pub restore_role: Option<String>,
    /// Last time this router heard from the leader (directly or via a route).
    pub leader_heard: u64,
    /// The router ID asked for in an Address Solicit, while one is outstanding.
    pub solicit_pending: bool,
    pub counters: MleCounters,
    /// The challenge of an outstanding Link Request (router restore or a new link).
    pub link_challenge: [u8; 8],
    /// The child's keep-alive: attempts without an answer.
    pub keep_alive_attempts: u8,
    pub child_challenge: [u8; 8],
    /// The link of the frame being processed (MLE handlers use it for new neighbours).
    pub last_rx_link: Option<tables::LinkInfo>,
    /// Routers heard advertising that we want a link with: router ID and extended address.
    pub pending_link_ext: Vec<(u8, ExtAddr)>,
    /// Challenges of our Link Accept And Requests, per router.
    pub link_accept_challenges: Vec<(ExtAddr, [u8; 8])>,
}

impl Default for MleState {
    fn default() -> Self {
        MleState {
            role: Role::Disabled,
            rloc16: INVALID_RLOC16,
            mode: Mode::new(true, true, true),
            leader_data: LeaderData::default(),
            parent: None,
            children: Vec::new(),
            routers: vec![RouterEntry::default(); usize::from(MAX_ROUTER_ID) + 1],
            router_id_sequence: 0,
            id_sequence_at: 0,
            trickle: Trickle::default(),
            delayed: Vec::new(),
            attach: attach::Attach::Idle,
            previous_partition_id: None,
            restore_rloc16: None,
            restore_role: None,
            leader_heard: 0,
            solicit_pending: false,
            counters: MleCounters::default(),
            link_challenge: [0; 8],
            keep_alive_attempts: 0,
            child_challenge: [0; 8],
            last_rx_link: None,
            pending_link_ext: Vec::new(),
            link_accept_challenges: Vec::new(),
        }
    }
}

/// TLVs of a received MLE message.
#[derive(Clone, Copy)]
pub(crate) struct Tlvs<'a>(pub &'a [u8]);

impl<'a> Tlvs<'a> {
    pub fn get(&self, t: u8) -> Option<&'a [u8]> {
        tlv::find(self.0, t)
    }
    pub fn u8(&self, t: u8) -> Option<u8> {
        self.get(t).and_then(|v| v.first().copied())
    }
    pub fn u16(&self, t: u8) -> Option<u16> {
        self.get(t).and_then(tlv::be_u16)
    }
    pub fn u32(&self, t: u8) -> Option<u32> {
        self.get(t).and_then(tlv::be_u32)
    }
    pub fn leader_data(&self) -> Option<LeaderData> {
        self.get(tlv_type::LEADER_DATA).and_then(LeaderData::parse)
    }
    pub fn requested(&self) -> Vec<u8> {
        self.get(tlv_type::TLV_REQUEST)
            .map(<[u8]>::to_vec)
            .unwrap_or_default()
    }
}

/// What came with a received MLE message.
pub(crate) struct Rx<'a> {
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,
    pub ext: ExtAddr,
    pub mac_src: Address,
    pub command: u8,
    pub tlvs: Tlvs<'a>,
    pub key_sequence: u32,
    pub frame_counter: u32,
}

impl Node {
    // ---- Lookups -----------------------------------------------------------------------

    pub(crate) fn mle_child_index(&self, a: &Address) -> Option<usize> {
        match a {
            Address::Short(s) if *s != BROADCAST_SHORT && *s != INVALID_RLOC16 => self
                .mle
                .children
                .iter()
                .position(|c| c.nb.rloc16 == *s && router_id_of(*s) == router_id_of(self.mle.rloc16)),
            Address::Ext(e) => self.mle.children.iter().position(|c| c.nb.ext == *e),
            _ => None,
        }
    }

    pub(crate) fn mle_child_with_address(&self, a: &Ipv6Addr) -> Option<u16> {
        if !self.mle.role.is_router_or_leader() {
            return None;
        }
        self.mle
            .children
            .iter()
            .find(|c| c.is_valid() && c.has_address(a))
            .map(|c| c.nb.rloc16)
    }

    /// The extended address behind a MAC source, for decryption.
    pub(crate) fn mle_ext_for(&self, a: &Address) -> Option<ExtAddr> {
        match a {
            Address::Ext(e) => Some(*e),
            Address::Short(s) => {
                if let Some(p) = &self.mle.parent
                    && p.rloc16 == *s
                {
                    return Some(p.ext);
                }
                if let Some(i) = self.mle_child_index(a) {
                    return Some(self.mle.children[i].nb.ext);
                }
                if is_router_rloc16(*s)
                    && let Some(l) = &self.mle.routers.get(usize::from(router_id_of(*s)))?.link
                    && l.rloc16 == *s
                {
                    return Some(l.ext);
                }
                None
            }
            Address::None => None,
        }
    }

    fn neighbor_mut(&mut self, ext: &ExtAddr) -> Option<&mut Neighbor> {
        if let Some(p) = &mut self.mle.parent
            && p.ext == *ext
        {
            return Some(p);
        }
        if let Some(c) = self.mle.children.iter_mut().find(|c| c.nb.ext == *ext) {
            return Some(&mut c.nb);
        }
        self.mle
            .routers
            .iter_mut()
            .filter_map(|r| r.link.as_mut())
            .find(|l| l.ext == *ext)
    }

    fn neighbor(&self, ext: &ExtAddr) -> Option<&Neighbor> {
        if let Some(p) = &self.mle.parent
            && p.ext == *ext
        {
            return Some(p);
        }
        if let Some(c) = self.mle.children.iter().find(|c| c.nb.ext == *ext) {
            return Some(&c.nb);
        }
        self.mle
            .routers
            .iter()
            .filter_map(|r| r.link.as_ref())
            .find(|l| l.ext == *ext)
    }

    /// Replay check of a secured MAC frame from a neighbour.
    pub(crate) fn mle_mac_counter_ok(&self, ext: &ExtAddr, key_seq: u32, fc: u32) -> bool {
        match self.neighbor(ext) {
            // Unknown senders may still send to us (a child attaching sends its Child ID
            // Request without MAC security; a router we have no link with yet): accept.
            None => true,
            Some(n) => key_seq > n.key_sequence || (key_seq == n.key_sequence && fc >= n.mac_fc_rx),
        }
    }

    pub(crate) fn mle_mac_counter_update(&mut self, ext: &ExtAddr, key_seq: u32, fc: u32) {
        if let Some(n) = self.neighbor_mut(ext) {
            if key_seq > n.key_sequence {
                n.key_sequence = key_seq;
                n.mle_fc_rx = 0;
            }
            n.mac_fc_rx = fc.saturating_add(1);
        }
    }

    pub(crate) fn mle_link_heard(&mut self, src: &Address, rssi: Option<i8>, lqi: u8) {
        let nf = self.noise_floor();
        let now = self.now;
        let mut l = tables::LinkInfo::default();
        l.add(rssi, lqi, nf);
        self.mle.last_rx_link = Some(l);
        let Some(ext) = self.mle_ext_for(src) else { return };
        if let Some(n) = self.neighbor_mut(&ext) {
            n.link.add(rssi, lqi, nf);
            n.last_heard = now;
        }
        if let Some(i) = self.mle.children.iter().position(|c| c.nb.ext == ext) {
            self.mle_child_heard(i);
        }
    }

    /// The result of a unicast frame to a neighbour.
    pub(crate) fn mle_tx_result(&mut self, dst: &Address, ok: bool) {
        let Some(ext) = self.mle_ext_for(dst) else { return };
        let mut lost = false;
        if let Some(n) = self.neighbor_mut(&ext) {
            if ok {
                n.tx_failures = 0;
            } else {
                n.tx_failures = n.tx_failures.saturating_add(1);
                lost = n.tx_failures >= crate::mac::MAX_TX_FAILURES;
            }
        }
        if lost {
            self.mle_link_lost(&ext);
        }
    }

    fn mle_link_lost(&mut self, ext: &ExtAddr) {
        if let Some(i) = self
            .mle
            .children
            .iter()
            .position(|c| c.nb.ext == *ext && !c.is_sleepy())
        {
            nlog!(
                self,
                info,
                "child {} does not acknowledge: removed",
                self.mle.children[i].nb.ext
            );
            self.mle_remove_child(i);
            return;
        }
        if let Some(id) = self
            .mle
            .routers
            .iter()
            .position(|r| r.link.as_ref().is_some_and(|l| l.ext == *ext))
        {
            nlog!(self, info, "router {id} does not acknowledge: link dropped");
            self.mle.routers[id].link = None;
            self.mle_routes_changed();
        }
        if self.mle.parent.as_ref().is_some_and(|p| p.ext == *ext) && self.mle.role == Role::Child {
            nlog!(self, info, "parent does not acknowledge: attaching again");
            self.mle_become_detached();
        }
    }

    pub(crate) fn mle_leader_rloc16(&self) -> Option<u16> {
        self.mle
            .role
            .is_attached()
            .then(|| rloc16_of(self.mle.leader_data.leader_router_id, 0))
    }

    pub(crate) fn mle_message_delivered(&mut self, n: &MsgNotify, ok: bool) {
        match n {
            MsgNotify::ChildIdResponse(ext) => self.mle_child_id_response_delivered(ext, ok),
        }
    }

    // ---- Start, stop and roles ---------------------------------------------------------

    pub(crate) fn mle_start(&mut self) {
        self.mle.mode = Mode::new(true, true, true);
        self.mle.counters = MleCounters::default();
        if self.mle.role != Role::Disabled {
            return;
        }
        self.mle_set_role(Role::Detached);
        self.mle_attach_start(true);
    }

    pub(crate) fn mle_stop(&mut self) {
        // Leave quietly: children re-attach elsewhere or to us when we come back.
        self.mle.attach = attach::Attach::Idle;
        self.mle.delayed.clear();
        self.mle.parent = None;
        for r in &mut self.mle.routers {
            r.link = None;
            r.next_hop = None;
        }
        self.timers.stop(TimerId::Attach);
        self.timers.stop(TimerId::Advertisement);
        self.timers.stop(TimerId::MleDelayed);
        self.timers.stop(TimerId::KeepAlive);
        self.timers.stop(TimerId::RouterSelection);
        self.timers.stop(TimerId::Routers);
        self.mesh.queue.clear();
        self.mle_set_rloc16(INVALID_RLOC16);
        self.mle_set_role(Role::Disabled);
    }

    pub(crate) fn mle_set_role(&mut self, role: Role) {
        if self.mle.role == role {
            return;
        }
        nlog!(self, info, "role {} -> {}", self.mle.role.name(), role.name());
        self.mle.role = role;
        match role {
            Role::Detached => self.mle.counters.role_detached += 1,
            Role::Child => self.mle.counters.role_child += 1,
            Role::Router => self.mle.counters.role_router += 1,
            Role::Leader => self.mle.counters.role_leader += 1,
            Role::Disabled => {}
        }
        let rloc16 = self.mle.rloc16;
        self.event(Event::RoleChanged { role, rloc16 });
        self.netdata_role_changed();
        self.br_role_changed();
        self.meshcop_role_changed();
        self.persist();
    }

    pub(crate) fn mle_set_rloc16(&mut self, r: u16) {
        if self.mle.rloc16 != r {
            self.mle.rloc16 = r;
            self.radio.desired.short_addr = r;
            let now = self.now;
            self.radio.sync(now);
        }
    }

    pub(crate) fn mle_become_detached(&mut self) {
        if self.mle.role == Role::Disabled {
            return;
        }
        self.timers.stop(TimerId::Advertisement);
        self.timers.stop(TimerId::KeepAlive);
        self.timers.stop(TimerId::RouterSelection);
        self.mle.parent = None;
        self.mle.solicit_pending = false;
        for r in &mut self.mle.routers {
            r.link = None;
            r.next_hop = None;
        }
        self.mle_set_rloc16(INVALID_RLOC16);
        self.mle_set_role(Role::Detached);
        self.mle_attach_start(false);
    }

    // ---- Sending -----------------------------------------------------------------------

    /// Sends an MLE message now.
    pub(crate) fn mle_send(&mut self, dst: Ipv6Addr, cmd: u8, tlvs: &[u8]) {
        self.mle_send_notify(dst, cmd, tlvs, None);
    }

    pub(crate) fn mle_send_notify(&mut self, dst: Ipv6Addr, cmd: u8, tlvs: &[u8], notify: Option<MsgNotify>) {
        let Some(fc) = self.keys.take_mle_counter() else {
            self.mle.counters.tx_no_counter += 1;
            nlog!(
                self,
                warn,
                "MLE {} not sent: frame counters are being stored",
                command::name(cmd)
            );
            return;
        };
        let src = self.link_local();
        let seq = self.keys.sequence();
        let header = security::mle_security_header(fc, seq);
        let aad = security::mle_aad(&src, &dst, &header);
        let n = security::nonce(&self.ext_addr, fc, security::LEVEL_ENC_MIC_32);
        let mut body = Vec::with_capacity(1 + tlvs.len());
        body.push(cmd);
        body.extend_from_slice(tlvs);
        let Some(mic) = security::ccm_encrypt(&self.keys.current().mle, &n, &aad, &mut body) else {
            return;
        };
        let mut payload = Vec::with_capacity(16 + body.len());
        payload.push(thsm_proto::mle::SUITE_SECURED);
        payload.extend_from_slice(&header);
        payload.extend_from_slice(&body);
        payload.extend_from_slice(&mic);
        self.mle_send_raw(dst, payload, notify, None);
        self.mle.counters.tx += 1;
        nlog!(self, debug, "MLE {} to {dst}", command::name(cmd));
    }

    /// An unsecured MLE message (discovery).
    pub(crate) fn mle_send_unsecured(&mut self, dst: Ipv6Addr, cmd: u8, tlvs: &[u8]) {
        let mut payload = vec![thsm_proto::mle::SUITE_NONE, cmd];
        payload.extend_from_slice(tlvs);
        self.mle_send_raw(dst, payload, None, Some(thsm_proto::mac::BROADCAST_PAN));
    }

    fn mle_send_raw(
        &mut self,
        dst: Ipv6Addr,
        payload: Vec<u8>,
        notify: Option<MsgNotify>,
        dst_pan: Option<u16>,
    ) {
        let src = self.link_local();
        let packet = ip6::build_udp(
            src,
            thsm_proto::mle::PORT,
            dst,
            thsm_proto::mle::PORT,
            HOP_LIMIT,
            &payload,
        );
        let next_hop = if dst.is_multicast() {
            Address::Short(BROADCAST_SHORT)
        } else {
            match ip6::locator_of(&dst) {
                Some(r) => Address::Short(r),
                None => Address::Ext(ExtAddr::from_iid(&ip6::iid(&dst))),
            }
        };
        let mut m = OutMsg::ip6(packet, next_hop, false, self.now);
        m.mac_src_ext = true;
        m.notify = notify;
        m.dst_pan = dst_pan;
        self.enqueue(m);
    }

    pub(crate) fn mle_send_later(&mut self, after_ms: u64, kind: DelayedKind) {
        if self.mle.delayed.len() >= MAX_DELAYED {
            self.mle.delayed.remove(0);
        }
        let at = self.now + after_ms;
        self.mle.delayed.push(Delayed { at, kind });
        self.timers.set_earlier(TimerId::MleDelayed, at);
    }

    pub(crate) fn mle_delayed_timer(&mut self) {
        let now = self.now;
        let due: Vec<Delayed> = {
            let (due, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.mle.delayed)
                .into_iter()
                .partition(|d| d.at <= now);
            self.mle.delayed = keep;
            due
        };
        for d in due {
            match d.kind {
                DelayedKind::Send { dst, command, tlvs } => self.mle_send(dst, command, &tlvs),
                DelayedKind::ParentResponse { ext } => self.mle_send_parent_response(&ext),
                DelayedKind::MulticastDataResponse => {
                    self.mle_send_data_response(ip6::LINK_LOCAL_ALL_NODES, &[])
                }
                DelayedKind::LinkRequest { router_id } => self.mle_send_link_request(Some(router_id)),
            }
        }
        if let Some(t) = self.mle.delayed.iter().map(|d| d.at).min() {
            self.timers.set(TimerId::MleDelayed, t);
        }
    }

    // ---- Common TLVs -------------------------------------------------------------------

    pub(crate) fn tlv_source_address(&self, w: &mut Writer) {
        w.u16(tlv_type::SOURCE_ADDRESS, self.mle.rloc16);
    }

    pub(crate) fn tlv_leader_data(&self, w: &mut Writer) {
        w.tlv(tlv_type::LEADER_DATA, &self.mle.leader_data.bytes());
    }

    pub(crate) fn tlv_frame_counters(&self, w: &mut Writer) {
        w.u32(tlv_type::LINK_FRAME_COUNTER, self.keys.mac_counter);
        w.u32(tlv_type::MLE_FRAME_COUNTER, self.keys.mle_counter);
    }

    pub(crate) fn tlv_version(&self, w: &mut Writer) {
        w.u16(tlv_type::VERSION, thsm_proto::mle::version::OURS);
    }

    pub(crate) fn tlv_timestamps(&self, w: &mut Writer) {
        if let Some(t) = self.active.as_ref().and_then(|d| d.active_timestamp) {
            w.tlv(tlv_type::ACTIVE_TIMESTAMP, &t.bytes());
        }
        if let Some(t) = self.pending.as_ref().and_then(|d| d.pending_timestamp) {
            w.tlv(tlv_type::PENDING_TIMESTAMP, &t.bytes());
        }
    }

    pub(crate) fn tlv_network_data(&self, w: &mut Writer, stable_only: bool) {
        w.tlv(tlv_type::NETWORK_DATA, &self.netdata_bytes(stable_only));
    }

    pub(crate) fn new_challenge(&mut self) -> [u8; 8] {
        let mut c = [0u8; 8];
        self.rng.fill(&mut c);
        c
    }

    // ---- Receiving ---------------------------------------------------------------------

    pub(crate) fn mle_receive(
        &mut self,
        h: &ip6::Header,
        sport: u16,
        data: &[u8],
        mac_src: Address,
        _secured: bool,
    ) {
        if sport != thsm_proto::mle::PORT || h.hop_limit != HOP_LIMIT || !ip6::is_link_local(&h.src) {
            return;
        }
        let Some(&suite) = data.first() else { return };
        let ext = ExtAddr::from_iid(&ip6::iid(&h.src));
        if suite == thsm_proto::mle::SUITE_NONE {
            if let Some(&cmd) = data.get(1) {
                let tlvs = Tlvs(&data[2..]);
                match cmd {
                    command::DISCOVERY_REQUEST => self.mle_handle_discovery_request(h.src, tlvs),
                    command::DISCOVERY_RESPONSE => self.mle_handle_discovery_response(h.src, tlvs),
                    _ => {}
                }
            }
            return;
        }
        if suite != thsm_proto::mle::SUITE_SECURED || self.mle.role == Role::Disabled || self.active.is_none()
        {
            return;
        }
        if data.len() < 1 + 10 + 1 + 4 {
            return;
        }
        let hdr: [u8; 10] = match data[1..11].try_into() {
            Ok(h) => h,
            Err(_) => return,
        };
        if hdr[0] != 0x15 {
            return;
        }
        let fc = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
        let key_seq = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]);
        let mut body = data[11..data.len() - 4].to_vec();
        let mic = &data[data.len() - 4..];
        let aad = security::mle_aad(&h.src, &h.dst, &hdr);
        let n = security::nonce(&ext, fc, security::LEVEL_ENC_MIC_32);
        let key = self.keys.keys_for(key_seq).mle;
        if !security::ccm_decrypt(&key, &n, &aad, &mut body, mic) {
            self.mle.counters.rx_security_errors += 1;
            return;
        }
        let Some((&cmd, rest)) = body.split_first() else {
            return;
        };
        // Replay protection against known neighbours.
        let now = self.now;
        let may_switch = self.keys.may_switch(now);
        let our_seq = self.keys.sequence();
        if let Some(nb) = self.neighbor_mut(&ext) {
            if key_seq == nb.key_sequence {
                if fc < nb.mle_fc_rx {
                    self.mle.counters.rx_duplicates += 1;
                    return;
                }
            } else if key_seq > nb.key_sequence {
                nb.key_sequence = key_seq;
                nb.mac_fc_rx = 0;
            } else {
                self.mle.counters.rx_duplicates += 1;
                return;
            }
            nb.mle_fc_rx = fc.saturating_add(1);
            nb.last_heard = now;
            if key_seq > our_seq && may_switch && self.mle.role.is_attached() {
                self.key_switch(key_seq);
            }
        }
        self.mle.counters.rx += 1;
        let rest = rest.to_vec();
        let rx = Rx {
            src: h.src,
            dst: h.dst,
            ext,
            mac_src,
            command: cmd,
            tlvs: Tlvs(&rest),
            key_sequence: key_seq,
            frame_counter: fc,
        };
        nlog!(self, debug, "MLE {} from {}", command::name(cmd), h.src);
        match cmd {
            command::ADVERTISEMENT => self.mle_handle_advertisement(&rx),
            command::PARENT_REQUEST => self.mle_handle_parent_request(&rx),
            command::PARENT_RESPONSE => self.mle_handle_parent_response(&rx),
            command::CHILD_ID_REQUEST => self.mle_handle_child_id_request(&rx),
            command::CHILD_ID_RESPONSE => self.mle_handle_child_id_response(&rx),
            command::CHILD_UPDATE_REQUEST => self.mle_handle_child_update_request(&rx),
            command::CHILD_UPDATE_RESPONSE => self.mle_handle_child_update_response(&rx),
            command::DATA_REQUEST => self.mle_handle_data_request(&rx),
            command::DATA_RESPONSE => self.mle_handle_data_response(&rx),
            command::LINK_REQUEST => self.mle_handle_link_request(&rx),
            command::LINK_ACCEPT | command::LINK_ACCEPT_AND_REQUEST => self.mle_handle_link_accept(&rx),
            command::LINK_REJECT => {}
            command::ANNOUNCE => self.mle_handle_announce(&rx),
            _ => {}
        }
    }

    /// The leader data in a message from our partition: newer network data is fetched.
    pub(crate) fn mle_check_netdata_version(&mut self, rx: &Rx<'_>, ld: &LeaderData) {
        if ld.partition_id != self.mle.leader_data.partition_id || self.mle.role == Role::Leader {
            return;
        }
        let ours = self.mle.leader_data;
        let newer = serial_gt(ld.data_version, ours.data_version)
            || serial_gt(ld.stable_data_version, ours.stable_data_version);
        if newer {
            if let Some(nd) = rx.tlvs.get(tlv_type::NETWORK_DATA) {
                self.netdata_set_from_leader(nd, ld.data_version, ld.stable_data_version);
                self.mle.leader_data.data_version = ld.data_version;
                self.mle.leader_data.stable_data_version = ld.stable_data_version;
            } else {
                let mut w = Writer::new();
                w.tlv(tlv_type::TLV_REQUEST, &[tlv_type::NETWORK_DATA]);
                self.tlv_timestamps(&mut w);
                self.mle_send(rx.src, command::DATA_REQUEST, &w.finish());
            }
        }
    }

    /// A Data Request: answer with the network data (and datasets asked for).
    fn mle_handle_data_request(&mut self, rx: &Rx<'_>) {
        if !self.mle.role.is_attached() {
            return;
        }
        let req = rx.tlvs.requested();
        let stable_only = self
            .mle
            .children
            .iter()
            .find(|c| c.nb.ext == rx.ext)
            .is_some_and(|c| !c.nb.mode.full_network_data());
        let _ = stable_only;
        self.mle_send_data_response(rx.src, &req);
    }

    pub(crate) fn mle_send_data_response(&mut self, dst: Ipv6Addr, requested: &[u8]) {
        if !self.mle.role.is_attached() {
            return;
        }
        let stable_only = !dst.is_multicast()
            && self
                .mle
                .children
                .iter()
                .find(|c| ip6::link_local(&c.nb.ext.to_iid()) == dst)
                .is_some_and(|c| !c.nb.mode.full_network_data());
        let mut w = Writer::new();
        self.tlv_source_address(&mut w);
        self.tlv_leader_data(&mut w);
        self.tlv_network_data(&mut w, stable_only);
        self.tlv_timestamps(&mut w);
        if requested.contains(&tlv_type::ACTIVE_DATASET)
            && let Some(a) = &self.active
        {
            let mut d = a.clone();
            d.active_timestamp = None;
            w.tlv(tlv_type::ACTIVE_DATASET, &d.bytes());
        }
        if requested.contains(&tlv_type::PENDING_DATASET)
            && let Some(p) = &self.pending
        {
            let mut d = p.clone();
            d.pending_timestamp = None;
            w.tlv(tlv_type::PENDING_DATASET, &d.bytes());
        }
        if requested.contains(&tlv_type::ROUTE) && self.mle.role.is_router_or_leader() {
            w.tlv(tlv_type::ROUTE, &self.route64().bytes());
        }
        self.mle_send(dst, command::DATA_RESPONSE, &w.finish());
    }

    fn mle_handle_data_response(&mut self, rx: &Rx<'_>) {
        let Some(ld) = rx.tlvs.leader_data() else { return };
        let from_parent = self.mle.parent.as_ref().is_some_and(|p| p.ext == rx.ext);
        let from_router = self
            .mle
            .routers
            .iter()
            .any(|r| r.link.as_ref().is_some_and(|l| l.ext == rx.ext));
        if !(from_parent || from_router) || ld.partition_id != self.mle.leader_data.partition_id {
            return;
        }
        if let Some(nd) = rx.tlvs.get(tlv_type::NETWORK_DATA) {
            if self.mle.role == Role::Leader {
                // Only while a restored leader waits for the partition's network data.
                if self.netdata_leader_syncing() {
                    self.netdata_leader_synced(nd, ld.data_version, ld.stable_data_version);
                }
                self.meshcop_handle_mle_datasets(rx);
                return;
            }
            let ours = self.mle.leader_data;
            if serial_gt(ld.data_version, ours.data_version)
                || serial_gt(ld.stable_data_version, ours.stable_data_version)
                || self.mle.role == Role::Child && ld.data_version != ours.data_version
            {
                self.netdata_set_from_leader(nd, ld.data_version, ld.stable_data_version);
                self.mle.leader_data.data_version = ld.data_version;
                self.mle.leader_data.stable_data_version = ld.stable_data_version;
            }
        }
        self.meshcop_handle_mle_datasets(rx);
    }

    /// Network data changed (as leader, or received): tell the neighbours who need it.
    pub(crate) fn mle_netdata_changed(&mut self) {
        if !self.mle.role.is_router_or_leader() {
            return;
        }
        if self.mle.role == Role::Leader {
            self.mle_send_data_response(ip6::LINK_LOCAL_ALL_NODES, &[]);
        } else {
            let j = self.random_u64(0, 500);
            self.mle_send_later(j, DelayedKind::MulticastDataResponse);
        }
        self.mle_sync_children_netdata();
        // Advertisements carry the new versions.
        self.mle_trickle_reset();
    }

    fn mle_handle_announce(&mut self, rx: &Rx<'_>) {
        // A neighbour announces a newer network on another channel (after a channel change we
        // missed): follow it.
        let (Some(ch), Some(ts), Some(pan)) = (
            rx.tlvs.get(tlv_type::CHANNEL),
            rx.tlvs.get(tlv_type::ACTIVE_TIMESTAMP),
            rx.tlvs.u16(tlv_type::PAN_ID),
        ) else {
            return;
        };
        let (Some(ts), true) = (thsm_proto::mle::Timestamp::parse(ts), ch.len() >= 3) else {
            return;
        };
        let channel = u16::from_be_bytes([ch[1], ch[2]]);
        let ours = self
            .active
            .as_ref()
            .and_then(|d| d.active_timestamp)
            .unwrap_or_default();
        if ts.key() > ours.key() && u8::try_from(channel).is_ok() {
            nlog!(
                self,
                info,
                "announce of a newer network on channel {channel}: moving"
            );
            if let Some(a) = &mut self.active {
                a.channel = Some((0, channel));
                a.pan_id = Some(pan);
            }
            self.radio_settings_from_state();
            self.mle_become_detached();
        }
    }

    pub(crate) fn mle_child_infos(&self) -> Vec<crate::settings::ChildInfo> {
        self.mle
            .children
            .iter()
            .filter(|c| c.is_valid())
            .map(|c| crate::settings::ChildInfo {
                ext_address: c.nb.ext.hex(),
                rloc16: c.nb.rloc16,
                timeout: c.timeout_s,
                mode: c.nb.mode.0,
                version: c.nb.version,
            })
            .collect()
    }

    pub(crate) fn mle_restore_children(&mut self, infos: &[crate::settings::ChildInfo]) {
        self.mle.children.clear();
        for i in infos.iter().take(self.cfg.max_children) {
            let Some(ext) = ExtAddr::parse_hex(&i.ext_address) else {
                continue;
            };
            let mut nb = Neighbor::new(ext, i.rloc16, 0);
            nb.mode = Mode(i.mode);
            nb.version = i.version;
            self.mle.children.push(Child {
                nb,
                state: ChildState::Restored,
                timeout_s: i.timeout.max(10),
                expires: u64::from(i.timeout.max(10)) * 1000,
                addresses: Vec::new(),
                queue: Default::default(),
                netdata_version: 0,
                stable_netdata_version: 0,
                supervision_interval_s: 0,
                challenge: [0; 8],
                request_tlvs: Vec::new(),
                polls: 0,
                state_since: 0,
                last_tx: 0,
            });
        }
    }

    pub(crate) fn mle_clear_children(&mut self) {
        self.mle.children.clear();
        self.update_src_match();
    }
}

/// Serial number arithmetic on 8 bits (RFC 1982): `a` is newer than `b`.
pub fn serial_gt(a: u8, b: u8) -> bool {
    a != b && a.wrapping_sub(b) < 128
}

#[cfg(test)]
mod tests {
    #[test]
    fn serial_numbers_wrap() {
        assert!(super::serial_gt(1, 0));
        assert!(super::serial_gt(0, 255));
        assert!(!super::serial_gt(0, 1));
        assert!(!super::serial_gt(5, 5));
    }
}
