//! The mesh forwarder and the IPv6 layer: outgoing messages and their 6LoWPAN frames
//! (fragmentation, mesh header), reassembly of incoming fragments, forwarding through the
//! mesh, delivery to this node (MLE, TMF, hosted services, ICMPv6) and to the host.

use crate::node::{Node, Output, Role};
use crate::timer::TimerId;
use std::collections::VecDeque;
use std::net::{Ipv6Addr, SocketAddrV6};
use thsm_proto::ip6::{self, Prefix, proto};
use thsm_proto::lowpan::{self, frag, mesh};
use thsm_proto::mac::{Address, BROADCAST_SHORT, ExtAddr};
use thsm_proto::{mle as mle_proto, tmf};

/// Direct messages waiting for the radio.
pub const MAX_QUEUE: usize = 64;
/// A message older than this is dropped instead of sent.
pub const MAX_QUEUE_AGE_MS: u64 = 15_000;
/// Datagrams being reassembled at once, each at most the IPv6 MTU.
pub const MAX_REASSEMBLY: usize = 8;
/// How long a fragmented datagram may take to arrive (OpenThread: 2 s).
pub const REASSEMBLY_TIMEOUT_MS: u64 = 2000;
/// Hops a mesh header allows (OpenThread: the maximum route cost + 3).
pub const MESH_HOPS_LEFT: u8 = 19;
/// The hop limit of packets this node originates.
pub const DEFAULT_HOP_LIMIT: u8 = 64;
/// MPL sequence numbers remembered per seed, and seeds remembered.
pub const MPL_SEEDS: usize = 16;
/// A router or leader transmits each realm-local multicast this many times, one at a random
/// moment of each MPL interval (OpenThread: 2, 64 ms); the seed's first goes at once.
pub const MPL_TRANSMISSIONS: u8 = 2;
pub const MPL_INTERVAL_MS: u64 = 64;
/// Multicast messages waiting for their next MPL transmission.
pub const MAX_MPL_BUFFERED: usize = 8;

/// What the owner of a message wants to hear when it is sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MsgNotify {
    /// A Child ID Response reached the child: it is attached.
    ChildIdResponse(ExtAddr),
}

/// What a message carries.
#[derive(Clone, Debug)]
pub enum Body {
    /// An IPv6 packet, compressed and fragmented as it is sent.
    Ip6(Vec<u8>),
    /// A 6LoWPAN frame payload being forwarded under a mesh header, sent as it is.
    Lowpan(Vec<u8>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeshHop {
    pub source: u16,
    pub destination: u16,
    pub hops_left: u8,
}

/// An outgoing message.
#[derive(Clone, Debug)]
pub struct OutMsg {
    pub body: Body,
    /// The MAC destination: a neighbour or broadcast.
    pub next_hop: Address,
    pub mesh: Option<MeshHop>,
    pub secure: bool,
    /// Use the extended address as MAC source (MLE).
    pub mac_src_ext: bool,
    // Fragmentation progress.
    pub frag_offset: usize,
    pub first_sent: bool,
    pub tag: u16,
    pub tx_attempts: u8,
    pub tx_ok: bool,
    pub enqueued_at: u64,
    pub notify: Option<MsgNotify>,
    /// Secure the frame with this key-encryption key (key ID mode 0): the joiner entrust.
    pub kek: Option<[u8; 16]>,
    /// Send to this PAN ID instead of ours (discovery responses, joiners).
    pub dst_pan: Option<u16>,
}

impl OutMsg {
    pub fn ip6(packet: Vec<u8>, next_hop: Address, secure: bool, now: u64) -> Self {
        OutMsg {
            body: Body::Ip6(packet),
            next_hop,
            mesh: None,
            secure,
            mac_src_ext: false,
            frag_offset: 0,
            first_sent: false,
            tag: 0,
            tx_attempts: 0,
            tx_ok: false,
            enqueued_at: now,
            notify: None,
            kek: None,
            dst_pan: None,
        }
    }
}

struct Reassembly {
    src: Address,
    tag: u16,
    size: usize,
    buf: Vec<u8>,
    /// Bytes received, by 8-byte block (the offsets are multiples of 8).
    have: Vec<bool>,
    got: usize,
    deadline: u64,
    secured: bool,
    rssi: Option<i8>,
}

/// An MPL data message this router transmits again ([`MPL_TRANSMISSIONS`]).
struct MplBuffered {
    packet: Vec<u8>,
    secure: bool,
    /// Transmissions so far.
    sent: u8,
    /// The next transmission, and what is left of its interval after it.
    at: u64,
    rest: u64,
}

#[derive(Default)]
pub(crate) struct MeshState {
    pub queue: VecDeque<OutMsg>,
    reassembly: Vec<Reassembly>,
    next_tag: u16,
    /// MPL: the last sequence numbers seen per seed (RLOC16), and our own sequence.
    mpl_seen: VecDeque<(u16, u8)>,
    mpl_seq: u8,
    mpl_buffered: VecDeque<MplBuffered>,
    pub counters: MeshCounters,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct MeshCounters {
    pub tx_messages: u64,
    pub tx_failed: u64,
    pub tx_dropped_queue_full: u64,
    pub rx_packets: u64,
    pub rx_reassembled: u64,
    pub rx_reassembly_dropped: u64,
    pub forwarded: u64,
    pub to_host: u64,
    pub from_host: u64,
    /// Packets from the host to Thread's management ports.
    pub from_host_refused: u64,
    pub dropped_no_route: u64,
}

/// Where a packet goes next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Hop {
    Local,
    Host,
    /// To a neighbour, with a mesh header when it is not the final destination.
    Mesh {
        next: Address,
        mesh: Option<(u16, u16)>,
    },
    /// Needs address resolution for this EID.
    Resolve(Ipv6Addr),
    Drop,
}

impl Node {
    // ---- Our addresses -----------------------------------------------------------------

    pub(crate) fn ml_prefix(&self) -> Option<[u8; 8]> {
        self.active.as_ref().and_then(|d| d.mesh_local_prefix)
    }

    pub fn link_local(&self) -> Ipv6Addr {
        ip6::link_local(&self.ext_addr.to_iid())
    }

    pub fn ml_eid(&self) -> Option<Ipv6Addr> {
        self.ml_prefix().map(|p| ip6::from_parts(&p, &self.ml_iid))
    }

    pub fn rloc(&self) -> Option<Ipv6Addr> {
        if self.mle.rloc16 == crate::mle::INVALID_RLOC16 {
            return None;
        }
        self.ml_prefix()
            .map(|p| ip6::from_parts(&p, &ip6::locator_iid(self.mle.rloc16)))
    }

    pub(crate) fn aloc(&self, aloc16: u16) -> Option<Ipv6Addr> {
        self.ml_prefix()
            .map(|p| ip6::from_parts(&p, &ip6::locator_iid(aloc16)))
    }

    /// The ALOCs this node answers to.
    pub(crate) fn our_alocs(&self) -> Vec<u16> {
        let mut v = Vec::new();
        if self.mle.role == Role::Leader {
            v.push(ip6::aloc::LEADER);
        }
        if let Some(s) = self.meshcop.commissioner_session_id() {
            v.push(ip6::aloc::COMMISSIONER_BEGIN + (s & 7));
        }
        for id in self.netdata_our_service_ids() {
            v.push(ip6::aloc::SERVICE_BEGIN + u16::from(id));
        }
        v
    }

    /// Every unicast address of this node.
    pub fn unicast_addresses(&self) -> Vec<Ipv6Addr> {
        let mut v = vec![self.link_local()];
        if let Some(a) = self.ml_eid() {
            v.push(a);
        }
        if let Some(a) = self.rloc() {
            v.push(a);
        }
        for a in self.our_alocs() {
            if let Some(x) = self.aloc(a) {
                v.push(x);
            }
        }
        v.extend(self.netdata_slaac_addresses());
        v
    }

    /// The source address for a packet this node sends to `dst`: link-local to link-local,
    /// the ML-EID inside the mesh, otherwise an address of an on-mesh prefix (OMR) when there
    /// is one.
    pub(crate) fn ip_source_for(&self, dst: &Ipv6Addr) -> Option<Ipv6Addr> {
        if ip6::is_link_local(dst) {
            return Some(self.link_local());
        }
        let ml = self.ml_eid();
        let in_mesh = self.ml_prefix().is_some_and(|p| dst.octets()[..8] == p);
        if in_mesh {
            return ml;
        }
        self.netdata_slaac_addresses().first().copied().or(ml)
    }

    pub(crate) fn is_our_address(&self, a: &Ipv6Addr) -> bool {
        if *a == self.link_local() {
            return true;
        }
        let Some(p) = self.ml_prefix() else { return false };
        if a.octets()[..8] == p {
            if ip6::iid(a) == self.ml_iid {
                return true;
            }
            if let Some(l) = ip6::locator_of(a) {
                return (l == self.mle.rloc16 && l != crate::mle::INVALID_RLOC16)
                    || self.our_alocs().contains(&l);
            }
            return false;
        }
        self.netdata_slaac_addresses().contains(a)
    }

    pub(crate) fn is_subscribed(&self, a: &Ipv6Addr) -> bool {
        let Some(scope) = ip6::multicast_scope(a) else {
            return false;
        };
        let router = self.mle.role.is_router_or_leader();
        if *a == ip6::LINK_LOCAL_ALL_NODES || *a == ip6::REALM_LOCAL_ALL_NODES {
            return true;
        }
        if router
            && (*a == ip6::LINK_LOCAL_ALL_ROUTERS
                || *a == ip6::REALM_LOCAL_ALL_ROUTERS
                || *a == ip6::REALM_LOCAL_ALL_MPL_FORWARDERS)
        {
            return true;
        }
        if let Some(p) = self.ml_prefix()
            && (*a == ip6::link_local_all_thread_nodes(&p) || *a == ip6::realm_local_all_thread_nodes(&p))
        {
            return true;
        }
        // Groups of larger scope are the host's: a border router hands them up.
        scope > 3
    }

    // ---- Sending -----------------------------------------------------------------------

    /// Sends a UDP datagram from this node.
    pub(crate) fn ip_send_udp(
        &mut self,
        src: Ipv6Addr,
        sport: u16,
        dst: Ipv6Addr,
        dport: u16,
        data: &[u8],
        hop_limit: u8,
    ) {
        let p = ip6::build_udp(src, sport, dst, dport, hop_limit, data);
        self.ip_send(p, true);
    }

    /// Routes and queues a packet this node originates (or forwards from the host).
    pub(crate) fn ip_send(&mut self, packet: Vec<u8>, secure: bool) {
        let Ok(h) = ip6::Header::parse(&packet) else {
            return;
        };
        if h.dst.is_multicast() {
            self.ip_send_multicast(packet, h, secure);
            return;
        }
        let hop = self.route(&h.dst);
        self.ip_send_via(packet, hop, secure);
    }

    pub(crate) fn ip_send_via(&mut self, packet: Vec<u8>, hop: Hop, secure: bool) {
        match hop {
            Hop::Local => self.ip_receive_local(&packet, true, Address::None),
            Hop::Host => {
                self.mesh.counters.to_host += 1;
                self.emit(Output::Host(packet));
            }
            Hop::Mesh { next, mesh } => {
                let mut m = OutMsg::ip6(packet, next, secure, self.now);
                m.mesh = mesh.map(|(s, d)| MeshHop {
                    source: s,
                    destination: d,
                    hops_left: MESH_HOPS_LEFT,
                });
                self.enqueue(m);
            }
            Hop::Resolve(eid) => self.addr_resolve_and_hold(eid, packet),
            Hop::Drop => self.mesh.counters.dropped_no_route += 1,
        }
    }

    fn ip_send_multicast(&mut self, mut packet: Vec<u8>, h: ip6::Header, secure: bool) {
        let scope = ip6::multicast_scope(&h.dst).unwrap_or(0);
        if scope <= 2 {
            let m = OutMsg::ip6(packet, Address::Short(BROADCAST_SHORT), secure, self.now);
            self.enqueue(m);
            return;
        }
        // Realm-local and larger: MPL, with this node as the seed.
        let seq = self.mesh.mpl_seq;
        self.mesh.mpl_seq = self.mesh.mpl_seq.wrapping_add(1);
        let rloc = self.mle.rloc16;
        let mpl = ip6::Mpl {
            seed: (rloc != crate::mle::INVALID_RLOC16).then_some(rloc),
            sequence: seq,
        };
        packet = if scope == 3 {
            insert_hbh_mpl(&packet, mpl).unwrap_or(packet)
        } else {
            // Larger scopes travel in IPv6-in-IPv6 to the realm-local MPL forwarders.
            let Some(src) = self.rloc().or_else(|| self.ml_eid()) else {
                return;
            };
            let mut payload = ip6::hop_by_hop_mpl(proto::IPV6, mpl);
            payload.extend_from_slice(&packet);
            let mut outer = Vec::with_capacity(payload.len() + 40);
            ip6::Header::new(
                src,
                ip6::REALM_LOCAL_ALL_MPL_FORWARDERS,
                proto::HOP_BY_HOP,
                255,
                payload.len() as u16,
            )
            .write(&mut outer);
            outer.extend_from_slice(&payload);
            outer
        };
        self.mpl_seen(rloc, seq);
        if self.mle.role.is_router_or_leader() {
            self.mpl_buffer(packet.clone(), secure, 1);
        }
        let m = OutMsg::ip6(packet, Address::Short(BROADCAST_SHORT), secure, self.now);
        self.enqueue(m);
    }

    /// Keeps an MPL data message for its transmissions after `sent` (a router's or leader's
    /// only: a child sends its own once and forwards none, as OpenThread does).
    fn mpl_buffer(&mut self, packet: Vec<u8>, secure: bool, sent: u8) {
        if !self.mle.role.is_router_or_leader() {
            return;
        }
        if self.mesh.mpl_buffered.len() >= MAX_MPL_BUFFERED {
            self.mesh.mpl_buffered.pop_front();
            self.mesh.counters.tx_dropped_queue_full += 1;
        }
        let t = self.rng.range(0, MPL_INTERVAL_MS - 1);
        let at = self.now + t;
        self.mesh.mpl_buffered.push_back(MplBuffered {
            packet,
            secure,
            sent,
            at,
            rest: MPL_INTERVAL_MS - t,
        });
        self.timers.set_earlier(TimerId::Mesh, at);
    }

    /// The buffered MPL messages whose time has come.
    fn mpl_timer(&mut self) {
        if !self.mle.role.is_router_or_leader() {
            self.mesh.mpl_buffered.clear();
            return;
        }
        let now = self.now;
        let mut i = 0;
        while i < self.mesh.mpl_buffered.len() {
            let (packet, secure, sent) = {
                let b = &mut self.mesh.mpl_buffered[i];
                if b.at > now {
                    i += 1;
                    continue;
                }
                b.sent += 1;
                if b.sent > MPL_TRANSMISSIONS {
                    self.mesh.mpl_buffered.remove(i);
                    continue;
                }
                if b.sent < MPL_TRANSMISSIONS {
                    // The next one at a random moment of the next interval.
                    let t = self.rng.range(0, MPL_INTERVAL_MS - 1);
                    b.at = now + b.rest + t;
                    b.rest = MPL_INTERVAL_MS - t;
                    i += 1;
                    (b.packet.clone(), b.secure, b.sent)
                } else {
                    let Some(b) = self.mesh.mpl_buffered.remove(i) else {
                        break;
                    };
                    (b.packet, b.secure, b.sent)
                }
            };
            let m = OutMsg::ip6(packet, Address::Short(BROADCAST_SHORT), secure, now);
            // Sleepy children get the first transmission only.
            self.enqueue_to(m, sent == 1);
        }
    }

    fn mpl_seen(&mut self, seed: u16, seq: u8) -> bool {
        if self.mesh.mpl_seen.contains(&(seed, seq)) {
            return true;
        }
        if self.mesh.mpl_seen.len() >= MPL_SEEDS * 8 {
            self.mesh.mpl_seen.pop_front();
        }
        self.mesh.mpl_seen.push_back((seed, seq));
        false
    }

    /// Queues a message: directly, or for a sleepy child, in its queue.
    pub(crate) fn enqueue(&mut self, m: OutMsg) {
        self.enqueue_to(m, true);
    }

    /// Queues a message; a broadcast reaches sleepy children too when `to_sleepy`.
    fn enqueue_to(&mut self, mut m: OutMsg, to_sleepy: bool) {
        m.tag = self.mesh.next_tag;
        self.mesh.next_tag = self.mesh.next_tag.wrapping_add(1);
        self.mesh.counters.tx_messages += 1;
        if !m.next_hop.is_broadcast()
            && let Some(i) = self.mle_child_index(&m.next_hop)
            && self.mle.children[i].is_sleepy()
        {
            let q = &mut self.mle.children[i].queue;
            if q.len() >= crate::mle::tables::MAX_INDIRECT_PER_CHILD {
                q.pop_front();
                self.mesh.counters.tx_dropped_queue_full += 1;
            }
            q.push_back(m);
            self.update_src_match();
            return;
        }
        if m.next_hop.is_broadcast() && to_sleepy {
            // Sleepy children get broadcasts on their next poll, as OpenThread does.
            let sleepy: Vec<usize> = (0..self.mle.children.len())
                .filter(|&i| self.mle.children[i].is_sleepy() && self.mle.children[i].is_valid())
                .collect();
            for i in sleepy {
                let mut c = m.clone();
                c.next_hop = Address::Short(self.mle.children[i].nb.rloc16);
                let q = &mut self.mle.children[i].queue;
                if q.len() < crate::mle::tables::MAX_INDIRECT_PER_CHILD {
                    q.push_back(c);
                }
            }
            self.update_src_match();
        }
        if self.mesh.queue.len() >= MAX_QUEUE {
            self.mesh.queue.pop_front();
            self.mesh.counters.tx_dropped_queue_full += 1;
        }
        self.mesh.queue.push_back(m);
    }

    pub(crate) fn mesh_msg_done(&mut self, m: OutMsg, ok: bool) {
        if !ok {
            self.mesh.counters.tx_failed += 1;
        }
        if let Some(n) = &m.notify {
            let n = n.clone();
            self.mle_message_delivered(&n, ok);
            self.mac_notify(&n, ok);
        }
    }

    pub(crate) fn mesh_fits_in_one_frame(&self, m: &OutMsg) -> bool {
        match &m.body {
            Body::Lowpan(_) => true,
            Body::Ip6(p) => p.len() - m.frag_offset.min(p.len()) < 60,
        }
    }

    /// The next frame payload of a message (mesh header, fragment header, 6LoWPAN) within
    /// `max` bytes, and whether it is the last. Advances the message's progress.
    pub(crate) fn mesh_next_fragment(
        &mut self,
        m: &mut OutMsg,
        mac_src: &Address,
        mac_dst: &Address,
        max: usize,
    ) -> Option<(Vec<u8>, bool)> {
        let mut out = Vec::with_capacity(max);
        let (iphc_src, iphc_dst) = match &m.mesh {
            Some(h) => {
                mesh::write(
                    &mesh::Header {
                        hops_left: h.hops_left,
                        source: h.source,
                        destination: h.destination,
                    },
                    &mut out,
                );
                (Address::Short(h.source), Address::Short(h.destination))
            }
            None => (*mac_src, *mac_dst),
        };
        let packet = match &m.body {
            Body::Lowpan(p) => {
                if out.len() + p.len() > max {
                    return None;
                }
                out.extend_from_slice(p);
                return Some((out, true));
            }
            Body::Ip6(p) => p,
        };
        let ctx = self.lowpan_contexts();
        let comp = lowpan::compress(packet, &iphc_src, &iphc_dst, &ctx).ok()?;
        let rest = packet.get(comp.consumed..)?;
        let room = max.checked_sub(out.len())?;
        if !m.first_sent && comp.header.len() + rest.len() <= room {
            out.extend_from_slice(&comp.header);
            out.extend_from_slice(rest);
            m.first_sent = true;
            m.frag_offset = packet.len();
            return Some((out, true));
        }
        let size = u16::try_from(packet.len()).ok()?;
        if size > 2047 {
            return None;
        }
        if !m.first_sent {
            let avail = room.checked_sub(frag::FRAG1_LEN + comp.header.len())?;
            // What FRAG1 covers of the uncompressed datagram must end on an 8-byte boundary.
            let covered = (comp.consumed + avail) / 8 * 8;
            let chunk = covered.checked_sub(comp.consumed)?;
            frag::write(
                &frag::Header {
                    size,
                    tag: m.tag,
                    offset: 0,
                    first: true,
                },
                &mut out,
            );
            out.extend_from_slice(&comp.header);
            out.extend_from_slice(&rest[..chunk.min(rest.len())]);
            m.first_sent = true;
            m.frag_offset = comp.consumed + chunk.min(rest.len());
            return Some((out, m.frag_offset >= packet.len()));
        }
        let avail = room.checked_sub(frag::FRAGN_LEN)?;
        let remaining = packet.len().checked_sub(m.frag_offset)?;
        let chunk = if remaining <= avail {
            remaining
        } else {
            avail / 8 * 8
        };
        if chunk == 0 {
            return None;
        }
        frag::write(
            &frag::Header {
                size,
                tag: m.tag,
                offset: m.frag_offset as u16,
                first: false,
            },
            &mut out,
        );
        out.extend_from_slice(&packet[m.frag_offset..m.frag_offset + chunk]);
        m.frag_offset += chunk;
        Some((out, m.frag_offset >= packet.len()))
    }

    pub(crate) fn lowpan_contexts(&self) -> lowpan::ContextList {
        let mut v = self.netdata_contexts();
        if let Some(p) = self.ml_prefix() {
            v.retain(|c| c.id != 0);
            v.push(lowpan::Context {
                id: 0,
                prefix: Prefix::new(ip6::from_parts(&p, &[0; 8]), 64),
                compress: true,
            });
        }
        lowpan::ContextList(v)
    }

    // ---- Routing -----------------------------------------------------------------------

    /// Where a unicast destination goes.
    pub(crate) fn route(&self, dst: &Ipv6Addr) -> Hop {
        if self.is_our_address(dst) {
            return Hop::Local;
        }
        if ip6::is_link_local(dst) {
            let iid = ip6::iid(dst);
            let mac = match ip6::locator_of(dst) {
                Some(r) => Address::Short(r),
                None => Address::Ext(ExtAddr::from_iid(&iid)),
            };
            return Hop::Mesh {
                next: mac,
                mesh: None,
            };
        }
        let ml = self.ml_prefix();
        if let Some(p) = ml
            && dst.octets()[..8] == p
        {
            if let Some(loc) = ip6::locator_of(dst) {
                return match self.aloc_to_rloc16(loc) {
                    Some(r) => self.route_rloc16(r),
                    None => Hop::Drop,
                };
            }
            if let Some(c) = self.mle_child_with_address(dst) {
                return Hop::Mesh {
                    next: Address::Short(c),
                    mesh: None,
                };
            }
            return self.route_known(dst);
        }
        if let Some(c) = self.mle_child_with_address(dst) {
            return Hop::Mesh {
                next: Address::Short(c),
                mesh: None,
            };
        }
        if self.netdata_is_on_mesh(dst) {
            return self.route_known(dst);
        }
        // Off the mesh: this border router hands it to the host; otherwise towards a border
        // router that announces a route.
        if self.cfg.border_router && self.br.is_running() {
            return Hop::Host;
        }
        match self.netdata_route_for(dst) {
            Some(r) if r == self.mle.rloc16 => Hop::Host,
            Some(r) => self.route_rloc16(r),
            None => Hop::Drop,
        }
    }

    /// The way to the place the cache has for `dst`; without one (the router there is gone) the
    /// mesh is asked again.
    fn route_known(&self, dst: &Ipv6Addr) -> Hop {
        match self.addr_lookup(dst).map(|r| self.route_rloc16(r)) {
            Some(Hop::Drop) | None => Hop::Resolve(*dst),
            Some(hop) => hop,
        }
    }

    /// The RLOC16 an anycast locator stands for.
    fn aloc_to_rloc16(&self, loc: u16) -> Option<u16> {
        if loc < 0xfc00 {
            return Some(loc);
        }
        if loc == ip6::aloc::LEADER {
            return self.mle_leader_rloc16();
        }
        if (ip6::aloc::COMMISSIONER_BEGIN..=ip6::aloc::COMMISSIONER_END).contains(&loc) {
            return self.netdata_commissioner_rloc16();
        }
        if (ip6::aloc::SERVICE_BEGIN..=ip6::aloc::SERVICE_END).contains(&loc) {
            return self.netdata_service_rloc16((loc - ip6::aloc::SERVICE_BEGIN) as u8);
        }
        None
    }

    /// The next hop towards an RLOC16.
    pub(crate) fn route_rloc16(&self, dst: u16) -> Hop {
        if dst == self.mle.rloc16 {
            return Hop::Local;
        }
        let me = self.mle.rloc16;
        match self.mle.role {
            Role::Child => {
                let Some(p) = &self.mle.parent else {
                    return Hop::Drop;
                };
                let next = Address::Short(p.rloc16);
                if dst == p.rloc16 {
                    Hop::Mesh { next, mesh: None }
                } else {
                    Hop::Mesh {
                        next,
                        mesh: Some((me, dst)),
                    }
                }
            }
            Role::Router | Role::Leader => {
                if crate::mle::router_id_of(dst) == crate::mle::router_id_of(me) {
                    // One of our children.
                    if self
                        .mle
                        .children
                        .iter()
                        .any(|c| c.nb.rloc16 == dst && c.is_valid())
                    {
                        return Hop::Mesh {
                            next: Address::Short(dst),
                            mesh: None,
                        };
                    }
                    return Hop::Drop;
                }
                match self.mle_next_hop(crate::mle::router_id_of(dst)) {
                    Some(nh) => {
                        let next_rloc = crate::mle::rloc16_of(nh, 0);
                        if next_rloc == dst {
                            Hop::Mesh {
                                next: Address::Short(dst),
                                mesh: None,
                            }
                        } else {
                            Hop::Mesh {
                                next: Address::Short(next_rloc),
                                mesh: Some((me, dst)),
                            }
                        }
                    }
                    None => Hop::Drop,
                }
            }
            _ => Hop::Drop,
        }
    }

    // ---- Receiving ---------------------------------------------------------------------

    /// A MAC data frame's payload.
    pub(crate) fn mesh_receive(
        &mut self,
        payload: &[u8],
        mac_src: Address,
        mac_dst: Address,
        secured: bool,
        rssi: Option<i8>,
        _lqi: u8,
    ) {
        let mut p = payload;
        let (mut src, mut dst) = (mac_src, mac_dst);
        if let Some(b) = p.first()
            && mesh::is_mesh(*b)
        {
            let Some((mh, n)) = mesh::parse(p) else { return };
            if !secured {
                return;
            }
            if mh.destination != self.mle.rloc16 {
                self.mesh_forward(&p[n..], mh);
                return;
            }
            src = Address::Short(mh.source);
            dst = Address::Short(mh.destination);
            p = &p[n..];
        }
        // LOWPAN_BC0 (a broadcast sequence) is skipped.
        if p.first() == Some(&0x50) {
            p = p.get(2..).unwrap_or_default();
        }
        let Some(&first) = p.first() else { return };
        if frag::is_frag(first) {
            self.mesh_reassemble(p, src, dst, secured, rssi);
            return;
        }
        if !lowpan::is_iphc(first) {
            return;
        }
        let ctx = self.lowpan_contexts();
        match lowpan::decompress_packet(p, &src, &dst, &ctx) {
            Ok(packet) => {
                self.mesh.counters.rx_packets += 1;
                self.ip_receive(&packet, secured, src);
            }
            Err(e) => nlog!(self, debug, "6LoWPAN frame dropped: {e}"),
        }
    }

    fn mesh_forward(&mut self, rest: &[u8], mh: mesh::Header) {
        if mh.hops_left == 0 || !self.mle.role.is_router_or_leader() {
            return;
        }
        let hop = self.route_rloc16(mh.destination);
        let Hop::Mesh { next, .. } = hop else {
            self.mesh.counters.dropped_no_route += 1;
            return;
        };
        self.mesh.counters.forwarded += 1;
        let mut m = OutMsg::ip6(Vec::new(), next, true, self.now);
        m.body = Body::Lowpan(rest.to_vec());
        m.mesh = Some(MeshHop {
            source: mh.source,
            destination: mh.destination,
            hops_left: mh.hops_left - 1,
        });
        self.enqueue(m);
    }

    fn mesh_reassemble(&mut self, p: &[u8], src: Address, dst: Address, secured: bool, rssi: Option<i8>) {
        let Some((fh, n)) = frag::parse(p) else { return };
        let size = usize::from(fh.size);
        if !(ip6::HEADER_LEN..=ip6::MTU).contains(&size) {
            return;
        }
        let now = self.now;
        let idx = self
            .mesh
            .reassembly
            .iter()
            .position(|r| r.src == src && r.tag == fh.tag && r.size == size && r.secured == secured);
        let idx = match idx {
            Some(i) => i,
            None => {
                // A later fragment before the first starts a buffer all the same. Anyone in range
                // can send fragments without link security: they give way first, and push out
                // none that has it.
                if self.mesh.reassembly.len() >= MAX_REASSEMBLY {
                    self.mesh.counters.rx_reassembly_dropped += 1;
                    match self.mesh.reassembly.iter().position(|r| !r.secured) {
                        Some(i) => self.mesh.reassembly.remove(i),
                        None if secured => self.mesh.reassembly.remove(0),
                        None => return,
                    };
                }
                self.mesh.reassembly.push(Reassembly {
                    src,
                    tag: fh.tag,
                    size,
                    buf: vec![0; size],
                    have: vec![false; size.div_ceil(8)],
                    got: 0,
                    deadline: now + REASSEMBLY_TIMEOUT_MS,
                    secured,
                    rssi,
                });
                self.timers
                    .set_earlier(TimerId::Mesh, now + REASSEMBLY_TIMEOUT_MS);
                self.mesh.reassembly.len() - 1
            }
        };
        let data = &p[n..];
        let (offset, bytes) = if fh.first {
            let ctx = self.lowpan_contexts();
            let mut hdr = Vec::new();
            let Ok(used) = lowpan::decompress_header(data, &src, &dst, &ctx, Some(fh.size), &mut hdr) else {
                self.mesh.reassembly.remove(idx);
                return;
            };
            hdr.extend_from_slice(&data[used..]);
            (0usize, hdr)
        } else {
            (usize::from(fh.offset), data.to_vec())
        };
        let r = &mut self.mesh.reassembly[idx];
        if offset + bytes.len() > r.size {
            self.mesh.reassembly.remove(idx);
            return;
        }
        r.buf[offset..offset + bytes.len()].copy_from_slice(&bytes);
        let first_block = offset / 8;
        let last_block = (offset + bytes.len()).div_ceil(8);
        for b in first_block..last_block.min(r.have.len()) {
            if !r.have[b] {
                r.have[b] = true;
                r.got += 8;
            }
        }
        if r.have.iter().all(|&h| h) {
            let r = self.mesh.reassembly.remove(idx);
            self.mesh.counters.rx_reassembled += 1;
            self.mesh.counters.rx_packets += 1;
            let _ = r.rssi;
            self.ip_receive(&r.buf, r.secured, r.src);
        }
    }

    pub(crate) fn mesh_timer(&mut self) {
        let now = self.now;
        let before = self.mesh.reassembly.len();
        self.mesh.reassembly.retain(|r| r.deadline > now);
        self.mesh.counters.rx_reassembly_dropped += (before - self.mesh.reassembly.len()) as u64;
        self.mpl_timer();
        let reassembly = self.mesh.reassembly.iter().map(|r| r.deadline);
        if let Some(t) = reassembly
            .chain(self.mesh.mpl_buffered.iter().map(|b| b.at))
            .min()
        {
            self.timers.set(TimerId::Mesh, t);
        }
    }

    /// An IPv6 packet from the mesh.
    pub(crate) fn ip_receive(&mut self, packet: &[u8], secured: bool, mac_src: Address) {
        let Ok((h, payload)) = ip6::split(packet) else {
            return;
        };
        let Ok(up) = ip6::upper(h.next_header, payload) else {
            return;
        };
        if !secured {
            // Without link security only MLE (and joiner traffic) is accepted.
            if up.protocol != proto::UDP || !ip6::is_link_local(&h.src) {
                return;
            }
            let Ok(u) = ip6::UdpHeader::parse(up.data) else {
                return;
            };
            if u.dst_port == mle_proto::PORT {
                self.ip_receive_local(packet, false, mac_src);
            } else if self.meshcop_is_joiner_port(u.dst_port) {
                self.meshcop_joiner_rx(packet, mac_src);
            }
            return;
        }
        if h.dst.is_multicast() {
            // MPL: a router forwards a new realm-local or larger multicast, at random moments
            // of its intervals (each copy after the first is a duplicate, dropped here).
            if let Some(m) = up.mpl {
                let seed = m.seed.or_else(|| ip6::locator_of(&h.src)).unwrap_or(0);
                if self.mpl_seen(seed, m.sequence) {
                    return;
                }
                if self.mle.role.is_router_or_leader() && h.hop_limit > 1 {
                    let mut fwd = packet.to_vec();
                    fwd[7] = h.hop_limit - 1;
                    self.mpl_buffer(fwd, true, 0);
                }
            }
            // IPv6-in-IPv6 to the MPL forwarders carries the real packet inside.
            if up.protocol == proto::IPV6 && h.dst == ip6::REALM_LOCAL_ALL_MPL_FORWARDERS {
                let inner = up.data.to_vec();
                if let Ok(ih) = ip6::Header::parse(&inner)
                    && (self.is_subscribed(&ih.dst) || ip6::multicast_scope(&ih.dst).unwrap_or(0) > 3)
                {
                    self.ip_deliver_multicast(&inner, ih);
                }
                return;
            }
            if self.is_subscribed(&h.dst) {
                self.ip_deliver_multicast(packet, h);
            }
            return;
        }
        if self.is_our_address(&h.dst) {
            // Where the sender is, learnt from the packet: an answer needs no address query.
            if let Address::Short(origin) = mac_src {
                self.addr_snoop(h.src, origin);
            }
            self.ip_receive_local(packet, true, mac_src);
            return;
        }
        // Not ours: forward.
        if !self.mle.role.is_router_or_leader() {
            return;
        }
        if h.hop_limit <= 1 {
            return;
        }
        let mut fwd = packet.to_vec();
        fwd[7] = h.hop_limit - 1;
        let hop = self.route(&h.dst);
        if hop == Hop::Local {
            return;
        }
        self.mesh.counters.forwarded += 1;
        self.ip_send_via(fwd, hop, true);
    }

    fn ip_deliver_multicast(&mut self, packet: &[u8], h: ip6::Header) {
        let scope = ip6::multicast_scope(&h.dst).unwrap_or(0);
        // Our own protocols listen on link-local and realm-local groups.
        self.ip_receive_local(packet, true, Address::None);
        // The host takes groups of realm-local scope and larger (applications, Matter).
        if scope >= 3
            && self.cfg.border_router
            && self.br.is_running()
            && !self.is_thread_internal_group(&h.dst)
        {
            self.mesh.counters.to_host += 1;
            self.emit(Output::Host(packet.to_vec()));
        }
    }

    fn is_thread_internal_group(&self, a: &Ipv6Addr) -> bool {
        *a == ip6::REALM_LOCAL_ALL_ROUTERS
            || *a == ip6::REALM_LOCAL_ALL_MPL_FORWARDERS
            || self
                .ml_prefix()
                .is_some_and(|p| *a == ip6::realm_local_all_thread_nodes(&p))
    }

    /// A packet for this node.
    pub(crate) fn ip_receive_local(&mut self, packet: &[u8], secured: bool, mac_src: Address) {
        let Ok((h, payload)) = ip6::split(packet) else {
            return;
        };
        let Ok(up) = ip6::upper(h.next_header, payload) else {
            return;
        };
        match up.protocol {
            proto::UDP => {
                if !ip6::verify_checksum(&h.src, &h.dst, proto::UDP, up.data) {
                    return;
                }
                let Ok(u) = ip6::UdpHeader::parse(up.data) else {
                    return;
                };
                let data = &up.data[ip6::UDP_HEADER_LEN..];
                match u.dst_port {
                    mle_proto::PORT => self.mle_receive(&h, u.src_port, data, mac_src, secured),
                    tmf::PORT => self.coap_receive(&h, u.src_port, data),
                    p if self.cfg.udp_ports.contains(&p) => {
                        let local = SocketAddrV6::new(h.dst, p, 0, 0);
                        let remote = SocketAddrV6::new(h.src, u.src_port, 0, 0);
                        self.emit(Output::Udp {
                            local,
                            remote,
                            data: data.to_vec(),
                        });
                    }
                    p if self.meshcop_handles_port(p) => self.meshcop_udp(&h, u.src_port, p, data),
                    _ => {
                        // Datagrams to the node's own addresses for other ports belong to the
                        // host (applications listening on wpan0).
                        if self.cfg.border_router && self.br.is_running() && !h.dst.is_multicast() {
                            self.emit(Output::Host(packet.to_vec()));
                        }
                    }
                }
            }
            proto::ICMPV6 => {
                if up.data.len() < 4 || !ip6::verify_checksum(&h.src, &h.dst, proto::ICMPV6, up.data) {
                    return;
                }
                if up.data[0] == ip6::icmp::ECHO_REQUEST && !h.dst.is_multicast() {
                    nlog!(self, debug, "echo request from {} to {}", h.src, h.dst);
                    let reply = ip6::build_icmp(
                        h.dst,
                        h.src,
                        DEFAULT_HOP_LIMIT,
                        ip6::icmp::ECHO_REPLY,
                        0,
                        &up.data[4..],
                    );
                    self.ip_send(reply, true);
                } else if up.data[0] == ip6::icmp::ECHO_REPLY {
                    self.diag_echo_reply(h.src, &up.data[4..]);
                    if self.cfg.border_router && self.br.is_running() {
                        self.emit(Output::Host(packet.to_vec()));
                    }
                } else if up.data[..2] == [ip6::icmp::DST_UNREACHABLE, 0]
                    && let Some(lost) = up.data.get(8..)
                {
                    self.addr_unreachable(lost);
                }
            }
            _ => {
                if self.cfg.border_router && self.br.is_running() && !h.dst.is_multicast() {
                    self.emit(Output::Host(packet.to_vec()));
                }
            }
        }
    }

    /// An IPv6 packet from the host interface.
    pub(crate) fn ip_from_host(&mut self, packet: &[u8]) {
        let Ok((h, payload)) = ip6::split(packet) else {
            return;
        };
        if !self.mle.role.is_attached() {
            return;
        }
        // Thread's management (TMF, MLE) is for the mesh's own nodes, which prove themselves with
        // the network key: from the host's side it would give that key to any program.
        let Ok(up) = ip6::upper(h.next_header, payload) else {
            return;
        };
        if up.protocol == proto::UDP
            && (!up.later_fragment || self.is_our_address(&h.dst))
            && up
                .data
                .get(2..4)
                .is_some_and(|p| [tmf::PORT, mle_proto::PORT].contains(&u16::from_be_bytes([p[0], p[1]])))
        {
            self.mesh.counters.from_host_refused += 1;
            return;
        }
        if ip6::is_link_local(&h.src) && !h.dst.is_multicast() {
            // The host's link-local traffic stays on the host side.
            return;
        }
        self.mesh.counters.from_host += 1;
        if h.dst.is_multicast() {
            let scope = ip6::multicast_scope(&h.dst).unwrap_or(0);
            if scope < 3 {
                return;
            }
            self.ip_send(packet.to_vec(), true);
            return;
        }
        if self.is_our_address(&h.dst) {
            self.ip_receive_local(packet, true, Address::None);
            return;
        }
        let hop = self.route(&h.dst);
        if hop == Hop::Host {
            return;
        }
        self.ip_send_via(packet.to_vec(), hop, true);
    }
}

/// Inserts a Hop-by-Hop header with the MPL option after the IPv6 header.
fn insert_hbh_mpl(packet: &[u8], mpl: ip6::Mpl) -> Option<Vec<u8>> {
    let (h, payload) = ip6::split(packet).ok()?;
    if h.next_header == proto::HOP_BY_HOP {
        return Some(packet.to_vec());
    }
    let hbh = ip6::hop_by_hop_mpl(h.next_header, mpl);
    let mut nh = h;
    nh.next_header = proto::HOP_BY_HOP;
    nh.payload_len = (payload.len() + hbh.len()) as u16;
    let mut out = Vec::with_capacity(packet.len() + hbh.len());
    nh.write(&mut out);
    out.extend_from_slice(&hbh);
    out.extend_from_slice(payload);
    Some(out)
}
