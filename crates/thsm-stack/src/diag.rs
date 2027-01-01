//! Network diagnostics: this node's answers to `d/dg` and `d/dq`, asking other nodes, energy
//! scans through the radio, PAN ID queries, and pings.

use crate::coap::Purpose;
use crate::node::{Event, Node};
use crate::timer::TimerId;
use std::net::Ipv6Addr;
use thsm_proto::ip6;
use thsm_proto::mle::Mode;
use thsm_proto::tlv::Writer;
use thsm_proto::tmf::{self, diag as d};

/// Channels of one energy scan, and the samples kept.
pub const MAX_SCAN_CHANNELS: usize = 16;
pub const DEFAULT_SCAN_DURATION_MS: u16 = 300;

#[derive(Default)]
pub(crate) struct DiagState {
    scan: Option<Scan>,
    pings: Vec<(Ipv6Addr, u16, u64)>,
    next_ping_id: u16,
    pub ping_replies: Vec<(Ipv6Addr, u16, u64)>,
    next_request: u32,
}

#[derive(Clone, Debug)]
struct Scan {
    channels: Vec<u8>,
    duration_ms: u16,
    results: Vec<(u8, i8)>,
    /// A commissioner asked (c/es): report to it with c/er.
    report_to: Option<Ipv6Addr>,
    deadline: u64,
}

impl Node {
    /// The TLVs of a diagnostic answer for the types asked for (Type List TLV).
    pub(crate) fn diag_answer(&mut self, payload: &[u8]) -> Vec<u8> {
        let types = thsm_proto::tlv::find(payload, d::TYPE_LIST)
            .map(<[u8]>::to_vec)
            .unwrap_or_default();
        let mut w = Writer::new();
        for t in types.iter().take(48) {
            self.diag_tlv(*t, &mut w);
        }
        w.finish()
    }

    fn diag_tlv(&self, t: u8, w: &mut Writer) {
        match t {
            d::EXT_ADDRESS => {
                w.tlv(t, &self.ext_addr.0);
            }
            d::SHORT_ADDRESS => {
                w.u16(t, self.mle.rloc16);
            }
            d::MODE => {
                w.u8(t, self.mle.mode.wire());
            }
            d::TIMEOUT if self.mle.role == crate::Role::Child => {
                w.u32(t, self.cfg.default_child_timeout_s);
            }
            d::CONNECTIVITY if self.mle.role.is_router_or_leader() => {
                w.tlv(t, &self.connectivity().bytes());
            }
            d::ROUTE if self.mle.role.is_router_or_leader() => {
                w.tlv(t, &self.route64().bytes());
            }
            d::LEADER_DATA => {
                w.tlv(t, &self.mle.leader_data.bytes());
            }
            d::NETWORK_DATA => {
                w.tlv(t, &self.netdata_bytes(false));
            }
            d::IP6_ADDR_LIST => {
                let mut v = Vec::new();
                for a in self.unicast_addresses().iter().take(15) {
                    v.extend_from_slice(&a.octets());
                }
                w.tlv(t, &v);
            }
            d::MAC_COUNTERS => {
                let c = &self.mac.counters;
                let mut v = Vec::new();
                for x in [
                    0u32,
                    c.rx_err_other as u32,
                    c.rx_err_security as u32,
                    c.rx_unicast as u32,
                    c.rx_broadcast as u32,
                    c.tx_err_other as u32,
                    c.tx_unicast as u32,
                    c.tx_broadcast as u32,
                    c.rx_duplicated as u32,
                ] {
                    v.extend_from_slice(&x.to_be_bytes());
                }
                w.tlv(t, &v);
            }
            d::CHILD_TABLE if self.mle.role.is_router_or_leader() => {
                let mut v = Vec::new();
                for c in self.mle.children.iter().filter(|c| c.is_valid()).take(60) {
                    // Timeout exponent (5 bits), link quality (2 bits), child ID (9 bits), mode.
                    let exp = (32 - c.timeout_s.max(1).leading_zeros())
                        .saturating_sub(4)
                        .min(31) as u16;
                    let lq = u16::from(c.nb.link.lq & 3);
                    let word = (exp << 11) | (lq << 9) | crate::mle::child_id_of(c.nb.rloc16);
                    v.extend_from_slice(&word.to_be_bytes());
                    v.push(c.nb.mode.0);
                }
                w.tlv(t, &v);
            }
            d::CHANNEL_PAGES => {
                w.tlv(t, &[0]);
            }
            d::MAX_CHILD_TIMEOUT if self.mle.role.is_router_or_leader() => {
                let m = self.mle.children.iter().map(|c| c.timeout_s).max().unwrap_or(0);
                w.u32(t, m);
            }
            d::EUI64 => {
                w.tlv(t, &self.radio.info.eui64);
            }
            d::VERSION => {
                w.u16(t, thsm_proto::mle::version::OURS);
            }
            d::VENDOR_NAME => {
                w.tlv(
                    t,
                    &self.cfg.vendor_name.as_bytes()[..self.cfg.vendor_name.len().min(32)],
                );
            }
            d::VENDOR_MODEL => {
                w.tlv(
                    t,
                    &self.cfg.vendor_model.as_bytes()[..self.cfg.vendor_model.len().min(32)],
                );
            }
            d::VENDOR_SW_VERSION => {
                w.tlv(
                    t,
                    &self.cfg.vendor_sw_version.as_bytes()[..self.cfg.vendor_sw_version.len().min(16)],
                );
            }
            d::THREAD_STACK_VERSION => {
                w.tlv(
                    t,
                    &self.cfg.stack_version.as_bytes()[..self.cfg.stack_version.len().min(64)],
                );
            }
            d::MLE_COUNTERS => {
                let c = &self.mle.counters;
                let mut v = Vec::new();
                for x in [
                    c.role_detached,
                    c.role_child,
                    c.role_router,
                    c.role_leader,
                    c.attach_attempts,
                    c.partition_changes,
                    c.parent_changes,
                ] {
                    v.extend_from_slice(&(x.min(u64::from(u16::MAX)) as u16).to_be_bytes());
                }
                w.tlv(t, &v);
            }
            _ => {}
        }
    }

    /// `d/dq`: answer later with `d/da` to the asker.
    pub(crate) fn diag_query(&mut self, src: Ipv6Addr, payload: &[u8]) {
        let answer = self.diag_answer(payload);
        let mut w = Writer::new();
        w.raw(&answer);
        if let Some(q) = thsm_proto::tlv::find(payload, d::QUERY_ID) {
            w.tlv(d::QUERY_ID, q);
        }
        self.coap_request(src, tmf::uri::DIAG_GET_ANSWER, w.finish(), Purpose::Plain);
    }

    pub(crate) fn diag_reset(&mut self, payload: &[u8]) {
        if let Some(types) = thsm_proto::tlv::find(payload, d::TYPE_LIST) {
            if types.contains(&d::MAC_COUNTERS) {
                self.mac.counters = Default::default();
            }
            if types.contains(&d::MLE_COUNTERS) {
                self.mle.counters = Default::default();
            }
        }
    }

    /// Asks a node (or all, with a multicast address) for diagnostic TLVs. Answers arrive as
    /// [`Event::DiagnosticAnswer`].
    pub fn diag_get(&mut self, dst: Ipv6Addr, types: &[u8], now: u64) -> u32 {
        self.now = now;
        let id = self.diag.next_request.wrapping_add(1).max(1);
        self.diag.next_request = id;
        let mut w = Writer::new();
        w.tlv(d::TYPE_LIST, &types[..types.len().min(48)]);
        if dst.is_multicast() {
            w.u16(d::QUERY_ID, id as u16);
            self.coap_request(dst, tmf::uri::DIAG_GET_QUERY, w.finish(), Purpose::Plain);
        } else if self.is_our_address(&dst) {
            let a = self.diag_answer(&w.finish());
            self.event(Event::DiagnosticAnswer { from: dst, tlvs: a });
        } else {
            self.coap_request(dst, tmf::uri::DIAG_GET_REQUEST, w.finish(), Purpose::DiagGet(id));
        }
        self.after_input();
        id
    }

    /// The whole network's topology: every router and its children (a multicast query).
    pub fn diag_query_network(&mut self, now: u64) -> u32 {
        let Some(me) = self.rloc() else { return 0 };
        let types = [
            d::EXT_ADDRESS,
            d::SHORT_ADDRESS,
            d::MODE,
            d::ROUTE,
            d::LEADER_DATA,
            d::IP6_ADDR_LIST,
            d::CHILD_TABLE,
            d::EUI64,
            d::VERSION,
            d::VENDOR_NAME,
            d::VENDOR_MODEL,
            d::VENDOR_SW_VERSION,
            d::THREAD_STACK_VERSION,
        ];
        let id = self.diag_get(ip6::REALM_LOCAL_ALL_ROUTERS, &types, now);
        // A multicast query does not come back to its sender: this node answers for itself.
        self.diag_get(me, &types, now);
        id
    }

    // ---- Energy scans ----------------------------------------------------------------------

    /// Scans the energy on channels (a mask of channels 11 to 26), `duration_ms` each.
    pub fn energy_scan(&mut self, mask: u32, duration_ms: u16, now: u64) -> Result<(), String> {
        self.now = now;
        if self.diag.scan.is_some() {
            return Err("a scan is running".into());
        }
        let channels: Vec<u8> = (11u8..=26)
            .filter(|c| mask & (1 << c) != 0)
            .take(MAX_SCAN_CHANNELS)
            .collect();
        if channels.is_empty() {
            return Err("no channels to scan".into());
        }
        self.diag.scan = Some(Scan {
            channels,
            duration_ms: duration_ms.clamp(10, 2000),
            results: Vec::new(),
            report_to: None,
            deadline: now + 60_000,
        });
        self.diag_scan_next();
        self.after_input();
        Ok(())
    }

    fn diag_scan_next(&mut self) {
        let now = self.now;
        let Some(s) = &mut self.diag.scan else { return };
        let Some(&ch) = s.channels.get(s.results.len()) else {
            let s = self.diag.scan.take();
            if let Some(s) = s {
                if let Some(to) = s.report_to {
                    let mut w = Writer::new();
                    let mask = s.results.iter().fold(0u32, |m, (c, _)| m | (1 << c));
                    w.tlv(
                        thsm_proto::meshcop::tlv_type::CHANNEL_MASK,
                        &thsm_proto::meshcop::channel_mask_bytes(&[thsm_proto::meshcop::ChannelMask {
                            page: 0,
                            mask,
                        }]),
                    );
                    let energy: Vec<u8> = s.results.iter().map(|(_, r)| r.to_be_bytes()[0]).collect();
                    w.tlv(thsm_proto::meshcop::tlv_type::ENERGY_LIST, &energy);
                    self.coap_request(to, tmf::uri::ENERGY_REPORT, w.finish(), Purpose::Plain);
                }
                self.event(Event::EnergyScanDone { results: s.results });
            }
            return;
        };
        let dur = s.duration_ms;
        if !self.radio.energy_scan(ch, dur, now) {
            // The radio cannot scan: report what is known.
            if let Some(s) = &mut self.diag.scan {
                s.results.push((ch, 127));
            }
            self.diag_scan_next();
            return;
        }
        self.timers.set(TimerId::Diagnostics, now + u64::from(dur) + 2000);
    }

    pub(crate) fn diag_energy_result(&mut self, channel: u8, rssi: i8) {
        if let Some(s) = &mut self.diag.scan {
            s.results.push((channel, rssi));
        }
        // Back on the network's channel.
        let now = self.now;
        self.radio.desired.channel = self
            .active
            .as_ref()
            .and_then(|a| a.channel_number())
            .unwrap_or(self.radio.desired.channel);
        self.radio.sync(now);
        self.diag_scan_next();
    }

    pub(crate) fn diag_timer(&mut self) {
        let now = self.now;
        if let Some(s) = &self.diag.scan
            && s.deadline <= now
        {
            self.diag.scan = None;
            return;
        }
        // A channel's scan never answered: skip it.
        if let Some(s) = &mut self.diag.scan
            && let Some(&ch) = s.channels.get(s.results.len())
        {
            s.results.push((ch, 127));
            self.diag_scan_next();
        }
        self.diag.pings.retain(|p| now.saturating_sub(p.2) < 10_000);
    }

    /// MGMT_ED_SCAN from a commissioner.
    pub(crate) fn diag_energy_scan_request(&mut self, src: Ipv6Addr, p: &[u8]) {
        let mask = thsm_proto::tlv::find_meshcop(p, thsm_proto::meshcop::tlv_type::CHANNEL_MASK)
            .map(thsm_proto::meshcop::parse_channel_mask)
            .and_then(|m| m.first().map(|x| x.mask))
            .unwrap_or(thsm_proto::meshcop::CHANNELS_2_4_GHZ);
        let duration = thsm_proto::tlv::find_meshcop(p, thsm_proto::meshcop::tlv_type::SCAN_DURATION)
            .and_then(thsm_proto::tlv::be_u16)
            .unwrap_or(DEFAULT_SCAN_DURATION_MS);
        let now = self.now;
        if self.energy_scan(mask, duration, now).is_ok()
            && let Some(s) = &mut self.diag.scan
        {
            s.report_to = Some(src);
        }
    }

    pub(crate) fn diag_energy_report(&mut self, _src: Ipv6Addr, p: &[u8]) {
        let mask = thsm_proto::tlv::find_meshcop(p, thsm_proto::meshcop::tlv_type::CHANNEL_MASK)
            .map(thsm_proto::meshcop::parse_channel_mask)
            .and_then(|m| m.first().map(|x| x.mask))
            .unwrap_or(0);
        let energy =
            thsm_proto::tlv::find_meshcop(p, thsm_proto::meshcop::tlv_type::ENERGY_LIST).unwrap_or_default();
        let chans: Vec<u8> = (0u8..32).filter(|c| mask & (1 << c) != 0).collect();
        let results = chans
            .into_iter()
            .zip(energy.iter().map(|b| i8::from_be_bytes([*b])))
            .collect();
        self.event(Event::EnergyScanDone { results });
    }

    pub(crate) fn diag_panid_query(&mut self, _src: Ipv6Addr, _p: &[u8]) {}

    // ---- Pings -------------------------------------------------------------------------------

    /// An ICMPv6 echo request from this node; the reply is in [`Node::ping_replies`].
    pub fn ping(&mut self, dst: Ipv6Addr, size: usize, now: u64) -> Option<u16> {
        self.now = now;
        let src = if ip6::is_link_local(&dst) {
            Some(self.link_local())
        } else {
            self.ml_eid()
        }?;
        let id = self.diag.next_ping_id;
        self.diag.next_ping_id = self.diag.next_ping_id.wrapping_add(1);
        let mut body = id.to_be_bytes().to_vec();
        body.extend_from_slice(&[0, 1]);
        body.extend(std::iter::repeat_n(0x5a, size.min(1200)));
        let p = ip6::build_icmp(
            src,
            dst,
            crate::mesh::DEFAULT_HOP_LIMIT,
            ip6::icmp::ECHO_REQUEST,
            0,
            &body,
        );
        if self.diag.pings.len() >= 16 {
            self.diag.pings.remove(0);
        }
        self.diag.pings.push((dst, id, now));
        self.ip_send(p, true);
        self.timers.set_earlier(TimerId::Diagnostics, now + 10_000);
        self.after_input();
        Some(id)
    }

    pub(crate) fn diag_echo_reply(&mut self, from: Ipv6Addr, body: &[u8]) {
        if body.len() < 2 {
            return;
        }
        let id = u16::from_be_bytes([body[0], body[1]]);
        if let Some(i) = self.diag.pings.iter().position(|p| p.1 == id) {
            let (_, _, at) = self.diag.pings.remove(i);
            let rtt = self.now.saturating_sub(at);
            if self.diag.ping_replies.len() >= 16 {
                self.diag.ping_replies.remove(0);
            }
            self.diag.ping_replies.push((from, id, rtt));
            self.event(Event::Note(format!("ping reply from {from} in {rtt} ms")));
        }
    }

    pub fn ping_replies(&self) -> &[(Ipv6Addr, u16, u64)] {
        &self.diag.ping_replies
    }

    /// Info about children for the APIs.
    pub fn children_info(&self) -> Vec<ChildInfo> {
        let nf = self.noise_floor();
        self.mle
            .children
            .iter()
            .filter(|c| c.is_valid())
            .map(|c| ChildInfo {
                ext_address: c.nb.ext.hex(),
                rloc16: c.nb.rloc16,
                mode: mode_text(c.nb.mode),
                sleepy: c.is_sleepy(),
                timeout_s: c.timeout_s,
                age_s: self.now.saturating_sub(c.nb.last_heard) / 1000,
                rssi: c.nb.link.average_rssi(),
                link_margin: c.nb.link.margin(nf),
                lq: c.nb.link.lq,
                version: c.nb.version,
                addresses: c.addresses.iter().map(|a| a.to_string()).collect(),
                queued: c.queue.len(),
                polls: c.polls,
                supervision_interval_s: c.supervision_interval_s,
            })
            .collect()
    }

    pub fn parent_info(&self) -> Option<(String, u16, Option<i8>, u8)> {
        self.mle
            .parent
            .as_ref()
            .map(|p| (p.ext.hex(), p.rloc16, p.link.average_rssi(), p.link.lq))
    }

    pub fn leader_data(&self) -> thsm_proto::mle::LeaderData {
        self.mle.leader_data
    }

    pub fn mle_counters(&self) -> crate::mle::MleCounters {
        self.mle.counters
    }

    pub fn mesh_counters(&self) -> crate::mesh::MeshCounters {
        self.mesh.counters
    }
}

fn mode_text(m: Mode) -> String {
    m.flags()
}

/// A child as the APIs show it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct ChildInfo {
    pub ext_address: String,
    pub rloc16: u16,
    pub mode: String,
    pub sleepy: bool,
    pub timeout_s: u32,
    pub age_s: u64,
    pub rssi: Option<i8>,
    pub link_margin: i16,
    pub lq: u8,
    pub version: u16,
    pub addresses: Vec<String>,
    pub queued: usize,
    pub polls: u32,
    pub supervision_interval_s: u16,
}
