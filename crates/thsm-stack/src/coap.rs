//! The TMF agent: CoAP on UDP 61631 between Thread nodes. Requests this node sends (with
//! retransmission of confirmable ones), requests it serves, de-duplication.

use crate::node::{Event, Node, Role};
use crate::timer::TimerId;
use std::collections::VecDeque;
use std::net::Ipv6Addr;
use thsm_proto::coap::{self, Message, Type, code};
use thsm_proto::ip6;
use thsm_proto::tmf;

pub const MAX_PENDING: usize = 32;
pub const MAX_RECENT: usize = 32;
/// How long a served request's answer is kept for duplicates.
pub const RECENT_LIFETIME_MS: u64 = 60_000;

/// What a request this node sent is for, so that its answer goes to the right place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Purpose {
    AddressSolicit,
    AddressNotify,
    ServerData(Vec<u8>),
    CommissionerPetition,
    CommissionerKeepAlive,
    CommissionerSet,
    MgmtSet(u32),
    DiagGet(u32),
    Plain,
}

#[derive(Clone, Debug)]
struct Pending {
    mid: u16,
    token: Vec<u8>,
    dst: Ipv6Addr,
    bytes: Vec<u8>,
    purpose: Purpose,
    deadline: u64,
    timeout: u64,
    retries_left: u8,
}

#[derive(Default)]
pub(crate) struct CoapState {
    next_mid: u16,
    pending: Vec<Pending>,
    recent: VecDeque<(Ipv6Addr, u16, Option<Vec<u8>>, u64)>,
    pub requests_in: u64,
    pub requests_out: u64,
    pub timeouts: u64,
}

impl Node {
    fn tmf_source(&self, dst: &Ipv6Addr) -> Option<Ipv6Addr> {
        if ip6::is_link_local(dst) {
            return Some(self.link_local());
        }
        self.rloc().or_else(|| self.ml_eid())
    }

    fn next_mid(&mut self) -> u16 {
        if self.coap.next_mid == 0 {
            self.coap.next_mid = self.rng.u16() | 1;
        }
        let m = self.coap.next_mid;
        self.coap.next_mid = self.coap.next_mid.wrapping_add(1);
        m
    }

    /// Sends a confirmable TMF POST and remembers it until answered.
    pub(crate) fn coap_request(&mut self, dst: Ipv6Addr, uri: &str, payload: Vec<u8>, purpose: Purpose) {
        let Some(src) = self.tmf_source(&dst) else { return };
        let mid = self.next_mid();
        let mut token = [0u8; 4];
        self.rng.fill(&mut token);
        let confirmable = !dst.is_multicast();
        let m = Message::post(confirmable, mid, &token, uri, payload);
        let bytes = m.encode();
        self.coap.requests_out += 1;
        self.ip_send_udp(
            src,
            tmf::PORT,
            dst,
            tmf::PORT,
            &bytes,
            crate::mesh::DEFAULT_HOP_LIMIT,
        );
        if !confirmable {
            return;
        }
        if self.coap.pending.len() >= MAX_PENDING {
            let old = self.coap.pending.remove(0);
            self.coap_failed(old.purpose);
        }
        let timeout = coap::ACK_TIMEOUT_MS + self.random_u64(0, coap::ACK_TIMEOUT_MS / 2);
        let deadline = self.now + timeout;
        self.coap.pending.push(Pending {
            mid,
            token: token.to_vec(),
            dst,
            bytes,
            purpose,
            deadline,
            timeout,
            retries_left: coap::MAX_RETRANSMIT,
        });
        self.timers.set_earlier(TimerId::Coap, deadline);
    }

    /// A non-confirmable multicast TMF POST (Address Query).
    pub(crate) fn coap_notify_multicast(&mut self, dst: Ipv6Addr, uri: &str, payload: Vec<u8>) {
        self.coap_request(dst, uri, payload, Purpose::Plain);
    }

    pub(crate) fn coap_timer(&mut self) {
        let now = self.now;
        let mut resend = Vec::new();
        let mut failed = Vec::new();
        self.coap.pending.retain_mut(|p| {
            if p.deadline > now {
                return true;
            }
            if p.retries_left == 0 {
                failed.push(p.purpose.clone());
                return false;
            }
            p.retries_left -= 1;
            p.timeout *= 2;
            p.deadline = now + p.timeout;
            resend.push((p.dst, p.bytes.clone()));
            true
        });
        for (dst, b) in resend {
            if let Some(src) = self.tmf_source(&dst) {
                self.ip_send_udp(src, tmf::PORT, dst, tmf::PORT, &b, crate::mesh::DEFAULT_HOP_LIMIT);
            }
        }
        for f in failed {
            self.coap.timeouts += 1;
            self.coap_failed(f);
        }
        self.coap.recent.retain(|r| r.3 > now);
        if let Some(t) = self.coap.pending.iter().map(|p| p.deadline).min() {
            self.timers.set(TimerId::Coap, t);
        }
    }

    fn coap_failed(&mut self, p: Purpose) {
        match p {
            Purpose::AddressSolicit => self.mle.solicit_pending = false,
            Purpose::CommissionerPetition | Purpose::CommissionerKeepAlive | Purpose::CommissionerSet => {
                self.meshcop_commissioner_failed()
            }
            Purpose::MgmtSet(id) | Purpose::DiagGet(id) => self.meshcop_request_failed(id),
            _ => {}
        }
    }

    pub(crate) fn coap_receive(&mut self, h: &ip6::Header, sport: u16, data: &[u8]) {
        let Ok(m) = Message::decode(data) else { return };
        if code::is_request(m.code) {
            self.coap_serve(h, sport, m);
        } else if m.kind == Type::Ack || code::is_response(m.code) {
            self.coap_response(h, m);
        }
    }

    fn coap_response(&mut self, h: &ip6::Header, m: Message) {
        if m.code == code::EMPTY {
            // A separate response will follow: wait longer.
            if let Some(p) = self.coap.pending.iter_mut().find(|p| p.mid == m.message_id) {
                p.deadline = self.now + 30_000;
                p.retries_left = 0;
            }
            return;
        }
        let Some(i) = self
            .coap
            .pending
            .iter()
            .position(|p| p.token == m.token && (m.kind != Type::Ack || p.mid == m.message_id))
        else {
            return;
        };
        let p = self.coap.pending.remove(i);
        if m.kind == Type::Confirmable {
            // A separate confirmable response is acknowledged.
            let ack = Message::empty_ack(m.message_id).encode();
            if let Some(src) = self.tmf_source(&h.src) {
                self.ip_send_udp(
                    src,
                    tmf::PORT,
                    h.src,
                    tmf::PORT,
                    &ack,
                    crate::mesh::DEFAULT_HOP_LIMIT,
                );
            }
        }
        let ok = m.code == code::CHANGED || m.code == code::CONTENT || m.code == code::CREATED;
        let payload = if ok { Some(m.payload.as_slice()) } else { None };
        match p.purpose {
            Purpose::AddressSolicit => self.mle_handle_address_solicit_response(payload),
            Purpose::ServerData(b) => {
                if ok {
                    self.netdata_server_data_acked(b);
                }
            }
            Purpose::CommissionerPetition => self.meshcop_petition_response(payload),
            Purpose::CommissionerKeepAlive => self.meshcop_keep_alive_response(payload),
            Purpose::CommissionerSet => {}
            Purpose::MgmtSet(id) => self.meshcop_request_answered(id, payload),
            Purpose::DiagGet(_) => {
                if let Some(pl) = payload {
                    self.event(Event::DiagnosticAnswer {
                        from: h.src,
                        tlvs: pl.to_vec(),
                    });
                }
            }
            _ => {}
        }
    }

    fn coap_serve(&mut self, h: &ip6::Header, sport: u16, m: Message) {
        self.coap.requests_in += 1;
        // A repeated confirmable request gets the same answer again.
        if m.kind == Type::Confirmable
            && let Some(r) = self
                .coap
                .recent
                .iter()
                .find(|r| r.0 == h.src && r.1 == m.message_id)
        {
            if let Some(b) = r.2.clone()
                && let Some(src) = self.tmf_source(&h.src)
            {
                self.ip_send_udp(src, tmf::PORT, h.src, sport, &b, crate::mesh::DEFAULT_HOP_LIMIT);
            }
            return;
        }
        let path = m.path();
        let p = m.payload.as_slice();
        let leader = self.mle.role == Role::Leader;
        // (code, payload) of the answer; None for no answer.
        let answer: Option<(u8, Vec<u8>)> = match path.as_str() {
            tmf::uri::ADDRESS_SOLICIT if leader => Some((code::CHANGED, self.mle_leader_address_solicit(p))),
            tmf::uri::ADDRESS_RELEASE if leader => {
                self.mle_leader_address_release(p);
                Some((code::CHANGED, Vec::new()))
            }
            tmf::uri::SERVER_DATA if leader => {
                let ok = self.netdata_handle_server_data(p);
                Some((if ok { code::CHANGED } else { code::BAD_REQUEST }, Vec::new()))
            }
            tmf::uri::ADDRESS_QUERY => {
                self.addr_handle_query(h.src, p);
                None
            }
            tmf::uri::ADDRESS_NOTIFY => {
                self.addr_handle_notify(p);
                Some((code::CHANGED, Vec::new()))
            }
            tmf::uri::ADDRESS_ERROR => {
                self.addr_handle_error(p);
                None
            }
            tmf::uri::LEADER_PETITION if leader => {
                self.meshcop.petition_from = ip6::locator_of(&h.src);
                Some((code::CHANGED, self.meshcop_leader_petition(p)))
            }
            tmf::uri::LEADER_KEEP_ALIVE if leader => Some((code::CHANGED, self.meshcop_leader_keep_alive(p))),
            tmf::uri::COMMISSIONER_SET if leader => {
                Some((code::CHANGED, self.meshcop_leader_commissioner_set(p)))
            }
            tmf::uri::COMMISSIONER_GET if leader => {
                Some((code::CHANGED, self.meshcop_leader_commissioner_get(p)))
            }
            tmf::uri::ACTIVE_GET => Some((code::CHANGED, self.meshcop_mgmt_get(p, false))),
            tmf::uri::PENDING_GET => Some((code::CHANGED, self.meshcop_mgmt_get(p, true))),
            tmf::uri::ACTIVE_SET if leader => Some((code::CHANGED, self.meshcop_mgmt_set(p, false))),
            tmf::uri::PENDING_SET if leader => Some((code::CHANGED, self.meshcop_mgmt_set(p, true))),
            tmf::uri::ENERGY_SCAN => {
                self.diag_energy_scan_request(h.src, p);
                Some((code::CHANGED, Vec::new()))
            }
            tmf::uri::ENERGY_REPORT => {
                self.diag_energy_report(h.src, p);
                Some((code::CHANGED, Vec::new()))
            }
            tmf::uri::PANID_QUERY => {
                self.diag_panid_query(h.src, p);
                Some((code::CHANGED, Vec::new()))
            }
            tmf::uri::PANID_CONFLICT => {
                self.event(Event::Note(format!("PAN ID conflict reported by {}", h.src)));
                Some((code::CHANGED, Vec::new()))
            }
            tmf::uri::ANNOUNCE_BEGIN => {
                self.meshcop_announce_begin(p);
                Some((code::CHANGED, Vec::new()))
            }
            tmf::uri::RELAY_RX => {
                self.meshcop_relay_rx(h.src, p);
                None
            }
            tmf::uri::RELAY_TX => {
                self.meshcop_relay_tx(p);
                None
            }
            tmf::uri::DATASET_CHANGED => {
                self.event(Event::Note("the network's dataset changed".into()));
                Some((code::CHANGED, Vec::new()))
            }
            tmf::uri::DIAG_GET_REQUEST => Some((code::CHANGED, self.diag_answer(p))),
            tmf::uri::DIAG_GET_QUERY => {
                self.diag_query(h.src, p);
                Some((code::CHANGED, Vec::new()))
            }
            tmf::uri::DIAG_GET_ANSWER => {
                self.event(Event::DiagnosticAnswer {
                    from: h.src,
                    tlvs: p.to_vec(),
                });
                Some((code::CHANGED, Vec::new()))
            }
            tmf::uri::DIAG_RESET => {
                self.diag_reset(p);
                Some((code::CHANGED, Vec::new()))
            }
            _ => {
                if h.dst.is_multicast() {
                    None
                } else {
                    Some((code::NOT_FOUND, Vec::new()))
                }
            }
        };
        let Some((c, payload)) = answer else { return };
        if h.dst.is_multicast() && m.kind != Type::Confirmable {
            return;
        }
        let mid = self.next_mid();
        let mut r = Message::response_to(&m, c, mid);
        r.payload = payload;
        let bytes = r.encode();
        let Some(src) = (if h.dst.is_multicast() {
            self.tmf_source(&h.src)
        } else {
            Some(h.dst)
        }) else {
            return;
        };
        self.ip_send_udp(
            src,
            tmf::PORT,
            h.src,
            sport,
            &bytes,
            crate::mesh::DEFAULT_HOP_LIMIT,
        );
        if m.kind == Type::Confirmable {
            if self.coap.recent.len() >= MAX_RECENT {
                self.coap.recent.pop_front();
            }
            let until = self.now + RECENT_LIFETIME_MS;
            self.coap
                .recent
                .push_back((h.src, m.message_id, Some(bytes), until));
        }
    }
}
