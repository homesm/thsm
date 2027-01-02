//! MeshCoP: the active and pending datasets (MGMT get and set, the pending dataset's delay
//! timer, datasets carried by MLE), commissioner sessions at the leader, this node's own
//! commissioner with its joiners and steering data, the joiner router's relay, and announces.
//!
//! The DTLS sessions with joiners run in the owner (it has the cryptography); the node hands
//! their records out as [`crate::Output::Udp`]-like joiner events and takes the answers back
//! through [`Node::commissioner_send_to_joiner`].

use crate::node::{Event, Node, Role};
use crate::timer::TimerId;
use std::net::Ipv6Addr;
use thsm_proto::ip6;
use thsm_proto::mac::Address;
use thsm_proto::meshcop::{self as mc, Dataset, SteeringData, state, tlv_type as t};
use thsm_proto::mle::Timestamp;
use thsm_proto::tlv::{self, Writer};
use thsm_proto::tmf;

/// A commissioner session at the leader ends without a keep-alive for this long.
pub const LEADER_SESSION_TIMEOUT_MS: u64 = 50_000;
/// This node's commissioner sends a keep-alive this often.
pub const KEEP_ALIVE_INTERVAL_MS: u64 = 40_000;
/// The smallest delay of a pending dataset the leader accepts (OpenThread: 30 s).
pub const MIN_DELAY_TIMER_MS: u32 = 30_000;
/// The delay a pending dataset gets when none is given (OpenThread: 5 min).
pub const DEFAULT_DELAY_TIMER_MS: u32 = 300_000;
/// Joiners admitted at once.
pub const MAX_JOINERS: usize = 16;
/// The joiner's DTLS sessions running at once (in the owner).
pub const MAX_JOINER_SESSIONS: usize = 4;
pub const DEFAULT_COMMISSIONER_ID: &str = "thsm";

/// A joiner the commissioner admits.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Joiner {
    /// The joiner's EUI-64, or `None` for any joiner.
    pub eui64: Option<[u8; 8]>,
    /// The joiner ID (SHA-256 of the EUI-64, first 8 bytes, local bit set), computed by the owner.
    pub joiner_id: Option<[u8; 8]>,
    pub pskd: String,
    pub expires: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommissionerState {
    Disabled,
    Petitioning,
    Active { session_id: u16 },
}

#[derive(Clone, Debug)]
struct LeaderSession {
    commissioner_id: String,
    session_id: u16,
    ba_locator: u16,
    expires: u64,
}

#[derive(Clone, Debug)]
struct Request {
    id: u32,
    deadline: u64,
}

pub(crate) struct MeshcopState {
    leader_session: Option<LeaderSession>,
    next_session_id: u16,
    pub commissioner: CommissionerState,
    pub commissioner_id: String,
    pub joiners: Vec<Joiner>,
    keep_alive_at: u64,
    /// When the pending dataset takes effect (ms).
    pub(crate) pending_at: Option<u64>,
    requests: Vec<Request>,
    next_request: u32,
    /// Joiner router: KEKs given by the commissioner, per joiner IID, until the entrust is sent.
    entrust: Vec<([u8; 8], [u8; 16], u16)>,
    /// The RLOC16 of the node whose petition is being handled (the border agent).
    pub petition_from: Option<u16>,
}

impl Default for MeshcopState {
    fn default() -> Self {
        MeshcopState {
            leader_session: None,
            next_session_id: 1,
            commissioner: CommissionerState::Disabled,
            commissioner_id: DEFAULT_COMMISSIONER_ID.into(),
            joiners: Vec::new(),
            keep_alive_at: 0,
            pending_at: None,
            requests: Vec::new(),
            next_request: 1,
            entrust: Vec::new(),
            petition_from: None,
        }
    }
}

impl MeshcopState {
    pub fn commissioner_session_id(&self) -> Option<u16> {
        match self.commissioner {
            CommissionerState::Active { session_id } => Some(session_id),
            _ => None,
        }
    }
}

/// A record from a joiner for the commissioner's DTLS session, or one for the joiner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinerRecord {
    /// The joiner's interface identifier (its link-local address).
    pub joiner_iid: [u8; 8],
    pub joiner_port: u16,
    /// The router the joiner talks to.
    pub router_rloc16: u16,
    pub data: Vec<u8>,
}

impl Node {
    // ---- Datasets ------------------------------------------------------------------------

    /// A new network: makes a complete active dataset with random identifiers (as
    /// OpenThread's `dataset init new`), on `channel` (or 15), named `name`.
    pub fn new_dataset(&mut self, name: Option<&str>, channel: Option<u8>, pan_id: Option<u16>) -> Dataset {
        let mut key = [0u8; 16];
        self.rng.fill(&mut key);
        let mut xpan = [0u8; 8];
        self.rng.fill(&mut xpan);
        let mut mlp = [0u8; 8];
        self.rng.fill(&mut mlp);
        mlp[0] = 0xfd;
        mlp[6] = 0;
        mlp[7] = 0;
        let mut pskc = [0u8; 16];
        self.rng.fill(&mut pskc);
        let mut pan = pan_id.unwrap_or_else(|| self.rng.u16());
        if pan == 0xffff {
            pan = 0x1234;
        }
        let name = name
            .map(str::to_string)
            .unwrap_or_else(|| format!("thsm-{pan:04x}"));
        Dataset {
            active_timestamp: Some(Timestamp {
                seconds: 1,
                ticks: 0,
                authoritative: false,
            }),
            network_key: Some(key),
            network_name: Some(name.chars().take(16).collect()),
            ext_pan_id: Some(xpan),
            mesh_local_prefix: Some(mlp),
            pan_id: Some(pan),
            channel: Some((0, u16::from(channel.unwrap_or(15).clamp(11, 26)))),
            pskc: Some(pskc),
            security_policy: Some(mc::SecurityPolicy::default()),
            channel_mask: Some(vec![mc::ChannelMask {
                page: 0,
                mask: mc::CHANNELS_2_4_GHZ,
            }]),
            ..Default::default()
        }
    }

    pub(crate) fn dataset_timer(&mut self) {
        let Some(at) = self.meshcop.pending_at else { return };
        if self.now < at {
            self.timers.set(TimerId::Dataset, at);
            return;
        }
        self.meshcop.pending_at = None;
        let Some(p) = self.pending.take() else { return };
        nlog!(self, info, "pending dataset takes effect");
        let mut next = self.active.clone().unwrap_or_default();
        let mut content = p.clone();
        content.pending_timestamp = None;
        content.delay_timer = None;
        next.merge_from(&content);
        self.apply_active(next);
        self.event(Event::PendingDatasetChanged);
    }

    /// Makes `d` the active dataset of a running network (after a pending dataset, or an
    /// active set at the leader).
    fn apply_active(&mut self, d: Dataset) {
        let old = self.active.clone();
        let key_changed = old.as_ref().and_then(|o| o.network_key) != d.network_key;
        let channel_changed = old.as_ref().and_then(|o| o.channel) != d.channel
            || old.as_ref().and_then(|o| o.pan_id) != d.pan_id;
        let mlp_changed = old.as_ref().and_then(|o| o.mesh_local_prefix) != d.mesh_local_prefix;
        if key_changed && let Some(k) = d.network_key {
            let now = self.now;
            self.keys.set_network_key(k, 0, now);
            let (mac, mle) = self.keys.store_values();
            self.keys.stored_pending = Some((mac, mle));
        }
        if let Some(p) = &d.security_policy {
            self.keys.rotation_hours = p.rotation_hours;
        }
        self.active = Some(d);
        self.event(Event::ActiveDatasetChanged);
        if key_changed || channel_changed {
            self.radio.desired.frame_counter = (
                self.keys.mac_counter,
                self.radio.desired.frame_counter.1.wrapping_add(1),
            );
            self.radio_settings_from_state();
        }
        if mlp_changed {
            // Addresses changed: what others cached of us is wrong now.
            self.addr = Default::default();
        }
        if self.mle.role == Role::Leader {
            self.mle_netdata_changed();
        }
        self.persist();
    }

    /// The datasets a neighbour sent with MLE: newer ones are taken, or asked for.
    pub(crate) fn meshcop_handle_mle_datasets(&mut self, rx: &crate::mle::Rx<'_>) {
        use thsm_proto::mle::tlv_type as m;
        let ours_active = self.active.as_ref().and_then(|d| d.active_timestamp);
        if let Some(ts) = rx.tlvs.get(m::ACTIVE_TIMESTAMP).and_then(Timestamp::parse)
            && ours_active.is_none_or(|o| ts.key() > o.key())
        {
            if let Some(ad) = rx
                .tlvs
                .get(m::ACTIVE_DATASET)
                .and_then(|b| Dataset::parse(b).ok())
            {
                let mut d = self.active.clone().unwrap_or_default();
                d.merge_from(&ad);
                d.active_timestamp = Some(ts);
                if d.network_key.is_some() {
                    self.apply_active(d);
                }
            } else if self.mle.role.is_attached() {
                let mut w = Writer::new();
                w.tlv(m::TLV_REQUEST, &[m::ACTIVE_DATASET]);
                self.mle_send(rx.src, thsm_proto::mle::command::DATA_REQUEST, &w.finish());
            }
        }
        let ours_pending = self.pending.as_ref().and_then(|d| d.pending_timestamp);
        if let Some(ts) = rx.tlvs.get(m::PENDING_TIMESTAMP).and_then(Timestamp::parse)
            && ours_pending.is_none_or(|o| ts.key() > o.key())
        {
            if let Some(mut pd) = rx
                .tlvs
                .get(m::PENDING_DATASET)
                .and_then(|b| Dataset::parse(b).ok())
            {
                pd.pending_timestamp = Some(ts);
                self.set_pending_local(pd);
            } else if self.mle.role.is_attached() {
                let mut w = Writer::new();
                w.tlv(m::TLV_REQUEST, &[m::PENDING_DATASET]);
                self.mle_send(rx.src, thsm_proto::mle::command::DATA_REQUEST, &w.finish());
            }
        }
    }

    fn set_pending_local(&mut self, d: Dataset) {
        let delay = u64::from(d.delay_timer.unwrap_or(DEFAULT_DELAY_TIMER_MS));
        let at = self.now + delay;
        self.meshcop.pending_at = Some(at);
        self.timers.set(TimerId::Dataset, at);
        self.pending = Some(d);
        self.event(Event::PendingDatasetChanged);
        self.persist();
    }

    /// The pending dataset, its delay timer saying the time left.
    pub fn pending_with_time_left(&self) -> Option<Dataset> {
        let mut d = self.pending.clone()?;
        if let Some(at) = self.meshcop.pending_at {
            d.delay_timer = Some(at.saturating_sub(self.now).min(u64::from(u32::MAX)) as u32);
        }
        Some(d)
    }

    /// MGMT_ACTIVE_GET / MGMT_PENDING_GET: the dataset, or the TLVs named in a Get TLV.
    pub(crate) fn meshcop_mgmt_get(&mut self, payload: &[u8], pending: bool) -> Vec<u8> {
        let ds = if pending {
            self.pending_with_time_left()
        } else {
            self.active.clone()
        };
        let Some(mut d) = ds else { return Vec::new() };
        // The active dataset's policy says whether the network key may be given out.
        let policy = self.active.as_ref().and_then(|a| a.security_policy.as_ref());
        if policy.is_some_and(|p| !p.obtain_network_key) {
            d.network_key = None;
        }
        let all = d.bytes();
        match tlv::find_meshcop(payload, t::GET) {
            Some(types) if !types.is_empty() => {
                let mut w = Writer::new();
                for tl in tlv::Iter::meshcop(&all) {
                    if types.contains(&tl.kind) {
                        w.tlv(tl.kind, tl.value);
                    }
                }
                w.finish()
            }
            _ => all,
        }
    }

    /// MGMT_ACTIVE_SET / MGMT_PENDING_SET at the leader: the State TLV of the answer.
    pub(crate) fn meshcop_mgmt_set(&mut self, payload: &[u8], pending: bool) -> Vec<u8> {
        let reject = |code: u8| {
            let mut w = Writer::new();
            w.u8(t::STATE, code);
            w.finish()
        };
        if self.mle.role != Role::Leader {
            return reject(state::REJECT);
        }
        // A commissioner's request must carry its session.
        if let Some(sid) = tlv::find_meshcop(payload, t::COMMISSIONER_SESSION_ID).and_then(tlv::be_u16)
            && self
                .meshcop
                .leader_session
                .as_ref()
                .is_none_or(|s| s.session_id != sid)
        {
            return reject(state::REJECT);
        }
        // The dataset TLVs, without the session ID.
        let mut w = Writer::new();
        for tl in tlv::Iter::meshcop(payload) {
            if tl.kind != t::COMMISSIONER_SESSION_ID {
                w.tlv(tl.kind, tl.value);
            }
        }
        let Ok(d) = Dataset::parse(&w.finish()) else {
            return reject(state::REJECT);
        };
        match self.leader_apply_set(d, pending) {
            Ok(()) => {
                let mut w = Writer::new();
                w.u8(t::STATE, state::ACCEPT);
                w.finish()
            }
            Err(e) => {
                nlog!(self, info, "MGMT set refused: {e}");
                reject(state::REJECT)
            }
        }
    }

    fn leader_apply_set(&mut self, d: Dataset, pending: bool) -> Result<(), String> {
        let active = self.active.clone().ok_or("no active dataset")?;
        if !pending {
            let ts = d
                .active_timestamp
                .ok_or("an active set needs an active timestamp")?;
            if active.active_timestamp.is_some_and(|o| ts.key() <= o.key()) {
                return Err("the active timestamp is not newer".into());
            }
            // Channel, PAN ID, mesh-local prefix and key change through a pending dataset only.
            fn changes<T: PartialEq>(a: Option<T>, b: Option<T>) -> bool {
                a.is_some() && a != b
            }
            if changes(d.channel, active.channel)
                || changes(d.pan_id, active.pan_id)
                || changes(d.mesh_local_prefix, active.mesh_local_prefix)
                || changes(d.network_key, active.network_key)
            {
                return Err(
                    "channel, PAN ID, mesh-local prefix and key change through a pending dataset".into(),
                );
            }
            let mut next = active.clone();
            next.merge_from(&d);
            self.apply_active(next);
            return Ok(());
        }
        let pts = d
            .pending_timestamp
            .ok_or("a pending set needs a pending timestamp")?;
        if self
            .pending
            .as_ref()
            .and_then(|p| p.pending_timestamp)
            .is_some_and(|o| pts.key() <= o.key())
        {
            return Err("the pending timestamp is not newer".into());
        }
        let ats = d
            .active_timestamp
            .ok_or("a pending set needs an active timestamp")?;
        if active.active_timestamp.is_some_and(|o| ats.key() <= o.key()) {
            return Err("the pending dataset's active timestamp is not newer".into());
        }
        let mut full = active;
        full.merge_from(&d);
        full.delay_timer = Some(
            d.delay_timer
                .unwrap_or(DEFAULT_DELAY_TIMER_MS)
                .max(MIN_DELAY_TIMER_MS),
        );
        full.pending_timestamp = Some(pts);
        full.active_timestamp = Some(ats);
        self.set_pending_local(full);
        // Neighbours learn the new pending timestamp from the leader's data responses.
        self.mle_netdata_changed();
        Ok(())
    }

    /// Asks the leader to schedule a pending dataset (channel change, new key): directly when
    /// this node is the leader. Returns a request ID; the answer comes as an event.
    pub fn mgmt_set_pending(&mut self, mut d: Dataset, now: u64) -> Result<u32, String> {
        self.now = now;
        if !self.mle.role.is_attached() {
            return Err("the network is not running".into());
        }
        if d.pending_timestamp.is_none() {
            let base = self
                .pending
                .as_ref()
                .and_then(|p| p.pending_timestamp)
                .map_or(0, |t| t.seconds);
            d.pending_timestamp = Some(Timestamp {
                seconds: base.max(now / 1000) + 1,
                ticks: 0,
                authoritative: false,
            });
        }
        if d.active_timestamp.is_none() {
            let base = self
                .active
                .as_ref()
                .and_then(|a| a.active_timestamp)
                .map_or(0, |t| t.seconds);
            d.active_timestamp = Some(Timestamp {
                seconds: base + 1,
                ticks: 0,
                authoritative: false,
            });
        }
        if self.mle.role == Role::Leader {
            self.leader_apply_set(d, true)?;
            self.after_input();
            return Ok(0);
        }
        let leader = self.aloc(ip6::aloc::LEADER).ok_or("no leader address")?;
        let id = self.meshcop_new_request();
        self.coap_request(
            leader,
            tmf::uri::PENDING_SET,
            d.bytes(),
            crate::coap::Purpose::MgmtSet(id),
        );
        self.after_input();
        Ok(id)
    }

    /// Changes the network's channel after `delay_ms` (a pending dataset with only the
    /// channel changed).
    pub fn change_channel(&mut self, channel: u8, delay_ms: Option<u32>, now: u64) -> Result<u32, String> {
        if !(11..=26).contains(&channel) {
            return Err("the channel must be 11 to 26".into());
        }
        let d = Dataset {
            channel: Some((0, u16::from(channel))),
            delay_timer: Some(delay_ms.unwrap_or(DEFAULT_DELAY_TIMER_MS).max(MIN_DELAY_TIMER_MS)),
            ..Default::default()
        };
        self.mgmt_set_pending(d, now)
    }

    fn meshcop_new_request(&mut self) -> u32 {
        let id = self.meshcop.next_request;
        self.meshcop.next_request = self.meshcop.next_request.wrapping_add(1).max(1);
        if self.meshcop.requests.len() >= 16 {
            self.meshcop.requests.remove(0);
        }
        self.meshcop.requests.push(Request {
            id,
            deadline: self.now + 30_000,
        });
        id
    }

    pub(crate) fn meshcop_request_answered(&mut self, id: u32, payload: Option<&[u8]>) {
        self.meshcop.requests.retain(|r| r.id != id);
        let accepted = payload
            .and_then(|p| tlv::find_meshcop(p, t::STATE))
            .and_then(|v| v.first().copied())
            == Some(state::ACCEPT);
        self.event(Event::Note(format!(
            "management request {id}: {}",
            if accepted { "accepted" } else { "refused" }
        )));
    }

    pub(crate) fn meshcop_request_failed(&mut self, id: u32) {
        self.meshcop.requests.retain(|r| r.id != id);
        self.event(Event::Note(format!("management request {id}: no answer")));
    }

    // ---- Commissioner sessions at the leader -------------------------------------------

    pub(crate) fn meshcop_leader_petition(&mut self, payload: &[u8]) -> Vec<u8> {
        let id = tlv::find_meshcop(payload, t::COMMISSIONER_ID)
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .unwrap_or_default();
        let mut w = Writer::new();
        let now = self.now;
        let busy = self
            .meshcop
            .leader_session
            .as_ref()
            .is_some_and(|s| s.expires > now && s.commissioner_id != id);
        if busy || id.is_empty() {
            w.u8(t::STATE, state::REJECT);
            if let Some(s) = &self.meshcop.leader_session {
                w.tlv(t::COMMISSIONER_ID, s.commissioner_id.as_bytes());
            }
            return w.finish();
        }
        let sid = self.meshcop.next_session_id;
        self.meshcop.next_session_id = self.meshcop.next_session_id.wrapping_add(1).max(1);
        // The border agent is whoever sent the petition: its RLOC16 is the source, which the
        // TMF handler does not pass; the commissioner's own requests come from this node or
        // through a border agent that sets its locator with MGMT_COMMISSIONER_SET.
        let ba = self.meshcop.petition_from.take().unwrap_or(self.mle.rloc16);
        self.meshcop.leader_session = Some(LeaderSession {
            commissioner_id: id.clone(),
            session_id: sid,
            ba_locator: ba,
            expires: now + LEADER_SESSION_TIMEOUT_MS,
        });
        self.leader_commissioning_data(Some(SteeringData(vec![0])), None);
        self.timers
            .set_earlier(TimerId::MeshCop, now + LEADER_SESSION_TIMEOUT_MS);
        w.u8(t::STATE, state::ACCEPT);
        w.tlv(t::COMMISSIONER_ID, id.as_bytes());
        w.u16(t::COMMISSIONER_SESSION_ID, sid);
        w.finish()
    }

    fn leader_commissioning_data(&mut self, steering: Option<SteeringData>, joiner_port: Option<u16>) {
        let Some(s) = self.meshcop.leader_session.clone() else {
            self.netdata_set_commissioning(None);
            return;
        };
        let old = self.netdata.data.commissioning.clone().unwrap_or_default();
        let mut w = Writer::new();
        w.u16(t::BORDER_AGENT_LOCATOR, s.ba_locator);
        w.u16(t::COMMISSIONER_SESSION_ID, s.session_id);
        match steering {
            Some(st) => {
                w.tlv(t::STEERING_DATA, &st.0);
            }
            None => {
                if let Some(v) = tlv::find_meshcop(&old, t::STEERING_DATA) {
                    w.tlv(t::STEERING_DATA, v);
                }
            }
        }
        match joiner_port {
            Some(p) => {
                w.u16(t::JOINER_UDP_PORT, p);
            }
            None => {
                if let Some(v) = tlv::find_meshcop(&old, t::JOINER_UDP_PORT) {
                    w.tlv(t::JOINER_UDP_PORT, v);
                }
            }
        }
        self.netdata_set_commissioning(Some(w.finish()));
    }

    pub(crate) fn meshcop_leader_keep_alive(&mut self, payload: &[u8]) -> Vec<u8> {
        let sid = tlv::find_meshcop(payload, t::COMMISSIONER_SESSION_ID).and_then(tlv::be_u16);
        let st = tlv::find_meshcop(payload, t::STATE).and_then(|v| v.first().copied());
        let now = self.now;
        let mut w = Writer::new();
        match &mut self.meshcop.leader_session {
            Some(s) if Some(s.session_id) == sid && st == Some(state::ACCEPT) => {
                s.expires = now + LEADER_SESSION_TIMEOUT_MS;
                w.u8(t::STATE, state::ACCEPT);
                self.timers
                    .set_earlier(TimerId::MeshCop, now + LEADER_SESSION_TIMEOUT_MS);
            }
            Some(s) if Some(s.session_id) == sid => {
                // The commissioner leaves.
                self.meshcop.leader_session = None;
                self.netdata_set_commissioning(None);
                w.u8(t::STATE, state::ACCEPT);
            }
            _ => {
                w.u8(t::STATE, state::REJECT);
            }
        }
        if let Some(s) = sid {
            w.u16(t::COMMISSIONER_SESSION_ID, s);
        }
        w.finish()
    }

    pub(crate) fn meshcop_leader_commissioner_set(&mut self, payload: &[u8]) -> Vec<u8> {
        let sid = tlv::find_meshcop(payload, t::COMMISSIONER_SESSION_ID).and_then(tlv::be_u16);
        let mut w = Writer::new();
        let ok = self
            .meshcop
            .leader_session
            .as_ref()
            .is_some_and(|s| Some(s.session_id) == sid);
        if !ok {
            w.u8(t::STATE, state::REJECT);
            return w.finish();
        }
        let steering = tlv::find_meshcop(payload, t::STEERING_DATA).map(|v| SteeringData(v.to_vec()));
        let port = tlv::find_meshcop(payload, t::JOINER_UDP_PORT).and_then(tlv::be_u16);
        if let Some(ba) = tlv::find_meshcop(payload, t::BORDER_AGENT_LOCATOR).and_then(tlv::be_u16)
            && let Some(s) = &mut self.meshcop.leader_session
        {
            s.ba_locator = ba;
        }
        self.leader_commissioning_data(steering, port);
        w.u8(t::STATE, state::ACCEPT);
        w.finish()
    }

    pub(crate) fn meshcop_leader_commissioner_get(&mut self, _payload: &[u8]) -> Vec<u8> {
        self.netdata.data.commissioning.clone().unwrap_or_default()
    }

    // ---- This node's commissioner --------------------------------------------------------

    /// Starts the on-mesh commissioner (needed to admit joiners).
    pub fn commissioner_start(&mut self, now: u64) -> Result<(), String> {
        self.now = now;
        if !self.mle.role.is_attached() {
            return Err("the network is not running".into());
        }
        if self.meshcop.commissioner != CommissionerState::Disabled {
            return Ok(());
        }
        self.meshcop.commissioner = CommissionerState::Petitioning;
        let mut w = Writer::new();
        w.tlv(
            t::COMMISSIONER_ID,
            self.meshcop.commissioner_id.clone().as_bytes(),
        );
        let payload = w.finish();
        if self.mle.role == Role::Leader {
            self.meshcop.petition_from = Some(self.mle.rloc16);
            let r = self.meshcop_leader_petition(&payload);
            self.meshcop_petition_response(Some(&r));
        } else {
            let leader = self.aloc(ip6::aloc::LEADER).ok_or("no leader address")?;
            self.coap_request(
                leader,
                tmf::uri::LEADER_PETITION,
                payload,
                crate::coap::Purpose::CommissionerPetition,
            );
        }
        self.after_input();
        Ok(())
    }

    pub fn commissioner_stop(&mut self, now: u64) {
        self.now = now;
        let Some(sid) = self.meshcop.commissioner_session_id() else {
            self.meshcop.commissioner = CommissionerState::Disabled;
            return;
        };
        let mut w = Writer::new();
        w.u8(t::STATE, state::REJECT);
        w.u16(t::COMMISSIONER_SESSION_ID, sid);
        let payload = w.finish();
        if self.mle.role == Role::Leader {
            self.meshcop_leader_keep_alive(&payload);
        } else if let Some(leader) = self.aloc(ip6::aloc::LEADER) {
            self.coap_request(
                leader,
                tmf::uri::LEADER_KEEP_ALIVE,
                payload,
                crate::coap::Purpose::Plain,
            );
        }
        self.meshcop.commissioner = CommissionerState::Disabled;
        self.meshcop.joiners.clear();
        self.event(Event::CommissionerStateChanged { active: false });
        self.after_input();
    }

    pub(crate) fn meshcop_petition_response(&mut self, payload: Option<&[u8]>) {
        let accepted = payload
            .and_then(|p| tlv::find_meshcop(p, t::STATE))
            .and_then(|v| v.first().copied())
            == Some(state::ACCEPT);
        let sid = payload
            .and_then(|p| tlv::find_meshcop(p, t::COMMISSIONER_SESSION_ID))
            .and_then(tlv::be_u16);
        match (accepted, sid) {
            (true, Some(s)) => {
                self.meshcop.commissioner = CommissionerState::Active { session_id: s };
                self.meshcop.keep_alive_at = self.now + KEEP_ALIVE_INTERVAL_MS;
                self.timers
                    .set_earlier(TimerId::MeshCop, self.meshcop.keep_alive_at);
                nlog!(self, info, "commissioner active, session {s}");
                self.event(Event::CommissionerStateChanged { active: true });
                self.commissioner_update_steering();
            }
            _ => {
                self.meshcop.commissioner = CommissionerState::Disabled;
                self.event(Event::JoinerEvent {
                    joiner_id: None,
                    state: "refused",
                    text: "another commissioner is active on the network".into(),
                });
            }
        }
    }

    pub(crate) fn meshcop_keep_alive_response(&mut self, payload: Option<&[u8]>) {
        let accepted = payload
            .and_then(|p| tlv::find_meshcop(p, t::STATE))
            .and_then(|v| v.first().copied())
            == Some(state::ACCEPT);
        if !accepted {
            self.meshcop_commissioner_failed();
        }
    }

    pub(crate) fn meshcop_commissioner_failed(&mut self) {
        if self.meshcop.commissioner != CommissionerState::Disabled {
            self.meshcop.commissioner = CommissionerState::Disabled;
            self.event(Event::CommissionerStateChanged { active: false });
        }
    }

    /// Admits a joiner (by EUI-64, or any joiner) with its PSKd for `timeout_s`. The owner
    /// gives the joiner ID it computed from the EUI-64.
    pub fn commissioner_add_joiner(
        &mut self,
        eui64: Option<[u8; 8]>,
        joiner_id: Option<[u8; 8]>,
        pskd: &str,
        timeout_s: u32,
        now: u64,
    ) -> Result<(), String> {
        self.now = now;
        let valid = (6..=32).contains(&pskd.len())
            && pskd
                .chars()
                .all(|c| c.is_ascii_digit() || (c.is_ascii_uppercase() && !"IOQZ".contains(c)));
        if !valid {
            return Err(
                "the joiner code is 6 to 32 characters: digits and capital letters except I, O, Q, Z".into(),
            );
        }
        self.meshcop
            .joiners
            .retain(|j| j.eui64 != eui64 && j.expires > now);
        if self.meshcop.joiners.len() >= MAX_JOINERS {
            return Err("too many joiners at once".into());
        }
        // The commissioner first: a joiner is only recorded when it can be let in.
        if self.meshcop.commissioner == CommissionerState::Disabled {
            self.commissioner_start(now)?;
        }
        let expires = now + u64::from(timeout_s.clamp(30, 3600)) * 1000;
        self.meshcop.joiners.push(Joiner {
            eui64,
            joiner_id,
            pskd: pskd.to_string(),
            expires,
        });
        self.timers.set_earlier(TimerId::MeshCop, expires);
        // Also when it just started: a leader's own petition is answered at once, before the
        // joiner was recorded.
        self.commissioner_update_steering();
        self.after_input();
        Ok(())
    }

    pub fn commissioner_remove_joiner(&mut self, eui64: Option<[u8; 8]>, now: u64) {
        self.now = now;
        self.meshcop.joiners.retain(|j| j.eui64 != eui64);
        self.commissioner_update_steering();
        self.after_input();
    }

    pub fn joiners(&self) -> &[Joiner] {
        &self.meshcop.joiners
    }

    pub fn commissioner_state(&self) -> &CommissionerState {
        &self.meshcop.commissioner
    }

    /// The PSKd for a joiner, by its joiner ID (the DTLS session's password).
    /// The EUI-64 a joiner was added with, by its joiner ID.
    pub fn joiner_eui64(&self, joiner_id: &[u8; 8]) -> Option<[u8; 8]> {
        self.meshcop
            .joiners
            .iter()
            .find(|j| j.joiner_id.as_ref() == Some(joiner_id))
            .and_then(|j| j.eui64)
    }

    pub fn joiner_pskd(&self, joiner_id: &[u8; 8]) -> Option<String> {
        self.meshcop
            .joiners
            .iter()
            .find(|j| j.joiner_id.as_ref() == Some(joiner_id))
            .or_else(|| self.meshcop.joiners.iter().find(|j| j.eui64.is_none()))
            .map(|j| j.pskd.clone())
    }

    fn commissioner_update_steering(&mut self) {
        let Some(sid) = self.meshcop.commissioner_session_id() else {
            return;
        };
        let now = self.now;
        let joiners: Vec<&Joiner> = self.meshcop.joiners.iter().filter(|j| j.expires > now).collect();
        let steering = if joiners.iter().any(|j| j.eui64.is_none()) {
            SteeringData::permit_all()
        } else if joiners.is_empty() {
            SteeringData(vec![0])
        } else {
            let mut s = SteeringData::empty(16);
            for j in &joiners {
                if let Some(id) = &j.joiner_id {
                    s.add(id);
                }
            }
            s
        };
        let mut w = Writer::new();
        w.u16(t::COMMISSIONER_SESSION_ID, sid);
        w.tlv(t::STEERING_DATA, &steering.0);
        w.u16(t::JOINER_UDP_PORT, mc::DEFAULT_JOINER_UDP_PORT);
        let payload = w.finish();
        if self.mle.role == Role::Leader {
            self.meshcop_leader_commissioner_set(&payload);
        } else if let Some(leader) = self.aloc(ip6::aloc::LEADER) {
            self.coap_request(
                leader,
                tmf::uri::COMMISSIONER_SET,
                payload,
                crate::coap::Purpose::CommissionerSet,
            );
        }
    }

    pub(crate) fn meshcop_timer(&mut self) {
        let now = self.now;
        // Leader: sessions without keep-alive end.
        if let Some(s) = &self.meshcop.leader_session
            && s.expires <= now
        {
            nlog!(self, info, "commissioner session {} timed out", s.session_id);
            self.meshcop.leader_session = None;
            self.netdata_set_commissioning(None);
        }
        // Joiners whose time is up.
        let before = self.meshcop.joiners.len();
        self.meshcop.joiners.retain(|j| j.expires > now);
        if self.meshcop.joiners.len() != before {
            self.commissioner_update_steering();
        }
        // Our keep-alive.
        if let CommissionerState::Active { session_id } = self.meshcop.commissioner
            && self.meshcop.keep_alive_at <= now
        {
            let mut w = Writer::new();
            w.u8(t::STATE, state::ACCEPT);
            w.u16(t::COMMISSIONER_SESSION_ID, session_id);
            let payload = w.finish();
            if self.mle.role == Role::Leader {
                let r = self.meshcop_leader_keep_alive(&payload);
                self.meshcop_keep_alive_response(Some(&r));
            } else if let Some(leader) = self.aloc(ip6::aloc::LEADER) {
                self.coap_request(
                    leader,
                    tmf::uri::LEADER_KEEP_ALIVE,
                    payload,
                    crate::coap::Purpose::CommissionerKeepAlive,
                );
            }
            self.meshcop.keep_alive_at = now + KEEP_ALIVE_INTERVAL_MS;
        }
        self.meshcop.requests.retain(|r| r.deadline > now);
        let mut next = vec![];
        if let Some(s) = &self.meshcop.leader_session {
            next.push(s.expires);
        }
        if self.meshcop.commissioner_session_id().is_some() {
            next.push(self.meshcop.keep_alive_at);
        }
        next.extend(self.meshcop.joiners.iter().map(|j| j.expires));
        if let Some(t) = next.into_iter().min() {
            self.timers.set(TimerId::MeshCop, t.max(now + 10));
        }
    }

    pub(crate) fn meshcop_role_changed(&mut self) {
        if !self.mle.role.is_attached() {
            self.meshcop.leader_session = None;
            if self.meshcop.commissioner != CommissionerState::Disabled {
                self.meshcop.commissioner = CommissionerState::Disabled;
                self.event(Event::CommissionerStateChanged { active: false });
            }
        }
    }

    pub(crate) fn meshcop_netdata_changed(&mut self) {}

    // ---- Joiner router and the commissioner's relay ---------------------------------------

    pub(crate) fn meshcop_joiner_port(&self) -> u16 {
        self.netdata
            .data
            .commissioning
            .as_ref()
            .and_then(|c| tlv::find_meshcop(c, t::JOINER_UDP_PORT))
            .and_then(tlv::be_u16)
            .unwrap_or(mc::DEFAULT_JOINER_UDP_PORT)
    }

    pub(crate) fn meshcop_is_joiner_port(&self, port: u16) -> bool {
        self.mle.role.is_router_or_leader()
            && self.netdata_commissioning_session().is_some()
            && port == self.meshcop_joiner_port()
    }

    pub(crate) fn meshcop_handles_port(&self, _port: u16) -> bool {
        false
    }

    pub(crate) fn meshcop_udp(&mut self, _h: &ip6::Header, _sport: u16, _dport: u16, _data: &[u8]) {}

    /// A joiner's datagram (unsecured, link-local) to the joiner port: relayed to the
    /// commissioner.
    pub(crate) fn meshcop_joiner_rx(&mut self, packet: &[u8], _mac_src: Address) {
        let Ok((h, payload)) = ip6::split(packet) else {
            return;
        };
        let Ok(up) = ip6::upper(h.next_header, payload) else {
            return;
        };
        let Ok(u) = ip6::UdpHeader::parse(up.data) else {
            return;
        };
        let data = &up.data[ip6::UDP_HEADER_LEN..];
        let Some(sid) = self.netdata_commissioning_session() else {
            return;
        };
        let mut w = Writer::new();
        w.u16(t::JOINER_UDP_PORT, u.src_port);
        w.tlv(t::JOINER_IID, &ip6::iid(&h.src));
        w.u16(t::JOINER_ROUTER_LOCATOR, self.mle.rloc16);
        w.tlv(t::JOINER_DTLS_ENCAPSULATION, data);
        let payload = w.finish();
        // The commissioner is this node: hand the record out directly.
        if self.meshcop.commissioner_session_id() == Some(sid) {
            self.meshcop_relay_rx(h.dst, &payload);
            return;
        }
        let Some(dst) = self.aloc(ip6::aloc::COMMISSIONER_BEGIN + (sid & 7)) else {
            return;
        };
        self.coap_notify_multicast_like(dst, tmf::uri::RELAY_RX, payload);
    }

    fn coap_notify_multicast_like(&mut self, dst: Ipv6Addr, uri: &str, payload: Vec<u8>) {
        // Relay messages are non-confirmable.
        let Some(src) = self.rloc() else { return };
        let mut token = [0u8; 2];
        self.rng.fill(&mut token);
        let mid = self.rng.u16();
        let m = thsm_proto::coap::Message::post(false, mid, &token, uri, payload);
        self.ip_send_udp(
            src,
            tmf::PORT,
            dst,
            tmf::PORT,
            &m.encode(),
            crate::mesh::DEFAULT_HOP_LIMIT,
        );
    }

    /// Relay RX at the commissioner: a joiner's DTLS record for the owner's session.
    pub(crate) fn meshcop_relay_rx(&mut self, _src: Ipv6Addr, p: &[u8]) {
        if self.meshcop.commissioner_session_id().is_none() {
            return;
        }
        let (Some(port), Some(iid), Some(router), Some(data)) = (
            tlv::find_meshcop(p, t::JOINER_UDP_PORT).and_then(tlv::be_u16),
            tlv::find_meshcop(p, t::JOINER_IID).and_then(|v| <[u8; 8]>::try_from(v).ok()),
            tlv::find_meshcop(p, t::JOINER_ROUTER_LOCATOR).and_then(tlv::be_u16),
            tlv::find_meshcop(p, t::JOINER_DTLS_ENCAPSULATION),
        ) else {
            return;
        };
        self.emit(crate::node::Output::JoinerRecord(JoinerRecord {
            joiner_iid: iid,
            joiner_port: port,
            router_rloc16: router,
            data: data.to_vec(),
        }));
    }

    /// The owner's DTLS session answers a joiner: relayed through the joiner's router. With
    /// `kek` (after the joiner is accepted), the router entrusts the joiner with the network.
    pub fn commissioner_send_to_joiner(&mut self, rec: JoinerRecord, kek: Option<[u8; 16]>, now: u64) {
        self.now = now;
        let mut w = Writer::new();
        w.u16(t::JOINER_UDP_PORT, rec.joiner_port);
        w.tlv(t::JOINER_IID, &rec.joiner_iid);
        w.u16(t::JOINER_ROUTER_LOCATOR, rec.router_rloc16);
        w.tlv(t::JOINER_DTLS_ENCAPSULATION, &rec.data);
        if let Some(k) = kek {
            w.tlv(t::JOINER_ROUTER_KEK, &k);
        }
        let payload = w.finish();
        if rec.router_rloc16 == self.mle.rloc16 {
            self.meshcop_relay_tx(&payload);
        } else if let Some(dst) = self
            .ml_prefix()
            .map(|p| ip6::from_parts(&p, &ip6::locator_iid(rec.router_rloc16)))
        {
            self.coap_notify_multicast_like(dst, tmf::uri::RELAY_TX, payload);
        }
        self.after_input();
    }

    /// Relay TX at the joiner router: the commissioner's record goes to the joiner.
    pub(crate) fn meshcop_relay_tx(&mut self, p: &[u8]) {
        let (Some(port), Some(iid), Some(data)) = (
            tlv::find_meshcop(p, t::JOINER_UDP_PORT).and_then(tlv::be_u16),
            tlv::find_meshcop(p, t::JOINER_IID).and_then(|v| <[u8; 8]>::try_from(v).ok()),
            tlv::find_meshcop(p, t::JOINER_DTLS_ENCAPSULATION),
        ) else {
            return;
        };
        let dst = ip6::link_local(&iid);
        let src = self.link_local();
        let my_port = self.meshcop_joiner_port();
        let packet = ip6::build_udp(src, my_port, dst, port, 255, data);
        let mut m = crate::mesh::OutMsg::ip6(
            packet,
            Address::Ext(thsm_proto::mac::ExtAddr::from_iid(&iid)),
            false,
            self.now,
        );
        m.mac_src_ext = true;
        m.dst_pan = Some(thsm_proto::mac::BROADCAST_PAN);
        self.enqueue(m);
        if let Some(k) = tlv::find_meshcop(p, t::JOINER_ROUTER_KEK).and_then(|v| <[u8; 16]>::try_from(v).ok())
        {
            self.meshcop.entrust.retain(|(i, _, _)| *i != iid);
            if self.meshcop.entrust.len() >= MAX_JOINER_SESSIONS {
                self.meshcop.entrust.remove(0);
            }
            self.meshcop.entrust.push((iid, k, port));
            self.meshcop_send_entrust(iid, k);
        }
    }

    /// JOIN_ENT: the network's credentials to an accepted joiner, secured at the MAC layer
    /// with the KEK (key ID mode 0).
    fn meshcop_send_entrust(&mut self, iid: [u8; 8], kek: [u8; 16]) {
        let Some(a) = self.active.clone() else { return };
        let mut w = Writer::new();
        if let Some(k) = a.network_key {
            w.tlv(t::NETWORK_KEY, &k);
        }
        w.u32(t::NETWORK_KEY_SEQUENCE, self.keys.sequence());
        if let Some(p) = a.mesh_local_prefix {
            w.tlv(t::MESH_LOCAL_PREFIX, &p);
        }
        if let Some(x) = a.ext_pan_id {
            w.tlv(t::EXT_PAN_ID, &x);
        }
        if let Some(n) = &a.network_name {
            w.tlv(t::NETWORK_NAME, n.as_bytes());
        }
        if let Some(ts) = a.active_timestamp {
            w.tlv(t::ACTIVE_TIMESTAMP, &ts.bytes());
        }
        if let Some(m) = &a.channel_mask {
            w.tlv(t::CHANNEL_MASK, &mc::channel_mask_bytes(m));
        }
        if let Some(p) = a.pskc {
            w.tlv(t::PSKC, &p);
        }
        if let Some(s) = a.security_policy {
            w.tlv(t::SECURITY_POLICY, &s.bytes());
        }
        let mid = self.rng.u16();
        let mut tok = [0u8; 4];
        self.rng.fill(&mut tok);
        let m = thsm_proto::coap::Message::post(true, mid, &tok, tmf::uri::JOINER_ENTRUST, w.finish());
        let dst = ip6::link_local(&iid);
        let src = self.link_local();
        let packet = ip6::build_udp(src, tmf::PORT, dst, tmf::PORT, 255, &m.encode());
        let mut msg = crate::mesh::OutMsg::ip6(
            packet,
            Address::Ext(thsm_proto::mac::ExtAddr::from_iid(&iid)),
            false,
            self.now,
        );
        msg.mac_src_ext = true;
        msg.kek = Some(kek);
        msg.dst_pan = Some(thsm_proto::mac::BROADCAST_PAN);
        self.enqueue(msg);
        // The joiner's IID is its joiner ID with the local bit flipped.
        let mut joiner_id = iid;
        joiner_id[0] ^= 0x02;
        self.event(Event::JoinerEvent {
            joiner_id: Some(joiner_id),
            state: "entrusted",
            text: format!(
                "joiner {} has the network's credentials",
                thsm_proto::hex::encode(&joiner_id)
            ),
        });
    }

    /// MGMT_ANNOUNCE_BEGIN: send Announces on the channels asked for.
    pub(crate) fn meshcop_announce_begin(&mut self, _p: &[u8]) {}
}
