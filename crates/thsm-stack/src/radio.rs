//! The radio co-processor (an OpenThread RCP) over Spinel: start-up and recovery, the radio's
//! settings kept in step with what the stack wants, transmissions and received frames.
//!
//! The driver keeps two copies of the settings: what the stack wants (`desired`) and what the
//! RCP was told (`applied`). Every change is sent as soon as nothing else is waiting; after an
//! unexpected reset of the RCP `applied` is cleared, so everything is sent again in the same
//! way, which is how OpenThread's host restores an RCP.

use std::collections::{BTreeSet, VecDeque};
use thsm_proto::hdlc;
use thsm_proto::mac::ExtAddr;
use thsm_proto::spinel::{self, Reader, Writer, cap, cmd, prop, radio_caps, status};

/// How long a property request may wait for its answer (OpenThread's `kMaxWaitTime`).
pub const RESPONSE_TIMEOUT_MS: u64 = 2000;
/// How long a transmission may take, CSMA and retries included.
pub const TX_TIMEOUT_MS: u64 = 5000;
/// How long the RCP may take to answer a reset.
pub const RESET_TIMEOUT_MS: u64 = 3000;
/// Requests waiting to be sent (a burst of source-match changes for many children fits).
pub const MAX_QUEUED: usize = 128;
/// Failed recoveries before the radio is reported failed (the program may then reopen it).
pub const MAX_RECOVERIES: u32 = 3;
/// The RSSI an energy scan reports when it measured nothing (OpenThread's invalid RSSI).
pub const NO_RSSI: i8 = 127;
/// How much longer than its duration an energy scan may take before the RCP is checked (some
/// RCP firmware hangs in a scan; it must not leave the radio silent).
pub const ENERGY_SCAN_MARGIN_MS: u64 = 1000;

/// The MAC key material for an RCP with transmit security.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MacKeyMaterial {
    pub key_id_mode: u8,
    pub key_index: u8,
    pub prev: [u8; 16],
    pub current: [u8; 16],
    pub next: [u8; 16],
}

/// What the stack wants the radio to be set to.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Settings {
    pub pan_id: u16,
    pub short_addr: u16,
    pub ext_addr: ExtAddr,
    pub channel: u8,
    pub rx_on_when_idle: bool,
    pub promiscuous: bool,
    pub src_match_enabled: bool,
    pub src_match_short: BTreeSet<u16>,
    pub src_match_ext: BTreeSet<ExtAddr>,
    pub mac_key: Option<MacKeyMaterial>,
    /// The MAC frame counter the radio must continue from, and a generation that changes when
    /// it must be set even if lower (a new key sequence).
    pub frame_counter: (u32, u32),
    pub tx_power: Option<i8>,
    pub cca_threshold: Option<i8>,
}

/// What the RCP said about itself.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Info {
    pub protocol: (u32, u32),
    pub version: String,
    pub caps: Vec<u32>,
    pub radio_caps: u32,
    pub eui64: [u8; 8],
    pub rcp_api_version: Option<u32>,
    pub rx_sensitivity: Option<i8>,
}

impl Info {
    pub fn transmit_security(&self) -> bool {
        self.radio_caps & radio_caps::TRANSMIT_SEC != 0
    }
    pub fn has_cap(&self, c: u32) -> bool {
        self.caps.contains(&c)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    /// A reset was sent; waiting for the RCP to report it.
    Resetting,
    /// Reading what the RCP is.
    Probing,
    /// Settings are being sent; frames may flow once `Ready`.
    Ready,
    /// The RCP did not answer; the program should reopen it.
    Failed,
}

#[derive(Clone, PartialEq, Eq, Debug)]
enum Req {
    Get(u32),
    Set(u32, Vec<u8>),
    Insert(u32, Vec<u8>),
    Remove(u32, Vec<u8>),
}

impl Req {
    fn encode(&self, tid: u8) -> Vec<u8> {
        let (c, p, v): (u32, u32, &[u8]) = match self {
            Req::Get(p) => (cmd::PROP_VALUE_GET, *p, &[]),
            Req::Set(p, v) => (cmd::PROP_VALUE_SET, *p, v),
            Req::Insert(p, v) => (cmd::PROP_VALUE_INSERT, *p, v),
            Req::Remove(p, v) => (cmd::PROP_VALUE_REMOVE, *p, v),
        };
        let mut w = Writer::frame(tid, c, Some(p));
        w.data(v);
        w.finish()
    }
    fn prop(&self) -> u32 {
        match self {
            Req::Get(p) | Req::Set(p, _) | Req::Insert(p, _) | Req::Remove(p, _) => *p,
        }
    }
}

/// A transmission request from the MAC layer.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Tx {
    /// The PSDU including two bytes for the FCS.
    pub psdu: Vec<u8>,
    pub channel: u8,
    pub csma_ca: bool,
    pub max_csma_backoffs: u8,
    pub max_frame_retries: u8,
    /// The RCP must apply MAC security (header not yet secured, frame counter to fill).
    pub radio_secures: bool,
    /// A retransmission of a frame the RCP already secured.
    pub retransmission: bool,
}

/// A received frame (owned), with what matters to the stack.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Rx {
    /// The PSDU without its FCS.
    pub psdu: Vec<u8>,
    pub rssi: Option<i8>,
    pub lqi: u8,
    pub channel: u8,
    pub acked_with_frame_pending: bool,
    pub ack_security: Option<(u8, u32)>,
    pub timestamp_us: u64,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum TxResult {
    /// Sent (acknowledged when an ACK was requested).
    Ok {
        frame_pending: bool,
        ack: Option<Rx>,
    },
    NoAck,
    ChannelBusy,
    /// The radio refused or failed; the status in words.
    Failed(&'static str),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Event {
    /// The radio is ready (first start or restored after a reset); the stack may transmit.
    Ready,
    /// The RCP reset by itself; a transmission in flight is lost (reported as failed).
    UnexpectedReset {
        status: &'static str,
    },
    /// The RCP starts from nothing, reset by itself or by the driver: its frame counter is gone,
    /// and `desired.frame_counter` must be above everything it used before it is configured.
    Restarting,
    Received(Rx),
    TxDone {
        result: TxResult,
        security: Option<(u8, u32)>,
    },
    EnergyScan {
        channel: u8,
        max_rssi: i8,
    },
    /// The RCP stopped answering and could not be recovered.
    Failed {
        reason: String,
    },
    /// A line the RCP logged.
    Log(String),
}

pub struct Radio {
    pub info: Info,
    pub state: State,
    pub desired: Settings,
    applied: Settings,
    /// Whether `applied` reflects what the RCP holds (false after a reset: everything resent).
    synced_once: bool,
    phy_enabled: bool,
    raw_stream_enabled: bool,
    decoder: hdlc::Decoder,
    queue: VecDeque<Req>,
    in_flight: Option<(u8, Req, u64)>,
    tx_in_flight: Option<(u8, u64)>,
    probe_steps: VecDeque<u32>,
    next_tid: u8,
    recoveries: u32,
    reset_deadline: Option<u64>,
    energy_scanning: bool,
    /// The channel being scanned and when its result is due.
    energy_deadline: Option<(u8, u64)>,
    /// Bytes to write to the RCP.
    pub out: Vec<u8>,
    pub events: VecDeque<Event>,
    /// Counters for diagnostics.
    pub stats: Stats,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub frames_in: u64,
    pub frames_out: u64,
    pub bad_frames: u64,
    pub resets: u64,
    pub timeouts: u64,
    pub tx_ok: u64,
    pub tx_no_ack: u64,
    pub tx_busy: u64,
    pub tx_other: u64,
    pub rx: u64,
}

impl Default for Radio {
    fn default() -> Self {
        Self::new()
    }
}

impl Radio {
    pub fn new() -> Self {
        Radio {
            info: Info::default(),
            state: State::Resetting,
            desired: Settings::default(),
            applied: Settings::default(),
            synced_once: false,
            phy_enabled: false,
            raw_stream_enabled: false,
            decoder: hdlc::Decoder::new(),
            queue: VecDeque::new(),
            in_flight: None,
            tx_in_flight: None,
            probe_steps: VecDeque::new(),
            next_tid: 1,
            recoveries: 0,
            reset_deadline: None,
            energy_scanning: false,
            energy_deadline: None,
            out: Vec::new(),
            events: VecDeque::new(),
            stats: Stats::default(),
        }
    }

    /// Starts (or restarts) the RCP: a software reset, then the probe and the settings.
    pub fn start(&mut self, now: u64) {
        self.decoder.clear();
        self.queue.clear();
        self.in_flight = None;
        if self.tx_in_flight.take().is_some() {
            self.events.push_back(Event::TxDone {
                result: TxResult::Failed("radio restarted"),
                security: None,
            });
        }
        self.state = State::Resetting;
        self.phy_enabled = false;
        self.raw_stream_enabled = false;
        self.applied = Settings::default();
        self.synced_once = false;
        self.energy_end();
        let mut w = Writer::frame(0, cmd::RESET, None);
        w.u8(2); // SPINEL_RESET_STACK
        self.write_frame(&w.finish());
        self.reset_deadline = Some(now + RESET_TIMEOUT_MS);
        self.events.push_back(Event::Restarting);
    }

    fn energy_end(&mut self) {
        self.energy_scanning = false;
        self.energy_deadline = None;
    }

    /// The next time the driver needs to be called.
    pub fn deadline(&self) -> Option<u64> {
        [
            self.reset_deadline,
            self.energy_deadline.map(|e| e.1),
            self.in_flight.as_ref().map(|f| f.2),
            self.tx_in_flight.map(|t| t.1),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    pub fn is_ready(&self) -> bool {
        self.state == State::Ready && self.raw_stream_enabled
    }

    /// Whether a transmission may start now.
    pub fn can_transmit(&self) -> bool {
        self.is_ready() && self.tx_in_flight.is_none() && !self.energy_scanning
    }

    pub fn is_transmitting(&self) -> bool {
        self.tx_in_flight.is_some()
    }

    fn write_frame(&mut self, payload: &[u8]) {
        hdlc::encode_into(payload, &mut self.out);
        self.stats.frames_out += 1;
    }

    fn alloc_tid(&mut self) -> u8 {
        // TIDs 1..=15; skip the ones in use.
        for _ in 0..15 {
            let t = self.next_tid;
            self.next_tid = if self.next_tid >= 15 { 1 } else { self.next_tid + 1 };
            let busy = self.in_flight.as_ref().is_some_and(|f| f.0 == t)
                || self.tx_in_flight.is_some_and(|f| f.0 == t);
            if !busy {
                return t;
            }
        }
        1
    }

    fn enqueue(&mut self, r: Req) {
        if self.queue.len() >= MAX_QUEUED {
            // A flood of changes: drop the oldest of the same property, the newest wins.
            if let Some(pos) = self.queue.iter().position(|q| q.prop() == r.prop()) {
                self.queue.remove(pos);
            } else {
                self.queue.pop_front();
            }
        }
        self.queue.push_back(r);
    }

    fn pump(&mut self, now: u64) {
        if self.in_flight.is_some() || self.state == State::Resetting || self.state == State::Failed {
            return;
        }
        if let Some(r) = self.queue.pop_front() {
            let tid = self.alloc_tid();
            let f = r.encode(tid);
            self.write_frame(&f);
            self.in_flight = Some((tid, r, now + RESPONSE_TIMEOUT_MS));
        } else if self.state == State::Ready && !self.raw_stream_enabled && self.phy_enabled {
            // Settings are all sent: start receiving.
            self.raw_stream_enabled = true;
            self.enqueue(Req::Set(prop::MAC_RAW_STREAM_ENABLED, vec![1]));
            self.pump(now);
            self.events.push_back(Event::Ready);
        }
    }

    /// Sends whatever settings differ from what the RCP holds.
    pub fn sync(&mut self, now: u64) {
        if self.state != State::Ready {
            return;
        }
        let d = self.desired.clone();
        let a = &mut self.applied;
        let mut reqs = Vec::new();
        let first = !self.synced_once;
        if first || a.pan_id != d.pan_id {
            reqs.push(Req::Set(prop::MAC_15_4_PANID, d.pan_id.to_le_bytes().to_vec()));
        }
        if first || a.ext_addr != d.ext_addr {
            reqs.push(Req::Set(prop::MAC_15_4_LADDR, d.ext_addr.0.to_vec()));
        }
        if first || a.short_addr != d.short_addr {
            reqs.push(Req::Set(
                prop::MAC_15_4_SADDR,
                d.short_addr.to_le_bytes().to_vec(),
            ));
        }
        if first || a.channel != d.channel {
            reqs.push(Req::Set(prop::PHY_CHAN, vec![d.channel]));
        }
        if (first || a.rx_on_when_idle != d.rx_on_when_idle)
            && self.info.radio_caps & radio_caps::RX_ON_WHEN_IDLE != 0
        {
            reqs.push(Req::Set(
                prop::MAC_RX_ON_WHEN_IDLE_MODE,
                vec![u8::from(d.rx_on_when_idle)],
            ));
        }
        if first || a.promiscuous != d.promiscuous {
            reqs.push(Req::Set(
                prop::MAC_PROMISCUOUS_MODE,
                vec![u8::from(d.promiscuous)],
            ));
        }
        if first || a.src_match_enabled != d.src_match_enabled {
            reqs.push(Req::Set(
                prop::MAC_SRC_MATCH_ENABLED,
                vec![u8::from(d.src_match_enabled)],
            ));
        }
        if first {
            reqs.push(Req::Set(prop::MAC_SRC_MATCH_SHORT_ADDRESSES, vec![]));
            reqs.push(Req::Set(prop::MAC_SRC_MATCH_EXTENDED_ADDRESSES, vec![]));
            a.src_match_short.clear();
            a.src_match_ext.clear();
        }
        for s in d.src_match_short.difference(&a.src_match_short) {
            reqs.push(Req::Insert(
                prop::MAC_SRC_MATCH_SHORT_ADDRESSES,
                s.to_le_bytes().to_vec(),
            ));
        }
        for s in a.src_match_short.difference(&d.src_match_short) {
            reqs.push(Req::Remove(
                prop::MAC_SRC_MATCH_SHORT_ADDRESSES,
                s.to_le_bytes().to_vec(),
            ));
        }
        for e in d.src_match_ext.difference(&a.src_match_ext) {
            reqs.push(Req::Insert(prop::MAC_SRC_MATCH_EXTENDED_ADDRESSES, e.0.to_vec()));
        }
        for e in a.src_match_ext.difference(&d.src_match_ext) {
            reqs.push(Req::Remove(prop::MAC_SRC_MATCH_EXTENDED_ADDRESSES, e.0.to_vec()));
        }
        if self.info.transmit_security() {
            if let Some(k) = d.mac_key
                && (first || a.mac_key != d.mac_key)
            {
                let mut w = Writer::new();
                // The RCP takes the mode as it sits in the security control byte (mode 1 is 0x08).
                w.u8(k.key_id_mode << 3)
                    .u8(k.key_index)
                    .data_wlen(&k.prev)
                    .data_wlen(&k.current)
                    .data_wlen(&k.next);
                reqs.push(Req::Set(prop::RCP_MAC_KEY, w.finish()));
            }
            if first || a.frame_counter.1 != d.frame_counter.1 {
                let mut w = Writer::new();
                // After a restore (first), only raise it; a new key sequence sets it outright.
                w.u32(d.frame_counter.0).bool(first);
                reqs.push(Req::Set(prop::RCP_MAC_FRAME_COUNTER, w.finish()));
            }
        }
        if let Some(p) = d.tx_power
            && (first || a.tx_power != d.tx_power)
        {
            reqs.push(Req::Set(prop::PHY_TX_POWER, vec![p.to_le_bytes()[0]]));
        }
        if let Some(c) = d.cca_threshold
            && (first || a.cca_threshold != d.cca_threshold)
        {
            reqs.push(Req::Set(prop::PHY_CCA_THRESHOLD, vec![c.to_le_bytes()[0]]));
        }
        *a = d;
        self.synced_once = true;
        for r in reqs {
            self.enqueue(r);
        }
        self.pump(now);
    }

    /// Starts a transmission; completion comes as [`Event::TxDone`]. False when the radio is
    /// busy or not ready.
    pub fn transmit(&mut self, tx: &Tx, now: u64) -> bool {
        if !self.can_transmit() {
            return false;
        }
        // Settings that are still queued go first: the RCP handles frames in order.
        let tid = self.alloc_tid();
        let req = spinel::TxRequest {
            psdu: &tx.psdu,
            channel: tx.channel,
            max_csma_backoffs: tx.max_csma_backoffs,
            max_frame_retries: tx.max_frame_retries,
            csma_ca: tx.csma_ca,
            header_updated: false,
            is_retransmission: tx.retransmission,
            security_processed: !tx.radio_secures,
            tx_delay: 0,
            tx_delay_base_time: 0,
            rx_channel_after_tx_done: self.desired.channel,
            tx_power: 127,
        };
        let f = req.encode(tid);
        self.write_frame(&f);
        self.tx_in_flight = Some((tid, now + TX_TIMEOUT_MS));
        true
    }

    /// An energy scan of one channel for `duration_ms`; the result is [`Event::EnergyScan`].
    pub fn energy_scan(&mut self, channel: u8, duration_ms: u16, now: u64) -> bool {
        if !self.is_ready() || self.info.radio_caps & radio_caps::ENERGY_SCAN == 0 || self.energy_scanning {
            return false;
        }
        self.energy_scanning = true;
        self.energy_deadline = Some((channel, now + 2 * u64::from(duration_ms) + ENERGY_SCAN_MARGIN_MS));
        self.enqueue(Req::Set(prop::MAC_SCAN_MASK, vec![channel]));
        self.enqueue(Req::Set(
            prop::MAC_SCAN_PERIOD,
            duration_ms.to_le_bytes().to_vec(),
        ));
        self.enqueue(Req::Set(prop::MAC_SCAN_STATE, vec![spinel::scan_state::ENERGY]));
        self.pump(now);
        true
    }

    /// Feeds bytes read from the RCP.
    pub fn receive(&mut self, bytes: &[u8], now: u64) {
        let mut frames: Vec<Vec<u8>> = Vec::new();
        for &b in bytes {
            match self.decoder.push(b) {
                Some(hdlc::Decoded::Frame(f)) => frames.push(f.to_vec()),
                Some(hdlc::Decoded::Error) => self.stats.bad_frames += 1,
                None => {}
            }
        }
        for f in frames {
            self.stats.frames_in += 1;
            self.handle_frame(&f, now);
        }
        self.pump(now);
    }

    fn handle_frame(&mut self, frame: &[u8], now: u64) {
        let Ok(f) = spinel::parse(frame) else {
            self.stats.bad_frames += 1;
            return;
        };
        if f.iid != 0 {
            return;
        }
        let Some(property) = f.property else { return };
        // A transmission's end.
        if let Some((ttid, _)) = self.tx_in_flight
            && f.tid == ttid
            && f.tid != 0
        {
            self.tx_in_flight = None;
            if property == prop::LAST_STATUS {
                self.handle_tx_done(f.value);
            } else {
                self.stats.tx_other += 1;
                self.events.push_back(Event::TxDone {
                    result: TxResult::Failed("unexpected answer"),
                    security: None,
                });
            }
            return;
        }
        if f.tid != 0 {
            if let Some((tid, req, _)) = self.in_flight.take() {
                if tid == f.tid {
                    self.handle_response(&req, f.command, property, f.value, now);
                } else {
                    self.in_flight = Some((tid, req, now + RESPONSE_TIMEOUT_MS));
                }
            }
            return;
        }
        // Unsolicited.
        match property {
            prop::LAST_STATUS => {
                let s = Reader::new(f.value).packed().unwrap_or(status::FAILURE);
                if status::is_reset(s) {
                    self.handle_reset(s, now);
                }
            }
            prop::STREAM_RAW => {
                if self.state != State::Ready {
                    return;
                }
                if let Ok(rx) = spinel::parse_rx_frame(f.value, self.info.transmit_security())
                    && rx.error == 0
                    && rx.psdu.len() >= 2
                {
                    self.stats.rx += 1;
                    self.events.push_back(Event::Received(Rx {
                        psdu: rx.psdu[..rx.psdu.len() - 2].to_vec(),
                        rssi: rx.rssi,
                        lqi: rx.lqi,
                        channel: rx.channel,
                        acked_with_frame_pending: rx.acked_with_frame_pending(),
                        ack_security: rx.ack_security,
                        timestamp_us: rx.timestamp_us,
                    }));
                }
            }
            prop::MAC_ENERGY_SCAN_RESULT => {
                let mut r = Reader::new(f.value);
                if let (Ok(ch), Ok(rssi)) = (r.u8(), r.i8()) {
                    self.energy_end();
                    self.events.push_back(Event::EnergyScan {
                        channel: ch,
                        max_rssi: rssi,
                    });
                }
            }
            prop::MAC_SCAN_STATE => {
                if Reader::new(f.value).u8().ok() == Some(spinel::scan_state::IDLE) {
                    self.energy_end();
                }
            }
            prop::STREAM_LOG | prop::STREAM_DEBUG => {
                let text = if property == prop::STREAM_LOG {
                    Reader::new(f.value).utf8().unwrap_or_default()
                } else {
                    let mut r = Reader::new(f.value);
                    String::from_utf8_lossy(r.data_wlen().unwrap_or_default()).into_owned()
                };
                if !text.is_empty() {
                    self.events
                        .push_back(Event::Log(text.chars().take(200).collect()));
                }
            }
            _ => {}
        }
    }

    fn handle_reset(&mut self, s: u32, now: u64) {
        self.stats.resets += 1;
        self.reset_deadline = None;
        let was_running = self.state == State::Ready && self.synced_once;
        self.queue.clear();
        self.in_flight = None;
        if self.tx_in_flight.take().is_some() {
            self.events.push_back(Event::TxDone {
                result: TxResult::Failed("radio reset"),
                security: None,
            });
        }
        if was_running {
            self.events.push_back(Event::UnexpectedReset {
                status: status::name(s),
            });
            self.events.push_back(Event::Restarting);
        }
        self.applied = Settings::default();
        self.synced_once = false;
        self.phy_enabled = false;
        self.raw_stream_enabled = false;
        self.energy_end();
        self.state = State::Probing;
        self.probe_steps = [
            prop::PROTOCOL_VERSION,
            prop::NCP_VERSION,
            prop::CAPS,
            prop::HWADDR,
            prop::RADIO_CAPS,
        ]
        .into_iter()
        .collect();
        self.next_probe(now);
    }

    fn next_probe(&mut self, now: u64) {
        if let Some(p) = self.probe_steps.pop_front() {
            self.enqueue(Req::Get(p));
            self.pump(now);
            return;
        }
        // Probe done: enable the PHY and send every setting.
        self.state = State::Ready;
        self.recoveries = 0;
        self.enqueue(Req::Set(prop::PHY_ENABLED, vec![1]));
        self.phy_enabled = true;
        self.sync(now);
    }

    fn handle_response(&mut self, req: &Req, command: u32, property: u32, value: &[u8], now: u64) {
        if property == prop::LAST_STATUS && req.prop() != prop::LAST_STATUS {
            let s = Reader::new(value).packed().unwrap_or(status::FAILURE);
            if status::is_reset(s) {
                self.handle_reset(s, now);
                return;
            }
            if s != status::OK && !(matches!(req, Req::Remove(..)) && s == status::ITEM_NOT_FOUND) {
                self.events.push_back(Event::Log(format!(
                    "radio refused property 0x{:x}: {}",
                    req.prop(),
                    status::name(s)
                )));
                if req.prop() == prop::MAC_SCAN_STATE {
                    self.energy_end();
                }
            }
            if self.state == State::Probing {
                // An optional property the RCP lacks: go on.
                self.next_probe(now);
            }
            return;
        }
        let _ = command;
        if self.state == State::Probing {
            let mut r = Reader::new(value);
            match property {
                prop::PROTOCOL_VERSION => {
                    if let (Ok(a), Ok(b)) = (r.packed(), r.packed()) {
                        self.info.protocol = (a, b);
                    }
                }
                prop::NCP_VERSION => self.info.version = r.utf8().unwrap_or_default(),
                prop::CAPS => {
                    self.info.caps = spinel::packed_list(value).unwrap_or_default();
                    if self.info.has_cap(cap::RCP_API_VERSION) {
                        self.probe_steps.push_back(prop::RCP_API_VERSION);
                    }
                    self.probe_steps.push_back(prop::PHY_RX_SENSITIVITY);
                }
                prop::HWADDR => {
                    if let Ok(e) = r.eui64() {
                        self.info.eui64 = e;
                    }
                }
                prop::RADIO_CAPS => self.info.radio_caps = r.packed().unwrap_or(0),
                prop::RCP_API_VERSION => self.info.rcp_api_version = r.packed().ok(),
                prop::PHY_RX_SENSITIVITY => self.info.rx_sensitivity = r.i8().ok(),
                _ => {}
            }
            self.next_probe(now);
        }
    }

    fn handle_tx_done(&mut self, value: &[u8]) {
        let Ok(d) = spinel::parse_tx_done(value, self.info.transmit_security()) else {
            self.stats.tx_other += 1;
            self.events.push_back(Event::TxDone {
                result: TxResult::Failed("unreadable answer"),
                security: None,
            });
            return;
        };
        let result = match d.status {
            status::OK => {
                self.stats.tx_ok += 1;
                TxResult::Ok {
                    frame_pending: d.frame_pending,
                    ack: d.ack.map(|a| Rx {
                        psdu: a.psdu[..a.psdu.len().saturating_sub(2)].to_vec(),
                        rssi: a.rssi,
                        lqi: a.lqi,
                        channel: a.channel,
                        acked_with_frame_pending: false,
                        ack_security: a.ack_security,
                        timestamp_us: a.timestamp_us,
                    }),
                }
            }
            status::NO_ACK => {
                self.stats.tx_no_ack += 1;
                TxResult::NoAck
            }
            status::CCA_FAILURE => {
                self.stats.tx_busy += 1;
                TxResult::ChannelBusy
            }
            s => {
                self.stats.tx_other += 1;
                TxResult::Failed(status::name(s))
            }
        };
        self.events.push_back(Event::TxDone {
            result,
            security: d.security,
        });
    }

    /// Called at [`Radio::deadline`]: timeouts start a recovery.
    pub fn handle_timeout(&mut self, now: u64) {
        let reset_late = self.reset_deadline.is_some_and(|t| now >= t);
        let req_late = self.in_flight.as_ref().is_some_and(|f| now >= f.2);
        let tx_late = self.tx_in_flight.is_some_and(|t| now >= t.1);
        let scan_late = self.energy_deadline.filter(|e| now >= e.1);
        if let Some((channel, _)) = scan_late {
            // The scan's result never came: the scan ends without a measurement and a
            // harmless request checks the RCP (a hung RCP then goes through recovery).
            self.stats.timeouts += 1;
            self.energy_end();
            self.events.push_back(Event::EnergyScan {
                channel,
                max_rssi: NO_RSSI,
            });
            self.enqueue(Req::Get(prop::PROTOCOL_VERSION));
            self.pump(now);
        }
        if !(reset_late || req_late || tx_late) {
            return;
        }
        self.stats.timeouts += 1;
        if tx_late && !req_late && !reset_late {
            // A lost transmission answer: the RCP may still be fine; report the frame failed
            // and check the RCP with a harmless request.
            self.tx_in_flight = None;
            self.events.push_back(Event::TxDone {
                result: TxResult::Failed("no answer from the radio"),
                security: None,
            });
            self.enqueue(Req::Get(prop::PROTOCOL_VERSION));
            self.pump(now);
            return;
        }
        self.recoveries += 1;
        if self.recoveries > MAX_RECOVERIES {
            self.state = State::Failed;
            self.reset_deadline = None;
            self.in_flight = None;
            if self.tx_in_flight.take().is_some() {
                self.events.push_back(Event::TxDone {
                    result: TxResult::Failed("radio failed"),
                    security: None,
                });
            }
            self.events.push_back(Event::Failed {
                reason: "the radio does not answer".into(),
            });
            return;
        }
        self.start(now);
    }
}

#[cfg(test)]
pub mod sim {
    //! A minimal simulated RCP for tests: answers the probe and settings, echoes frames.
    use super::*;

    pub struct SimRcp {
        decoder: hdlc::Decoder,
        pub out: Vec<u8>,
        pub sent: Vec<Vec<u8>>,
        pub settings: Vec<(u32, Vec<u8>)>,
        pub eui64: [u8; 8],
    }

    impl SimRcp {
        pub fn new(eui64: [u8; 8]) -> Self {
            SimRcp {
                decoder: hdlc::Decoder::new(),
                out: vec![],
                sent: vec![],
                settings: vec![],
                eui64,
            }
        }

        fn reply(&mut self, tid: u8, c: u32, p: u32, v: &[u8]) {
            let mut w = Writer::frame(tid, c, Some(p));
            w.data(v);
            hdlc::encode_into(&w.finish(), &mut self.out);
        }

        pub fn feed(&mut self, bytes: &[u8]) {
            let mut frames = vec![];
            for &b in bytes {
                if let Some(hdlc::Decoded::Frame(f)) = self.decoder.push(b) {
                    frames.push(f.to_vec());
                }
            }
            for f in frames {
                let Ok(p) = spinel::parse(&f) else { continue };
                if p.command == cmd::RESET {
                    self.reply(
                        0,
                        cmd::PROP_VALUE_IS,
                        prop::LAST_STATUS,
                        &[status::RESET_SOFTWARE as u8],
                    );
                    continue;
                }
                let Some(property) = p.property else { continue };
                match p.command {
                    cmd::PROP_VALUE_GET => {
                        let v: Vec<u8> = match property {
                            prop::PROTOCOL_VERSION => vec![4, 3],
                            prop::NCP_VERSION => b"SIM-RCP/1.0\0".to_vec(),
                            prop::CAPS => vec![0x05, 0x22, 0x81, 0x04, 0x40],
                            prop::HWADDR => self.eui64.to_vec(),
                            prop::RADIO_CAPS => {
                                let mut w = Writer::new();
                                w.packed(
                                    radio_caps::ACK_TIMEOUT
                                        | radio_caps::TRANSMIT_RETRIES
                                        | radio_caps::CSMA_BACKOFF
                                        | radio_caps::TRANSMIT_SEC
                                        | radio_caps::ENERGY_SCAN,
                                );
                                w.finish()
                            }
                            prop::RCP_API_VERSION => vec![11],
                            prop::PHY_RX_SENSITIVITY => vec![0x9c],
                            _ => {
                                self.reply(
                                    p.tid,
                                    cmd::PROP_VALUE_IS,
                                    prop::LAST_STATUS,
                                    &[status::PROP_NOT_FOUND as u8],
                                );
                                continue;
                            }
                        };
                        self.reply(p.tid, cmd::PROP_VALUE_IS, property, &v);
                    }
                    cmd::PROP_VALUE_SET if property == prop::STREAM_RAW => {
                        let mut r = Reader::new(p.value);
                        let psdu = r.data_wlen().unwrap_or_default().to_vec();
                        self.sent.push(psdu);
                        // Status OK, no frame pending, header not updated, no ACK frame.
                        let mut w = Writer::new();
                        w.packed(status::NO_ACK).bool(false).bool(false);
                        self.reply(p.tid, cmd::PROP_VALUE_IS, prop::LAST_STATUS, &w.finish());
                    }
                    cmd::PROP_VALUE_SET => {
                        self.settings.push((property, p.value.to_vec()));
                        self.reply(p.tid, cmd::PROP_VALUE_IS, property, p.value);
                    }
                    cmd::PROP_VALUE_INSERT => self.reply(p.tid, cmd::PROP_VALUE_INSERTED, property, p.value),
                    cmd::PROP_VALUE_REMOVE => self.reply(p.tid, cmd::PROP_VALUE_REMOVED, property, p.value),
                    _ => {}
                }
            }
        }
    }

    /// Runs the driver against the simulated RCP until nothing moves.
    pub fn settle(radio: &mut Radio, rcp: &mut SimRcp, now: u64) {
        for _ in 0..200 {
            let out = std::mem::take(&mut radio.out);
            if out.is_empty() && rcp.out.is_empty() {
                break;
            }
            rcp.feed(&out);
            let back = std::mem::take(&mut rcp.out);
            radio.receive(&back, now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::sim::*;
    use super::*;

    #[test]
    fn start_probe_configure_and_restore_after_reset() {
        let mut r = Radio::new();
        let mut rcp = SimRcp::new([0x11; 8]);
        r.desired.pan_id = 0xface;
        r.desired.channel = 15;
        r.desired.ext_addr = ExtAddr([2; 8]);
        r.desired.mac_key = Some(MacKeyMaterial {
            key_id_mode: 1,
            key_index: 1,
            prev: [0; 16],
            current: [1; 16],
            next: [2; 16],
        });
        r.start(0);
        settle(&mut r, &mut rcp, 0);
        assert!(r.is_ready());
        assert_eq!(r.info.version, "SIM-RCP/1.0");
        assert_eq!(r.info.eui64, [0x11; 8]);
        assert!(r.info.transmit_security());
        assert!(matches!(r.events.iter().last(), Some(Event::Ready)));
        assert!(
            rcp.settings
                .iter()
                .any(|(p, v)| *p == prop::MAC_15_4_PANID && v == &[0xce, 0xfa])
        );
        assert!(rcp.settings.iter().any(|(p, _)| *p == prop::RCP_MAC_KEY));
        // A change is sent alone.
        rcp.settings.clear();
        r.desired.channel = 20;
        r.desired.src_match_short.insert(0x0401);
        r.sync(1);
        settle(&mut r, &mut rcp, 1);
        assert_eq!(rcp.settings, vec![(prop::PHY_CHAN, vec![20])]);
        // The RCP resets by itself: everything is sent again.
        r.events.clear();
        rcp.settings.clear();
        let mut w = Writer::frame(0, cmd::PROP_VALUE_IS, Some(prop::LAST_STATUS));
        w.packed(status::RESET_WATCHDOG);
        let reset = hdlc::encode(&w.finish());
        r.receive(&reset, 2);
        settle(&mut r, &mut rcp, 2);
        assert!(matches!(r.events.front(), Some(Event::UnexpectedReset { .. })));
        assert!(r.is_ready());
        assert!(
            rcp.settings
                .iter()
                .any(|(p, v)| *p == prop::PHY_CHAN && v == &[20])
        );
    }

    #[test]
    fn transmit_and_timeouts() {
        let mut r = Radio::new();
        let mut rcp = SimRcp::new([0x11; 8]);
        r.start(0);
        settle(&mut r, &mut rcp, 0);
        r.events.clear();
        let tx = Tx {
            psdu: vec![0x41, 0xd8, 1, 0, 0],
            channel: 11,
            csma_ca: true,
            max_csma_backoffs: 4,
            max_frame_retries: 3,
            radio_secures: false,
            retransmission: false,
        };
        assert!(r.transmit(&tx, 10));
        assert!(!r.can_transmit());
        settle(&mut r, &mut rcp, 10);
        assert_eq!(
            r.events.pop_front(),
            Some(Event::TxDone {
                result: TxResult::NoAck,
                security: None
            })
        );
        // An RCP that stops answering: a transmission times out, then the radio fails after
        // its recoveries.
        assert!(r.transmit(&tx, 20));
        let _ = std::mem::take(&mut r.out);
        r.handle_timeout(20 + TX_TIMEOUT_MS);
        assert!(matches!(
            r.events.pop_front(),
            Some(Event::TxDone {
                result: TxResult::Failed(_),
                ..
            })
        ));
        let mut now = 20 + TX_TIMEOUT_MS;
        for _ in 0..=MAX_RECOVERIES {
            now = r.deadline().unwrap_or(now) + 1;
            let _ = std::mem::take(&mut r.out);
            r.handle_timeout(now);
        }
        assert_eq!(r.state, State::Failed);
        assert!(r.events.iter().any(|e| matches!(e, Event::Failed { .. })));
    }

    #[test]
    fn energy_scan_that_never_ends() {
        // Some RCP firmware hangs in an energy scan: the scan ends without a measurement, the
        // RCP is checked, and a hung one goes through recovery instead of leaving the radio
        // silent.
        let mut r = Radio::new();
        let mut rcp = SimRcp::new([0x11; 8]);
        r.start(0);
        settle(&mut r, &mut rcp, 0);
        r.events.clear();
        assert!(r.energy_scan(15, 300, 10));
        // The RCP takes the scan's settings, then never reports a result.
        settle(&mut r, &mut rcp, 10);
        assert!(!r.can_transmit());
        let due = r.deadline().unwrap_or(0);
        assert_eq!(due, 10 + 2 * 300 + ENERGY_SCAN_MARGIN_MS);
        r.handle_timeout(due);
        assert_eq!(
            r.events.pop_front(),
            Some(Event::EnergyScan {
                channel: 15,
                max_rssi: NO_RSSI
            })
        );
        // The check goes out; the RCP stays silent.
        assert!(!r.out.is_empty());
        let mut now = due;
        for _ in 0..=MAX_RECOVERIES + 1 {
            now = r.deadline().unwrap_or(now) + 1;
            let _ = std::mem::take(&mut r.out);
            r.handle_timeout(now);
        }
        assert_eq!(r.state, State::Failed);
    }
}
