//! A simulated radio medium for tests: each node gets an RCP that behaves like OpenThread's
//! (Spinel properties, transmit security with its own frame counter, ACKs with frame pending
//! from its source-match table, address and PAN filtering), and the RCPs share one channel.

use crate::node::{Config, Node, Output};
use crate::random::TestRandom;
use crate::security;
use std::collections::BTreeSet;
use thsm_proto::hdlc;
use thsm_proto::mac::{self as frame, Address, ExtAddr};
use thsm_proto::spinel::{self, Reader, Writer, cmd, md_flag, prop, radio_caps, status};

pub struct SimRcp {
    decoder: hdlc::Decoder,
    pub to_host: Vec<u8>,
    pub eui64: [u8; 8],
    pub ext: ExtAddr,
    pub short: u16,
    pub pan: u16,
    pub channel: u8,
    pub raw: bool,
    pub src_match: bool,
    pub match_short: BTreeSet<u16>,
    pub match_ext: BTreeSet<ExtAddr>,
    pub key_index: u8,
    pub keys: [[u8; 16]; 3],
    pub fc: u32,
    /// Frames this RCP put on the air, for the medium.
    pub air: Vec<Vec<u8>>,
    /// A transmission waiting for the medium's verdict: TID and whether an ACK is expected.
    pub pending_tx: Option<(u8, Vec<u8>)>,
}

impl SimRcp {
    pub fn new(eui64: [u8; 8]) -> Self {
        SimRcp {
            decoder: hdlc::Decoder::new(),
            to_host: Vec::new(),
            eui64,
            ext: ExtAddr::default(),
            short: 0xfffe,
            pan: 0xffff,
            channel: 11,
            raw: false,
            src_match: false,
            match_short: BTreeSet::new(),
            match_ext: BTreeSet::new(),
            key_index: 0,
            keys: [[0; 16]; 3],
            fc: 0,
            air: Vec::new(),
            pending_tx: None,
        }
    }

    /// A watchdog reset: the RCP forgets everything it was told, its frame counter too.
    pub fn reset_by_itself(&mut self) {
        let mut new = SimRcp::new(self.eui64);
        let mut w = Writer::frame(0, cmd::PROP_VALUE_IS, Some(prop::LAST_STATUS));
        w.packed(status::RESET_WATCHDOG);
        hdlc::encode_into(&w.finish(), &mut new.to_host);
        *self = new;
    }

    fn reply(&mut self, tid: u8, c: u32, p: u32, v: &[u8]) {
        let mut w = Writer::frame(tid, c, Some(p));
        w.data(v);
        hdlc::encode_into(&w.finish(), &mut self.to_host);
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        let mut frames = Vec::new();
        for &b in bytes {
            if let Some(hdlc::Decoded::Frame(f)) = self.decoder.push(b) {
                frames.push(f.to_vec());
            }
        }
        for f in frames {
            self.handle(&f);
        }
    }

    fn handle(&mut self, f: &[u8]) {
        let Ok(p) = spinel::parse(f) else { return };
        if p.command == cmd::RESET {
            self.raw = false;
            self.reply(
                0,
                cmd::PROP_VALUE_IS,
                prop::LAST_STATUS,
                &[status::RESET_SOFTWARE as u8],
            );
            return;
        }
        let Some(property) = p.property else { return };
        let mut r = Reader::new(p.value);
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
                                | radio_caps::ENERGY_SCAN
                                | radio_caps::RX_ON_WHEN_IDLE,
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
                        return;
                    }
                };
                self.reply(p.tid, cmd::PROP_VALUE_IS, property, &v);
            }
            cmd::PROP_VALUE_SET => {
                match property {
                    prop::STREAM_RAW => {
                        let psdu = r.data_wlen().unwrap_or_default().to_vec();
                        let _ch = r.u8();
                        let _b = r.u8();
                        let _ret = r.u8();
                        let _csma = r.bool();
                        let _hu = r.bool();
                        let _retx = r.bool();
                        let processed = r.bool().unwrap_or(true);
                        let secured = self.secure(psdu, processed);
                        self.air.push(secured);
                        self.pending_tx = Some((p.tid, Vec::new()));
                        return;
                    }
                    prop::PHY_CHAN => self.channel = r.u8().unwrap_or(11),
                    prop::MAC_15_4_PANID => self.pan = r.u16().unwrap_or(0xffff),
                    prop::MAC_15_4_LADDR => self.ext = ExtAddr(r.eui64().unwrap_or_default()),
                    prop::MAC_15_4_SADDR => self.short = r.u16().unwrap_or(0xfffe),
                    prop::MAC_RAW_STREAM_ENABLED => self.raw = r.bool().unwrap_or(false),
                    prop::MAC_SRC_MATCH_ENABLED => self.src_match = r.bool().unwrap_or(false),
                    prop::MAC_SRC_MATCH_SHORT_ADDRESSES => self.match_short.clear(),
                    prop::MAC_SRC_MATCH_EXTENDED_ADDRESSES => self.match_ext.clear(),
                    prop::RCP_MAC_KEY => {
                        // As OpenThread's RCP: mode 1 as in the security control byte.
                        if r.u8() != Ok(0x08) {
                            let mut w = Writer::frame(p.tid, cmd::PROP_VALUE_IS, Some(prop::LAST_STATUS));
                            w.packed(status::INVALID_ARGUMENT);
                            hdlc::encode_into(&w.finish(), &mut self.to_host);
                            return;
                        }
                        self.key_index = r.u8().unwrap_or(0);
                        for k in 0..3 {
                            if let Ok(v) = r.data_wlen()
                                && v.len() == 16
                            {
                                self.keys[k].copy_from_slice(v);
                            }
                        }
                    }
                    prop::RCP_MAC_FRAME_COUNTER => {
                        let v = r.u32().unwrap_or(0);
                        let if_larger = r.bool().unwrap_or(false);
                        if !if_larger || v > self.fc {
                            self.fc = v;
                        }
                    }
                    _ => {}
                }
                self.reply(p.tid, cmd::PROP_VALUE_IS, property, p.value);
            }
            cmd::PROP_VALUE_INSERT => {
                match property {
                    prop::MAC_SRC_MATCH_SHORT_ADDRESSES => {
                        if let Ok(s) = r.u16() {
                            self.match_short.insert(s);
                        }
                    }
                    prop::MAC_SRC_MATCH_EXTENDED_ADDRESSES => {
                        if let Ok(e) = r.eui64() {
                            self.match_ext.insert(ExtAddr(e));
                        }
                    }
                    _ => {}
                }
                self.reply(p.tid, cmd::PROP_VALUE_INSERTED, property, p.value);
            }
            cmd::PROP_VALUE_REMOVE => {
                match property {
                    prop::MAC_SRC_MATCH_SHORT_ADDRESSES => {
                        if let Ok(s) = r.u16() {
                            self.match_short.remove(&s);
                        }
                    }
                    prop::MAC_SRC_MATCH_EXTENDED_ADDRESSES => {
                        if let Ok(e) = r.eui64() {
                            self.match_ext.remove(&ExtAddr(e));
                        }
                    }
                    _ => {}
                }
                self.reply(p.tid, cmd::PROP_VALUE_REMOVED, property, p.value);
            }
            _ => {}
        }
    }

    /// Applies MAC security as an RCP with transmit security does.
    fn secure(&mut self, mut psdu: Vec<u8>, processed: bool) -> Vec<u8> {
        psdu.truncate(psdu.len().saturating_sub(2));
        if processed {
            return psdu;
        }
        let Ok(p) = frame::parse(&psdu) else { return psdu };
        if p.header.security.is_none() {
            return psdu;
        }
        let fc = self.fc;
        self.fc += 1;
        // The frame counter sits right after the security control byte.
        let mut hdr = psdu[..p.header_len].to_vec();
        let off = sec_offset(&hdr, &p);
        hdr[off + 1..off + 5].copy_from_slice(&fc.to_le_bytes());
        let key = self.keys[1];
        let n = security::nonce(&self.ext, fc, 5);
        let mut body = psdu[p.header_len..p.header_len + p.payload_len].to_vec();
        let mic = security::ccm_encrypt(&key, &n, &hdr, &mut body).unwrap_or([0; 4]);
        let mut out = hdr;
        out.extend_from_slice(&body);
        out.extend_from_slice(&mic);
        out
    }

    /// Whether this RCP takes a frame (address and PAN filters).
    pub fn accepts(&self, p: &frame::Parsed) -> bool {
        if !self.raw {
            return false;
        }
        let h = &p.header;
        let pan_ok = h.dst_pan.is_none_or(|x| x == self.pan || x == 0xffff);
        let addr_ok = match h.dst {
            Address::Short(s) => s == 0xffff || s == self.short,
            Address::Ext(e) => e == self.ext,
            Address::None => true,
        };
        pan_ok && addr_ok
    }

    pub fn frame_pending_for(&self, src: &Address) -> bool {
        if !self.src_match {
            return false;
        }
        match src {
            Address::Short(s) => self.match_short.contains(s),
            Address::Ext(e) => self.match_ext.contains(e),
            Address::None => false,
        }
    }

    pub fn deliver(&mut self, psdu: &[u8], acked_fp: bool) {
        let mut w = Writer::new();
        let mut with_fcs = psdu.to_vec();
        with_fcs.extend_from_slice(&[0, 0]);
        w.data_wlen(&with_fcs)
            .i8(-50)
            .i8(-100)
            .u16(if acked_fp { md_flag::ACKED_FP } else { 0 });
        let mut phy = Writer::new();
        phy.u8(self.channel).u8(255).u64(0);
        w.data_wlen(&phy.buf);
        let mut vendor = Writer::new();
        vendor.packed(0);
        w.data_wlen(&vendor.buf);
        let mut mac = Writer::new();
        mac.u8(0).u32(0);
        w.data_wlen(&mac.buf);
        let v = w.finish();
        self.reply(0, cmd::PROP_VALUE_IS, prop::STREAM_RAW, &v);
    }

    pub fn tx_done(&mut self, acked: bool, frame_pending: bool) {
        let Some((tid, _)) = self.pending_tx.take() else {
            return;
        };
        let mut w = Writer::new();
        if acked {
            w.packed(status::OK).bool(frame_pending).bool(false);
            // The ACK frame.
            w.data_wlen(&[0x02, 0x00, 0x00, 0, 0]).i8(-50).i8(-100).u16(0);
            let mut phy = Writer::new();
            phy.u8(self.channel).u8(255).u64(0);
            w.data_wlen(&phy.buf);
            let mut vendor = Writer::new();
            vendor.packed(0);
            w.data_wlen(&vendor.buf);
            let mut mac = Writer::new();
            mac.u8(0).u32(0);
            w.data_wlen(&mac.buf);
        } else {
            w.packed(status::NO_ACK).bool(false).bool(false);
        }
        let v = w.finish();
        self.reply(tid, cmd::PROP_VALUE_IS, prop::LAST_STATUS, &v);
    }
}

fn sec_offset(hdr: &[u8], p: &frame::Parsed) -> usize {
    let h = &p.header;
    let mut n = 2 + usize::from(h.seq.is_some());
    let addr_len = |a: &Address| match a {
        Address::None => 0,
        Address::Short(_) => 2,
        Address::Ext(_) => 8,
    };
    // PAN IDs present as parsed: dst PAN when present; src PAN when it differs (2006 rules
    // with compression) — re-derive by writing the header without security.
    let mut tmp = Vec::new();
    let mut hh = h.clone();
    hh.security = None;
    if frame::write_header(&hh, &mut tmp).is_ok() {
        n = tmp.len();
    } else {
        n += addr_len(&h.dst) + addr_len(&h.src) + 4;
    }
    let _ = hdr;
    n
}

/// A node with its simulated RCP.
pub struct SimNode {
    pub node: Node,
    pub rcp: SimRcp,
    pub outputs: Vec<Output>,
    pub settings: Option<crate::Settings>,
}

pub struct Sim {
    pub nodes: Vec<SimNode>,
    pub now: u64,
    /// Frames on the air, for assertions.
    pub frames: u64,
    /// Pairs (a, b) that cannot hear each other.
    pub blocked: Vec<(usize, usize)>,
    /// The next broadcast frames of a node that reach nobody: (node, frames).
    pub lose_broadcasts: Option<(usize, u32)>,
    /// The nodes' settings cannot be written (a full disk).
    pub fail_writes: bool,
    /// How often a node asked to have them written.
    pub writes: u32,
}

impl Sim {
    pub fn new() -> Self {
        Sim {
            nodes: Vec::new(),
            now: 1000,
            frames: 0,
            blocked: Vec::new(),
            lose_broadcasts: None,
            fail_writes: false,
            writes: 0,
        }
    }

    pub fn add(&mut self, mut cfg: Config, seed: u64) -> usize {
        if cfg.log_prefix.is_empty() {
            cfg.log_prefix = format!("node {}: ", self.nodes.len());
        }
        let node = Node::new(cfg, Box::new(TestRandom::new(seed)));
        let mut eui = [0u8; 8];
        eui[7] = self.nodes.len() as u8 + 1;
        eui[0] = 0x10;
        self.nodes.push(SimNode {
            node,
            rcp: SimRcp::new(eui),
            outputs: Vec::new(),
            settings: None,
        });
        let i = self.nodes.len() - 1;
        let now = self.now;
        self.nodes[i].node.start_radio(now);
        i
    }

    fn can_hear(&self, a: usize, b: usize) -> bool {
        !self.blocked.contains(&(a, b)) && !self.blocked.contains(&(b, a))
    }

    /// Moves bytes and frames until nothing moves at this instant.
    fn settle(&mut self) {
        for _ in 0..10_000 {
            let mut moved = false;
            for i in 0..self.nodes.len() {
                while let Some(o) = self.nodes[i].node.poll_output() {
                    moved = true;
                    match o {
                        Output::Rcp(b) => self.nodes[i].rcp.feed(&b),
                        Output::Persist => {
                            self.writes += 1;
                            if self.fail_writes {
                                let now = self.now;
                                self.nodes[i].node.settings_not_written(now);
                                continue;
                            }
                            let s = self.nodes[i].node.settings();
                            self.nodes[i].node.settings_written(&s);
                            self.nodes[i].settings = Some(s);
                        }
                        other => self.nodes[i].outputs.push(other),
                    }
                }
            }
            // Frames on the air.
            for i in 0..self.nodes.len() {
                let air = std::mem::take(&mut self.nodes[i].rcp.air);
                for f in air {
                    moved = true;
                    self.frames += 1;
                    let Ok(p) = frame::parse(&f) else {
                        self.nodes[i].rcp.tx_done(false, false);
                        continue;
                    };
                    let unicast = !p.header.dst.is_broadcast() && !p.header.dst.is_none();
                    if !unicast
                        && let Some((n, left)) = self.lose_broadcasts.as_mut()
                        && *n == i
                        && *left > 0
                    {
                        *left -= 1;
                        self.nodes[i].rcp.tx_done(true, false);
                        continue;
                    }
                    let mut acked = false;
                    let mut fp = false;
                    let channel = self.nodes[i].rcp.channel;
                    for j in 0..self.nodes.len() {
                        if j == i || !self.can_hear(i, j) || self.nodes[j].rcp.channel != channel {
                            continue;
                        }
                        if self.nodes[j].rcp.accepts(&p) {
                            let pending = self.nodes[j].rcp.frame_pending_for(&p.header.src)
                                && p.command_id == Some(4)
                                || self.nodes[j].rcp.frame_pending_for(&p.header.src);
                            if unicast && p.header.ack_request {
                                acked = true;
                                fp = pending;
                            }
                            self.nodes[j].rcp.deliver(&f, unicast && pending);
                        }
                    }
                    self.nodes[i].rcp.tx_done(acked || !unicast, fp);
                }
            }
            for i in 0..self.nodes.len() {
                let b = std::mem::take(&mut self.nodes[i].rcp.to_host);
                if !b.is_empty() {
                    moved = true;
                    let now = self.now;
                    self.nodes[i].node.radio_input(&b, now);
                }
            }
            if !moved {
                return;
            }
        }
    }

    /// Runs the network until `ms` later.
    pub fn run(&mut self, ms: u64) {
        let end = self.now + ms;
        loop {
            self.settle();
            let next = self.nodes.iter().filter_map(|n| n.node.next_timeout()).min();
            match next {
                Some(t) if t <= end => {
                    self.now = t.max(self.now);
                    let now = self.now;
                    for n in &mut self.nodes {
                        if n.node.next_timeout().is_some_and(|x| x <= now) {
                            n.node.handle_timeout(now);
                        }
                    }
                }
                _ => {
                    self.now = end;
                    self.settle();
                    return;
                }
            }
        }
    }
}
