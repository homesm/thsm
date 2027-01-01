//! The MAC layer on the host: frames for the radio, their security, sequence numbers, the
//! neighbours' frame counters, data polls of sleepy children and the radio's source-match
//! table. One frame is with the radio at a time.

use crate::mesh::{MsgNotify, OutMsg};
use crate::node::Node;
use crate::radio::{Rx, Tx, TxResult};
use crate::security::{self, LEVEL_ENC_MIC_32, MIC_LEN};
use thsm_proto::mac::{self as frame, Address, ExtAddr, FrameType, Header, Security, Version, command};

/// CSMA backoffs and frame retries for direct frames (OpenThread's defaults).
pub const MAX_CSMA_BACKOFFS: u8 = 4;
pub const MAX_FRAME_RETRIES_DIRECT: u8 = 3;
/// A frame answering a poll is tried once per poll.
pub const MAX_FRAME_RETRIES_INDIRECT: u8 = 0;
/// Polls a message to a sleepy child may take before it is dropped.
pub const MAX_INDIRECT_ATTEMPTS: u8 = 4;
/// Unacknowledged frames in a row before a link counts as lost.
pub const MAX_TX_FAILURES: u8 = 4;
/// Without a known noise floor.
pub const DEFAULT_NOISE_FLOOR: i8 = -100;

/// Where the frame with the radio came from.
#[derive(Clone, Debug)]
pub(crate) enum TxSource {
    Direct,
    /// Answering a poll of this child.
    Indirect(ExtAddr),
    /// An empty frame answering a poll with nothing queued.
    EmptyToChild,
}

pub(crate) struct Current {
    pub msg: Option<OutMsg>,
    pub source: TxSource,
    pub dst: Address,
    /// Whether this frame is the message's last.
    pub last: bool,
    /// The fragment progress before this frame, restored when it must be sent again.
    pub progress_before: (usize, bool),
}

#[derive(Default)]
pub(crate) struct MacState {
    pub seq: u8,
    /// Frame counter of frames secured with a joiner's KEK (key ID mode 0).
    pub kek_counter: u32,
    pub current: Option<Current>,
    pub counters: MacCounters,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct MacCounters {
    pub tx_total: u64,
    pub tx_unicast: u64,
    pub tx_broadcast: u64,
    pub tx_ack_requested: u64,
    pub tx_acked: u64,
    pub tx_no_ack: u64,
    pub tx_err_cca: u64,
    pub tx_err_other: u64,
    pub rx_total: u64,
    pub rx_unicast: u64,
    pub rx_broadcast: u64,
    pub rx_data_poll: u64,
    pub rx_err_security: u64,
    pub rx_err_unknown_neighbor: u64,
    pub rx_err_other: u64,
    pub rx_duplicated: u64,
}

impl Node {
    pub(crate) fn noise_floor(&self) -> i8 {
        self.radio
            .info
            .rx_sensitivity
            .unwrap_or(DEFAULT_NOISE_FLOOR)
            .max(-110)
    }

    pub(crate) fn mac_radio_ready(&mut self) {
        // Frames that waited for the radio go out now.
        self.mac_pump();
    }

    fn next_seq(&mut self) -> u8 {
        let s = self.mac.seq;
        self.mac.seq = self.mac.seq.wrapping_add(1);
        s
    }

    /// Starts the next direct transmission when the radio is free.
    pub(crate) fn mac_pump(&mut self) {
        if self.mac.current.is_some() || !self.radio.can_transmit() {
            return;
        }
        if self.active.is_some() && !self.keys.may_transmit() {
            // Waiting for frame counters to be stored.
            return;
        }
        for _ in 0..8 {
            let Some(mut msg) = self.mesh.queue.pop_front() else {
                return;
            };
            if self.now.saturating_sub(msg.enqueued_at) > crate::mesh::MAX_QUEUE_AGE_MS {
                self.mesh_msg_done(msg, false);
                continue;
            }
            if self.mac_send_frame_of(&mut msg, TxSource::Direct) {
                return;
            }
        }
    }

    /// Builds the next frame of `msg` and gives it to the radio. False when the message could
    /// not be framed (it is dropped).
    fn mac_send_frame_of(&mut self, msg: &mut OutMsg, source: TxSource) -> bool {
        let indirect = matches!(source, TxSource::Indirect(_));
        let src = if msg.mac_src_ext || self.mle.rloc16 == crate::mle::INVALID_RLOC16 {
            Address::Ext(self.ext_addr)
        } else {
            Address::Short(self.mle.rloc16)
        };
        let dst = msg.next_hop;
        let pan = self.radio.desired.pan_id;
        let kek = msg.kek;
        let secure = (msg.secure && self.active.is_some()) || kek.is_some();
        let radio_secures = secure && kek.is_none() && self.radio.info.transmit_security();
        let seq = self.next_seq();
        let mut sec = None;
        if let Some(_k) = kek {
            let c = self.mac.kek_counter;
            self.mac.kek_counter = self.mac.kek_counter.wrapping_add(1);
            sec = Some(Security {
                level: LEVEL_ENC_MIC_32,
                key_id_mode: 0,
                frame_counter: c,
                key_source: [0; 8],
                key_index: 0,
            });
        } else if secure {
            let counter = if radio_secures {
                0
            } else {
                match self.keys.take_mac_counter() {
                    Some(c) => c,
                    None => {
                        // Counters must be stored first; try again later.
                        self.mesh.queue.push_front(msg.clone());
                        return true;
                    }
                }
            };
            sec = Some(Security {
                level: LEVEL_ENC_MIC_32,
                key_id_mode: 1,
                frame_counter: counter,
                key_source: [0; 8],
                key_index: security::key_index(self.keys.sequence()),
            });
        }
        let mut header = Header::data(seq, pan, dst, src, sec);
        header.version = Version::V2006;
        if let Some(p) = msg.dst_pan {
            header.dst_pan = Some(p);
            header.src_pan = Some(pan);
        }
        // More frames for a sleepy child: say so in the frame.
        let pending_after = indirect && self.child_has_more_after(&source, msg);
        header.frame_pending = pending_after;
        let mut psdu = Vec::with_capacity(127);
        let Ok(hlen) = frame::write_header(&header, &mut psdu) else {
            self.mesh_msg_done(msg.clone(), false);
            return false;
        };
        let max_payload = frame::max_payload(hlen, if secure { MIC_LEN } else { 0 });
        let progress_before = (msg.frag_offset, msg.first_sent);
        let Some((payload, last)) = self.mesh_next_fragment(msg, &src, &dst, max_payload) else {
            self.mesh_msg_done(msg.clone(), false);
            return false;
        };
        let mut body = payload;
        if secure && !radio_secures {
            let n = security::nonce(
                &self.ext_addr,
                header.security.map_or(0, |s| s.frame_counter),
                LEVEL_ENC_MIC_32,
            );
            let key = kek.unwrap_or(self.keys.current().mac);
            let Some(mic) = security::ccm_encrypt(&key, &n, &psdu[..hlen], &mut body) else {
                self.mesh_msg_done(msg.clone(), false);
                return false;
            };
            psdu.extend_from_slice(&body);
            psdu.extend_from_slice(&mic);
        } else {
            psdu.extend_from_slice(&body);
            if secure {
                psdu.extend_from_slice(&[0; MIC_LEN]);
            }
        }
        psdu.extend_from_slice(&[0, 0]); // FCS, filled by the radio
        let broadcast = dst.is_broadcast() || dst.is_none();
        let tx = Tx {
            psdu,
            channel: self.radio.desired.channel,
            csma_ca: true,
            max_csma_backoffs: MAX_CSMA_BACKOFFS,
            // A broadcast is not acknowledged: the radio sends it again only when it found
            // the channel busy, as OpenThread's direct frames do.
            max_frame_retries: if indirect {
                MAX_FRAME_RETRIES_INDIRECT
            } else {
                MAX_FRAME_RETRIES_DIRECT
            },
            radio_secures,
            retransmission: false,
        };
        let now = self.now;
        if !self.radio.transmit(&tx, now) {
            // The radio became busy: put it back as it was.
            msg.frag_offset = progress_before.0;
            msg.first_sent = progress_before.1;
            self.mesh.queue.push_front(msg.clone());
            return true;
        }
        self.mac.counters.tx_total += 1;
        if broadcast {
            self.mac.counters.tx_broadcast += 1;
        } else {
            self.mac.counters.tx_unicast += 1;
            self.mac.counters.tx_ack_requested += 1;
        }
        self.mac.current = Some(Current {
            msg: Some(msg.clone()),
            source,
            dst,
            last,
            progress_before,
        });
        true
    }

    fn child_has_more_after(&self, source: &TxSource, msg: &OutMsg) -> bool {
        let TxSource::Indirect(ext) = source else {
            return false;
        };
        let more_frags = !self.mesh_fits_in_one_frame(msg);
        let queued = self
            .mle
            .children
            .iter()
            .find(|c| c.nb.ext == *ext)
            .is_some_and(|c| !c.queue.is_empty());
        more_frags || queued
    }

    pub(crate) fn mac_tx_done(&mut self, result: TxResult, security: Option<(u8, u32)>) {
        if let Some((_, fc)) = security {
            self.keys.mac_counter_used(fc);
        }
        let Some(cur) = self.mac.current.take() else {
            self.mac_pump();
            return;
        };
        let ok = matches!(result, TxResult::Ok { .. });
        match &result {
            TxResult::Ok { ack, .. } => {
                if !cur.dst.is_broadcast() {
                    self.mac.counters.tx_acked += 1;
                }
                if let Some(a) = ack
                    && let Some((_, fc)) = a.ack_security
                {
                    self.keys.mac_counter_used(fc);
                }
            }
            TxResult::NoAck => self.mac.counters.tx_no_ack += 1,
            TxResult::ChannelBusy => self.mac.counters.tx_err_cca += 1,
            TxResult::Failed(_) => self.mac.counters.tx_err_other += 1,
        }
        // Link health of unicast destinations.
        if !cur.dst.is_broadcast() {
            self.mle_tx_result(&cur.dst, ok);
        }
        match cur.source {
            TxSource::EmptyToChild => {}
            TxSource::Direct => {
                if let Some(mut msg) = cur.msg {
                    if ok && !cur.last {
                        // The next fragment goes at once.
                        self.mesh.queue.push_front(msg);
                    } else {
                        msg.tx_ok = ok;
                        self.mesh_msg_done(msg, ok);
                    }
                }
            }
            TxSource::Indirect(ext) => {
                if let Some(mut msg) = cur.msg {
                    let idx = self.mle.children.iter().position(|c| c.nb.ext == ext);
                    if ok {
                        if cur.last {
                            self.mesh_msg_done(msg, true);
                        } else if let Some(i) = idx {
                            self.mle.children[i].queue.push_front(msg);
                        }
                    } else {
                        msg.frag_offset = cur.progress_before.0;
                        msg.first_sent = cur.progress_before.1;
                        msg.tx_attempts = msg.tx_attempts.saturating_add(1);
                        if msg.tx_attempts >= MAX_INDIRECT_ATTEMPTS || idx.is_none() {
                            self.mesh_msg_done(msg, false);
                        } else if let Some(i) = idx {
                            self.mle.children[i].queue.push_front(msg);
                        }
                    }
                    if let Some(i) = idx {
                        self.mle.children[i].last_tx = self.now;
                    }
                }
                self.update_src_match();
            }
        }
        self.mac_pump();
    }

    /// Keeps the radio's source-match table: children with frames waiting.
    pub(crate) fn update_src_match(&mut self) {
        let mut short = std::collections::BTreeSet::new();
        let mut ext = std::collections::BTreeSet::new();
        for c in &self.mle.children {
            if c.is_sleepy() && !c.queue.is_empty() {
                if c.state == crate::mle::tables::ChildState::Valid
                    || c.state == crate::mle::tables::ChildState::Restored
                {
                    short.insert(c.nb.rloc16);
                }
                ext.insert(c.nb.ext);
            }
        }
        if self.radio.desired.src_match_short != short || self.radio.desired.src_match_ext != ext {
            self.radio.desired.src_match_short = short;
            self.radio.desired.src_match_ext = ext;
            let now = self.now;
            self.radio.sync(now);
        }
    }

    /// A frame the radio received.
    pub(crate) fn mac_receive(&mut self, rx: Rx) {
        self.mac.counters.rx_total += 1;
        let Ok(p) = frame::parse(&rx.psdu) else {
            self.mac.counters.rx_err_other += 1;
            return;
        };
        let h = &p.header;
        match h.frame_type {
            FrameType::Data | FrameType::Command => {}
            FrameType::Beacon | FrameType::Ack | FrameType::Other(_) => return,
        }
        let our_pan = self.radio.desired.pan_id;
        // Address filter (the radio filters too, except in promiscuous mode).
        let to_us = match h.dst {
            Address::Short(s) => {
                s == frame::BROADCAST_SHORT || (s == self.mle.rloc16 && s != crate::mle::INVALID_RLOC16)
            }
            Address::Ext(e) => e == self.ext_addr,
            Address::None => true,
        };
        let pan_ok = h
            .dst_pan
            .is_none_or(|p| p == our_pan || p == frame::BROADCAST_PAN);
        if !to_us || !pan_ok {
            return;
        }
        if h.dst.is_broadcast() {
            self.mac.counters.rx_broadcast += 1;
        } else {
            self.mac.counters.rx_unicast += 1;
        }
        let mut payload = p.payload(&rx.psdu).to_vec();
        let mut secured = false;
        if let Some(sec) = h.security {
            if sec.level != LEVEL_ENC_MIC_32 || sec.key_id_mode != 1 || self.active.is_none() {
                self.mac.counters.rx_err_security += 1;
                return;
            }
            let Some(seq) = self.keys.sequence_for_index(sec.key_index) else {
                self.mac.counters.rx_err_security += 1;
                return;
            };
            let Some(src_ext) = self.mle_ext_for(&h.src) else {
                nlog!(self, debug, "secured frame from an unknown neighbour {:?}", h.src);
                self.mac.counters.rx_err_unknown_neighbor += 1;
                return;
            };
            if !self.mle_mac_counter_ok(&src_ext, seq, sec.frame_counter) {
                self.mac.counters.rx_duplicated += 1;
                return;
            }
            let key = self.keys.keys_for(seq).mac;
            let n = security::nonce(&src_ext, sec.frame_counter, LEVEL_ENC_MIC_32);
            let mic_start = p.header_len + p.payload_len;
            let mic = rx.psdu[mic_start..mic_start + p.mic_len].to_vec();
            if !security::ccm_decrypt(&key, &n, &rx.psdu[..p.header_len], &mut payload, &mic) {
                self.mac.counters.rx_err_security += 1;
                return;
            }
            self.mle_mac_counter_update(&src_ext, seq, sec.frame_counter);
            if seq == self.keys.next().sequence
                && self.keys.may_switch(self.now)
                && self.mle.role.is_attached()
            {
                // A neighbour moved to the next key: follow it.
                self.key_switch(seq);
            }
            secured = true;
        }
        self.mle_link_heard(&h.src, rx.rssi, rx.lqi);
        if h.frame_type == FrameType::Command {
            if payload.first() == Some(&command::DATA_REQUEST) && secured {
                self.mac.counters.rx_data_poll += 1;
                self.mac_data_poll(&h.src, rx.acked_with_frame_pending);
            }
            return;
        }
        if payload.is_empty() {
            return;
        }
        self.mesh_receive(&payload, h.src, h.dst, secured, rx.rssi, rx.lqi);
    }

    /// A child polled: send what waits for it.
    fn mac_data_poll(&mut self, src: &Address, acked_with_pending: bool) {
        let Some(i) = self.mle_child_index(src) else {
            return;
        };
        let ext = self.mle.children[i].nb.ext;
        self.mle.children[i].polls = self.mle.children[i].polls.saturating_add(1);
        self.mle_child_heard(i);
        if self.mac.current.is_some() {
            // The radio is busy; the child polls again (its ACK said pending only if the radio
            // had its address in the table).
            return;
        }
        if let Some(mut msg) = self.mle.children[i].queue.pop_front() {
            if !self.mac_send_frame_of(&mut msg, TxSource::Indirect(ext)) {
                self.update_src_match();
            }
        } else if acked_with_pending {
            // The radio told it to wait for a frame, but nothing is left: send an empty one so
            // that it can go back to sleep.
            self.mac_send_empty(Address::Ext(ext));
        }
    }

    fn mac_send_empty(&mut self, dst: Address) {
        let src = if self.mle.rloc16 == crate::mle::INVALID_RLOC16 {
            Address::Ext(self.ext_addr)
        } else {
            Address::Short(self.mle.rloc16)
        };
        let secure = self.active.is_some();
        let radio_secures = secure && self.radio.info.transmit_security();
        let counter = if secure && !radio_secures {
            match self.keys.take_mac_counter() {
                Some(c) => c,
                None => return,
            }
        } else {
            0
        };
        let sec = secure.then(|| Security {
            level: LEVEL_ENC_MIC_32,
            key_id_mode: 1,
            frame_counter: counter,
            key_source: [0; 8],
            key_index: security::key_index(self.keys.sequence()),
        });
        let seq = self.next_seq();
        let h = Header::data(seq, self.radio.desired.pan_id, dst, src, sec);
        let mut psdu = Vec::new();
        if frame::write_header(&h, &mut psdu).is_err() {
            return;
        }
        if secure {
            if radio_secures {
                psdu.extend_from_slice(&[0; MIC_LEN]);
            } else {
                let n = security::nonce(&self.ext_addr, counter, LEVEL_ENC_MIC_32);
                let mut body = [];
                if let Some(mic) =
                    security::ccm_encrypt(&self.keys.current().mac, &n, &psdu.clone(), &mut body)
                {
                    psdu.extend_from_slice(&mic);
                }
            }
        }
        psdu.extend_from_slice(&[0, 0]);
        let tx = Tx {
            psdu,
            channel: self.radio.desired.channel,
            csma_ca: true,
            max_csma_backoffs: MAX_CSMA_BACKOFFS,
            max_frame_retries: 0,
            radio_secures,
            retransmission: false,
        };
        let now = self.now;
        if self.radio.transmit(&tx, now) {
            self.mac.current = Some(Current {
                msg: None,
                source: TxSource::EmptyToChild,
                dst,
                last: true,
                progress_before: (0, false),
            });
        }
    }

    /// Moves to a new key sequence (key rotation or a neighbour's switch).
    pub(crate) fn key_switch(&mut self, seq: u32) {
        let now = self.now;
        nlog!(self, info, "key sequence {} -> {seq}", self.keys.sequence());
        self.keys.set_sequence(seq, now);
        self.radio.desired.frame_counter = (0, self.radio.desired.frame_counter.1.wrapping_add(1));
        self.radio_settings_from_state();
        self.timers.set(
            crate::timer::TimerId::KeyRotation,
            now + u64::from(self.keys.rotation_hours) * 3_600_000,
        );
        self.persist();
    }

    pub(crate) fn key_rotation_timer(&mut self) {
        if self.mle.role.is_attached() {
            let next = self.keys.sequence().wrapping_add(1);
            self.key_switch(next);
        }
    }

    /// Notification hook of messages whose delivery matters.
    pub(crate) fn mac_notify(&mut self, n: &MsgNotify, ok: bool) {
        let _ = (n, ok);
    }

    pub fn mac_counters(&self) -> MacCounters {
        self.mac.counters
    }
}
