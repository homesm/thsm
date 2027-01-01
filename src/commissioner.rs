//! The commissioner's DTLS sessions with joiners: EC-JPAKE with the joiner's PSKd, the
//! joiner's JOIN_FIN over CoAP inside DTLS, and the KEK for the joiner router's entrust.

use std::collections::VecDeque;
use thsm_crypto::dtls::{Dtls, DtlsConfig, HelloCheck, State};
use thsm_proto::coap::{self, Message, Type};
use thsm_proto::meshcop::{state, tlv_type as t};
use thsm_proto::tlv::{self, Writer};
use thsm_stack::Node;
use thsm_stack::meshcop::JoinerRecord;

/// Joiner sessions at once; a new joiner beyond this waits for one to end.
pub const MAX_SESSIONS: usize = 4;
/// A session that has not finished in this long is dropped.
pub const SESSION_LIFETIME_MS: u64 = 120_000;

struct Session {
    iid: [u8; 8],
    port: u16,
    router: u16,
    dtls: Dtls,
    started: u64,
    finished: bool,
}

/// What happened to a joiner, for the APIs.
pub struct JoinerNote {
    pub joiner_id: [u8; 8],
    /// `connecting`, `accepted` (its JOIN_FIN), `failed` (DTLS: most often a wrong joiner
    /// code), `unexpected` (no joiner with its ID is waiting).
    pub state: &'static str,
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub text: String,
}

/// Notes kept until the network task takes them.
const MAX_NOTES: usize = 32;

#[derive(Default)]
pub struct Commissioner {
    cfg: Option<DtlsConfig>,
    rng: crate::random::OsRng,
    sessions: Vec<Session>,
    notes: VecDeque<JoinerNote>,
}

/// The joiner ID of a joiner's IID (its local bit flipped).
fn joiner_id_of(iid: &[u8; 8]) -> [u8; 8] {
    let mut id = *iid;
    id[0] ^= 0x02;
    id
}

type Out = Vec<(JoinerRecord, Option<[u8; 16]>)>;

impl Commissioner {
    fn cfg(&mut self) -> Option<&DtlsConfig> {
        if self.cfg.is_none() {
            self.cfg = Some(DtlsConfig::new(&mut self.rng));
        }
        self.cfg.as_ref()
    }

    fn note(&mut self, joiner_id: [u8; 8], state: &'static str, text: String) {
        self.note_from(joiner_id, state, None, None, text);
    }

    fn note_from(
        &mut self,
        joiner_id: [u8; 8],
        state: &'static str,
        vendor: Option<String>,
        model: Option<String>,
        text: String,
    ) {
        tracing::info!("commissioner: {text}");
        if self.notes.len() >= MAX_NOTES {
            self.notes.pop_front();
        }
        self.notes.push_back(JoinerNote {
            joiner_id,
            state,
            vendor,
            model,
            text,
        });
    }

    pub fn take_notes(&mut self) -> Vec<JoinerNote> {
        self.notes.drain(..).collect()
    }

    /// A DTLS record from a joiner (through its joiner router).
    pub fn record_from_joiner(&mut self, node: &mut Node, rec: JoinerRecord, now: u64) -> Out {
        let mut out = Vec::new();
        let tid = transport_id(&rec);
        let idx = self
            .sessions
            .iter()
            .position(|s| s.iid == rec.joiner_iid && s.port == rec.joiner_port);
        let idx = match idx {
            Some(i) => i,
            None => {
                let Some(cfg) = self.cfg().cloned() else {
                    return out;
                };
                match Dtls::check_client_hello(&cfg, &rec.data, &tid, now) {
                    HelloCheck::HelloVerify(v) => {
                        out.push((JoinerRecord { data: v, ..rec }, None));
                        return out;
                    }
                    HelloCheck::Ignore => return out,
                    HelloCheck::Valid => {}
                }
                let joiner_id = joiner_id_of(&rec.joiner_iid);
                let Some(pskd) = node.joiner_pskd(&joiner_id) else {
                    self.note(
                        joiner_id,
                        "unexpected",
                        format!("joiner {} is not expected", thsm_proto::hex::encode(&joiner_id)),
                    );
                    return out;
                };
                if self.sessions.len() >= MAX_SESSIONS {
                    self.sessions.remove(0);
                }
                let Ok(dtls) = Dtls::server(pskd.as_bytes(), &cfg, &tid) else {
                    return out;
                };
                self.note(
                    joiner_id,
                    "connecting",
                    format!("joiner {} is connecting", thsm_proto::hex::encode(&joiner_id)),
                );
                self.sessions.push(Session {
                    iid: rec.joiner_iid,
                    port: rec.joiner_port,
                    router: rec.joiner_router_locator(),
                    dtls,
                    started: now,
                    finished: false,
                });
                self.sessions.len() - 1
            }
        };
        let s = &mut self.sessions[idx];
        s.router = rec.router_rloc16;
        s.dtls.handle_datagram(&rec.data, now, &mut self.rng);
        self.after(idx, now, &mut out);
        out
    }

    fn after(&mut self, idx: usize, _now: u64, out: &mut Out) {
        // Application data: JOIN_FIN.req.
        let mut kek = None;
        let mut fin_from = None;
        while let Some(app) = self.sessions[idx].dtls.poll_received() {
            let Ok(m) = Message::decode(&app) else { continue };
            if m.path() == thsm_proto::tmf::uri::JOINER_FINALIZE && coap::code::is_request(m.code) {
                let vendor = tlv::find_meshcop(&m.payload, t::VENDOR_NAME)
                    .map(|v| String::from_utf8_lossy(v).into_owned())
                    .unwrap_or_default();
                let model = tlv::find_meshcop(&m.payload, t::VENDOR_MODEL)
                    .map(|v| String::from_utf8_lossy(v).into_owned())
                    .unwrap_or_default();
                fin_from = Some((vendor, model));
                let mut r = Message::response_to(&m, coap::code::CHANGED, m.message_id);
                let mut w = Writer::new();
                w.u8(t::STATE, state::ACCEPT);
                r.payload = w.finish();
                if m.kind != Type::Confirmable {
                    r.kind = Type::NonConfirmable;
                }
                let _ = self.sessions[idx].dtls.send(&r.encode());
                kek = self.sessions[idx]
                    .dtls
                    .key_block()
                    .map(|kb| thsm_crypto::kek_from_key_block(kb));
                self.sessions[idx].finished = true;
            }
        }
        if let Some((vendor, model)) = fin_from {
            let id = joiner_id_of(&self.sessions[idx].iid);
            let who = format!("{vendor} {model}").trim().to_string();
            let text = format!(
                "joiner {} ({}) accepted",
                thsm_proto::hex::encode(&id),
                if who.is_empty() { "unnamed" } else { &who }
            );
            let some = |v: String| Some(v).filter(|v| !v.is_empty());
            self.note_from(id, "accepted", some(vendor), some(model), text);
        }
        let s = &mut self.sessions[idx];
        let mut first = true;
        while let Some(rec) = s.dtls.poll_transmit() {
            let k = if first { kek } else { None };
            first = false;
            out.push((
                JoinerRecord {
                    joiner_iid: s.iid,
                    joiner_port: s.port,
                    router_rloc16: s.router,
                    data: rec,
                },
                k,
            ));
        }
        if let State::Failed(f) = s.dtls.state() {
            let id = joiner_id_of(&s.iid);
            self.note(
                id,
                "failed",
                format!(
                    "joiner {}: DTLS failed ({f:?}); is the joiner code right?",
                    thsm_proto::hex::encode(&id)
                ),
            );
            self.sessions.remove(idx);
        }
    }

    /// Timers of the sessions.
    pub fn poll(&mut self, _node: &mut Node, now: u64) -> Out {
        let mut out = Vec::new();
        let mut i = 0;
        while i < self.sessions.len() {
            let s = &mut self.sessions[i];
            if now.saturating_sub(s.started) > SESSION_LIFETIME_MS || matches!(s.dtls.state(), State::Closed)
            {
                self.sessions.remove(i);
                continue;
            }
            if s.dtls.next_timeout().is_some_and(|t| t <= now) {
                s.dtls.handle_timeout(now);
                self.after(i, now, &mut out);
                if i >= self.sessions.len() {
                    break;
                }
            }
            i += 1;
        }
        out
    }
}

fn transport_id(r: &JoinerRecord) -> Vec<u8> {
    let mut v = r.joiner_iid.to_vec();
    v.extend_from_slice(&r.joiner_port.to_be_bytes());
    v
}

trait RouterLocator {
    fn joiner_router_locator(&self) -> u16;
}

impl RouterLocator for JoinerRecord {
    fn joiner_router_locator(&self) -> u16 {
        self.router_rloc16
    }
}
