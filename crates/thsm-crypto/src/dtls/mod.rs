//! DTLS 1.2 (RFC 6347) with the one cipher suite Thread's MeshCoP uses,
//! `TLS_ECJPAKE_WITH_AES_128_CCM_8` (0xC0FF): EC-JPAKE key exchange, AES-128-CCM-8 records,
//! the TLS 1.2 PRF with SHA-256. It interoperates with mbedTLS as OpenThread configures it
//! (commissioner ↔ border agent with the PSKc, joiner ↔ commissioner with the PSKd, the
//! ephemeral key of Thread 1.4).
//!
//! [`Dtls`] is sans-I/O: the caller feeds it received datagrams and timer expiries with the
//! current time in milliseconds, and drains datagrams to send and application data received.
//!
//! ```text
//! client                                      server
//! ClientHello (ecjpake_kkpp)          -->
//!                                     <--     HelloVerifyRequest (cookie)
//! ClientHello (cookie, ecjpake_kkpp)  -->
//!                                     <--     ServerHello (ecjpake_kkpp)
//!                                             ServerKeyExchange (round two)
//!                                             ServerHelloDone
//! ClientKeyExchange (round two)
//! ChangeCipherSpec, Finished          -->
//!                                     <--     ChangeCipherSpec, Finished
//! ```
//!
//! What it does as mbedTLS does: the same hello extensions (supported_groups with secp256r1,
//! ec_point_formats with the uncompressed format, ecjpake_kkpp, renegotiation_info /
//! the SCSV, optionally extended_master_secret), stateless cookies on the server, the client
//! reusing its random and round one after a HelloVerifyRequest, the server taking its record
//! and message sequence numbers from the ClientHello, retransmission with a doubling timeout
//! (OpenThread uses 8 s to 60 s), retransmitting the last flight when the peer repeats the
//! last message of its own, buffering one record of the next epoch, discarding records that
//! fail authentication (except the peer's Finished, which means a wrong password), the
//! 64-record anti-replay window, close_notify and fatal alerts. Renegotiation, session
//! resumption and connection IDs are not supported: a renegotiation request gets a
//! `no_renegotiation` warning.
//!
//! # Limits
//!
//! | What | Limit |
//! |---|---|
//! | Datagrams waiting in [`Dtls::poll_transmit`] | [`MAX_QUEUED_DATAGRAMS`] (8) |
//! | Application records waiting in [`Dtls::poll_received`] | [`MAX_RECEIVED_RECORDS`] (8); more are dropped |
//! | Received application record | [`MAX_RECORD_PLAINTEXT`] (2,048) bytes; longer ones are dropped |
//! | Handshake reassembly | 2,048 bytes in at most 16 fragments, messages up to 8 ahead |
//! | Records of the next epoch kept before the ChangeCipherSpec | one, of up to 512 bytes |
//! | HelloVerifyRequests a client follows | 4 |
//! | Client transport ID (the server's cookie input) | [`MAX_TRANSPORT_ID_LEN`] (64) bytes |
//! | Sent datagram | [`DtlsConfig::max_datagram_len`], 256 to 16,384 bytes (a ClientHello, under 700 bytes, is never fragmented) |

mod messages;
mod prf;
mod reassembly;
mod record;
#[cfg(test)]
mod tests;

use crate::codec::{Reader, ct_eq, put_u24};
use crate::ecjpake::{EcJpake, Role, password_scalar};
use crate::hash::HmacSha256;
use crate::keys::KEY_BLOCK_LEN;
use crate::{Error, Random};
use messages::{alert, *};
use p256::Scalar;
use reassembly::{HS_HEADER_LEN, HsHeader, Reassembly, Taken};
use record::{AEAD_OVERHEAD, DirectionKeys, HEADER_LEN, Header, MAX_SEQUENCE, ReplayWindow};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;

/// The most datagrams waiting to be sent; [`Dtls::send`] fails with [`Error::QueueFull`]
/// beyond it.
pub const MAX_QUEUED_DATAGRAMS: usize = 8;
/// The most received application records waiting for [`Dtls::poll_received`]; records
/// arriving beyond it are dropped, as a congested network would.
pub const MAX_RECEIVED_RECORDS: usize = 8;
/// The longest application record accepted, in bytes of plaintext.
pub const MAX_RECORD_PLAINTEXT: usize = 2048;
/// The smallest [`DtlsConfig::max_datagram_len`].
pub const MIN_DATAGRAM_LEN: usize = 256;
/// The largest [`DtlsConfig::max_datagram_len`].
pub const MAX_DATAGRAM_LEN: usize = 16_384;
/// The longest client transport ID a server takes (an IPv6 address and port is 18 bytes).
pub const MAX_TRANSPORT_ID_LEN: usize = 64;

/// The cookie: 16 bytes of HMAC-SHA256.
const COOKIE_LEN: usize = 16;
/// Cookies are bound to a time bucket of this length and accepted in the current and the
/// previous bucket, so a cookie lives one to two minutes.
const COOKIE_PERIOD_MS: u64 = 60_000;
/// HelloVerifyRequests a client follows before giving up.
const MAX_HELLO_VERIFY: u8 = 4;
/// How far ahead of the next expected message fragments are kept.
const MAX_FUTURE_MESSAGES: u16 = 8;
/// The largest record of the next epoch kept until the ChangeCipherSpec arrives (a
/// Finished record is 45 bytes).
const MAX_FUTURE_RECORD_LEN: usize = 512;
/// The master secret.
const MASTER_LEN: usize = 48;
/// Finished's verify_data.
const VERIFY_LEN: usize = 12;

/// Settings of a DTLS session. [`DtlsConfig::new`] gives OpenThread's values.
#[derive(Clone)]
pub struct DtlsConfig {
    /// The first retransmission timeout of a handshake flight; it doubles on each
    /// retransmission (OpenThread: 8,000 ms).
    pub handshake_timeout_min_ms: u32,
    /// The largest retransmission timeout; a flight that waited this long without an answer
    /// fails the handshake with [`Failure::Timeout`] (OpenThread: 60,000 ms). With
    /// OpenThread's values a flight is sent at 0, 8, 24 and 56 s and the handshake fails at
    /// 116 s.
    pub handshake_timeout_max_ms: u32,
    /// The handshake fails with [`Failure::Deadline`] if it has not completed this long after
    /// it started (the client's creation, or the server's first datagram).
    pub handshake_deadline_ms: u32,
    /// The largest datagram sent. Handshake messages are fragmented to fit (a ClientHello is
    /// never fragmented, as mbedTLS servers do not reassemble it; it is under 700 bytes);
    /// [`Dtls::send`] refuses application data that does not fit in one record of this size.
    /// The default, 1,232 bytes, fills a 1,280-byte IPv6 packet over UDP; lower it when the
    /// datagram travels encapsulated (a joiner's, inside the joiner router's relay message).
    /// The largest flight this side sends is the server's second, about 670 bytes. Note that
    /// OpenThread builds mbedTLS with 768 (or 900) bytes of record content
    /// (`MBEDTLS_SSL_MAX_CONTENT_LEN`), so application data for an OpenThread device should
    /// stay below that whatever this limit is.
    pub max_datagram_len: usize,
    /// Whether a client offers, and a server accepts, the extended master secret (RFC 7627).
    /// mbedTLS offers and accepts it by default; OpenThread's build of mbedTLS leaves it out,
    /// and either way the two sides agree.
    pub extended_master_secret: bool,
    /// The secret of a server's HelloVerifyRequest cookies (an HMAC over the client's
    /// transport ID, its random and a time bucket). Servers given the same secret accept each
    /// other's cookies, which is what lets the caller check a ClientHello with
    /// [`Dtls::check_client_hello`] before creating a session.
    pub cookie_secret: [u8; 32],
}

impl DtlsConfig {
    /// OpenThread's settings, with a cookie secret drawn from `rng`.
    pub fn new(rng: &mut dyn Random) -> Self {
        let mut cookie_secret = [0u8; 32];
        rng.fill(&mut cookie_secret);
        DtlsConfig {
            handshake_timeout_min_ms: 8_000,
            handshake_timeout_max_ms: 60_000,
            handshake_deadline_ms: 120_000,
            max_datagram_len: 1_232,
            extended_master_secret: true,
            cookie_secret,
        }
    }
}

impl core::fmt::Debug for DtlsConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DtlsConfig")
            .field("handshake_timeout_min_ms", &self.handshake_timeout_min_ms)
            .field("handshake_timeout_max_ms", &self.handshake_timeout_max_ms)
            .field("handshake_deadline_ms", &self.handshake_deadline_ms)
            .field("max_datagram_len", &self.max_datagram_len)
            .field("extended_master_secret", &self.extended_master_secret)
            .finish_non_exhaustive()
    }
}

/// Where a session is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// The handshake is in progress (a server also before its first ClientHello).
    Handshaking,
    /// The handshake completed: application data flows.
    Connected,
    /// The session ended with close_notify (sent by [`Dtls::close`] or received).
    Closed,
    /// The session ended with an error.
    Failed(Failure),
}

/// Why a session failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// A handshake flight went unanswered through all retransmissions.
    Timeout,
    /// The handshake did not complete within [`DtlsConfig::handshake_deadline_ms`].
    Deadline,
    /// The peer's Finished did not decrypt or verify: almost always a wrong password. A
    /// fatal alert went to the peer.
    AuthenticationFailed,
    /// The peer sent a fatal alert with this description (`bad_record_mac`, 20, is what an
    /// mbedTLS peer sends for a wrong password).
    AlertReceived(u8),
    /// The peer broke the protocol; a fatal alert with this description went to it.
    Protocol(u8),
}

/// What [`Dtls::check_client_hello`] found in a datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelloCheck {
    /// A ClientHello with a valid cookie: create a server session and give it the datagram.
    Valid,
    /// A ClientHello without a valid cookie: send this HelloVerifyRequest back and keep no
    /// state.
    HelloVerify(Vec<u8>),
    /// Not a ClientHello.
    Ignore,
}

#[derive(Clone)]
struct Settings {
    timeout_min: u32,
    timeout_max: u32,
    deadline: u32,
    max_datagram: usize,
    ems: bool,
    cookie_secret: [u8; 32],
}

impl Settings {
    fn new(cfg: &DtlsConfig) -> Result<Self, Error> {
        let valid = cfg.handshake_timeout_min_ms > 0
            && cfg.handshake_timeout_min_ms <= cfg.handshake_timeout_max_ms
            && cfg.handshake_deadline_ms > 0
            && (MIN_DATAGRAM_LEN..=MAX_DATAGRAM_LEN).contains(&cfg.max_datagram_len);
        if !valid {
            return Err(Error::InvalidInput);
        }
        Ok(Settings {
            timeout_min: cfg.handshake_timeout_min_ms,
            timeout_max: cfg.handshake_timeout_max_ms,
            deadline: cfg.handshake_deadline_ms,
            max_datagram: cfg.max_datagram_len,
            ems: cfg.extended_master_secret,
            cookie_secret: cfg.cookie_secret,
        })
    }
}

/// One message of a flight, kept for retransmission.
enum FlightMsg {
    /// A whole handshake message (header and body) and the epoch it is sent in.
    Handshake {
        epoch: u16,
        message: Vec<u8>,
    },
    ChangeCipherSpec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HsState {
    ClientWaitServerHello,
    ClientWaitServerKeyExchange,
    ClientWaitServerHelloDone,
    ClientWaitCcs,
    ClientWaitFinished,
    ServerWaitClientHello,
    ServerWaitClientKeyExchange,
    ServerWaitCcs,
    ServerWaitFinished,
}

/// Everything the handshake needs and the connection does not; dropped when it completes.
struct Handshake {
    state: HsState,
    secret: Scalar,
    jpake: Option<EcJpake>,
    client_random: [u8; 32],
    server_random: [u8; 32],
    transcript: Sha256,
    ems: bool,
    master: [u8; MASTER_LEN],
    /// Message sequence number of our next handshake message.
    send_seq: u16,
    /// Message sequence number of the peer's next handshake message.
    recv_seq: u16,
    /// The last message of the peer's previous flight: receiving it again means our flight
    /// was lost, so it is sent again.
    peer_last_seq: Option<u16>,
    flight: Vec<FlightMsg>,
    timer_at: Option<u64>,
    timeout_ms: u32,
    deadline_at: Option<u64>,
    reassembly: Reassembly,
    /// One record of the next epoch, kept until the ChangeCipherSpec arrives.
    future_record: Option<Vec<u8>>,
    /// The peer's ChangeCipherSpec arrived before we could switch epochs.
    ccs_pending: bool,
    /// The client's cookie from the last HelloVerifyRequest.
    cookie: Vec<u8>,
    hello_verifies: u8,
    /// Our ClientHello after the cookie, kept to repeat it unchanged after a
    /// HelloVerifyRequest.
    client_hello_tail: Vec<u8>,
}

impl Handshake {
    fn new(state: HsState, secret: Scalar) -> Self {
        Handshake {
            state,
            secret,
            jpake: None,
            client_random: [0; 32],
            server_random: [0; 32],
            transcript: Sha256::new(),
            ems: false,
            master: [0; MASTER_LEN],
            send_seq: 0,
            recv_seq: 0,
            peer_last_seq: None,
            flight: Vec::new(),
            timer_at: None,
            timeout_ms: 0,
            deadline_at: None,
            reassembly: Reassembly::default(),
            future_record: None,
            ccs_pending: false,
            cookie: Vec::new(),
            hello_verifies: 0,
            client_hello_tail: Vec::new(),
        }
    }

    fn transcript_hash(&self) -> [u8; 32] {
        self.transcript.clone().finalize().into()
    }

    fn arm_timer(&mut self, now_ms: u64, timeout_ms: u32) {
        self.timeout_ms = timeout_ms;
        self.timer_at = Some(now_ms.saturating_add(u64::from(timeout_ms)));
    }
}

/// The server's last flight, kept after the handshake in case the client's last flight
/// arrives again (our flight was lost); dropped with the client's first application data.
struct Retained {
    flight: Vec<FlightMsg>,
    peer_last_seq: u16,
}

/// The sending side of the record layer.
struct Writer {
    /// The epoch of new records (alerts, application data).
    epoch: u16,
    /// The next sequence number of epochs 0 and 1.
    seq: [u64; 2],
    keys: Option<DirectionKeys>,
}

impl Writer {
    /// Appends a record; false if the epoch's sequence numbers are exhausted or its keys
    /// are missing.
    fn record(&mut self, out: &mut Vec<u8>, content_type: u8, epoch: u16, payload: &[u8]) -> bool {
        let index = usize::from(epoch != 0);
        let seq = self.seq[index];
        if seq > MAX_SEQUENCE {
            return false;
        }
        if epoch == 0 {
            record::plain(out, content_type, seq, payload);
        } else {
            let Some(keys) = &self.keys else {
                return false;
            };
            record::seal(out, keys, content_type, epoch, seq, payload);
        }
        self.seq[index] = seq + 1;
        true
    }
}

struct Outgoing {
    datagram: Vec<u8>,
    handshake: bool,
}

/// Datagrams waiting to be sent, at most [`MAX_QUEUED_DATAGRAMS`].
#[derive(Default)]
struct Outbox {
    queue: VecDeque<Outgoing>,
}

impl Outbox {
    fn push(&mut self, datagram: Vec<u8>, handshake: bool) -> bool {
        if self.queue.len() >= MAX_QUEUED_DATAGRAMS {
            return false;
        }
        self.queue.push_back(Outgoing { datagram, handshake });
        true
    }

    /// Drops handshake datagrams not sent yet: a retransmission replaces them.
    fn drop_handshake(&mut self) {
        self.queue.retain(|o| !o.handshake);
    }
}

/// Sends a flight, fragmenting handshake messages to fit `max_datagram` and packing records
/// into as few datagrams as fit.
fn transmit(writer: &mut Writer, outbox: &mut Outbox, flight: &[FlightMsg], max_datagram: usize) {
    outbox.drop_handshake();
    let mut datagram = Vec::new();
    for msg in flight {
        match msg {
            FlightMsg::ChangeCipherSpec => {
                let mut rec = Vec::new();
                if writer.record(&mut rec, record::CHANGE_CIPHER_SPEC, 0, &[1]) {
                    append_record(&mut datagram, &rec, outbox, max_datagram);
                }
            }
            FlightMsg::Handshake { epoch, message } => {
                let mut r = Reader::new(message);
                let (Some(header), body) = (HsHeader::read(&mut r), r.rest()) else {
                    continue;
                };
                let overhead = HEADER_LEN + HS_HEADER_LEN + if *epoch == 0 { 0 } else { AEAD_OVERHEAD };
                let max_fragment = if header.msg_type == CLIENT_HELLO {
                    body.len().max(1)
                } else {
                    max_datagram.saturating_sub(overhead).max(1)
                };
                let mut offset = 0;
                loop {
                    let len = (body.len() - offset).min(max_fragment);
                    let mut fragment = Vec::with_capacity(HS_HEADER_LEN + len);
                    fragment.push(header.msg_type);
                    put_u24(&mut fragment, body.len() as u32);
                    fragment.extend_from_slice(&header.seq.to_be_bytes());
                    put_u24(&mut fragment, offset as u32);
                    put_u24(&mut fragment, len as u32);
                    fragment.extend_from_slice(body.get(offset..offset + len).unwrap_or_default());
                    let mut rec = Vec::new();
                    if writer.record(&mut rec, record::HANDSHAKE, *epoch, &fragment) {
                        append_record(&mut datagram, &rec, outbox, max_datagram);
                    }
                    offset += len;
                    if offset >= body.len() {
                        break;
                    }
                }
            }
        }
    }
    if !datagram.is_empty() {
        outbox.push(datagram, true);
    }
}

fn append_record(datagram: &mut Vec<u8>, rec: &[u8], outbox: &mut Outbox, max_datagram: usize) {
    if !datagram.is_empty() && datagram.len() + rec.len() > max_datagram {
        outbox.push(core::mem::take(datagram), true);
    }
    datagram.extend_from_slice(rec);
}

/// A server's cookie for a client.
fn cookie(secret: &[u8; 32], bucket: u64, transport_id: &[u8], random: &[u8; 32]) -> [u8; COOKIE_LEN] {
    let mut mac = HmacSha256::new(secret);
    mac.update(&bucket.to_be_bytes());
    mac.update(&[transport_id.len() as u8]);
    mac.update(transport_id);
    mac.update(random);
    let tag = mac.finalize();
    let mut out = [0u8; COOKIE_LEN];
    out.copy_from_slice(&tag[..COOKIE_LEN]);
    out
}

enum CookieVerdict<'a> {
    Valid {
        msg_seq: u16,
        message: &'a [u8],
        hello: ClientHello<'a>,
    },
    Reply(Vec<u8>),
    Ignore,
}

/// Looks for a whole ClientHello at the start of an epoch-0 handshake record and checks its
/// cookie.
fn verify_cookie<'a>(
    secret: &[u8; 32],
    transport_id: &[u8],
    header: &Header,
    payload: &'a [u8],
    now_ms: u64,
) -> CookieVerdict<'a> {
    if header.content_type != record::HANDSHAKE || header.epoch != 0 {
        return CookieVerdict::Ignore;
    }
    let mut r = Reader::new(payload);
    let Some(hs) = HsHeader::read(&mut r) else {
        return CookieVerdict::Ignore;
    };
    if hs.msg_type != CLIENT_HELLO || !hs.is_whole() {
        return CookieVerdict::Ignore;
    }
    let Some(message) = payload.get(..HS_HEADER_LEN + hs.length as usize) else {
        return CookieVerdict::Ignore;
    };
    let Some(hello) = message.get(HS_HEADER_LEN..).and_then(parse_client_hello) else {
        return CookieVerdict::Ignore;
    };
    let bucket = now_ms / COOKIE_PERIOD_MS;
    let current = cookie(secret, bucket, transport_id, &hello.random);
    let previous = bucket
        .checked_sub(1)
        .map(|b| cookie(secret, b, transport_id, &hello.random));
    if ct_eq(hello.cookie, &current) || previous.is_some_and(|p| ct_eq(hello.cookie, &p)) {
        return CookieVerdict::Valid {
            msg_seq: hs.seq,
            message,
            hello,
        };
    }
    // RFC 6347 4.2.1: the HelloVerifyRequest repeats the ClientHello's record and message
    // sequence numbers.
    let hvr = handshake_message(HELLO_VERIFY_REQUEST, hs.seq, &hello_verify_request_body(&current));
    let mut datagram = Vec::with_capacity(HEADER_LEN + hvr.len());
    record::plain(&mut datagram, record::HANDSHAKE, header.seq & MAX_SEQUENCE, &hvr);
    CookieVerdict::Reply(datagram)
}

/// Whether to go on with the next record of a datagram.
enum Flow {
    Next,
    DropDatagram,
}

/// A DTLS 1.2 session with `TLS_ECJPAKE_WITH_AES_128_CCM_8`, client or server.
///
/// Feed it with [`handle_datagram`](Dtls::handle_datagram) and
/// [`handle_timeout`](Dtls::handle_timeout) (at [`next_timeout`](Dtls::next_timeout)), and
/// after each call drain [`poll_transmit`](Dtls::poll_transmit) and
/// [`poll_received`](Dtls::poll_received). During the handshake it holds at most about
/// 5 KiB (the EC-JPAKE state of 500 bytes, the flight of under 1 KiB, up to 2 KiB of
/// fragments, one buffered record of the next epoch); once connected, 40 bytes of keys plus
/// the queues (the server keeps its last flight, under 100 bytes, until the client's first
/// application data).
pub struct Dtls {
    role: Role,
    settings: Settings,
    transport_id: Vec<u8>,
    state: State,
    writer: Writer,
    read_epoch: u16,
    read_keys: Option<DirectionKeys>,
    replay: ReplayWindow,
    key_block: Option<[u8; KEY_BLOCK_LEN]>,
    outbox: Outbox,
    received: VecDeque<Vec<u8>>,
    hs: Option<Box<Handshake>>,
    retained: Option<Box<Retained>>,
}

impl core::fmt::Debug for Dtls {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Dtls")
            .field("role", &self.role)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl Dtls {
    fn new(role: Role, settings: Settings, transport_id: Vec<u8>, hs: Handshake) -> Self {
        Dtls {
            role,
            settings,
            transport_id,
            state: State::Handshaking,
            writer: Writer {
                epoch: 0,
                seq: [0, 0],
                keys: None,
            },
            read_epoch: 0,
            read_keys: None,
            replay: ReplayWindow::default(),
            key_block: None,
            outbox: Outbox::default(),
            received: VecDeque::new(),
            hs: Some(Box::new(hs)),
            retained: None,
        }
    }

    /// Starts a client handshake with `password` (the PSKc, the PSKd, the ephemeral key):
    /// the ClientHello is queued for [`poll_transmit`](Dtls::poll_transmit) at once.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] for an empty password or one longer than 64 bytes, or a
    /// configuration out of range.
    pub fn client(
        password: &[u8],
        cfg: &DtlsConfig,
        now_ms: u64,
        rng: &mut dyn Random,
    ) -> Result<Dtls, Error> {
        let settings = Settings::new(cfg)?;
        let secret = password_scalar(password)?;
        let jpake = EcJpake::with_secret(Role::Client, secret, rng)?;
        let mut kkpp = Vec::with_capacity(330);
        jpake.write_round_one(&mut kkpp, rng)?;
        let mut hs = Handshake::new(HsState::ClientWaitServerHello, secret);
        rng.fill(&mut hs.client_random);
        hs.client_hello_tail = client_hello_tail(&kkpp, settings.ems);
        hs.jpake = Some(jpake);
        hs.deadline_at = Some(now_ms.saturating_add(u64::from(settings.deadline)));
        let mut dtls = Dtls::new(Role::Client, settings, Vec::new(), hs);
        dtls.send_client_hello(now_ms);
        Ok(dtls)
    }

    /// A server session for one client, identified by `client_transport_id` (its address
    /// and port as bytes, which the cookie is bound to). It answers ClientHellos without a
    /// valid cookie with a HelloVerifyRequest and keeps no state for them.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] for an empty password or one longer than 64 bytes, a transport
    /// ID longer than [`MAX_TRANSPORT_ID_LEN`], or a configuration out of range.
    pub fn server(password: &[u8], cfg: &DtlsConfig, client_transport_id: &[u8]) -> Result<Dtls, Error> {
        let settings = Settings::new(cfg)?;
        if client_transport_id.len() > MAX_TRANSPORT_ID_LEN {
            return Err(Error::InvalidInput);
        }
        let secret = password_scalar(password)?;
        let hs = Handshake::new(HsState::ServerWaitClientHello, secret);
        Ok(Dtls::new(
            Role::Server,
            settings,
            client_transport_id.to_vec(),
            hs,
        ))
    }

    /// Checks a datagram from a client without any session state: [`HelloCheck::Valid`]
    /// if it starts with a ClientHello whose cookie is valid for `client_transport_id`
    /// (create a [`Dtls::server`] with the same configuration and give it the datagram),
    /// [`HelloCheck::HelloVerify`] with the reply to send if the cookie is missing or stale.
    pub fn check_client_hello(
        cfg: &DtlsConfig,
        datagram: &[u8],
        client_transport_id: &[u8],
        now_ms: u64,
    ) -> HelloCheck {
        let Some(record::Split { header, payload, .. }) = record::split(datagram) else {
            return HelloCheck::Ignore;
        };
        if client_transport_id.len() > MAX_TRANSPORT_ID_LEN {
            return HelloCheck::Ignore;
        }
        match verify_cookie(&cfg.cookie_secret, client_transport_id, &header, payload, now_ms) {
            CookieVerdict::Valid { .. } => HelloCheck::Valid,
            CookieVerdict::Reply(datagram) => HelloCheck::HelloVerify(datagram),
            CookieVerdict::Ignore => HelloCheck::Ignore,
        }
    }

    /// Whether this is the client or the server.
    pub fn role(&self) -> Role {
        self.role
    }

    /// Where the session is.
    pub fn state(&self) -> State {
        self.state
    }

    /// The key block of the connection (client write key, server write key, client IV,
    /// server IV: 40 bytes), from which [`crate::kek_from_key_block`] derives the KEK.
    /// `None` until connected.
    pub fn key_block(&self) -> Option<&[u8; KEY_BLOCK_LEN]> {
        match self.state {
            State::Connected => self.key_block.as_ref(),
            _ => None,
        }
    }

    /// The next datagram to send, if any.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.outbox.queue.pop_front().map(|o| o.datagram)
    }

    /// The next application record received, if any.
    pub fn poll_received(&mut self) -> Option<Vec<u8>> {
        self.received.pop_front()
    }

    /// When [`handle_timeout`](Dtls::handle_timeout) must be called next (milliseconds of
    /// the caller's monotonic clock), or `None` if no timer runs.
    pub fn next_timeout(&self) -> Option<u64> {
        if self.state != State::Handshaking {
            return None;
        }
        let hs = self.hs.as_deref()?;
        match (hs.timer_at, hs.deadline_at) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Runs the timers: retransmits the current flight with a doubled timeout, or fails the
    /// handshake when the retransmissions or the deadline ran out.
    pub fn handle_timeout(&mut self, now_ms: u64) {
        if self.state != State::Handshaking {
            return;
        }
        let max_datagram = self.settings.max_datagram;
        let timeout_max = self.settings.timeout_max;
        let Some(hs) = self.hs.as_deref_mut() else {
            return;
        };
        if hs.deadline_at.is_some_and(|d| now_ms >= d) {
            self.stop(State::Failed(Failure::Deadline));
            return;
        }
        if hs.timer_at.is_some_and(|t| now_ms >= t) {
            if hs.timeout_ms >= timeout_max {
                self.stop(State::Failed(Failure::Timeout));
                return;
            }
            let next = hs.timeout_ms.saturating_mul(2).min(timeout_max);
            hs.arm_timer(now_ms, next);
            transmit(&mut self.writer, &mut self.outbox, &hs.flight, max_datagram);
        }
    }

    /// Queues application data as one record.
    ///
    /// # Errors
    /// [`Error::InvalidState`] unless connected; [`Error::InvalidInput`] if `data` does not
    /// fit in one datagram of [`DtlsConfig::max_datagram_len`]; [`Error::QueueFull`] if
    /// [`MAX_QUEUED_DATAGRAMS`] datagrams are waiting.
    pub fn send(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.state != State::Connected {
            return Err(Error::InvalidState);
        }
        if HEADER_LEN + AEAD_OVERHEAD + data.len() > self.settings.max_datagram {
            return Err(Error::InvalidInput);
        }
        if self.outbox.queue.len() >= MAX_QUEUED_DATAGRAMS {
            return Err(Error::QueueFull);
        }
        let mut datagram = Vec::with_capacity(HEADER_LEN + AEAD_OVERHEAD + data.len());
        if !self
            .writer
            .record(&mut datagram, record::APPLICATION_DATA, 1, data)
        {
            return Err(Error::InvalidState);
        }
        self.outbox.push(datagram, false);
        Ok(())
    }

    /// Ends the session: a connected session sends close_notify; a handshake in progress
    /// stops without a message, as mbedTLS does.
    pub fn close(&mut self) {
        if self.state == State::Connected {
            self.send_alert(alert::WARNING, alert::CLOSE_NOTIFY);
        }
        if matches!(self.state, State::Connected | State::Handshaking) {
            self.stop(State::Closed);
        }
    }

    /// Processes a datagram from the peer: records that do not parse, do not authenticate or
    /// repeat are dropped; the handshake advances, application data is queued.
    pub fn handle_datagram(&mut self, data: &[u8], now_ms: u64, rng: &mut dyn Random) {
        if !matches!(self.state, State::Handshaking | State::Connected) {
            return;
        }
        let deadline = u64::from(self.settings.deadline);
        if let Some(hs) = self.hs.as_deref_mut()
            && hs.deadline_at.is_none()
        {
            hs.deadline_at = Some(now_ms.saturating_add(deadline));
        }
        self.process_records(data, now_ms, rng);
        // A record of the next epoch kept for later, now that the epoch may have changed.
        let read_epoch = self.read_epoch;
        let buffered = self.hs.as_deref_mut().and_then(|hs| {
            let epoch = hs
                .future_record
                .as_deref()
                .and_then(record::split)
                .map(|s| s.header.epoch);
            if epoch == Some(read_epoch) {
                hs.future_record.take()
            } else {
                None
            }
        });
        if let Some(rec) = buffered {
            self.process_records(&rec, now_ms, rng);
        }
    }

    fn is_active(&self) -> bool {
        matches!(self.state, State::Handshaking | State::Connected)
    }

    fn process_records(&mut self, data: &[u8], now_ms: u64, rng: &mut dyn Random) {
        let mut rest = data;
        while self.is_active() {
            let Some(record::Split {
                header,
                whole,
                payload,
                rest: tail,
            }) = record::split(rest)
            else {
                // Nothing more, or a truncated record: the rest of the datagram is dropped.
                return;
            };
            rest = tail;
            if let Flow::DropDatagram = self.handle_record(&header, whole, payload, now_ms, rng) {
                return;
            }
        }
    }

    fn handle_record(
        &mut self,
        header: &Header,
        whole: &[u8],
        payload: &[u8],
        now_ms: u64,
        rng: &mut dyn Random,
    ) -> Flow {
        let version_ok =
            header.version[0] == 0xfe && (header.version[1] == 0xfd || header.version[1] == 0xff);
        if !version_ok || payload.is_empty() {
            return Flow::DropDatagram;
        }
        if !matches!(
            header.content_type,
            record::CHANGE_CIPHER_SPEC | record::ALERT | record::HANDSHAKE | record::APPLICATION_DATA
        ) {
            return Flow::Next;
        }
        if self
            .hs
            .as_deref()
            .is_some_and(|hs| hs.state == HsState::ServerWaitClientHello)
        {
            self.handle_initial_client_hello(header, payload, now_ms, rng);
            return Flow::Next;
        }
        if header.epoch != self.read_epoch {
            if u32::from(header.epoch) == u32::from(self.read_epoch) + 1
                && whole.len() <= MAX_FUTURE_RECORD_LEN
                && let Some(hs) = self.hs.as_deref_mut()
                && hs.future_record.is_none()
            {
                hs.future_record = Some(whole.to_vec());
            }
            return Flow::Next;
        }
        if !self.replay.check(header.seq) {
            return Flow::Next;
        }
        let decrypted;
        let plaintext: &[u8] = if header.epoch == 0 {
            payload
        } else {
            let opened = match &self.read_keys {
                Some(keys) if payload.len() <= MAX_RECORD_PLAINTEXT + AEAD_OVERHEAD => {
                    record::open(keys, header, payload)
                }
                _ => None,
            };
            match opened {
                Some(text) => {
                    decrypted = text;
                    &decrypted
                }
                None => {
                    // mbedTLS's rule: a record that fails authentication is dropped, unless
                    // it is the peer's Finished, which then means the keys differ.
                    if self.awaiting_peer_finished() {
                        self.fail(alert::BAD_RECORD_MAC, Failure::AuthenticationFailed);
                    }
                    return Flow::DropDatagram;
                }
            }
        };
        self.replay.update(header.seq);
        match header.content_type {
            record::HANDSHAKE => self.handle_handshake_record(plaintext, header.epoch, now_ms, rng),
            record::CHANGE_CIPHER_SPEC => self.handle_change_cipher_spec(plaintext),
            record::ALERT => self.handle_alert(plaintext),
            _ => self.handle_application_data(plaintext, header.epoch),
        }
        Flow::Next
    }

    fn awaiting_peer_finished(&self) -> bool {
        self.hs.as_deref().is_some_and(|hs| {
            matches!(
                hs.state,
                HsState::ClientWaitFinished | HsState::ServerWaitFinished
            )
        })
    }

    /// Stops the session: the handshake state and the retained flight are dropped.
    fn stop(&mut self, state: State) {
        self.state = state;
        self.hs = None;
        self.retained = None;
    }

    /// Sends a fatal alert (in the current write epoch) and fails the session.
    fn fail(&mut self, description: u8, failure: Failure) {
        self.outbox.drop_handshake();
        self.send_alert(alert::FATAL, description);
        self.stop(State::Failed(failure));
    }

    fn send_alert(&mut self, level: u8, description: u8) {
        let mut datagram = Vec::with_capacity(HEADER_LEN + AEAD_OVERHEAD + 2);
        let epoch = self.writer.epoch;
        if self
            .writer
            .record(&mut datagram, record::ALERT, epoch, &[level, description])
        {
            self.outbox.push(datagram, false);
        }
    }

    fn retransmit(&mut self) {
        let max_datagram = self.settings.max_datagram;
        if let Some(hs) = self.hs.as_deref() {
            transmit(&mut self.writer, &mut self.outbox, &hs.flight, max_datagram);
        } else if let Some(retained) = self.retained.as_deref() {
            transmit(&mut self.writer, &mut self.outbox, &retained.flight, max_datagram);
        }
    }

    fn send_client_hello(&mut self, now_ms: u64) {
        let timeout_min = self.settings.timeout_min;
        let max_datagram = self.settings.max_datagram;
        let Some(hs) = self.hs.as_deref_mut() else {
            return;
        };
        let body = client_hello_body(&hs.client_random, &hs.cookie, &hs.client_hello_tail);
        let message = handshake_message(CLIENT_HELLO, hs.send_seq, &body);
        hs.send_seq = hs.send_seq.wrapping_add(1);
        hs.flight = vec![FlightMsg::Handshake { epoch: 0, message }];
        hs.arm_timer(now_ms, timeout_min);
        transmit(&mut self.writer, &mut self.outbox, &hs.flight, max_datagram);
    }

    /// The server's first step: a ClientHello without a valid cookie gets a
    /// HelloVerifyRequest and changes nothing; one with a valid cookie starts the handshake.
    fn handle_initial_client_hello(
        &mut self,
        header: &Header,
        payload: &[u8],
        now_ms: u64,
        rng: &mut dyn Random,
    ) {
        match verify_cookie(
            &self.settings.cookie_secret,
            &self.transport_id,
            header,
            payload,
            now_ms,
        ) {
            CookieVerdict::Ignore => {}
            CookieVerdict::Reply(datagram) => {
                self.outbox.push(datagram, false);
            }
            CookieVerdict::Valid {
                msg_seq,
                message,
                hello,
            } => {
                if let Err(description) =
                    self.accept_client_hello(header, msg_seq, message, &hello, now_ms, rng)
                {
                    self.fail(description, Failure::Protocol(description));
                }
            }
        }
    }

    fn accept_client_hello(
        &mut self,
        header: &Header,
        msg_seq: u16,
        message: &[u8],
        hello: &ClientHello<'_>,
        now_ms: u64,
        rng: &mut dyn Random,
    ) -> Result<(), u8> {
        // DTLS versions count down: 0xfefd is 1.2, 0xfeff is 1.0.
        if hello.version >> 8 != 0xfe || hello.version & 0xff > 0xfd {
            return Err(alert::PROTOCOL_VERSION);
        }
        if !list16_contains(hello.cipher_suites, CIPHER_SUITE) {
            return Err(alert::HANDSHAKE_FAILURE);
        }
        let mut renegotiation_info = list16_contains(hello.cipher_suites, RENEGOTIATION_SCSV);
        let mut kkpp = None;
        let mut group_ok = true;
        let mut point_formats = false;
        let mut client_ems = false;
        for_each_extension(hello.extensions, |ext_type, body| {
            match ext_type {
                EXT_SUPPORTED_GROUPS => {
                    let mut r = Reader::new(body);
                    let list = r.vec16().ok_or(alert::DECODE_ERROR)?;
                    if !r.is_empty() || !list.len().is_multiple_of(2) {
                        return Err(alert::DECODE_ERROR);
                    }
                    group_ok = list16_contains(list, SECP256R1);
                }
                EXT_EC_POINT_FORMATS => {
                    let mut r = Reader::new(body);
                    let list = r.vec8().ok_or(alert::DECODE_ERROR)?;
                    if !r.is_empty() || list.is_empty() {
                        return Err(alert::DECODE_ERROR);
                    }
                    point_formats = true;
                }
                EXT_ECJPAKE_KKPP => kkpp = Some(body),
                EXT_EXTENDED_MASTER_SECRET => {
                    if !body.is_empty() {
                        return Err(alert::DECODE_ERROR);
                    }
                    client_ems = true;
                }
                EXT_RENEGOTIATION_INFO => {
                    if body != [0] {
                        return Err(alert::HANDSHAKE_FAILURE);
                    }
                    renegotiation_info = true;
                }
                _ => {}
            }
            Ok(())
        })?;
        if !group_ok {
            return Err(alert::HANDSHAKE_FAILURE);
        }
        let kkpp = kkpp.ok_or(alert::HANDSHAKE_FAILURE)?;
        let timeout_min = self.settings.timeout_min;
        let max_datagram = self.settings.max_datagram;
        let ems = client_ems && self.settings.ems;
        let hs = self.hs.as_deref_mut().ok_or(alert::INTERNAL_ERROR)?;
        let mut jpake =
            EcJpake::with_secret(Role::Server, hs.secret, rng).map_err(|_| alert::INTERNAL_ERROR)?;
        jpake.read_round_one(kkpp).map_err(|_| alert::ILLEGAL_PARAMETER)?;
        let mut round_one = Vec::with_capacity(330);
        jpake
            .write_round_one(&mut round_one, rng)
            .map_err(|_| alert::INTERNAL_ERROR)?;
        let mut round_two = Vec::with_capacity(170);
        jpake
            .write_round_two(&mut round_two, rng)
            .map_err(|_| alert::INTERNAL_ERROR)?;

        hs.ems = ems;
        hs.client_random = hello.random;
        rng.fill(&mut hs.server_random);
        let mut session_id = [0u8; 32];
        rng.fill(&mut session_id);
        // RFC 6347 4.2.1 and 4.2.2: our record and message sequence numbers continue the
        // ClientHello's.
        self.writer.seq[0] = header.seq;
        self.replay.update(header.seq);
        hs.recv_seq = msg_seq.wrapping_add(1);
        hs.send_seq = msg_seq;
        hs.transcript = Sha256::new();
        hs.transcript.update(message);

        let extensions = ServerExtensions {
            renegotiation_info,
            extended_master_secret: ems,
            point_formats,
            kkpp: &round_one,
        };
        let mut flight = Vec::with_capacity(3);
        for (msg_type, body) in [
            (
                SERVER_HELLO,
                server_hello_body(&hs.server_random, &session_id, &extensions),
            ),
            (SERVER_KEY_EXCHANGE, round_two),
            (SERVER_HELLO_DONE, Vec::new()),
        ] {
            let message = handshake_message(msg_type, hs.send_seq, &body);
            hs.send_seq = hs.send_seq.wrapping_add(1);
            hs.transcript.update(&message);
            flight.push(FlightMsg::Handshake { epoch: 0, message });
        }
        hs.flight = flight;
        hs.jpake = Some(jpake);
        hs.peer_last_seq = Some(msg_seq);
        hs.state = HsState::ServerWaitClientKeyExchange;
        hs.arm_timer(now_ms, timeout_min);
        transmit(&mut self.writer, &mut self.outbox, &hs.flight, max_datagram);
        Ok(())
    }

    fn handle_handshake_record(&mut self, payload: &[u8], epoch: u16, now_ms: u64, rng: &mut dyn Random) {
        let mut r = Reader::new(payload);
        while !r.is_empty() && self.is_active() {
            let Some(header) = HsHeader::read(&mut r) else {
                return;
            };
            let Some(fragment) = r.bytes(header.frag_len as usize) else {
                return;
            };
            if !header.is_consistent() {
                return;
            }
            self.handle_fragment(header, fragment, epoch, now_ms, rng);
        }
    }

    fn handle_fragment(
        &mut self,
        header: HsHeader,
        fragment: &[u8],
        epoch: u16,
        now_ms: u64,
        rng: &mut dyn Random,
    ) {
        if header.msg_type == HELLO_REQUEST {
            // A server asking to renegotiate; there is nothing to renegotiate during a
            // handshake, and afterwards renegotiation is refused.
            if self.state == State::Connected && self.role == Role::Client && header.offset == 0 {
                self.send_alert(alert::WARNING, alert::NO_RENEGOTIATION);
            }
            return;
        }
        let Some(hs) = self.hs.as_deref_mut() else {
            self.handle_post_handshake(header, epoch);
            return;
        };
        if header.seq < hs.recv_seq {
            if Some(header.seq) == hs.peer_last_seq && header.msg_type != HELLO_VERIFY_REQUEST {
                self.retransmit();
            }
            return;
        }
        if header.seq > hs.recv_seq.saturating_add(MAX_FUTURE_MESSAGES) {
            return;
        }
        if header.length as usize > reassembly::REASSEMBLY_LIMIT {
            if header.seq == hs.recv_seq {
                self.fail(
                    alert::HANDSHAKE_FAILURE,
                    Failure::Protocol(alert::HANDSHAKE_FAILURE),
                );
            }
            return;
        }
        let next = hs.recv_seq;
        hs.reassembly.add(header, fragment, epoch, next);
        loop {
            let Some(hs) = self.hs.as_deref_mut() else {
                return;
            };
            match hs.reassembly.take(hs.recv_seq) {
                Taken::Incomplete => return,
                Taken::Inconsistent => {
                    self.fail(
                        alert::ILLEGAL_PARAMETER,
                        Failure::Protocol(alert::ILLEGAL_PARAMETER),
                    );
                    return;
                }
                Taken::Message {
                    msg_type,
                    epoch,
                    bytes,
                } => {
                    hs.recv_seq = hs.recv_seq.wrapping_add(1);
                    if let Err(description) = self.handle_message(msg_type, epoch, &bytes, now_ms, rng) {
                        self.fail(description, Failure::Protocol(description));
                        return;
                    }
                    if !self.is_active() {
                        return;
                    }
                }
            }
        }
    }

    /// A handshake message after the handshake: the client's last flight again (our last
    /// flight was lost), or a renegotiation attempt.
    fn handle_post_handshake(&mut self, header: HsHeader, epoch: u16) {
        if self.state != State::Connected {
            return;
        }
        if self
            .retained
            .as_deref()
            .is_some_and(|r| r.peer_last_seq == header.seq)
        {
            self.retransmit();
        } else if self.role == Role::Server
            && header.msg_type == CLIENT_HELLO
            && epoch != 0
            && header.offset == 0
        {
            self.send_alert(alert::WARNING, alert::NO_RENEGOTIATION);
        }
    }

    fn handle_message(
        &mut self,
        msg_type: u8,
        epoch: u16,
        message: &[u8],
        now_ms: u64,
        rng: &mut dyn Random,
    ) -> Result<(), u8> {
        let state = self
            .hs
            .as_deref()
            .map(|hs| hs.state)
            .ok_or(alert::INTERNAL_ERROR)?;
        // Finished is the only handshake message protected by the new keys.
        if (msg_type == FINISHED) != (epoch != 0) {
            return Err(alert::UNEXPECTED_MESSAGE);
        }
        let body = message.get(HS_HEADER_LEN..).unwrap_or_default();
        match (state, msg_type) {
            (HsState::ClientWaitServerHello, HELLO_VERIFY_REQUEST) => self.client_hello_verify(body, now_ms),
            (HsState::ClientWaitServerHello, SERVER_HELLO) => self.client_server_hello(body, message),
            (HsState::ClientWaitServerKeyExchange, SERVER_KEY_EXCHANGE) => {
                self.client_server_key_exchange(body, message)
            }
            (HsState::ClientWaitServerHelloDone, SERVER_HELLO_DONE) => {
                self.client_server_hello_done(body, message, now_ms, rng)
            }
            (HsState::ClientWaitFinished, FINISHED) => self.client_finished(body),
            (HsState::ServerWaitClientKeyExchange, CLIENT_KEY_EXCHANGE) => {
                self.server_client_key_exchange(body, message)
            }
            (HsState::ServerWaitFinished, FINISHED) => self.server_finished(body, message),
            _ => Err(alert::UNEXPECTED_MESSAGE),
        }
    }

    fn client_hello_verify(&mut self, body: &[u8], now_ms: u64) -> Result<(), u8> {
        let hs = self.hs.as_deref_mut().ok_or(alert::INTERNAL_ERROR)?;
        let mut r = Reader::new(body);
        let version = r.u16().ok_or(alert::DECODE_ERROR)?;
        let cookie = r.vec8().ok_or(alert::DECODE_ERROR)?;
        if !r.is_empty() {
            return Err(alert::DECODE_ERROR);
        }
        if version != DTLS_1_2 && version != DTLS_1_0 {
            return Err(alert::PROTOCOL_VERSION);
        }
        if cookie.is_empty() {
            return Err(alert::ILLEGAL_PARAMETER);
        }
        hs.hello_verifies += 1;
        if hs.hello_verifies > MAX_HELLO_VERIFY {
            return Err(alert::HANDSHAKE_FAILURE);
        }
        hs.cookie = cookie.to_vec();
        hs.peer_last_seq = None;
        self.send_client_hello(now_ms);
        Ok(())
    }

    fn client_server_hello(&mut self, body: &[u8], message: &[u8]) -> Result<(), u8> {
        let offered_ems = self.settings.ems;
        let hs = self.hs.as_deref_mut().ok_or(alert::INTERNAL_ERROR)?;
        let hello = parse_server_hello(body).ok_or(alert::DECODE_ERROR)?;
        if hello.version != DTLS_1_2 {
            return Err(alert::PROTOCOL_VERSION);
        }
        if hello.cipher_suite != CIPHER_SUITE || hello.compression != 0 {
            return Err(alert::ILLEGAL_PARAMETER);
        }
        let jpake = hs.jpake.as_mut().ok_or(alert::INTERNAL_ERROR)?;
        let mut kkpp_seen = false;
        let mut ems = false;
        for_each_extension(hello.extensions, |ext_type, ext| {
            match ext_type {
                EXT_RENEGOTIATION_INFO => {
                    if ext != [0] {
                        return Err(alert::HANDSHAKE_FAILURE);
                    }
                }
                EXT_EXTENDED_MASTER_SECRET => {
                    if !ext.is_empty() {
                        return Err(alert::DECODE_ERROR);
                    }
                    if !offered_ems {
                        return Err(alert::UNSUPPORTED_EXTENSION);
                    }
                    ems = true;
                }
                EXT_EC_POINT_FORMATS => {
                    let mut r = Reader::new(ext);
                    let list = r.vec8().ok_or(alert::DECODE_ERROR)?;
                    if !r.is_empty() {
                        return Err(alert::DECODE_ERROR);
                    }
                    if !list.contains(&UNCOMPRESSED) {
                        return Err(alert::HANDSHAKE_FAILURE);
                    }
                }
                EXT_ECJPAKE_KKPP => {
                    jpake.read_round_one(ext).map_err(|_| alert::HANDSHAKE_FAILURE)?;
                    kkpp_seen = true;
                }
                _ => {}
            }
            Ok(())
        })?;
        if !kkpp_seen {
            return Err(alert::HANDSHAKE_FAILURE);
        }
        hs.ems = ems;
        hs.server_random = hello.random;
        // The handshake hash starts with the ClientHello this ServerHello answers.
        hs.transcript = Sha256::new();
        if let Some(FlightMsg::Handshake {
            message: client_hello,
            ..
        }) = hs.flight.first()
        {
            hs.transcript.update(client_hello);
        }
        hs.transcript.update(message);
        hs.state = HsState::ClientWaitServerKeyExchange;
        Ok(())
    }

    fn client_server_key_exchange(&mut self, body: &[u8], message: &[u8]) -> Result<(), u8> {
        let hs = self.hs.as_deref_mut().ok_or(alert::INTERNAL_ERROR)?;
        let jpake = hs.jpake.as_mut().ok_or(alert::INTERNAL_ERROR)?;
        jpake.read_round_two(body).map_err(|_| alert::HANDSHAKE_FAILURE)?;
        hs.transcript.update(message);
        hs.state = HsState::ClientWaitServerHelloDone;
        Ok(())
    }

    fn client_server_hello_done(
        &mut self,
        body: &[u8],
        message: &[u8],
        now_ms: u64,
        rng: &mut dyn Random,
    ) -> Result<(), u8> {
        if !body.is_empty() {
            return Err(alert::DECODE_ERROR);
        }
        let timeout_min = self.settings.timeout_min;
        let max_datagram = self.settings.max_datagram;
        let hs = self.hs.as_deref_mut().ok_or(alert::INTERNAL_ERROR)?;
        let shd_seq = hs.recv_seq.wrapping_sub(1);
        hs.transcript.update(message);
        let jpake = hs.jpake.take().ok_or(alert::INTERNAL_ERROR)?;
        let mut round_two = Vec::with_capacity(170);
        jpake
            .write_round_two(&mut round_two, rng)
            .map_err(|_| alert::INTERNAL_ERROR)?;
        let cke = handshake_message(CLIENT_KEY_EXCHANGE, hs.send_seq, &round_two);
        hs.send_seq = hs.send_seq.wrapping_add(1);
        hs.transcript.update(&cke);
        let premaster = jpake.derive_secret().map_err(|_| alert::ILLEGAL_PARAMETER)?;
        let keys = derive_keys(hs, &premaster);

        let mut verify = [0u8; VERIFY_LEN];
        prf::prf(
            &hs.master,
            b"client finished",
            &[&hs.transcript_hash()],
            &mut verify,
        );
        let finished = handshake_message(FINISHED, hs.send_seq, &verify);
        hs.send_seq = hs.send_seq.wrapping_add(1);
        hs.transcript.update(&finished);
        hs.flight = vec![
            FlightMsg::Handshake {
                epoch: 0,
                message: cke,
            },
            FlightMsg::ChangeCipherSpec,
            FlightMsg::Handshake {
                epoch: 1,
                message: finished,
            },
        ];
        hs.peer_last_seq = Some(shd_seq);
        hs.state = HsState::ClientWaitCcs;
        hs.arm_timer(now_ms, timeout_min);
        let ccs_pending = hs.ccs_pending;
        self.install_keys(Role::Client, &keys);
        self.writer.epoch = 1;
        if let Some(hs) = self.hs.as_deref() {
            transmit(&mut self.writer, &mut self.outbox, &hs.flight, max_datagram);
        }
        if ccs_pending {
            self.switch_read_epoch();
        }
        Ok(())
    }

    fn client_finished(&mut self, body: &[u8]) -> Result<(), u8> {
        let hs = self.hs.as_deref().ok_or(alert::INTERNAL_ERROR)?;
        let mut expected = [0u8; VERIFY_LEN];
        prf::prf(
            &hs.master,
            b"server finished",
            &[&hs.transcript_hash()],
            &mut expected,
        );
        if !ct_eq(body, &expected) {
            self.fail(alert::DECRYPT_ERROR, Failure::AuthenticationFailed);
            return Ok(());
        }
        self.stop(State::Connected);
        Ok(())
    }

    fn server_client_key_exchange(&mut self, body: &[u8], message: &[u8]) -> Result<(), u8> {
        let hs = self.hs.as_deref_mut().ok_or(alert::INTERNAL_ERROR)?;
        let mut jpake = hs.jpake.take().ok_or(alert::INTERNAL_ERROR)?;
        jpake.read_round_two(body).map_err(|_| alert::HANDSHAKE_FAILURE)?;
        hs.transcript.update(message);
        let premaster = jpake.derive_secret().map_err(|_| alert::ILLEGAL_PARAMETER)?;
        let keys = derive_keys(hs, &premaster);
        // The retransmission timer keeps running until the client's Finished, as in mbedTLS:
        // if the rest of the client's flight was lost, our repeated flight makes the client
        // send it again.
        hs.state = HsState::ServerWaitCcs;
        let ccs_pending = hs.ccs_pending;
        self.install_keys(Role::Server, &keys);
        if ccs_pending {
            self.switch_read_epoch();
        }
        Ok(())
    }

    fn server_finished(&mut self, body: &[u8], message: &[u8]) -> Result<(), u8> {
        let max_datagram = self.settings.max_datagram;
        let hs = self.hs.as_deref_mut().ok_or(alert::INTERNAL_ERROR)?;
        let client_finished_seq = hs.recv_seq.wrapping_sub(1);
        let mut expected = [0u8; VERIFY_LEN];
        prf::prf(
            &hs.master,
            b"client finished",
            &[&hs.transcript_hash()],
            &mut expected,
        );
        if !ct_eq(body, &expected) {
            self.fail(alert::DECRYPT_ERROR, Failure::AuthenticationFailed);
            return Ok(());
        }
        hs.transcript.update(message);
        let mut verify = [0u8; VERIFY_LEN];
        prf::prf(
            &hs.master,
            b"server finished",
            &[&hs.transcript_hash()],
            &mut verify,
        );
        let finished = handshake_message(FINISHED, hs.send_seq, &verify);
        hs.send_seq = hs.send_seq.wrapping_add(1);
        let flight = vec![
            FlightMsg::ChangeCipherSpec,
            FlightMsg::Handshake {
                epoch: 1,
                message: finished,
            },
        ];
        self.writer.epoch = 1;
        transmit(&mut self.writer, &mut self.outbox, &flight, max_datagram);
        self.stop(State::Connected);
        self.retained = Some(Box::new(Retained {
            flight,
            peer_last_seq: client_finished_seq,
        }));
        Ok(())
    }

    /// Takes the write keys and the peer's keys from the key block.
    fn install_keys(&mut self, role: Role, key_block: &[u8; KEY_BLOCK_LEN]) {
        let take = |range: core::ops::Range<usize>| -> [u8; 16] {
            let mut k = [0u8; 16];
            k.copy_from_slice(&key_block[range]);
            k
        };
        let take_iv = |range: core::ops::Range<usize>| -> [u8; 4] {
            let mut iv = [0u8; 4];
            iv.copy_from_slice(&key_block[range]);
            iv
        };
        let client = DirectionKeys {
            key: take(0..16),
            iv: take_iv(32..36),
        };
        let server = DirectionKeys {
            key: take(16..32),
            iv: take_iv(36..40),
        };
        let (write, read) = match role {
            Role::Client => (client, server),
            Role::Server => (server, client),
        };
        self.writer.keys = Some(write);
        self.read_keys = Some(read);
        self.key_block = Some(*key_block);
    }

    fn handle_change_cipher_spec(&mut self, payload: &[u8]) {
        if payload != [1] {
            self.fail(alert::DECODE_ERROR, Failure::Protocol(alert::DECODE_ERROR));
            return;
        }
        let Some(hs) = self.hs.as_deref_mut() else {
            return;
        };
        match hs.state {
            HsState::ClientWaitCcs | HsState::ServerWaitCcs => self.switch_read_epoch(),
            HsState::ClientWaitFinished | HsState::ServerWaitFinished => {}
            // Ahead of the message it follows (reordered): apply it when we get there.
            _ => hs.ccs_pending = true,
        }
    }

    fn switch_read_epoch(&mut self) {
        let Some(hs) = self.hs.as_deref_mut() else {
            return;
        };
        hs.ccs_pending = false;
        hs.state = match hs.state {
            HsState::ClientWaitCcs => HsState::ClientWaitFinished,
            HsState::ServerWaitCcs => HsState::ServerWaitFinished,
            other => other,
        };
        self.read_epoch = 1;
        self.replay = ReplayWindow::default();
    }

    fn handle_alert(&mut self, payload: &[u8]) {
        let [level, description] = payload else {
            return;
        };
        if *description == alert::CLOSE_NOTIFY {
            if self.state == State::Connected {
                self.send_alert(alert::WARNING, alert::CLOSE_NOTIFY);
            }
            self.stop(State::Closed);
        } else if *level == alert::FATAL {
            self.stop(State::Failed(Failure::AlertReceived(*description)));
        }
    }

    fn handle_application_data(&mut self, plaintext: &[u8], epoch: u16) {
        if self.state != State::Connected || epoch == 0 || plaintext.is_empty() {
            return;
        }
        // The client is past its Finished: our last flight arrived.
        self.retained = None;
        if self.received.len() < MAX_RECEIVED_RECORDS {
            self.received.push_back(plaintext.to_vec());
        }
    }
}

/// The master secret (RFC 5246 8.1, or RFC 7627 with the extended master secret) and the
/// key block.
fn derive_keys(hs: &mut Handshake, premaster: &[u8; 32]) -> [u8; KEY_BLOCK_LEN] {
    if hs.ems {
        let session_hash = hs.transcript_hash();
        prf::prf(
            premaster,
            b"extended master secret",
            &[&session_hash],
            &mut hs.master,
        );
    } else {
        prf::prf(
            premaster,
            b"master secret",
            &[&hs.client_random, &hs.server_random],
            &mut hs.master,
        );
    }
    let mut key_block = [0u8; KEY_BLOCK_LEN];
    prf::prf(
        &hs.master,
        b"key expansion",
        &[&hs.server_random, &hs.client_random],
        &mut key_block,
    );
    key_block
}
