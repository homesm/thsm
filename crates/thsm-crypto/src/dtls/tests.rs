//! In-process client ↔ server tests: handshake, data, loss, reordering, fragmentation,
//! wrong passwords, replays, cookies, timers.

use super::*;
use crate::{TestRandom, kek_from_key_block};

const PEER: &[u8] = b"fd00::1 49152";
const PSKC: &[u8] = &[
    0x44, 0x98, 0x8e, 0x22, 0xcf, 0x65, 0x2e, 0xee, 0xcc, 0xd1, 0xe4, 0xc0, 0x1d, 0x01, 0x54, 0xf8,
];

fn config(rng: &mut TestRandom) -> DtlsConfig {
    DtlsConfig::new(rng)
}

fn pair(rng: &mut TestRandom, cfg: &DtlsConfig, now: u64) -> (Dtls, Dtls) {
    let client = Dtls::client(PSKC, cfg, now, rng).unwrap();
    let server = Dtls::server(PSKC, cfg, PEER).unwrap();
    (client, server)
}

fn drain(d: &mut Dtls) -> Vec<Vec<u8>> {
    core::iter::from_fn(|| d.poll_transmit()).collect()
}

/// Moves datagrams both ways until nothing is left; `keep` decides per datagram (by a running
/// count) whether it is delivered.
fn exchange(
    c: &mut Dtls,
    s: &mut Dtls,
    now: u64,
    rng: &mut TestRandom,
    keep: &mut dyn FnMut(bool, usize, &[u8]) -> bool,
) {
    let mut count = 0;
    for _ in 0..64 {
        let to_server = drain(c);
        let to_client = drain(s);
        if to_server.is_empty() && to_client.is_empty() {
            return;
        }
        for d in to_server {
            count += 1;
            if keep(true, count, &d) {
                s.handle_datagram(&d, now, rng);
            }
        }
        for d in to_client {
            count += 1;
            if keep(false, count, &d) {
                c.handle_datagram(&d, now, rng);
            }
        }
    }
    panic!("the exchange does not settle");
}

fn exchange_all(c: &mut Dtls, s: &mut Dtls, now: u64, rng: &mut TestRandom) {
    exchange(c, s, now, rng, &mut |_, _, _| true);
}

/// Runs timers and exchanges until both are connected or `until` passes; returns the time.
fn run_until(
    c: &mut Dtls,
    s: &mut Dtls,
    mut now: u64,
    until: u64,
    rng: &mut TestRandom,
    keep: &mut dyn FnMut(bool, usize, &[u8]) -> bool,
) -> u64 {
    loop {
        exchange(c, s, now, rng, keep);
        if c.state() != State::Handshaking && s.state() != State::Handshaking {
            return now;
        }
        let next = [c.next_timeout(), s.next_timeout()].into_iter().flatten().min();
        match next {
            Some(t) if t <= until => {
                now = t.max(now);
                c.handle_timeout(now);
                s.handle_timeout(now);
            }
            _ => return now,
        }
    }
}

fn assert_connected(c: &mut Dtls, s: &mut Dtls, now: u64, rng: &mut TestRandom) {
    assert_eq!(c.state(), State::Connected);
    assert_eq!(s.state(), State::Connected);
    assert_eq!(c.key_block(), s.key_block());
    assert!(c.key_block().is_some());
    c.send(b"COAP from client").unwrap();
    exchange_all(c, s, now, rng);
    assert_eq!(s.poll_received().as_deref(), Some(&b"COAP from client"[..]));
    s.send(b"COAP from server").unwrap();
    exchange_all(c, s, now, rng);
    assert_eq!(c.poll_received().as_deref(), Some(&b"COAP from server"[..]));
    assert!(c.poll_received().is_none() && s.poll_received().is_none());
}

#[test]
fn handshake_and_application_data() {
    let mut rng = TestRandom::new(1);
    let cfg = config(&mut rng);
    let (mut c, mut s) = pair(&mut rng, &cfg, 1000);
    assert_eq!(c.state(), State::Handshaking);
    assert_eq!(c.next_timeout(), Some(9000));
    assert_eq!(s.next_timeout(), None);
    exchange_all(&mut c, &mut s, 1000, &mut rng);
    assert_connected(&mut c, &mut s, 1000, &mut rng);
    assert_eq!(c.next_timeout(), None);
    assert_eq!(s.next_timeout(), None);
    // Both sides derive the same KEK, as the commissioner and the joiner must.
    let kek = kek_from_key_block(c.key_block().unwrap());
    assert_eq!(kek, kek_from_key_block(s.key_block().unwrap()));
}

#[test]
fn flights_follow_the_cookie_exchange() {
    let mut rng = TestRandom::new(2);
    let cfg = config(&mut rng);
    let (mut c, mut s) = pair(&mut rng, &cfg, 0);
    let first = drain(&mut c);
    assert_eq!(first.len(), 1);
    // The first ClientHello has no cookie: a HelloVerifyRequest, and the server stays put.
    assert!(matches!(
        Dtls::check_client_hello(&cfg, &first[0], PEER, 0),
        HelloCheck::HelloVerify(_)
    ));
    s.handle_datagram(&first[0], 0, &mut rng);
    let hvr = drain(&mut s);
    assert_eq!(hvr.len(), 1);
    assert_eq!(hvr[0][0], record::HANDSHAKE);
    assert_eq!(hvr[0][HEADER_LEN], HELLO_VERIFY_REQUEST);
    assert_eq!(s.state(), State::Handshaking);
    c.handle_datagram(&hvr[0], 0, &mut rng);
    let second = drain(&mut c);
    assert_eq!(second.len(), 1);
    assert_eq!(
        Dtls::check_client_hello(&cfg, &second[0], PEER, 0),
        HelloCheck::Valid
    );
    // Bound to the transport ID.
    assert!(matches!(
        Dtls::check_client_hello(&cfg, &second[0], b"fd00::2 49152", 0),
        HelloCheck::HelloVerify(_)
    ));
    // And to time: valid for the current and the next period, not after.
    assert_eq!(
        Dtls::check_client_hello(&cfg, &second[0], PEER, COOKIE_PERIOD_MS + 1),
        HelloCheck::Valid
    );
    assert!(matches!(
        Dtls::check_client_hello(&cfg, &second[0], PEER, 2 * COOKIE_PERIOD_MS + 1),
        HelloCheck::HelloVerify(_)
    ));
    assert_eq!(
        Dtls::check_client_hello(&cfg, b"\x17\xfe\xfd garbage", PEER, 0),
        HelloCheck::Ignore
    );
    // The second ClientHello repeats the first's random and EC-JPAKE round one.
    assert_eq!(
        first[0][HEADER_LEN + 14..HEADER_LEN + 46],
        second[0][HEADER_LEN + 14..HEADER_LEN + 46]
    );
    assert_eq!(
        first[0][first[0].len() - 300..],
        second[0][second[0].len() - 300..]
    );
    s.handle_datagram(&second[0], 0, &mut rng);
    let flight = drain(&mut s);
    assert_eq!(
        flight.len(),
        1,
        "ServerHello, ServerKeyExchange and ServerHelloDone in one datagram"
    );
    assert_eq!(s.next_timeout(), Some(8000));
    c.handle_datagram(&flight[0], 0, &mut rng);
    exchange_all(&mut c, &mut s, 0, &mut rng);
    assert_connected(&mut c, &mut s, 0, &mut rng);
}

#[test]
fn wrong_password_fails_on_both_sides() {
    let mut rng = TestRandom::new(3);
    let cfg = config(&mut rng);
    let mut c = Dtls::client(b"J01NME", &cfg, 0, &mut rng).unwrap();
    let mut s = Dtls::server(b"J01NMF", &cfg, PEER).unwrap();
    exchange_all(&mut c, &mut s, 0, &mut rng);
    assert_eq!(s.state(), State::Failed(Failure::AuthenticationFailed));
    assert_eq!(
        c.state(),
        State::Failed(Failure::AlertReceived(alert::BAD_RECORD_MAC))
    );
    assert_eq!(c.next_timeout(), None);
    assert_eq!(c.send(b"x"), Err(Error::InvalidState));
    assert!(c.key_block().is_none());
}

#[test]
fn lost_flights_are_retransmitted() {
    // Each of the six flights is lost once in turn.
    for lost in 1..=6 {
        let mut rng = TestRandom::new(10 + lost as u64);
        let cfg = config(&mut rng);
        let (mut c, mut s) = pair(&mut rng, &cfg, 0);
        let mut dropped = false;
        let now = run_until(&mut c, &mut s, 0, 200_000, &mut rng, &mut |_, n, _| {
            if n == lost && !dropped {
                dropped = true;
                return false;
            }
            true
        });
        assert!(dropped);
        assert_eq!(c.state(), State::Connected, "flight {lost} lost");
        assert_eq!(s.state(), State::Connected, "flight {lost} lost");
        assert!(now >= 8000, "recovered by a retransmission");
        assert!(now < 30_000);
        assert_connected(&mut c, &mut s, now, &mut rng);
    }
}

#[test]
fn lost_last_server_flight_is_resent_from_the_retained_flight() {
    let mut rng = TestRandom::new(20);
    let cfg = config(&mut rng);
    let (mut c, mut s) = pair(&mut rng, &cfg, 0);
    // CH1, HVR, CH2, server flight, client flight: deliver; then lose the server's
    // ChangeCipherSpec and Finished.
    let mut count = 0;
    exchange(&mut c, &mut s, 0, &mut rng, &mut |to_server, _, _| {
        if !to_server {
            count += 1;
        }
        !(count == 3 && !to_server)
    });
    assert_eq!(s.state(), State::Connected);
    assert_eq!(c.state(), State::Handshaking);
    // The client's timer resends its flight; the connected server answers with its last one.
    let at = c.next_timeout().unwrap();
    c.handle_timeout(at);
    exchange_all(&mut c, &mut s, at, &mut rng);
    assert_connected(&mut c, &mut s, at, &mut rng);
    // The client's first application data released the retained flight.
    assert!(s.retained.is_none());
}

#[test]
fn reordered_and_fragmented_flights() {
    let mut rng = TestRandom::new(30);
    let mut cfg = config(&mut rng);
    cfg.max_datagram_len = MIN_DATAGRAM_LEN;
    let (mut c, mut s) = pair(&mut rng, &cfg, 0);
    let mut largest_flight = 0;
    for _ in 0..16 {
        // Each flight's records, last first, each in a datagram of its own.
        let to_server = reversed_records(drain(&mut c));
        let to_client = reversed_records(drain(&mut s));
        if to_server.is_empty() && to_client.is_empty() {
            break;
        }
        largest_flight = largest_flight.max(to_client.len());
        for d in &to_server {
            s.handle_datagram(d, 0, &mut rng);
        }
        for d in &to_client {
            assert!(d.len() <= MIN_DATAGRAM_LEN);
            c.handle_datagram(d, 0, &mut rng);
        }
    }
    // The server's second flight: ServerHello in two fragments, ServerKeyExchange and
    // ServerHelloDone.
    assert_eq!(largest_flight, 4);
    assert_connected(&mut c, &mut s, 0, &mut rng);
}

fn reversed_records(datagrams: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for datagram in datagrams.iter().rev() {
        let mut records = Vec::new();
        let mut rest = &datagram[..];
        while let Some(record::Split {
            whole, rest: tail, ..
        }) = record::split(rest)
        {
            records.push(whole.to_vec());
            rest = tail;
        }
        out.extend(records.into_iter().rev());
    }
    out
}

#[test]
fn small_datagrams_still_connect() {
    let mut rng = TestRandom::new(31);
    let mut cfg = config(&mut rng);
    cfg.max_datagram_len = MIN_DATAGRAM_LEN;
    let (mut c, mut s) = pair(&mut rng, &cfg, 0);
    let mut largest = 0;
    exchange(&mut c, &mut s, 0, &mut rng, &mut |to_server, _, d| {
        if !to_server {
            largest = largest.max(d.len());
        }
        true
    });
    assert!(largest <= MIN_DATAGRAM_LEN);
    assert_connected(&mut c, &mut s, 0, &mut rng);
    let max = MIN_DATAGRAM_LEN - HEADER_LEN - AEAD_OVERHEAD;
    assert_eq!(c.send(&vec![1; max + 1]), Err(Error::InvalidInput));
    c.send(&vec![1; max]).unwrap();
}

#[test]
fn replayed_and_tampered_records_are_dropped() {
    let mut rng = TestRandom::new(40);
    let cfg = config(&mut rng);
    let (mut c, mut s) = pair(&mut rng, &cfg, 0);
    exchange_all(&mut c, &mut s, 0, &mut rng);
    c.send(b"once").unwrap();
    let d = c.poll_transmit().unwrap();
    s.handle_datagram(&d, 0, &mut rng);
    s.handle_datagram(&d, 0, &mut rng);
    assert_eq!(s.poll_received().as_deref(), Some(&b"once"[..]));
    assert!(s.poll_received().is_none(), "the replay is dropped");
    c.send(b"twice").unwrap();
    let mut d = c.poll_transmit().unwrap();
    let last = d.len() - 1;
    d[last] ^= 1;
    s.handle_datagram(&d, 0, &mut rng);
    assert!(s.poll_received().is_none(), "the tampered record is dropped");
    assert_eq!(s.state(), State::Connected);
    // Out of order within the window is fine.
    c.send(b"a").unwrap();
    c.send(b"b").unwrap();
    let (a, b) = (c.poll_transmit().unwrap(), c.poll_transmit().unwrap());
    s.handle_datagram(&b, 0, &mut rng);
    s.handle_datagram(&a, 0, &mut rng);
    assert_eq!(s.poll_received().as_deref(), Some(&b"b"[..]));
    assert_eq!(s.poll_received().as_deref(), Some(&b"a"[..]));
}

#[test]
fn retransmissions_double_then_fail() {
    let mut rng = TestRandom::new(50);
    let cfg = config(&mut rng);
    let mut c = Dtls::client(PSKC, &cfg, 0, &mut rng).unwrap();
    let mut sent_at = vec![];
    let mut now = 0;
    loop {
        if !drain(&mut c).is_empty() {
            sent_at.push(now);
        }
        let Some(next) = c.next_timeout() else { break };
        now = next;
        c.handle_timeout(now);
    }
    assert_eq!(sent_at, [0, 8_000, 24_000, 56_000]);
    assert_eq!(now, 116_000);
    assert_eq!(c.state(), State::Failed(Failure::Timeout));
}

#[test]
fn handshake_deadline() {
    let mut rng = TestRandom::new(51);
    let mut cfg = config(&mut rng);
    cfg.handshake_deadline_ms = 30_000;
    let mut c = Dtls::client(PSKC, &cfg, 5, &mut rng).unwrap();
    let mut s = Dtls::server(PSKC, &cfg, PEER).unwrap();
    // The server's deadline starts with its first datagram.
    let first = drain(&mut c);
    s.handle_datagram(&first[0], 1000, &mut rng);
    assert_eq!(s.next_timeout(), Some(31_000));
    let mut now = 0;
    while let Some(next) = c.next_timeout() {
        now = next;
        c.handle_timeout(now);
    }
    assert_eq!(now, 30_005);
    assert_eq!(c.state(), State::Failed(Failure::Deadline));
    s.handle_timeout(31_000);
    assert_eq!(s.state(), State::Failed(Failure::Deadline));
}

#[test]
fn close_notify_closes_both_sides() {
    let mut rng = TestRandom::new(60);
    let cfg = config(&mut rng);
    let (mut c, mut s) = pair(&mut rng, &cfg, 0);
    exchange_all(&mut c, &mut s, 0, &mut rng);
    c.close();
    assert_eq!(c.state(), State::Closed);
    exchange_all(&mut c, &mut s, 0, &mut rng);
    assert_eq!(s.state(), State::Closed);
    assert_eq!(s.send(b"late"), Err(Error::InvalidState));
}

#[test]
fn extended_master_secret_combinations() {
    for (client_ems, server_ems) in [(true, true), (true, false), (false, true), (false, false)] {
        let mut rng = TestRandom::new(70);
        let mut client_cfg = config(&mut rng);
        let mut server_cfg = client_cfg.clone();
        client_cfg.extended_master_secret = client_ems;
        server_cfg.extended_master_secret = server_ems;
        let mut c = Dtls::client(PSKC, &client_cfg, 0, &mut rng).unwrap();
        let mut s = Dtls::server(PSKC, &server_cfg, PEER).unwrap();
        exchange_all(&mut c, &mut s, 0, &mut rng);
        assert_connected(&mut c, &mut s, 0, &mut rng);
    }
}

#[test]
fn send_and_receive_limits() {
    let mut rng = TestRandom::new(80);
    let cfg = config(&mut rng);
    let (mut c, mut s) = pair(&mut rng, &cfg, 0);
    assert_eq!(c.send(b"early"), Err(Error::InvalidState));
    exchange_all(&mut c, &mut s, 0, &mut rng);
    for i in 0..MAX_QUEUED_DATAGRAMS {
        c.send(&[i as u8]).unwrap();
    }
    assert_eq!(c.send(b"one too many"), Err(Error::QueueFull));
    exchange_all(&mut c, &mut s, 0, &mut rng);
    for _ in 0..MAX_RECEIVED_RECORDS - MAX_QUEUED_DATAGRAMS + 2 {
        c.send(b"more").unwrap();
    }
    exchange_all(&mut c, &mut s, 0, &mut rng);
    assert_eq!(
        core::iter::from_fn(|| s.poll_received()).count(),
        MAX_RECEIVED_RECORDS
    );
}

#[test]
fn bad_parameters_are_refused() {
    let mut rng = TestRandom::new(90);
    let cfg = config(&mut rng);
    assert_eq!(
        Dtls::client(b"", &cfg, 0, &mut rng).err(),
        Some(Error::InvalidInput)
    );
    assert_eq!(
        Dtls::server(&[1; 65], &cfg, PEER).err(),
        Some(Error::InvalidInput)
    );
    assert_eq!(
        Dtls::server(PSKC, &cfg, &[0; 65]).err(),
        Some(Error::InvalidInput)
    );
    let mut small = cfg.clone();
    small.max_datagram_len = MIN_DATAGRAM_LEN - 1;
    assert_eq!(Dtls::server(PSKC, &small, PEER).err(), Some(Error::InvalidInput));
    let mut inverted = cfg.clone();
    inverted.handshake_timeout_min_ms = 70_000;
    assert_eq!(
        Dtls::server(PSKC, &inverted, PEER).err(),
        Some(Error::InvalidInput)
    );
}

#[test]
fn garbage_does_not_disturb_a_handshake() {
    let mut rng = TestRandom::new(100);
    let cfg = config(&mut rng);
    let (mut c, mut s) = pair(&mut rng, &cfg, 0);
    let mut junk = TestRandom::new(101);
    exchange(&mut c, &mut s, 0, &mut rng, &mut |_, _, _| true);
    // Random datagrams and truncated records at a connected pair change nothing.
    for len in [0usize, 1, 12, 13, 14, 40, 300] {
        let mut d = vec![0u8; len];
        junk.fill(&mut d);
        c.handle_datagram(&d, 0, &mut rng);
        s.handle_datagram(&d, 0, &mut rng);
    }
    assert_connected(&mut c, &mut s, 0, &mut rng);
}

#[test]
fn renegotiation_is_refused() {
    let mut rng = TestRandom::new(110);
    let cfg = config(&mut rng);
    let (mut c, mut s) = pair(&mut rng, &cfg, 0);
    exchange_all(&mut c, &mut s, 0, &mut rng);
    // A HelloRequest from the server, protected with its keys.
    let mut d = Vec::new();
    let hello_request = handshake_message(HELLO_REQUEST, 9, &[]);
    assert!(s.writer.record(&mut d, record::HANDSHAKE, 1, &hello_request));
    c.handle_datagram(&d, 0, &mut rng);
    let reply = c.poll_transmit().unwrap();
    assert_eq!(reply[0], record::ALERT);
    s.handle_datagram(&reply, 0, &mut rng);
    assert_eq!(c.state(), State::Connected);
    assert_eq!(s.state(), State::Connected);
}

#[test]
fn a_tampered_server_flight_fails_the_handshake() {
    let mut rng = TestRandom::new(120);
    let cfg = config(&mut rng);
    let (mut c, mut s) = pair(&mut rng, &cfg, 0);
    let ch1 = drain(&mut c);
    s.handle_datagram(&ch1[0], 0, &mut rng);
    let hvr = drain(&mut s);
    c.handle_datagram(&hvr[0], 0, &mut rng);
    let ch2 = drain(&mut c);
    s.handle_datagram(&ch2[0], 0, &mut rng);
    // Flip a bit of r in the proof of ServerKeyExchange (ServerHelloDone's record, the last
    // 25 bytes, follows it).
    let mut flight = drain(&mut s).remove(0);
    let at = flight.len() - 40;
    flight[at] ^= 0x01;
    c.handle_datagram(&flight, 0, &mut rng);
    assert_eq!(
        c.state(),
        State::Failed(Failure::Protocol(alert::HANDSHAKE_FAILURE))
    );
    let alert_datagram = drain(&mut c);
    assert_eq!(alert_datagram.len(), 1);
    s.handle_datagram(&alert_datagram[0], 0, &mut rng);
    assert!(matches!(s.state(), State::Failed(Failure::AlertReceived(_))));
}
