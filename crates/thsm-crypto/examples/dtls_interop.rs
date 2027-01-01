//! thsm's DTLS (`TLS_ECJPAKE_WITH_AES_128_CCM_8`) over UDP, for interoperability runs
//! against mbedTLS (`tools/dtls-interop.sh`).
//!
//! ```text
//! dtls_interop server <bind address:port> <password> [max datagram] [ems 0|1]
//! dtls_interop client <server address:port> <password> [max datagram] [ems 0|1]
//! ```
//!
//! The client connects, sends `ping from thsm`, expects a reply containing it, and closes
//! with close_notify. The server answers HelloVerifyRequests statelessly
//! (`Dtls::check_client_hello`), completes the handshake, answers the first message with
//! `pong from thsm: <message>` and waits for close_notify. Both print `KEK <hex>`, the key
//! the commissioner and the joiner derive from the session, and exit with 0 on success.

use std::error::Error;
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::process::ExitCode;
use std::time::{Duration, Instant};
use thsm_crypto::{Dtls, DtlsConfig, HelloCheck, OsRandom, State, kek_from_key_block};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// How long each phase (handshake, waiting for data, waiting for the close) may take.
const PHASE_LIMIT: Duration = Duration::from_secs(30);

struct Clock(Instant);

impl Clock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            println!("thsm: FAILED: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let usage = "usage: dtls_interop client|server <address:port> <password> [max datagram] [ems 0|1]";
    let (Some(mode), Some(address), Some(password)) = (args.get(1), args.get(2), args.get(3)) else {
        return Err(usage.into());
    };
    let mut rng = OsRandom::new()?;
    let mut cfg = DtlsConfig::new(&mut rng);
    if let Some(mtu) = args.get(4) {
        cfg.max_datagram_len = mtu.parse()?;
    }
    if let Some(ems) = args.get(5) {
        cfg.extended_master_secret = ems == "1";
    }
    let address: SocketAddr = address.parse()?;
    let clock = Clock(Instant::now());
    match mode.as_str() {
        "client" => client(address, password.as_bytes(), &cfg, &clock, &mut rng),
        "server" => server(address, password.as_bytes(), &cfg, &clock, &mut rng),
        _ => Err(usage.into()),
    }
}

fn flush(dtls: &mut Dtls, socket: &UdpSocket) -> Result<()> {
    while let Some(datagram) = dtls.poll_transmit() {
        socket.send(&datagram)?;
    }
    Ok(())
}

/// Sends, receives and runs timers until `done` holds; fails on a failed session or after
/// [`PHASE_LIMIT`].
fn drive(
    dtls: &mut Dtls,
    socket: &UdpSocket,
    clock: &Clock,
    rng: &mut OsRandom,
    done: &dyn Fn(&mut Dtls) -> bool,
) -> Result<()> {
    let started = Instant::now();
    let mut buf = vec![0u8; 65_536];
    loop {
        flush(dtls, socket)?;
        if done(dtls) {
            return Ok(());
        }
        if let State::Failed(failure) = dtls.state() {
            return Err(format!("session failed: {failure:?}").into());
        }
        if started.elapsed() > PHASE_LIMIT {
            return Err(format!("no progress in {PHASE_LIMIT:?}, state {:?}", dtls.state()).into());
        }
        let now = clock.now_ms();
        let wait = dtls
            .next_timeout()
            .map_or(500, |t| t.saturating_sub(now).clamp(1, 500));
        socket.set_read_timeout(Some(Duration::from_millis(wait)))?;
        match socket.recv(&mut buf) {
            Ok(n) => dtls.handle_datagram(buf.get(..n).unwrap_or_default(), clock.now_ms(), rng),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(e) => return Err(e.into()),
        }
        dtls.handle_timeout(clock.now_ms());
    }
}

fn print_kek(dtls: &Dtls) -> Result<()> {
    let key_block = dtls.key_block().ok_or("no key block")?;
    let kek = kek_from_key_block(key_block);
    let hex: String = kek.iter().map(|b| format!("{b:02x}")).collect();
    println!("thsm: HANDSHAKE OK");
    println!("KEK {hex}");
    Ok(())
}

fn client(
    server: SocketAddr,
    password: &[u8],
    cfg: &DtlsConfig,
    clock: &Clock,
    rng: &mut OsRandom,
) -> Result<()> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.connect(server)?;
    let mut dtls = Dtls::client(password, cfg, clock.now_ms(), rng)?;
    drive(&mut dtls, &socket, clock, rng, &|d| d.state() == State::Connected)?;
    print_kek(&dtls)?;
    dtls.send(b"ping from thsm")?;
    let reply = std::cell::RefCell::new(None);
    drive(&mut dtls, &socket, clock, rng, &|d| {
        if let Some(r) = d.poll_received() {
            *reply.borrow_mut() = Some(r);
        }
        reply.borrow().is_some()
    })?;
    let reply = reply.into_inner().unwrap_or_default();
    let text = String::from_utf8_lossy(&reply).into_owned();
    println!("thsm: RECEIVED {text}");
    if !text.contains("ping from thsm") {
        return Err("the reply does not echo our message".into());
    }
    dtls.close();
    flush(&mut dtls, &socket)?;
    println!("thsm: CLOSED");
    Ok(())
}

fn server(
    bind: SocketAddr,
    password: &[u8],
    cfg: &DtlsConfig,
    clock: &Clock,
    rng: &mut OsRandom,
) -> Result<()> {
    let socket = UdpSocket::bind(bind)?;
    socket.set_read_timeout(Some(PHASE_LIMIT))?;
    let mut buf = vec![0u8; 65_536];
    // The stateless part: HelloVerifyRequests until a ClientHello brings a valid cookie.
    let (first, peer) = loop {
        let (n, from) = socket.recv_from(&mut buf)?;
        let datagram = buf.get(..n).unwrap_or_default();
        let id = from.to_string();
        match Dtls::check_client_hello(cfg, datagram, id.as_bytes(), clock.now_ms()) {
            HelloCheck::HelloVerify(reply) => {
                socket.send_to(&reply, from)?;
            }
            HelloCheck::Valid => break (datagram.to_vec(), from),
            HelloCheck::Ignore => {}
        }
    };
    socket.connect(peer)?;
    let mut dtls = Dtls::server(password, cfg, peer.to_string().as_bytes())?;
    dtls.handle_datagram(&first, clock.now_ms(), rng);
    drive(&mut dtls, &socket, clock, rng, &|d| d.state() == State::Connected)?;
    print_kek(&dtls)?;
    let request = std::cell::RefCell::new(None);
    drive(&mut dtls, &socket, clock, rng, &|d| {
        if let Some(r) = d.poll_received() {
            *request.borrow_mut() = Some(r);
        }
        request.borrow().is_some()
    })?;
    let request = request.into_inner().unwrap_or_default();
    let text = String::from_utf8_lossy(&request).into_owned();
    println!("thsm: RECEIVED {text}");
    dtls.send(format!("pong from thsm: {text}").as_bytes())?;
    drive(&mut dtls, &socket, clock, rng, &|d| d.state() == State::Closed)?;
    println!("thsm: CLOSED");
    Ok(())
}
