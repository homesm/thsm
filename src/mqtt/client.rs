//! The broker connection: rumqttc's event loop in a task of its own, which reconnects with
//! a growing pause, starts every connection with a clean session, and hands the connector
//! the connection state and the messages that arrive.

use super::payload::OFFLINE;
use crate::config::{Broker, Mqtt};
use rumqttc::{AsyncClient, ConnectionError, Event, LastWill, MqttOptions, NetworkOptions, Packet, QoS};
use std::time::Duration;
use tokio::sync::{mpsc, watch};

/// Keep-alive interval.
pub const KEEP_ALIVE: Duration = Duration::from_secs(30);
/// Seconds to connect (TCP, TLS and CONNACK).
pub const CONNECT_TIMEOUT_S: u64 = 5;
/// Pause before the next connection, doubling to the maximum, plus up to 250 ms.
pub const RECONNECT_MIN: Duration = Duration::from_secs(1);
pub const RECONNECT_MAX: Duration = Duration::from_secs(60);
pub const RECONNECT_JITTER_MS: u64 = 250;
/// Largest packet received and sent.
pub const MAX_INCOMING: usize = 64 * 1024;
pub const MAX_OUTGOING: usize = 64 * 1024;
/// Requests (publications, subscriptions) waiting for the event loop.
pub const REQUEST_QUEUE: usize = 8;
/// QoS 1 publications sent and not yet acknowledged.
pub const INFLIGHT: u16 = 4;
/// Received messages waiting for the connector; more are dropped.
pub const INBOUND_QUEUE: usize = 16;
/// How long one publication may wait for room in the queue.
pub const PUBLISH_WAIT: Duration = Duration::from_secs(5);

/// The connection as the connector sees it; each new connection has a new generation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Conn {
    pub ready: bool,
    pub generation: u64,
}

/// A message from the broker. `payload` is `None` when it is longer than a request may be.
pub struct Inbound {
    pub topic: String,
    pub payload: Option<Vec<u8>>,
}

/// The sending side, shared by the connector and the requests it runs.
#[derive(Clone)]
pub struct Link {
    client: AsyncClient,
    conn: watch::Receiver<Conn>,
}

impl Link {
    pub fn conn(&self) -> watch::Receiver<Conn> {
        self.conn.clone()
    }

    /// Hands a QoS 1 message to the event loop while connected: nothing waits for a later
    /// connection.
    pub async fn publish(&self, topic: &str, payload: Vec<u8>, retain: bool) -> Result<(), String> {
        // A packet over the limit would end the connection.
        if topic.len() + payload.len() + 16 > MAX_OUTGOING {
            return Err(format!("{topic}: {} bytes do not fit in a packet", payload.len()));
        }
        let c = self.client.publish(topic, QoS::AtLeastOnce, retain, payload);
        self.send(c).await
    }

    pub async fn subscribe(&self, filter: &str) -> Result<(), String> {
        self.send(self.client.subscribe(filter, QoS::AtLeastOnce)).await
    }

    pub async fn unsubscribe(&self, filter: &str) -> Result<(), String> {
        self.send(self.client.unsubscribe(filter)).await
    }

    async fn send(&self, f: impl Future<Output = Result<(), rumqttc::ClientError>>) -> Result<(), String> {
        let mut conn = self.conn.clone();
        if !conn.borrow_and_update().ready {
            return Err("not connected".into());
        }
        tokio::select! {
            r = tokio::time::timeout(PUBLISH_WAIT, f) => match r {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(e.to_string()),
                Err(_) => Err("the broker connection is busy".into()),
            },
            _ = conn.changed() => Err("the connection changed".into()),
        }
    }
}

/// Starts the connection task.
pub fn start(
    cfg: &Mqtt,
    broker: &Broker,
    will_topic: &str,
) -> Result<(Link, mpsc::Receiver<Inbound>), String> {
    let mut o = MqttOptions::new(cfg.client_id.clone(), broker.host.clone(), broker.port);
    o.set_keep_alive(KEEP_ALIVE);
    o.set_clean_session(true);
    o.set_max_packet_size(MAX_INCOMING, MAX_OUTGOING);
    o.set_inflight(INFLIGHT);
    o.set_last_will(LastWill::new(will_topic, OFFLINE, QoS::AtLeastOnce, true));
    if !cfg.username.is_empty() {
        o.set_credentials(cfg.username.clone(), cfg.password.clone());
    }
    if broker.tls {
        o.set_transport(tls::transport(cfg)?);
    }
    let (client, mut events) = AsyncClient::new(o, REQUEST_QUEUE);
    let mut net = NetworkOptions::new();
    net.set_connection_timeout(CONNECT_TIMEOUT_S);
    events.set_network_options(net);
    let (conn_tx, conn) = watch::channel(Conn::default());
    let (tx, rx) = mpsc::channel(INBOUND_QUEUE);
    let name = format!(
        "{}://{}:{}",
        if broker.tls { "mqtts" } else { "mqtt" },
        broker.host,
        broker.port
    );
    tokio::spawn(async move { run(events, conn_tx, tx, name).await });
    Ok((Link { client, conn }, rx))
}

async fn run(
    mut events: rumqttc::EventLoop,
    conn: watch::Sender<Conn>,
    tx: mpsc::Sender<Inbound>,
    name: String,
) {
    let mut pause = RECONNECT_MIN;
    let mut failing = false;
    let mut dropped = 0u64;
    let mut dropped_at: Option<tokio::time::Instant> = None;
    loop {
        if tx.is_closed() {
            return;
        }
        let error = match events.poll().await {
            Ok(Event::Incoming(Packet::ConnAck(ack))) => {
                if ack.session_present {
                    // A clean session has nothing stored; a broker claiming otherwise breaks the
                    // protocol, and the connection is closed (MQTT 3.1.1, 3.2.2.2).
                    Some("the broker reported a stored session for a clean session".to_string())
                } else {
                    tracing::info!("MQTT connected to {name}");
                    pause = RECONNECT_MIN;
                    failing = false;
                    conn.send_modify(|c| {
                        c.ready = true;
                        c.generation = c.generation.wrapping_add(1);
                    });
                    None
                }
            }
            // Retained messages are never requests: a command left on the broker does not run
            // again on every connection.
            Ok(Event::Incoming(Packet::Publish(p))) if !p.retain => {
                let payload = (p.payload.len() <= super::requests::MAX_REQUEST).then(|| p.payload.to_vec());
                if tx
                    .try_send(Inbound {
                        topic: p.topic,
                        payload,
                    })
                    .is_err()
                {
                    dropped += 1;
                    let now = tokio::time::Instant::now();
                    if dropped_at.is_none_or(|t| now.duration_since(t) >= Duration::from_secs(5)) {
                        tracing::warn!("MQTT: busy; {dropped} message(s) from the broker dropped");
                        dropped = 0;
                        dropped_at = Some(now);
                    }
                }
                None
            }
            Ok(_) => None,
            Err(e) => Some(describe(&e)),
        };
        let Some(error) = error else { continue };
        let was_ready = conn.borrow().ready;
        if was_ready {
            conn.send_modify(|c| {
                c.ready = false;
                c.generation = c.generation.wrapping_add(1);
            });
            tracing::warn!("MQTT connection to {name} lost: {error}");
        } else if !failing {
            tracing::warn!("MQTT broker {name}: {error}; trying again");
        } else {
            tracing::debug!("MQTT broker {name}: {error}");
        }
        failing = true;
        // Nothing waits for the next connection: it publishes everything afresh.
        events.clean();
        events.pending.clear();
        let jitter = u64::from(u16::from_le_bytes(crate::random::bytes::<2>())) % RECONNECT_JITTER_MS;
        tokio::time::sleep(pause + Duration::from_millis(jitter)).await;
        pause = (pause * 2).min(RECONNECT_MAX);
    }
}

fn describe(e: &ConnectionError) -> String {
    match e {
        ConnectionError::ConnectionRefused(code) => format!("the broker refused the connection ({code:?})"),
        e => e.to_string(),
    }
}

#[cfg(feature = "mqtt-tls")]
mod tls {
    use crate::config::Mqtt;
    use rumqttc::{TlsConfiguration, Transport};
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::sync::Arc;

    /// PEM files are read up to this size.
    const MAX_PEM: u64 = 256 * 1024;

    fn read(path: &str) -> Result<Vec<u8>, String> {
        let len = std::fs::metadata(path).map_err(|e| format!("{path}: {e}"))?.len();
        if len > MAX_PEM {
            return Err(format!("{path}: longer than {MAX_PEM} bytes"));
        }
        std::fs::read(path).map_err(|e| format!("{path}: {e}"))
    }

    /// TLS 1.2 or 1.3 with rustls (ring), the broker checked against `ca_file`, and this
    /// client's certificate when one is set.
    pub fn transport(cfg: &Mqtt) -> Result<Transport, String> {
        let ca = read(&cfg.ca_file)?;
        let mut roots = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(&ca) {
            let c = c.map_err(|e| format!("{}: {e}", cfg.ca_file))?;
            roots.add(c).map_err(|e| format!("{}: {e}", cfg.ca_file))?;
        }
        if roots.is_empty() {
            return Err(format!("{}: no certificate", cfg.ca_file));
        }
        let builder =
            rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .map_err(|e| e.to_string())?
                .with_root_certificates(roots);
        let config = if cfg.cert_file.is_empty() {
            builder.with_no_client_auth()
        } else {
            let pem = read(&cfg.cert_file)?;
            let certs = CertificateDer::pem_slice_iter(&pem)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("{}: {e}", cfg.cert_file))?;
            let key = PrivateKeyDer::from_pem_slice(&read(&cfg.key_file)?)
                .map_err(|e| format!("{}: {e}", cfg.key_file))?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| format!("the MQTT client certificate: {e}"))?
        };
        Ok(Transport::Tls(TlsConfiguration::Rustls(Arc::new(config))))
    }
}

#[cfg(not(feature = "mqtt-tls"))]
mod tls {
    pub fn transport(_: &crate::config::Mqtt) -> Result<rumqttc::Transport, String> {
        Err("this build has no TLS for MQTT (the mqtt-tls feature)".into())
    }
}
