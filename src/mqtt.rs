//! MQTT: the networks' state and events on a broker, their requests, and Home Assistant
//! discovery. One broker connection serves thsm and every network; the topic layout follows
//! zeesm's (each network under its own base topic, `bridge/…` topics as Zigbee2MQTT names
//! them). `docs/mqtt.md` describes the topics and payloads.
//!
//! Nothing is queued while the broker is away: each connection publishes the current state
//! once. Inputs are pushed: snapshot changes (one watcher task per network wakes the
//! connector), the manager's events, the broker's messages and exact timers.

mod client;
mod ledger;
mod payload;
mod requests;
mod topics;

use crate::config::Mqtt;
use crate::manager::{ApiEvent, Manager};
use crate::network::{NetworkHandle, Snapshot};
use client::{Conn, Inbound, Link};
use ledger::{Entry, Ledger};
use payload::Info;
use requests::BridgeOp;
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::{Notify, Semaphore, watch};
use tokio::time::Instant;
use topics::{Target, Topics};

/// A network's state is published at most this often (changes in between are merged).
pub const STATE_INTERVAL: Duration = Duration::from_secs(1);
/// After a publication failed, the next try.
pub const RETRY: Duration = Duration::from_secs(1);
/// Requests running at once (each waits for its network, at most 10 s).
pub const MAX_REQUESTS: usize = 8;
/// How long a removal waits for the broker's echo before it is left for the next connection.
pub const CLEAR_WAIT: Duration = Duration::from_secs(10);
/// Home Assistant's birth message republishes everything after 2 s plus up to 5 s.
pub const BIRTH_DELAY_MS: u64 = 2000;
pub const BIRTH_SPREAD_MS: u64 = 5000;

/// Runs the MQTT connector; returns only if MQTT cannot start or the program ends.
pub async fn run(cfg: Mqtt, m: Manager) {
    let broker = match cfg.check().and_then(|()| cfg.broker()) {
        Ok(b) => b,
        Err(e) => {
            tracing::error!("MQTT is off: {e}");
            return;
        }
    };
    let t = Topics {
        base: cfg.base_topic.clone(),
        prefix: cfg.discovery_prefix.clone(),
    };
    let (link, inbound) = match client::start(&cfg, &broker, &t.bridge("state")) {
        Ok(x) => x,
        Err(e) => {
            tracing::error!("MQTT is off: {e}");
            return;
        }
    };
    // Subscribed before the networks are read, so no change of them is missed.
    let events = m.subscribe();
    let data_dir = m.0.config.read().await.data_dir.clone();
    let mut c = Connector {
        ledger: Ledger::load(data_dir.join("mqtt-topics.json")),
        m,
        t,
        discovery: cfg.discovery,
        destructive: cfg.destructive_requests,
        link,
        nets: BTreeMap::new(),
        notify: Arc::new(Notify::new()),
        requests: Arc::new(Semaphore::new(MAX_REQUESTS)),
        connected: false,
        generation: 0,
        subscribed: false,
        online: false,
        bridge_info: None,
        removals: VecDeque::new(),
        clearing: None,
        retry_at: None,
        birth_at: None,
        state_due: None,
    };
    c.refresh().await;
    c.run(inbound, events).await;
}

struct Net {
    handle: NetworkHandle,
    /// The device name the discovery records were published with on this connection.
    discovery: Option<String>,
    /// The state published on this connection, and when.
    info: Option<Info>,
    info_at: Option<Instant>,
}

/// A network's retained topics being cleared: its tombstones are out, and the broker's echo
/// of the last one confirms them.
struct Clearing {
    entry: Entry,
    confirm: String,
    deadline: Instant,
}

struct Connector {
    m: Manager,
    t: Topics,
    discovery: bool,
    destructive: bool,
    link: Link,
    nets: BTreeMap<String, Net>,
    notify: Arc<Notify>,
    requests: Arc<Semaphore>,
    ledger: Ledger,
    connected: bool,
    generation: u64,
    // What this connection has published.
    subscribed: bool,
    online: bool,
    bridge_info: Option<Vec<String>>,
    /// Entries of the ledger waiting to be cleared (at most the ledger's size).
    removals: VecDeque<(Entry, Vec<String>)>,
    clearing: Option<Clearing>,
    retry_at: Option<Instant>,
    birth_at: Option<Instant>,
    state_due: Option<Instant>,
}

/// Wakes the connector when a network's snapshot changes, and once more when the network's
/// task has ended (removed, or restarted with new settings).
fn watch_snapshot(mut rx: watch::Receiver<Arc<Snapshot>>, notify: Arc<Notify>) {
    tokio::spawn(async move {
        while rx.changed().await.is_ok() {
            notify.notify_one();
        }
        notify.notify_one();
    });
}

impl Connector {
    async fn run(
        &mut self,
        mut inbound: tokio::sync::mpsc::Receiver<Inbound>,
        mut events: tokio::sync::broadcast::Receiver<ApiEvent>,
    ) {
        let notify = self.notify.clone();
        let mut conn = self.link.conn();
        loop {
            let wake = [
                self.retry_at,
                self.birth_at,
                self.state_due,
                self.clearing.as_ref().map(|c| c.deadline),
            ]
            .into_iter()
            .flatten()
            .min();
            tokio::select! {
                r = conn.changed() => {
                    if r.is_err() {
                        return;
                    }
                    let c = *conn.borrow_and_update();
                    self.connection(c).await;
                }
                m = inbound.recv() => match m {
                    Some(p) => self.inbound(p).await,
                    None => return,
                },
                e = events.recv() => {
                    if !self.event(e).await {
                        return;
                    }
                }
                _ = notify.notified() => self.state_pass().await,
                _ = async {
                    match wake {
                        Some(t) => tokio::time::sleep_until(t).await,
                        None => std::future::pending().await,
                    }
                } => self.timers().await,
            }
        }
    }

    /// The entries the current networks publish.
    fn desired(&self) -> Vec<Entry> {
        self.nets.keys().map(|id| self.entry(id)).collect()
    }

    fn entry(&self, id: &str) -> Entry {
        Entry {
            network: id.to_string(),
            base: self.t.network_base(id),
            discovery_prefix: if self.discovery {
                self.t.prefix.clone()
            } else {
                String::new()
            },
        }
    }

    /// Forgets what this connection published.
    fn reset(&mut self) {
        self.subscribed = false;
        self.online = false;
        self.bridge_info = None;
        for n in self.nets.values_mut() {
            n.discovery = None;
            n.info = None;
            n.info_at = None;
        }
    }

    async fn connection(&mut self, c: Conn) {
        if c.ready && (!self.connected || c.generation != self.generation) {
            self.connected = true;
            self.generation = c.generation;
            self.reset();
            self.clearing = None;
            self.birth_at = None;
            self.replan();
            self.sync().await;
        } else if !c.ready && self.connected {
            self.connected = false;
            self.reset();
            self.clearing = None;
            self.removals.clear();
            self.retry_at = None;
            self.birth_at = None;
            self.state_due = None;
        }
    }

    /// The ledger's entries that no current network publishes become removals; entries with
    /// nothing left to clear are dropped.
    fn replan(&mut self) {
        let desired = self.desired();
        self.removals.clear();
        let mut done = Vec::new();
        for e in self.ledger.entries() {
            if desired.contains(e) || self.clearing.as_ref().is_some_and(|c| c.entry == *e) {
                continue;
            }
            let topics = ledger::plan(e, &desired);
            if topics.is_empty() {
                done.push(e.clone());
            } else {
                self.removals.push_back((e.clone(), topics));
            }
        }
        for e in done {
            self.ledger.remove(&e);
        }
    }

    /// Publishes what this connection has not published yet; on a failure tries again later.
    async fn sync(&mut self) {
        self.retry_at = None;
        if !self.connected {
            return;
        }
        if self.sync_all().await.is_err() {
            self.retry_at = Some(Instant::now() + RETRY);
            return;
        }
        self.next_removal().await;
    }

    async fn sync_all(&mut self) -> Result<(), String> {
        let link = self.link.clone();
        if !self.subscribed {
            for s in self.t.subscriptions(self.discovery) {
                link.subscribe(&s).await?;
            }
            self.subscribed = true;
        }
        if !self.online {
            link.publish(&self.t.bridge("state"), payload::ONLINE.into(), true)
                .await?;
            self.online = true;
        }
        let ids: Vec<String> = self.nets.keys().cloned().collect();
        if self.bridge_info.as_ref() != Some(&ids) {
            let v = payload::bridge_info(&self.t, &ids, self.discovery, self.destructive);
            link.publish(&self.t.bridge("info"), v.to_string().into_bytes(), true)
                .await?;
            self.bridge_info = Some(ids.clone());
        }
        for id in &ids {
            let e = self.entry(id);
            let Some(n) = self.nets.get_mut(id) else { continue };
            let (name, info) = {
                let s = n.handle.snapshot.borrow();
                (payload::device_name(&s), Info::new(&s, &self.t.bridge("state")))
            };
            // Recorded before anything retained is published for it.
            self.ledger.add(e);
            if self.discovery && n.discovery.as_ref() != Some(&name) {
                for (topic, p) in payload::discovery(&self.t, id, &name) {
                    link.publish(&topic, p.to_string().into_bytes(), true).await?;
                }
                n.discovery = Some(name);
            }
            if n.info.is_none() {
                publish_info(&link, &self.t, id, n, info).await?;
            }
        }
        Ok(())
    }

    /// Publishes the states that changed, at most one per network per [`STATE_INTERVAL`].
    async fn state_pass(&mut self) {
        if !self.connected {
            return;
        }
        let now = Instant::now();
        let link = self.link.clone();
        let mut due: Option<Instant> = None;
        let mut failed = false;
        for (id, n) in &mut self.nets {
            let info = Info::new(&n.handle.snapshot.borrow(), &self.t.bridge("state"));
            if n.info.as_ref() == Some(&info) {
                continue;
            }
            if let Some(at) = n.info_at
                && now < at + STATE_INTERVAL
            {
                let t = at + STATE_INTERVAL;
                due = Some(due.map_or(t, |d| d.min(t)));
                continue;
            }
            if publish_info(&link, &self.t, id, n, info).await.is_err() {
                failed = true;
                break;
            }
        }
        self.state_due = due;
        if failed {
            self.retry_at = Some(now + RETRY);
        }
        // A device name follows the network's settings.
        if self.discovery
            && self.nets.values().any(|n| {
                n.discovery
                    .as_ref()
                    .is_some_and(|d| *d != payload::device_name(&n.handle.snapshot.borrow()))
            })
        {
            self.sync().await;
        }
    }

    async fn timers(&mut self) {
        let now = Instant::now();
        if self.clearing.as_ref().is_some_and(|c| c.deadline <= now)
            && let Some(c) = self.clearing.take()
        {
            tracing::warn!(
                "MQTT: the broker did not echo {}; the topics of {} are cleared at the next connection",
                c.confirm,
                c.entry.base
            );
            let _ = self.link.unsubscribe(&c.confirm).await;
            self.next_removal().await;
        }
        if self.birth_at.is_some_and(|t| t <= now) {
            self.birth_at = None;
            let subscribed = self.subscribed;
            self.reset();
            self.subscribed = subscribed;
            self.sync().await;
        }
        if self.retry_at.is_some_and(|t| t <= now) {
            self.sync().await;
            // States that changed while a publication failed.
            self.state_pass().await;
        }
        if self.state_due.is_some_and(|t| t <= now) {
            self.state_due = None;
            self.state_pass().await;
        }
    }

    /// Starts clearing the next waiting entry: an exact subscription to its last topic, then
    /// the tombstones.
    async fn next_removal(&mut self) {
        while self.connected && self.clearing.is_none() {
            let Some((entry, topics)) = self.removals.pop_front() else {
                return;
            };
            let Some(confirm) = topics.last().cloned() else {
                self.ledger.remove(&entry);
                continue;
            };
            let link = self.link.clone();
            let sent = async {
                link.subscribe(&confirm).await?;
                for t in &topics {
                    link.publish(t, Vec::new(), true).await?;
                }
                Ok::<(), String>(())
            }
            .await;
            match sent {
                Ok(()) => {
                    tracing::info!(
                        "MQTT: clearing {} retained topic(s) of network {} ({})",
                        topics.len(),
                        entry.network,
                        entry.base
                    );
                    self.clearing = Some(Clearing {
                        entry,
                        confirm,
                        deadline: Instant::now() + CLEAR_WAIT,
                    });
                }
                Err(e) => {
                    tracing::debug!("MQTT: clearing {}: {e}", entry.base);
                    self.removals.push_front((entry, topics));
                    self.retry_at = Some(Instant::now() + RETRY);
                    return;
                }
            }
        }
    }

    /// The broker echoed the last tombstone of the entry being cleared.
    async fn cleared(&mut self) {
        let Some(c) = self.clearing.take() else { return };
        let _ = self.link.unsubscribe(&c.confirm).await;
        // A network added again meanwhile keeps its entry.
        if !self.desired().contains(&c.entry) {
            self.ledger.remove(&c.entry);
        }
        tracing::info!(
            "MQTT: the retained topics of network {} are cleared",
            c.entry.network
        );
        self.next_removal().await;
    }

    async fn inbound(&mut self, p: Inbound) {
        if self.clearing.as_ref().is_some_and(|c| c.confirm == p.topic) {
            if p.payload.as_ref().is_some_and(Vec::is_empty) {
                self.cleared().await;
            }
            return;
        }
        if self.discovery && p.topic == self.t.status() {
            let online = p.payload.as_deref().is_some_and(|b| b.trim_ascii() == b"online");
            if online && self.connected && self.birth_at.is_none() {
                // Home Assistant subscribes to the entities' topics after reading discovery;
                // a random delay spreads a restart of many publishers.
                let r = u64::from(u16::from_le_bytes(crate::random::bytes::<2>())) % BIRTH_SPREAD_MS;
                self.birth_at = Some(Instant::now() + Duration::from_millis(BIRTH_DELAY_MS + r));
            }
            return;
        }
        let Some((target, op)) = self.t.request(&p.topic) else {
            return;
        };
        let topic = self.t.response(&target, op);
        let Some(raw) = p.payload else {
            let e = format!("a request is at most {} bytes", requests::MAX_REQUEST);
            self.respond(&topic, Err(e), &Value::Null).await;
            return;
        };
        let body = match requests::body(&raw) {
            Ok(b) => b,
            Err(e) => return self.respond(&topic, Err(e), &Value::Null).await,
        };
        let transaction = match requests::transaction(&body) {
            Ok(t) => t,
            Err(e) => return self.respond(&topic, Err(e), &Value::Null).await,
        };
        match target {
            Target::Bridge => {
                let r = match requests::bridge_op(op, body) {
                    Ok(o) => Ok(self.bridge_request(o)),
                    Err(e) => Err(e),
                };
                self.respond(&topic, r, &transaction).await;
            }
            Target::Network(id) => {
                let Some(n) = self.nets.get(id) else {
                    return self
                        .respond(&topic, Err("no such network".into()), &transaction)
                        .await;
                };
                let op_name = op.to_string();
                let op = match requests::network_op(op, body, self.destructive) {
                    Ok(o) => o,
                    Err(e) => {
                        tracing::warn!("MQTT: network {id}: request {op_name} refused: {e}");
                        return self.respond(&topic, Err(e), &transaction).await;
                    }
                };
                let Ok(permit) = self.requests.clone().try_acquire_owned() else {
                    let e = "too many requests are running; ask again".to_string();
                    return self.respond(&topic, Err(e), &transaction).await;
                };
                tracing::info!("MQTT: network {id}: {op_name}");
                let h = n.handle.clone();
                let link = self.link.clone();
                let id = id.to_string();
                tokio::spawn(async move {
                    let r = requests::run(op, &h).await;
                    if let Err(e) = &r {
                        tracing::warn!("MQTT: network {id}: {op_name}: {e}");
                    }
                    let v = answer(r, &transaction);
                    let _ = link.publish(&topic, v.to_string().into_bytes(), false).await;
                    drop(permit);
                });
            }
        }
    }

    fn bridge_request(&self, op: BridgeOp) -> Value {
        let infos: Vec<(&String, Info)> = self
            .nets
            .iter()
            .map(|(id, n)| (id, Info::new(&n.handle.snapshot.borrow(), "")))
            .collect();
        match op {
            BridgeOp::Networks => Value::Array(
                infos
                    .iter()
                    .map(|(id, i)| {
                        json!({
                            "id": id, "name": i.name, "base_topic": self.t.network_base(id),
                            "enabled": i.enabled, "role": i.role, "channel": i.network.channel,
                            "radio": i.radio.state, "healthy": i.healthy(),
                        })
                    })
                    .collect(),
            ),
            BridgeOp::HealthCheck => {
                let networks: serde_json::Map<String, Value> = infos
                    .iter()
                    .map(|(id, i)| ((*id).clone(), json!(i.healthy())))
                    .collect();
                json!({ "healthy": infos.iter().all(|(_, i)| i.healthy()), "networks": networks })
            }
        }
    }

    async fn respond(&self, topic: &str, r: Result<Value, String>, transaction: &Value) {
        let v = answer(r, transaction);
        let _ = self.link.publish(topic, v.to_string().into_bytes(), false).await;
    }

    /// An event from the manager; false when the program is ending.
    async fn event(&mut self, e: Result<ApiEvent, RecvError>) -> bool {
        match e {
            Ok(ev) if ev.network.is_none() && ev.kind == "networks" => self.refresh().await,
            // A changed snapshot reaches the broker as the network's state, not as an event.
            Ok(ev) if ev.kind == "snapshot" => {}
            Ok(ev) => {
                if let Some(id) = &ev.network
                    && self.connected
                {
                    let v = payload::event(&ev.kind, ev.data);
                    if let Err(e) = self
                        .link
                        .publish(&self.t.network(id, "event"), v.to_string().into_bytes(), false)
                        .await
                    {
                        tracing::debug!("MQTT: network {id}: event {} not published: {e}", ev.kind);
                    }
                }
            }
            Err(RecvError::Lagged(n)) => {
                tracing::warn!("MQTT: {n} event(s) missed");
                if self.connected {
                    let v = payload::event("event_gap", json!({ "missed": n }));
                    let _ = self
                        .link
                        .publish(&self.t.bridge("event"), v.to_string().into_bytes(), false)
                        .await;
                }
                self.refresh().await;
            }
            Err(RecvError::Closed) => return false,
        }
        true
    }

    /// Reads the manager's networks: watches new ones, takes the new handle of one restarted
    /// with new settings, and clears the topics of removed ones.
    async fn refresh(&mut self) {
        let handles = self.m.networks().await;
        let removed: Vec<String> = self
            .nets
            .keys()
            .filter(|id| !handles.iter().any(|h| &h.id == *id))
            .cloned()
            .collect();
        for id in &removed {
            self.nets.remove(id);
        }
        let mut added = Vec::new();
        for h in handles {
            match self.nets.get_mut(&h.id) {
                Some(n) if n.handle.snapshot.same_channel(&h.snapshot) => {}
                Some(n) => {
                    watch_snapshot(h.snapshot.clone(), self.notify.clone());
                    n.handle = h;
                }
                None => {
                    watch_snapshot(h.snapshot.clone(), self.notify.clone());
                    added.push(h.id.clone());
                    self.nets.insert(
                        h.id.clone(),
                        Net {
                            handle: h,
                            discovery: None,
                            info: None,
                            info_at: None,
                        },
                    );
                }
            }
        }
        if !self.connected || (removed.is_empty() && added.is_empty()) {
            return;
        }
        let link = self.link.clone();
        for (kind, ids) in [("network_removed", &removed), ("network_added", &added)] {
            for id in ids {
                tracing::info!("MQTT: {kind}: {id}");
                let v = payload::event(kind, json!({ "id": id }));
                let _ = link
                    .publish(&self.t.bridge("event"), v.to_string().into_bytes(), false)
                    .await;
            }
        }
        self.replan();
        self.sync().await;
    }
}

async fn publish_info(link: &Link, t: &Topics, id: &str, n: &mut Net, info: Info) -> Result<(), String> {
    let b = serde_json::to_vec(&info).map_err(|e| e.to_string())?;
    link.publish(&t.network(id, "info"), b, true).await?;
    n.info = Some(info);
    n.info_at = Some(Instant::now());
    Ok(())
}

fn answer(r: Result<Value, String>, transaction: &Value) -> Value {
    match r {
        Ok(data) => payload::response(data, None, transaction),
        Err(e) => payload::response(json!({}), Some(&e), transaction),
    }
}
