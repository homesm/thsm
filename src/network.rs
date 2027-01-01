//! One Thread network's task: its node, its radio, its host interface, the commissioner's
//! DTLS sessions with joiners, its state file. The rest of the program talks to it through
//! [`NetworkHandle`] (commands with answers) and the manager's event stream.

use crate::config::{NetworkConfig, RadioAddr};
use crate::infra::{InfraMsg, NetMsg};
use crate::manager::ApiEvent;
use crate::{netif, rcp, storage};
use serde::Serialize;
use std::net::Ipv6Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thsm_proto::meshcop::Dataset;
use thsm_stack::{Config as NodeConfig, Event, Node, Output, Role};
use tokio::sync::{broadcast, mpsc, oneshot, watch};

/// Commands waiting for a network task.
pub const COMMAND_QUEUE: usize = 32;
/// The SRP server's ports on the mesh, OpenThread's: the next one at each start.
pub const SRP_PORTS: std::ops::RangeInclusive<u16> = 53535..=53554;
/// The DNS server Thread devices query (discovery proxy).
pub const DNS_PORT: u16 = 53;
/// Pause before reopening a radio that failed, growing to the maximum.
pub const REOPEN_MIN: Duration = Duration::from_secs(2);
pub const REOPEN_MAX: Duration = Duration::from_secs(60);

pub type Reply<T> = oneshot::Sender<Result<T, String>>;

/// What the APIs ask a network.
pub enum Cmd {
    ActiveDataset(Reply<Option<Dataset>>),
    PendingDataset(Reply<Option<Dataset>>),
    SetActiveDataset(Dataset, Reply<()>),
    SetPendingDataset(Dataset, Reply<u32>),
    /// Makes a new network (random credentials) and starts it.
    Form {
        name: Option<String>,
        channel: Option<u8>,
        pan_id: Option<u16>,
        reply: Reply<Dataset>,
    },
    Start(Reply<()>),
    Stop(Reply<()>),
    FactoryReset(Reply<()>),
    ChangeChannel {
        channel: u8,
        delay_ms: Option<u32>,
        reply: Reply<u32>,
    },
    AddJoiner {
        eui64: Option<[u8; 8]>,
        pskd: String,
        timeout_s: u32,
        reply: Reply<()>,
    },
    RemoveJoiner {
        eui64: Option<[u8; 8]>,
        reply: Reply<()>,
    },
    CommissionerStart(Reply<()>),
    CommissionerStop(Reply<()>),
    EnergyScan {
        mask: u32,
        duration_ms: u16,
        reply: Reply<()>,
    },
    Ping {
        dst: Ipv6Addr,
        size: usize,
        reply: Reply<u16>,
    },
    DiagGet {
        dst: Ipv6Addr,
        types: Vec<u8>,
        reply: Reply<u32>,
    },
    Topology(Reply<u32>),
    Details(Reply<Details>),
    Backup(Reply<Vec<u8>>),
    Shutdown(Reply<()>),
}

/// The network as the APIs show it.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Snapshot {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub radio: RadioStatus,
    pub role: String,
    pub rloc16: Option<u16>,
    pub ext_address: String,
    pub network_name: Option<String>,
    pub channel: Option<u8>,
    pub pan_id: Option<u16>,
    pub ext_pan_id: Option<String>,
    pub mesh_local_prefix: Option<String>,
    pub partition_id: Option<u32>,
    pub leader_router_id: Option<u8>,
    pub routers: usize,
    pub children: usize,
    pub devices: usize,
    pub has_dataset: bool,
    pub commissioner: String,
    pub joiners: usize,
    pub border_routing: bool,
    pub omr_prefixes: Vec<String>,
    pub border_agent_id: String,
    pub srp_hosts: usize,
    pub interface: String,
    pub interface_up: bool,
    pub uptime_s: u64,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct RadioStatus {
    pub address: String,
    pub state: String,
    pub version: String,
    pub eui64: String,
    pub spinel: String,
    pub rcp_api: Option<u32>,
    pub transmit_security: bool,
    pub resets: u64,
    pub frames_in: u64,
    pub frames_out: u64,
}

/// The parts of a snapshot people see: a change of one is announced.
#[derive(PartialEq)]
struct Shown {
    enabled: bool,
    radio_state: String,
    radio_version: String,
    role: String,
    rloc16: Option<u16>,
    network_name: Option<String>,
    channel: Option<u8>,
    pan_id: Option<u16>,
    partition_id: Option<u32>,
    routers: usize,
    children: usize,
    devices: usize,
    has_dataset: bool,
    commissioner: String,
    joiners: usize,
    border_routing: bool,
    omr_prefixes: Vec<String>,
    srp_hosts: usize,
    interface_up: bool,
    last_error: Option<String>,
}

impl Shown {
    fn of(s: &Snapshot) -> Shown {
        Shown {
            enabled: s.enabled,
            radio_state: s.radio.state.clone(),
            radio_version: s.radio.version.clone(),
            role: s.role.clone(),
            rloc16: s.rloc16,
            network_name: s.network_name.clone(),
            channel: s.channel,
            pan_id: s.pan_id,
            partition_id: s.partition_id,
            routers: s.routers,
            children: s.children,
            devices: s.devices,
            has_dataset: s.has_dataset,
            commissioner: s.commissioner.clone(),
            joiners: s.joiners,
            border_routing: s.border_routing,
            omr_prefixes: s.omr_prefixes.clone(),
            srp_hosts: s.srp_hosts,
            interface_up: s.interface_up,
            last_error: s.last_error.clone(),
        }
    }
}

/// Tables for the UI's detail pages.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Details {
    pub snapshot: Snapshot,
    pub routers: Vec<thsm_stack::mle::router::RouterInfo>,
    pub children: Vec<thsm_stack::diag::ChildInfo>,
    pub parent: Option<serde_json::Value>,
    pub addresses: Vec<String>,
    pub network_data: serde_json::Value,
    pub address_cache: Vec<serde_json::Value>,
    pub counters: serde_json::Value,
    pub border_routing: serde_json::Value,
    pub joiners: Vec<serde_json::Value>,
    pub energy_scan: Vec<(u8, i8)>,
    pub diagnostics: Vec<serde_json::Value>,
    pub pings: Vec<serde_json::Value>,
}

/// A handle to a network task.
#[derive(Clone)]
pub struct NetworkHandle {
    pub id: String,
    pub tx: mpsc::Sender<Cmd>,
    pub snapshot: watch::Receiver<Arc<Snapshot>>,
}

impl NetworkHandle {
    pub async fn ask<T>(&self, f: impl FnOnce(Reply<T>) -> Cmd) -> Result<T, String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(f(tx))
            .await
            .map_err(|_| "the network is not running".to_string())?;
        tokio::time::timeout(Duration::from_secs(10), rx)
            .await
            .map_err(|_| "the network did not answer in time".to_string())?
            .map_err(|_| "the network stopped".to_string())?
    }
}

/// Starts a network's task.
pub fn spawn(
    cfg: NetworkConfig,
    data_dir: PathBuf,
    events: broadcast::Sender<ApiEvent>,
    infra: mpsc::Sender<InfraMsg>,
    from_infra: mpsc::Receiver<NetMsg>,
    host_iface: bool,
) -> NetworkHandle {
    let (tx, rx) = mpsc::channel(COMMAND_QUEUE);
    let (snap_tx, snap_rx) = watch::channel(Arc::new(Snapshot {
        id: cfg.id.clone(),
        name: cfg.name.clone(),
        ..Default::default()
    }));
    let id = cfg.id.clone();
    tokio::spawn(async move {
        let mut t = Task::new(cfg, data_dir, events, infra, snap_tx, host_iface);
        t.run(rx, from_infra).await;
    });
    NetworkHandle {
        id,
        tx,
        snapshot: snap_rx,
    }
}

struct Task {
    cfg: NetworkConfig,
    state_path: PathBuf,
    node: Node,
    started: Instant,
    events: broadcast::Sender<ApiEvent>,
    infra: mpsc::Sender<InfraMsg>,
    snapshot: watch::Sender<Arc<Snapshot>>,
    radio_addr: Option<RadioAddr>,
    writer: Option<rcp::Writer>,
    radio_desc: String,
    radio_state: String,
    last_error: Option<String>,
    /// The last write of the state file failed.
    write_failed: bool,
    netif: Option<netif::NetIf>,
    want_netif: bool,
    commissioner: crate::commissioner::Commissioner,
    energy: Vec<(u8, i8)>,
    diag_answers: std::collections::VecDeque<serde_json::Value>,
    srp_hosts: usize,
    dirty: bool,
    /// What people see of the last published snapshot, to tell when it changed.
    shown: Option<Shown>,
    /// The answer to `Shutdown`, sent once the radio and the host interface are closed.
    stopping: Option<(Reply<()>, Result<(), String>)>,
}

/// What the event loop waits for.
enum Wake {
    Radio(std::io::Result<usize>),
    Host(std::io::Result<Vec<u8>>),
    Cmd(Option<Cmd>),
    Infra(Option<NetMsg>),
    Timer,
    Reopen,
}

/// The port after `last`; the first one counts as used where none is stored.
fn next_srp_port(last: Option<u16>) -> u16 {
    let next = last.unwrap_or(*SRP_PORTS.start()).saturating_add(1);
    if SRP_PORTS.contains(&next) {
        next
    } else {
        *SRP_PORTS.start()
    }
}

impl Task {
    fn new(
        cfg: NetworkConfig,
        data_dir: PathBuf,
        events: broadcast::Sender<ApiEvent>,
        infra: mpsc::Sender<InfraMsg>,
        snapshot: watch::Sender<Arc<Snapshot>>,
        host_iface: bool,
    ) -> Task {
        let dir = data_dir.join("networks").join(&cfg.id);
        let mut node_cfg = NodeConfig::default();
        if cfg.srp {
            node_cfg.udp_ports = vec![DNS_PORT];
        }
        node_cfg.border_router = true;
        node_cfg.log_prefix = format!("network {}: ", cfg.id);
        let rng = Box::new(crate::random::OsRng::new());
        let node = Node::new(node_cfg, rng);
        let radio_addr = RadioAddr::parse(&cfg.radio).ok();
        Task {
            state_path: dir.join("state.json"),
            node,
            started: Instant::now(),
            events,
            infra,
            snapshot,
            radio_addr,
            writer: None,
            radio_desc: cfg.radio.clone(),
            radio_state: "closed".into(),
            last_error: None,
            write_failed: false,
            netif: None,
            want_netif: host_iface && !cfg.interface.is_empty(),
            commissioner: crate::commissioner::Commissioner::default(),
            energy: Vec::new(),
            diag_answers: Default::default(),
            srp_hosts: 0,
            dirty: true,
            shown: None,
            stopping: None,
            cfg,
        }
    }

    fn now(&self) -> u64 {
        self.started.elapsed().as_millis() as u64 + 1000
    }

    fn emit(&self, kind: &str, data: serde_json::Value) {
        let _ = self.events.send(ApiEvent {
            network: Some(self.cfg.id.clone()),
            kind: kind.to_string(),
            data,
        });
    }

    async fn run(&mut self, mut cmds: mpsc::Receiver<Cmd>, mut from_infra: mpsc::Receiver<NetMsg>) {
        match storage::load_state(&self.state_path) {
            Ok(Some(s)) => {
                if let Err(e) = self.node.restore(&s) {
                    tracing::error!("network {}: stored state not used: {e}", self.cfg.id);
                    self.last_error = Some(e);
                }
            }
            Ok(None) => {}
            Err(e) => {
                tracing::error!("network {}: {e}", self.cfg.id);
                self.last_error = Some(e);
            }
        }
        if self.cfg.srp {
            // Announced in the network data once the node is attached. What devices registered
            // is not kept over a restart; another port makes them register again at once.
            let now = self.now();
            let port = next_srp_port(self.node.last_srp_port());
            self.node.set_srp_server(Some(port), now);
        }
        let mut reader: Option<rcp::Reader> = None;
        let mut child: Option<tokio::process::Child> = None;
        let mut reopen_delay = REOPEN_MIN;
        let mut reopen_at: Option<Instant> = Some(Instant::now());
        let mut buf = vec![0u8; 2048];
        let mut auto_started = false;
        self.publish();
        loop {
            // Open the radio when it is time.
            if reopen_at.is_some_and(|t| Instant::now() >= t) {
                reopen_at = None;
                match &self.radio_addr {
                    None => {
                        self.radio_state = "not set".into();
                        self.last_error = Some("no radio is set for this network".into());
                    }
                    Some(a) => match rcp::open(a).await {
                        Ok(o) => {
                            tracing::info!("network {}: radio open: {}", self.cfg.id, o.description);
                            self.radio_desc = o.description;
                            reader = Some(o.reader);
                            self.writer = Some(o.writer);
                            child = o.child;
                            self.radio_state = "starting".into();
                            let now = self.now();
                            self.node.start_radio(now);
                        }
                        Err(e) => {
                            tracing::warn!("network {}: radio {}: {e}", self.cfg.id, self.cfg.radio);
                            self.radio_state = "unreachable".into();
                            self.last_error = Some(format!("the radio cannot be opened: {e}"));
                            reopen_at = Some(Instant::now() + reopen_delay);
                            reopen_delay = (reopen_delay * 2).min(REOPEN_MAX);
                        }
                    },
                }
                self.dirty = true;
            }
            // The host interface once the network is attached.
            if self.want_netif && self.netif.is_none() && self.node.role().is_attached() {
                match netif::NetIf::open(&self.cfg.interface) {
                    Ok(n) => {
                        tracing::info!(
                            "network {}: host interface {} up",
                            self.cfg.id,
                            self.cfg.interface
                        );
                        self.netif = Some(n);
                        self.sync_netif();
                    }
                    Err(e) => {
                        tracing::warn!(
                            "network {}: host interface {}: {e}",
                            self.cfg.id,
                            self.cfg.interface
                        );
                        self.last_error = Some(format!("host interface {}: {e}", self.cfg.interface));
                        self.want_netif = false;
                    }
                }
            }
            if self.radio_state == "ready" {
                reopen_delay = REOPEN_MIN;
            }
            if !auto_started && self.node.radio_is_ready() {
                auto_started = true;
                if self.cfg.enabled && self.node.is_enabled() && self.node.active_dataset().is_some() {
                    let now = self.now();
                    if let Err(e) = self.node.start(now) {
                        self.last_error = Some(e);
                    }
                }
            }
            self.drain().await;
            if self.dirty {
                self.publish();
            }
            let deadline = self
                .node
                .next_timeout()
                .map(|t| self.started + Duration::from_millis(t.saturating_sub(1000)));
            let sleep_until = [deadline, reopen_at].into_iter().flatten().min();
            let wake = tokio::select! {
                r = async {
                    match reader.as_mut() {
                        Some(r) => rcp::read(r, &mut buf).await,
                        None => std::future::pending().await,
                    }
                } => Wake::Radio(r),
                p = async {
                    match self.netif.as_ref() {
                        Some(n) => n.recv().await,
                        None => std::future::pending().await,
                    }
                } => Wake::Host(p),
                c = cmds.recv() => Wake::Cmd(c),
                m = from_infra.recv() => Wake::Infra(m),
                _ = async {
                    match sleep_until {
                        Some(t) => tokio::time::sleep_until(t.into()).await,
                        None => std::future::pending().await,
                    }
                } => if reopen_at.is_some_and(|t| Instant::now() >= t) { Wake::Reopen } else { Wake::Timer },
            };
            let now = self.now();
            match wake {
                Wake::Radio(Ok(0)) | Wake::Radio(Err(_)) => {
                    tracing::warn!("network {}: the radio connection closed", self.cfg.id);
                    reader = None;
                    self.writer = None;
                    if let Some(mut c) = child.take() {
                        let _ = c.start_kill();
                    }
                    self.radio_state = "reopening".into();
                    reopen_at = Some(Instant::now() + reopen_delay);
                    reopen_delay = (reopen_delay * 2).min(REOPEN_MAX);
                    self.dirty = true;
                }
                Wake::Radio(Ok(n)) => {
                    let data = buf[..n].to_vec();
                    self.node.radio_input(&data, now);
                }
                Wake::Host(Ok(p)) => self.node.host_input(&p, now),
                Wake::Host(Err(e)) => {
                    tracing::warn!("network {}: host interface: {e}", self.cfg.id);
                    self.netif = None;
                }
                Wake::Cmd(None) => return,
                Wake::Cmd(Some(c)) => {
                    if self.command(c).await {
                        self.drain().await;
                        self.publish();
                        // Nothing of the radio stays held once the shutdown is answered: another
                        // program may open it then.
                        drop(reader.take());
                        self.writer = None;
                        if let Some(mut c) = child.take() {
                            let _ = c.kill().await;
                        }
                        self.netif = None;
                        if let Some((r, res)) = self.stopping.take() {
                            let _ = r.send(res);
                        }
                        return;
                    }
                }
                Wake::Infra(None) => {}
                Wake::Infra(Some(m)) => self.infra_msg(m),
                Wake::Timer => self.node.handle_timeout(now),
                Wake::Reopen => {}
            }
            // A radio the stack gave up on, or one that takes no more bytes, is closed and opened
            // again.
            if reader.is_some() && (self.radio_state == "failed" || self.writer.is_none()) {
                reader = None;
                self.writer = None;
                if let Some(mut c) = child.take() {
                    let _ = c.start_kill();
                }
                if self.radio_state != "failed" {
                    self.radio_state = "reopening".into();
                }
                reopen_at = Some(Instant::now() + reopen_delay);
                reopen_delay = (reopen_delay * 2).min(REOPEN_MAX);
                self.dirty = true;
            }
        }
    }

    /// Takes everything the node wants done.
    async fn drain(&mut self) {
        for _ in 0..10_000 {
            let Some(o) = self.node.poll_output() else { break };
            match o {
                Output::Rcp(b) => {
                    if let Some(w) = self.writer.as_mut()
                        && let Err(e) = rcp::write_all(w, &b).await
                    {
                        tracing::warn!("network {}: writing to the radio: {e}", self.cfg.id);
                        self.writer = None;
                    }
                }
                Output::Host(p) => {
                    if let Some(n) = &self.netif {
                        let _ = n.send(&p);
                    }
                }
                Output::Infra { dst, icmp } => {
                    let _ = self.infra.try_send(InfraMsg::SendIcmp { dst, icmp });
                }
                Output::Udp { local, remote, data } => {
                    let _ = self.infra.try_send(InfraMsg::Datagram {
                        network: self.cfg.id.clone(),
                        local,
                        remote,
                        data,
                    });
                }
                Output::Persist => {
                    let s = self.node.settings();
                    match storage::save_state(&self.state_path, &s) {
                        Ok(()) => {
                            self.node.settings_written(&s);
                            if self.write_failed {
                                self.write_failed = false;
                                self.last_error = None;
                                self.dirty = true;
                            }
                        }
                        Err(e) => {
                            tracing::error!("network {}: state not written: {e}", self.cfg.id);
                            self.last_error = Some(format!("state not written: {e}"));
                            self.write_failed = true;
                            self.dirty = true;
                            let now = self.now();
                            self.node.settings_not_written(now);
                        }
                    }
                }
                Output::JoinerRecord(rec) => {
                    let now = self.now();
                    let out = self.commissioner.record_from_joiner(&mut self.node, rec, now);
                    for (r, kek) in out {
                        self.node.commissioner_send_to_joiner(r, kek, now);
                    }
                    for n in self.commissioner.take_notes() {
                        let eui64 = self
                            .node
                            .joiner_eui64(&n.joiner_id)
                            .map(|e| thsm_proto::hex::encode(&e));
                        self.emit(
                            "joiner",
                            serde_json::json!({
                                "joiner_id": thsm_proto::hex::encode(&n.joiner_id),
                                "eui64": eui64,
                                "state": n.state,
                                "vendor": n.vendor,
                                "model": n.model,
                                "text": n.text,
                            }),
                        );
                    }
                }
                Output::Event(e) => self.event(e),
            }
        }
        // The commissioner's DTLS timers.
        let now = self.now();
        let out = self.commissioner.poll(&mut self.node, now);
        for (r, kek) in out {
            self.node.commissioner_send_to_joiner(r, kek, now);
        }
    }

    fn event(&mut self, e: Event) {
        self.dirty = true;
        match e {
            Event::RoleChanged { role, rloc16 } => {
                self.emit(
                    "role",
                    serde_json::json!({ "role": role.name(), "rloc16": rloc16 }),
                );
                self.sync_netif();
                self.send_network_info();
            }
            Event::NetworkDataChanged => {
                self.emit("network_data", serde_json::json!({}));
                self.sync_netif();
                self.send_network_info();
            }
            Event::ActiveDatasetChanged => {
                self.emit("dataset", serde_json::json!({ "which": "active" }));
                self.send_network_info();
            }
            Event::PendingDatasetChanged => self.emit("dataset", serde_json::json!({ "which": "pending" })),
            Event::ChildAdded { ext, rloc16 } => self.emit(
                "device_joined",
                serde_json::json!({ "ext_address": ext.hex(), "rloc16": rloc16 }),
            ),
            Event::ChildRemoved { ext, rloc16 } => self.emit(
                "device_left",
                serde_json::json!({ "ext_address": ext.hex(), "rloc16": rloc16 }),
            ),
            Event::RouterAdded { router_id } => {
                self.emit("router_added", serde_json::json!({ "router_id": router_id }))
            }
            Event::RouterRemoved { router_id } => {
                self.emit("router_removed", serde_json::json!({ "router_id": router_id }))
            }
            Event::PartitionChanged { partition_id } => {
                self.emit("partition", serde_json::json!({ "partition_id": partition_id }))
            }
            Event::RadioReady => {
                self.radio_state = "ready".into();
                self.last_error = None;
                self.emit(
                    "radio",
                    serde_json::json!({ "state": "ready", "version": self.node.radio_info().version }),
                );
            }
            Event::RadioReset { status } => {
                self.emit("radio", serde_json::json!({ "state": "reset", "status": status }));
            }
            Event::RadioFailed { reason } => {
                self.radio_state = "failed".into();
                self.last_error = Some(reason.clone());
                self.emit(
                    "radio",
                    serde_json::json!({ "state": "failed", "reason": reason }),
                );
            }
            Event::EnergyScanDone { results } => {
                self.energy = results.clone();
                self.emit("energy_scan", serde_json::json!({ "results": results }));
            }
            Event::DiagnosticAnswer { from, tlvs } => {
                let v = crate::diag::decode(&from, &tlvs);
                if self.diag_answers.len() >= 64 {
                    self.diag_answers.pop_front();
                }
                self.diag_answers.retain(|x| x.get("from") != v.get("from"));
                self.diag_answers.push_back(v.clone());
                self.emit("diagnostics", v);
            }
            Event::JoinerEvent {
                joiner_id,
                state,
                text,
            } => {
                let eui64 = joiner_id
                    .and_then(|id| self.node.joiner_eui64(&id))
                    .map(|e| thsm_proto::hex::encode(&e));
                self.emit(
                    "joiner",
                    serde_json::json!({
                        "joiner_id": joiner_id.map(|id| thsm_proto::hex::encode(&id)),
                        "eui64": eui64,
                        "state": state,
                        "text": text,
                    }),
                );
            }
            Event::CommissionerStateChanged { active } => {
                self.emit("commissioner", serde_json::json!({ "active": active }))
            }
            Event::Note(n) => tracing::info!("network {}: {n}", self.cfg.id),
        }
    }

    fn infra_msg(&mut self, m: NetMsg) {
        let now = self.now();
        match m {
            NetMsg::Datagram { local, remote, data } => self.node.udp_send(local, remote, &data, now),
            NetMsg::Icmp { src, icmp } => self.node.infra_input(src, &icmp, now),
            NetMsg::InfraState { up, addresses } => self.node.infra_state(up, addresses, now),
            NetMsg::SrpHosts(n) => {
                self.srp_hosts = n;
                self.dirty = true;
            }
        }
    }

    /// Tells the infrastructure task what it publishes for this network.
    fn send_network_info(&self) {
        let a = self.node.active_dataset();
        let info = crate::infra::NetworkInfo {
            network: self.cfg.id.clone(),
            running: self.node.role().is_attached(),
            network_name: a.and_then(|d| d.network_name.clone()),
            ext_pan_id: a.and_then(|d| d.ext_pan_id),
            mesh_local_prefix: a.and_then(|d| d.mesh_local_prefix),
            active_timestamp: a.and_then(|d| d.active_timestamp).map(|t| t.bytes()),
            partition_id: self.node.leader_data().partition_id,
            role: self.node.role(),
            border_agent_id: self.border_agent_id(),
            ext_address: self.node.ext_address().0,
            omr_prefix: self.node.omr_prefixes().first().map(|p| p.to_string()),
        };
        let _ = self.infra.try_send(InfraMsg::NetworkInfo(Box::new(info)));
    }

    fn border_agent_id(&self) -> [u8; 16] {
        // Stable per network: derived from the network's id and our extended address.
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(self.cfg.id.as_bytes());
        h.update(self.node.ext_address().0);
        let d = h.finalize();
        let mut id = [0u8; 16];
        id.copy_from_slice(&d[..16]);
        id
    }

    fn sync_netif(&mut self) {
        let Some(n) = &mut self.netif else { return };
        let addrs = self.node.host_addresses();
        let routes = self.node.host_routes();
        if let Err(e) = n.sync(&addrs, &routes) {
            tracing::warn!("network {}: host interface addresses: {e}", self.cfg.id);
        }
    }

    fn snapshot(&self) -> Snapshot {
        let n = &self.node;
        let a = n.active_dataset();
        let ld = n.leader_data();
        let attached = n.role().is_attached();
        let info = n.radio_info();
        let stats = n.radio_stats();
        let routers = n.routers_info();
        let children = n.children_info().len();
        Snapshot {
            id: self.cfg.id.clone(),
            name: self.cfg.name.clone(),
            enabled: n.is_enabled(),
            radio: RadioStatus {
                address: self.radio_desc.clone(),
                state: self.radio_state.clone(),
                version: info.version.clone(),
                eui64: thsm_proto::hex::encode(&info.eui64),
                spinel: format!("{}.{}", info.protocol.0, info.protocol.1),
                rcp_api: info.rcp_api_version,
                transmit_security: info.transmit_security(),
                resets: stats.resets,
                frames_in: stats.frames_in,
                frames_out: stats.frames_out,
            },
            role: n.role().name().to_string(),
            rloc16: (n.rloc16() != 0xfffe).then_some(n.rloc16()),
            ext_address: n.ext_address().hex(),
            network_name: a.and_then(|d| d.network_name.clone()),
            channel: a.and_then(|d| d.channel_number()),
            pan_id: a.and_then(|d| d.pan_id),
            ext_pan_id: a.and_then(|d| d.ext_pan_id).map(|x| thsm_proto::hex::encode(&x)),
            mesh_local_prefix: a
                .and_then(|d| d.mesh_local_prefix)
                .map(|p| format!("{}/64", thsm_proto::ip6::from_parts(&p, &[0; 8]))),
            partition_id: attached.then_some(ld.partition_id),
            leader_router_id: attached.then_some(ld.leader_router_id),
            routers: routers.len(),
            children,
            devices: children + routers.iter().filter(|r| !r.is_self).count(),
            has_dataset: a.is_some(),
            commissioner: match n.commissioner_state() {
                thsm_stack::meshcop::CommissionerState::Disabled => "disabled",
                thsm_stack::meshcop::CommissionerState::Petitioning => "petitioning",
                thsm_stack::meshcop::CommissionerState::Active { .. } => "active",
            }
            .into(),
            joiners: n.joiners().len(),
            border_routing: n.border_routing_running(),
            omr_prefixes: n.omr_prefixes().iter().map(|p| p.to_string()).collect(),
            border_agent_id: thsm_proto::hex::encode(&self.border_agent_id()),
            srp_hosts: self.srp_hosts,
            interface: self.cfg.interface.clone(),
            interface_up: self.netif.is_some(),
            uptime_s: self.started.elapsed().as_secs(),
            last_error: self.last_error.clone(),
        }
    }

    fn publish(&mut self) {
        self.dirty = false;
        let s = self.snapshot();
        // What people see changed (not only the traffic counters): an event says so, and the
        // events carry the network's snapshot.
        let shown = Shown::of(&s);
        let changed = self.shown.as_ref() != Some(&shown);
        self.shown = Some(shown);
        let _ = self.snapshot.send(Arc::new(s));
        if changed {
            self.emit("snapshot", serde_json::json!({}));
        }
    }

    fn details(&self) -> Details {
        let n = &self.node;
        let nd = n.network_data();
        let now = self.now();
        Details {
            snapshot: self.snapshot(),
            routers: n.routers_info(),
            children: n.children_info(),
            parent: n.parent_info().map(|(e, r, rssi, lq)| serde_json::json!({ "ext_address": e, "rloc16": r, "rssi": rssi, "lq": lq })),
            addresses: n.unicast_addresses().iter().map(|a| a.to_string()).collect(),
            network_data: crate::diag::netdata_json(nd),
            address_cache: n.address_cache().into_iter().map(|(e, r, s)| serde_json::json!({ "eid": e.to_string(), "rloc16": r, "state": s })).collect(),
            counters: serde_json::json!({ "mac": n.mac_counters(), "mle": n.mle_counters(), "mesh": n.mesh_counters(), "radio": stats_json(n.radio_stats()) }),
            border_routing: serde_json::json!({
                "running": n.border_routing_running(),
                "advertising_on_link_prefix": n.advertising_on_link_prefix(),
                // The prefix it advertises on the home network when no router offers one.
                "on_link_prefix": n.advertising_on_link_prefix().then(|| n.local_on_link_prefix()).flatten().map(|p| p.to_string()),
                "omr_prefixes": n.omr_prefixes().iter().map(|p| p.to_string()).collect::<Vec<_>>(),
                "infra_routers": n.infra_routers().iter().map(|r| serde_json::json!({
                    "address": r.address.to_string(),
                    "age_s": now.saturating_sub(r.last_heard) / 1000,
                    "default_route": r.default_route,
                    "stub_router": r.stub_router,
                    "on_link_prefixes": r.on_link.iter().map(|(p, _)| p.to_string()).collect::<Vec<_>>(),
                    "routes": r.routes.iter().map(|(p, _)| p.to_string()).collect::<Vec<_>>(),
                })).collect::<Vec<_>>(),
                "host_routes": n.host_routes().iter().map(|p| p.to_string()).collect::<Vec<_>>(),
            }),
            joiners: n
                .joiners()
                .iter()
                .map(|j| serde_json::json!({ "eui64": j.eui64.map(|e| thsm_proto::hex::encode(&e)), "expires_in_s": j.expires.saturating_sub(now) / 1000 }))
                .collect(),
            energy_scan: self.energy.clone(),
            diagnostics: self.diag_answers.iter().cloned().collect(),
            pings: n.ping_replies().iter().map(|(a, id, rtt)| serde_json::json!({ "from": a.to_string(), "id": id, "rtt_ms": rtt })).collect(),
        }
    }

    /// Handles a command; true when the task should end.
    async fn command(&mut self, c: Cmd) -> bool {
        let now = self.now();
        self.dirty = true;
        match c {
            Cmd::Details(r) => {
                let _ = r.send(Ok(self.details()));
            }
            Cmd::ActiveDataset(r) => {
                let _ = r.send(Ok(self.node.active_dataset().cloned()));
            }
            Cmd::PendingDataset(r) => {
                // Its delay timer says the time left, as MGMT_GET answers it.
                let at = self.node.pending_applies_at();
                let d = self.node.pending_dataset().cloned().map(|mut d| {
                    if let Some(at) = at {
                        d.delay_timer = Some(at.saturating_sub(now).min(u64::from(u32::MAX)) as u32);
                    }
                    d
                });
                let _ = r.send(Ok(d));
            }
            Cmd::SetActiveDataset(d, r) => {
                let _ = r.send(self.node.set_active_dataset(d));
            }
            Cmd::SetPendingDataset(d, r) => {
                let _ = r.send(self.node.mgmt_set_pending(d, now));
            }
            Cmd::Form {
                name,
                channel,
                pan_id,
                reply,
            } => {
                if self.node.role() != Role::Disabled {
                    self.node.stop(now);
                }
                let d = self.node.new_dataset(name.as_deref(), channel, pan_id);
                let res = self
                    .node
                    .set_active_dataset(d.clone())
                    .and_then(|()| self.node.start(now))
                    .map(|()| d);
                let _ = reply.send(res);
            }
            Cmd::Start(r) => {
                let _ = r.send(self.node.start(now));
            }
            Cmd::Stop(r) => {
                self.node.stop(now);
                let _ = r.send(Ok(()));
            }
            Cmd::FactoryReset(r) => {
                self.node.factory_reset(now);
                let _ = r.send(Ok(()));
            }
            Cmd::ChangeChannel {
                channel,
                delay_ms,
                reply,
            } => {
                let _ = reply.send(self.node.change_channel(channel, delay_ms, now));
            }
            Cmd::AddJoiner {
                eui64,
                pskd,
                timeout_s,
                reply,
            } => {
                let id = eui64.map(|e| thsm_crypto::joiner_id(&e));
                let _ = reply.send(
                    self.node
                        .commissioner_add_joiner(eui64, id, &pskd, timeout_s, now),
                );
            }
            Cmd::RemoveJoiner { eui64, reply } => {
                self.node.commissioner_remove_joiner(eui64, now);
                let _ = reply.send(Ok(()));
            }
            Cmd::CommissionerStart(r) => {
                let _ = r.send(self.node.commissioner_start(now));
            }
            Cmd::CommissionerStop(r) => {
                self.node.commissioner_stop(now);
                let _ = r.send(Ok(()));
            }
            Cmd::EnergyScan {
                mask,
                duration_ms,
                reply,
            } => {
                let _ = reply.send(self.node.energy_scan(mask, duration_ms, now));
            }
            Cmd::Ping { dst, size, reply } => {
                let _ = reply.send(
                    self.node
                        .ping(dst, size, now)
                        .ok_or_else(|| "no source address".to_string()),
                );
            }
            Cmd::DiagGet { dst, types, reply } => {
                let _ = reply.send(Ok(self.node.diag_get(dst, &types, now)));
            }
            Cmd::Topology(r) => {
                let _ = r.send(Ok(self.node.diag_query_network(now)));
            }
            Cmd::Backup(r) => {
                // The node's clock says now: what it stores holds the time left of a change.
                self.node.handle_timeout(now);
                let s = self.node.settings();
                let _ = r.send(serde_json::to_vec_pretty(&s).map_err(|e| e.to_string()));
            }
            Cmd::Shutdown(r) => {
                self.node.handle_timeout(now);
                let s = self.node.settings();
                let res = storage::save_state(&self.state_path, &s);
                self.stopping = Some((r, res));
                return true;
            }
        }
        false
    }
}

fn stats_json(s: thsm_stack::radio::Stats) -> serde_json::Value {
    serde_json::json!({
        "frames_in": s.frames_in, "frames_out": s.frames_out, "bad_frames": s.bad_frames, "resets": s.resets,
        "timeouts": s.timeouts, "tx_ok": s.tx_ok, "tx_no_ack": s.tx_no_ack, "tx_busy": s.tx_busy, "tx_other": s.tx_other, "rx": s.rx,
    })
}
