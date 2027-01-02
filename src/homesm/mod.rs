//! The `module` role: thsm as HomeSM's Thread module (feature `homesm-module`).
//!
//! `thsm module --endpoint <socket or pipe> --data <folder> [--memory-mib n] [--core-uid uid]`
//! runs thsm's Thread networks in this process and speaks HomeSM's module protocol to the core
//! through HomeSM's module kit (transport, `hello`, snapshots, cursors, subscriptions). No HTTP
//! API, web UI or MQTT runs in this role, and nothing listens on the network.
//!
//! Each Thread network runs on its own radio (an OpenThread RCP); `health` lists them as
//! networks of type `thread`, the set-up conversation `network` adds one (forming a new Thread
//! network or restoring one from its dataset), each network lists the conversations that
//! change it and that let a device join with its joiner code; HomeSM stops, starts and
//! restarts each (`control`) and reads its map (`map`). Thread devices are not reported as
//! devices: Matter devices on a Thread network are the Matter module's, which takes this
//! module's Thread credentials from the local socket `thread-credentials.sock` next to the
//! module endpoint (see `credentials`).
//!
//! The data folder holds `thsm.toml` (the networks, written by the set-up conversations) and
//! `networks/<id>/state.json` (each network's dataset, frame counters, children).

mod control;
mod credentials;
mod map;
mod setup;

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use homesm_modkit::{Notifier, Reply, Request};
use homesm_protocol::{
    BackupResult, Health, HealthState, ModuleInfo, Network as NetHealth, NetworkMap, NetworkState, OpState,
    Operation, OperationKind, OperationStartParams, Radio, RpcError, SetupFlow, SetupStartParams, SetupStep,
    code, offer, purpose,
};
use tokio::sync::{broadcast, mpsc, oneshot};
use tracing::{error, info};

use crate::config::Config;
use crate::manager::{ApiEvent, Manager};
use crate::network::Snapshot;

/// Set-up conversations open at once.
const MAX_SETUPS: usize = 8;
/// Messages from conversations to the module loop.
const INTERNAL_QUEUE: usize = 16;
/// How long the module waits for the core to go before it stops anyway.
const STOP_WAIT: Duration = Duration::from_secs(10);

/// Runs the role until the core asks it to shut down or the process is stopped; the exit code.
pub fn main(args: &[String]) -> i32 {
    let args = match homesm_modkit::Args::parse(args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    homesm_modkit::init_logging("thread");
    if let Some(mib) = args.memory_mib
        && !homesm_modkit::limit_memory(mib)
    {
        info!("this system holds the module to no memory cap");
    }
    if let Err(e) = std::fs::create_dir_all(&args.data_dir) {
        error!("cannot create the data folder {}: {e}", args.data_dir.display());
        return 1;
    }
    let lock = match lock(&args.data_dir) {
        Ok(l) => l,
        Err(e) => {
            error!("{e}");
            return 1;
        }
    };
    // One thread: a few networks' traffic is small, and one thread uses the least memory.
    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            error!("cannot start the runtime: {e}");
            return 1;
        }
    };
    // Started by the core, the module's standard input is the core's pipe: when it closes, the
    // core has gone and the module stops in order (a hard exit follows if that takes too long).
    // Run by a service manager (`--service`, for the rights the core does not hold), it keeps
    // running and the core connects to it.
    let gone_rx = if args.service() {
        None
    } else {
        let (gone_tx, gone_rx) = oneshot::channel::<()>();
        std::thread::spawn(move || {
            let mut sink = [0u8; 64];
            let mut stdin = std::io::stdin();
            loop {
                match std::io::Read::read(&mut stdin, &mut sink) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            let _ = gone_tx.send(());
            std::thread::sleep(STOP_WAIT);
            std::process::exit(0);
        });
        Some(gone_rx)
    };
    let result = rt.block_on(serve(args, gone_rx));
    rt.shutdown_timeout(Duration::from_millis(200));
    drop(lock);
    match result {
        Ok(()) => 0,
        Err(e) => {
            error!("{e}");
            1
        }
    }
}

/// Holds the data folder for this process, so that no second thsm opens it.
fn lock(data: &Path) -> Result<std::fs::File, String> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(data.join("module.lock"))
        .map_err(|e| format!("cannot open the data folder's lock: {e}"))?;
    file.try_lock()
        .map_err(|_| "another thsm uses this data folder".to_string())?;
    Ok(file)
}

fn info_message() -> ModuleInfo {
    ModuleInfo::new("thread", "Thread", env!("CARGO_PKG_VERSION"))
        .offers(&[offer::SETUP])
        .setup(vec![
            SetupFlow::new(setup::NETWORK_FLOW, "Add a Thread network")
                .purpose(purpose::NETWORK)
                .connects("thread"),
            SetupFlow::new(setup::SETTINGS_FLOW, "Change the Thread network"),
            SetupFlow::new(setup::JOINER_FLOW, "Let a device join with its joiner code"),
        ])
        .connects(&["thread"])
}

async fn serve(args: homesm_modkit::Args, gone: Option<oneshot::Receiver<()>>) -> Result<(), String> {
    let data = args.data_dir.clone();
    let config_path = data.join("thsm.toml");
    let fresh = !config_path.exists();
    let mut config = Config::load(&config_path)?;
    config.data_dir = data.clone();
    if fresh {
        // The infrastructure link is the one the default route uses, found at each start.
        config.infrastructure.interface = crate::config::AUTO_INTERFACE.into();
    }
    // Nothing of the standalone role runs here.
    config.mqtt.enabled = false;
    config.server.ui = false;
    let logs = Arc::new(Mutex::new(std::collections::VecDeque::new()));
    let m = Manager::start(config_path, config, logs).await;
    let creds = credentials::start(&args.endpoint, m.clone());
    let (notifier, requests, runner) = homesm_modkit::start(info_message());
    let module = Module::new(m.clone(), notifier);
    let (stop_tx, stop_rx) = oneshot::channel();
    let task = tokio::spawn(module.serve(requests, stop_rx));
    tokio::select! {
        r = runner.run(&args) => {
            if let Err(e) = r {
                error!("the module endpoint failed: {e}");
            }
        }
        _ = stop_signal() => info!("stopping"),
        _ = core_gone(gone) => info!("the core has gone; stopping"),
    }
    let _ = stop_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    drop(creds);
    // The networks store their state and close their radios.
    m.shutdown().await;
    Ok(())
}

/// Resolves when the core's pipe closed; never for a module a service manager runs.
async fn core_gone(gone: Option<oneshot::Receiver<()>>) {
    match gone {
        Some(rx) => {
            let _ = rx.await;
        }
        None => std::future::pending::<()>().await,
    }
}

async fn stop_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {_ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {}}
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// What conversations, network controls and map reads tell the module loop.
pub(crate) enum Internal {
    SetupEnded(String),
    ControlEnded {
        op: String,
        network: String,
        ask: control::Ask,
        result: Result<String, String>,
    },
    MapRead {
        op: String,
        network: String,
        result: Result<(NetworkMap, String), String>,
    },
}

struct Module {
    m: Manager,
    notifier: Notifier,
    internal_tx: mpsc::Sender<Internal>,
    internal_rx: mpsc::Receiver<Internal>,
    setups: HashMap<String, setup::Handle>,
    /// The stops, starts and restarts under way, by network: one per network, so at most
    /// `MAX_NETWORKS`.
    controls: HashMap<String, tokio::task::JoinHandle<()>>,
    /// The maps being read, by network: one per network, so at most `MAX_NETWORKS`.
    maps: HashMap<String, tokio::task::JoinHandle<()>>,
    /// Why a network HomeSM started did not come up, until it runs: it is `failed` meanwhile.
    start_failed: HashMap<String, String>,
    last_health: Option<Health>,
}

impl Module {
    fn new(m: Manager, notifier: Notifier) -> Module {
        let (internal_tx, internal_rx) = mpsc::channel(INTERNAL_QUEUE);
        Module {
            m,
            notifier,
            internal_tx,
            internal_rx,
            setups: HashMap::new(),
            controls: HashMap::new(),
            maps: HashMap::new(),
            start_failed: HashMap::new(),
            last_health: None,
        }
    }

    async fn serve(mut self, mut requests: mpsc::Receiver<Request>, mut stop: oneshot::Receiver<()>) {
        let mut events = self.m.subscribe();
        self.report_health().await;
        loop {
            tokio::select! {
                r = requests.recv() => match r {
                    Some(Request::Shutdown { reason }) => {
                        info!(?reason, "the core asks the module to stop");
                        break;
                    }
                    Some(r) => self.request(r).await,
                    None => break,
                },
                e = events.recv() => match e {
                    Ok(ev) => {
                        if shows_in_health(&ev) {
                            self.report_health().await;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => self.report_health().await,
                    Err(broadcast::error::RecvError::Closed) => break,
                },
                w = self.internal_rx.recv() => match w {
                    Some(Internal::SetupEnded(id)) => {
                        self.setups.remove(&id);
                    }
                    Some(Internal::ControlEnded { op, network, ask, result }) => {
                        self.control_ended(op, network, ask, result).await;
                    }
                    Some(Internal::MapRead { op, network, result }) => {
                        self.map_ended(op, network, result);
                    }
                    None => {}
                },
                _ = &mut stop => break,
            }
        }
        for (_, h) in self.setups.drain() {
            h.abort();
        }
        for (_, c) in self.controls.drain().chain(self.maps.drain()) {
            c.abort();
        }
    }

    async fn request(&mut self, r: Request) {
        match r {
            Request::SetupStart { params, reply } => self.setup_start(params, reply).await,
            Request::SetupStep { params, reply } => match self.setups.get(&params.flow_id) {
                Some(h) if !h.finished() => h.step(params.input, reply).await,
                _ => {
                    let _ = reply.send(Err(RpcError::new(
                        code::INVALID_PARAMS,
                        "this set-up conversation has ended",
                    )));
                }
            },
            Request::Backup { folder, reply } => {
                let _ = reply.send(self.backup(&folder).await);
            }
            Request::OperationStart { params, reply } => match control::Ask::of(&params.kind) {
                Some(ask) => {
                    let _ = reply.send(self.control_start(params, ask).await);
                }
                None if params.kind == OperationKind::NetworkMap => {
                    let _ = reply.send(self.map_start(params).await);
                }
                None => {
                    let _ = reply.send(Err(RpcError::new(
                        code::METHOD_NOT_FOUND,
                        "this module does not offer it",
                    )));
                }
            },
            Request::Shutdown { .. } => {}
            other => other.refuse(),
        }
    }

    /// The network an operation names (`options.network`, or the only one): 1001 for one this
    /// module does not have, 1003 when several and none is named.
    async fn named(&self, params: &OperationStartParams) -> Result<crate::config::NetworkConfig, RpcError> {
        let config = self.m.0.config.read().await;
        let configs = &config.networks;
        match params.network_id() {
            Some(id) => configs.iter().find(|n| n.id == id).cloned().ok_or_else(|| {
                RpcError::new(
                    code::UNKNOWN_DEVICE,
                    format!("this module has no Thread network {id}"),
                )
            }),
            None if configs.len() == 1 => Ok(configs[0].clone()),
            None => Err(RpcError::new(
                code::INVALID_ARGUMENTS,
                "options.network names the Thread network",
            )),
        }
    }

    /// `operation.start` of `network_stop`, `network_start` or `network_restart`: accepted, or
    /// refused with 1001 (no such network), 1003 (which network) or 1004 (a control or a set-up
    /// conversation works on it).
    async fn control_start(
        &mut self,
        params: OperationStartParams,
        ask: control::Ask,
    ) -> Result<(), RpcError> {
        let n = self.named(&params).await?;
        let title = network_title(&n);
        if self.controls.contains_key(&n.id) {
            return Err(RpcError::new(
                code::BUSY,
                format!("“{title}” is being stopped or started already: wait for it"),
            ));
        }
        if self.setups.values().any(|s| s.works_on(&n.id)) {
            return Err(RpcError::new(
                code::BUSY,
                format!("a set-up conversation is working on “{title}”: wait for it"),
            ));
        }
        let op = params.op;
        self.start_failed.remove(&n.id);
        self.notifier.operation(
            Operation::new(&op, OpState::Running)
                .progress(0.0)
                .evidence(ask.working(&title)),
        );
        let (m, tx, id) = (self.m.clone(), self.internal_tx.clone(), n.id.clone());
        let task = tokio::spawn(async move {
            let result = control::run(m, id.clone(), title, ask).await;
            let _ = tx
                .send(Internal::ControlEnded {
                    op,
                    network: id,
                    ask,
                    result,
                })
                .await;
        });
        self.controls.insert(n.id.clone(), task);
        Ok(())
    }

    /// A control ended: the network's state first, then the operation's end.
    async fn control_ended(
        &mut self,
        op: String,
        network: String,
        ask: control::Ask,
        result: Result<String, String>,
    ) {
        self.controls.remove(&network);
        if let Err(why) = &result
            && ask != control::Ask::Stop
        {
            self.start_failed.insert(network, why.clone());
        }
        self.report_health().await;
        self.notifier.operation(match result {
            Ok(evidence) => Operation::new(&op, OpState::Done)
                .progress(1.0)
                .evidence(evidence),
            Err(why) => Operation::new(&op, OpState::Failed).error(why),
        });
    }

    /// `operation.start` of `network_map`: accepted, or refused with 1001 (no such network),
    /// 1003 (which network), 1004 (its map is being read) or 1006 (it does not run, or is
    /// being stopped or started). Every network has `map`, so none is refused with 1002.
    async fn map_start(&mut self, params: OperationStartParams) -> Result<(), RpcError> {
        let n = self.named(&params).await?;
        let title = network_title(&n);
        if self.maps.contains_key(&n.id) {
            return Err(RpcError::new(
                code::BUSY,
                format!("the map of “{title}” is being read already: wait for it"),
            ));
        }
        let not_running = || {
            RpcError::new(
                code::NOT_READY,
                format!("“{title}” does not run, so its map cannot be read"),
            )
        };
        if self.controls.contains_key(&n.id) {
            return Err(not_running());
        }
        let running = self
            .m
            .network(&n.id)
            .await
            .is_some_and(|h| network_state(&h.snapshot.borrow()).0 == NetworkState::Running);
        if !running {
            return Err(not_running());
        }
        let op = params.op;
        self.notifier.operation(
            Operation::new(&op, OpState::Running)
                .progress(0.0)
                .evidence(format!("Every router of “{title}” is asked whom it hears.")),
        );
        let (m, tx, id) = (self.m.clone(), self.internal_tx.clone(), n.id.clone());
        let task = tokio::spawn(async move {
            let result = map::read(&m, &id, &title).await;
            let _ = tx
                .send(Internal::MapRead {
                    op,
                    network: id,
                    result,
                })
                .await;
        });
        self.maps.insert(n.id, task);
        Ok(())
    }

    /// A map read ended: `done` with the map, or `failed` with why.
    fn map_ended(&mut self, op: String, network: String, result: Result<(NetworkMap, String), String>) {
        self.maps.remove(&network);
        self.notifier.operation(match result {
            Ok((map, evidence)) => Operation::new(&op, OpState::Done)
                .progress(1.0)
                .evidence(evidence)
                .map(map),
            Err(why) => Operation::new(&op, OpState::Failed).error(clip(why)),
        });
    }

    async fn setup_start(&mut self, params: SetupStartParams, reply: Reply<SetupStep>) {
        if params.flow == setup::JOINER_FLOW
            && let Some(id) = params.network_id()
        {
            let stopped = self
                .m
                .0
                .config
                .read()
                .await
                .networks
                .iter()
                .find(|n| n.id == id && n.stopped)
                .map(network_title);
            if let Some(title) = stopped {
                let _ = reply.send(Err(RpcError::new(
                    code::NOT_READY,
                    format!("“{title}” is stopped: start it before a device joins it"),
                )));
                return;
            }
        }
        self.setups.retain(|_, h| !h.finished());
        if self.setups.len() >= MAX_SETUPS {
            let _ = reply.send(Err(RpcError::new(
                code::LIMIT,
                "too many set-up conversations are open",
            )));
            return;
        }
        let ctx = setup::Context {
            m: self.m.clone(),
            notifier: self.notifier.clone(),
            ended: self.internal_tx.clone(),
        };
        if let Some(h) = setup::start(&params, ctx, reply) {
            self.setups.insert(h.flow_id().to_string(), h);
        }
    }

    /// A consistent copy of the data folder: the settings and each network's state, written
    /// by the networks themselves first.
    async fn backup(&self, folder: &Path) -> Result<BackupResult, RpcError> {
        let fail = |e: String| RpcError::new(code::INTERNAL, format!("the backup failed: {e}"));
        let data = self.m.0.config.read().await.data_dir.clone();
        let staging = data.join("backup.tmp");
        let _ = std::fs::remove_dir_all(&staging);
        std::fs::create_dir_all(&staging).map_err(|e| fail(e.to_string()))?;
        let result = async {
            if self.m.0.config_path.exists() {
                std::fs::copy(&self.m.0.config_path, staging.join("thsm.toml")).map_err(|e| e.to_string())?;
            }
            let ids: Vec<String> = self
                .m
                .0
                .config
                .read()
                .await
                .networks
                .iter()
                .map(|n| n.id.clone())
                .collect();
            for id in ids {
                let dir = staging.join("networks").join(&id);
                match self.m.network(&id).await {
                    Some(n) => {
                        // The network's state as it is now (dataset, counters ahead, children).
                        let state = n.ask(crate::network::Cmd::Backup).await?;
                        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
                        std::fs::write(dir.join("state.json"), state).map_err(|e| e.to_string())?;
                    }
                    None => {
                        // A stopped network stored its state when it stopped.
                        let from = data.join("networks").join(&id).join("state.json");
                        if from.exists() {
                            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
                            std::fs::copy(&from, dir.join("state.json")).map_err(|e| e.to_string())?;
                        }
                    }
                }
            }
            homesm_modkit::copy_for_backup(&staging, folder).map_err(|e| e.to_string())
        }
        .await;
        let _ = std::fs::remove_dir_all(&staging);
        result.map_err(fail)
    }

    async fn report_health(&mut self) {
        let h = self.health().await;
        // A failed start is over once the network runs, is stopped or is gone.
        self.start_failed.retain(|id, _| {
            h.networks
                .iter()
                .any(|n| &n.id == id && n.state == NetworkState::Failed)
        });
        if self.last_health.as_ref() != Some(&h) {
            self.notifier.health(h.clone());
            self.last_health = Some(h);
        }
    }

    async fn health(&self) -> Health {
        let configs = self.m.0.config.read().await.networks.clone();
        let handles = self.m.networks().await;
        let mut nets = Vec::new();
        for n in &configs {
            let snap = handles
                .iter()
                .find(|h| h.id == n.id)
                .map(|h| h.snapshot.borrow().clone());
            let (state, detail) = match &snap {
                None if n.stopped => (
                    NetworkState::Stopped,
                    Some("Stopped: its radio is free until the network is started.".to_string()),
                ),
                None if !n.enabled => (NetworkState::Stopped, Some("Turned off.".to_string())),
                None => (NetworkState::Starting, None),
                Some(s) => network_state(s),
            };
            // A start HomeSM asked for that did not come up.
            let (state, detail) = match self.start_failed.get(&n.id) {
                Some(why) if state != NetworkState::Running && !n.stopped => {
                    (NetworkState::Failed, Some(why.clone()))
                }
                _ => (state, detail),
            };
            let title = network_title(n);
            let radio_title = snap
                .as_ref()
                .map(|s| radio_title(&n.radio, s))
                .unwrap_or_else(|| format!("Thread radio at {}", setup::radio_shown(&n.radio)));
            let devices = snap
                .as_ref()
                .filter(|s| s.has_dataset)
                .map(|s| (s.routers.saturating_sub(1) + s.children) as u32);
            nets.push(
                NetHealth::new(&n.id, state)
                    .kind("thread", title)
                    .detail(detail.map(clip))
                    .radio(Radio::new(map::RADIO, clip_to(radio_title, 100), state))
                    .channel(snap.as_ref().and_then(|s| s.channel).map(u32::from))
                    .devices(devices)
                    .pairing(false)
                    .backup(true)
                    .control(true)
                    .map(true)
                    .setup(&[setup::SETTINGS_FLOW, setup::JOINER_FLOW]),
            );
        }
        // A network stopped on request is as it was asked to be: it does not make the module
        // degraded, and its detail is not the module's.
        let held = |n: &NetHealth| {
            n.state == NetworkState::Stopped && configs.iter().any(|c| c.id == n.id && c.stopped)
        };
        let state = if nets.iter().all(|n| n.state == NetworkState::Running || held(n)) {
            HealthState::Ok
        } else if nets.iter().any(|n| n.state == NetworkState::Starting) {
            HealthState::Starting
        } else if nets.iter().all(|n| n.state == NetworkState::Failed) {
            HealthState::Failing
        } else {
            HealthState::Degraded
        };
        let detail = if nets.is_empty() {
            Some("No Thread network is set up yet.".to_string())
        } else {
            nets.iter().filter(|n| !held(n)).find_map(|n| n.detail.clone())
        };
        Health::new(state).detail(detail).networks(nets)
    }
}

/// The events after which `health` may read differently.
fn shows_in_health(ev: &ApiEvent) -> bool {
    matches!(
        ev.kind.as_str(),
        "snapshot"
            | "networks"
            | "radio"
            | "partition"
            | "device_joined"
            | "device_left"
            | "router_added"
            | "router_removed"
    )
}

/// A network's state for people, from its snapshot.
fn network_state(s: &Snapshot) -> (NetworkState, Option<String>) {
    match s.radio.state.as_str() {
        "failed" => {
            return (
                NetworkState::Failed,
                Some(
                    s.last_error
                        .clone()
                        .unwrap_or_else(|| "The radio does not answer.".into()),
                ),
            );
        }
        "ready" => {}
        "not set" => {
            return (
                NetworkState::Failed,
                Some("No radio is set for this network.".into()),
            );
        }
        "closed" | "unreachable" | "reopening" => {
            return (
                NetworkState::Starting,
                Some(
                    s.last_error
                        .clone()
                        .unwrap_or_else(|| "Opening the radio.".into()),
                ),
            );
        }
        _ => return (NetworkState::Starting, Some("Starting the radio.".into())),
    }
    if !s.has_dataset {
        return (
            NetworkState::Stopped,
            Some(
                "No Thread network on this radio yet: form a new one or restore one in its settings.".into(),
            ),
        );
    }
    match s.role.as_str() {
        "leader" | "router" | "child" => (NetworkState::Running, None),
        "detached" => (
            NetworkState::Starting,
            Some("Looking for its Thread network.".into()),
        ),
        _ => (
            NetworkState::Stopped,
            Some("The Thread network is stopped.".into()),
        ),
    }
}

/// A network's name for people, at most 60 characters.
fn network_title(n: &crate::config::NetworkConfig) -> String {
    let title: String = n.name.chars().take(60).collect();
    if title.is_empty() { "Thread".into() } else { title }
}

fn radio_title(address: &str, s: &Snapshot) -> String {
    let mut t = format!("Thread radio at {}", setup::radio_shown(address));
    let v = s.radio.version.split(';').take(2).collect::<Vec<_>>().join(";");
    if !v.trim().is_empty() {
        t.push_str(&format!(" ({})", v.trim()));
    }
    t
}

fn clip(text: String) -> String {
    clip_to(text, 200)
}

fn clip_to(text: String, max: usize) -> String {
    if text.chars().count() <= max {
        text
    } else {
        text.chars().take(max.saturating_sub(1)).collect::<String>() + "…"
    }
}
