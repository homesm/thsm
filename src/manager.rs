//! The program's state shared by the faces: the configuration, the network tasks, the
//! infrastructure task, the event stream and the log ring.

use crate::config::{Config, NetworkConfig};
use crate::infra::{self, InfraMsg};
use crate::network::{self, NetworkHandle};
use serde::Serialize;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use tokio::sync::{Mutex, RwLock, broadcast, mpsc};

/// Events buffered for slow subscribers (the event WebSocket, MQTT).
pub const EVENT_BUFFER: usize = 256;
/// Log lines kept for the UI.
pub const LOG_LINES: usize = 2000;

/// An event for the faces.
#[derive(Clone, Debug, Serialize)]
pub struct ApiEvent {
    pub network: Option<String>,
    pub kind: String,
    pub data: serde_json::Value,
}

pub struct Inner {
    pub config_path: PathBuf,
    pub config: RwLock<Config>,
    pub networks: RwLock<Vec<NetworkHandle>>,
    pub events: broadcast::Sender<ApiEvent>,
    pub infra: mpsc::Sender<InfraMsg>,
    pub logs: Arc<StdMutex<VecDeque<String>>>,
    /// The Thread interfaces need Linux and the rights for them.
    pub host_iface: bool,
    pub started: std::time::Instant,
    /// Held while a network is added, changed, removed, stopped or started, so that one network
    /// never has two tasks.
    lifecycle: Mutex<()>,
}

#[derive(Clone)]
pub struct Manager(pub Arc<Inner>);

impl Manager {
    /// Starts the infrastructure task and every configured network that is not stopped.
    pub async fn start(
        config_path: PathBuf,
        config: Config,
        logs: Arc<StdMutex<VecDeque<String>>>,
    ) -> Manager {
        let (events, _) = broadcast::channel(EVENT_BUFFER);
        let (infra_tx, infra_rx) = mpsc::channel(infra::QUEUE);
        let host_iface = cfg!(target_os = "linux");
        let inf = infra::Infra::new(config.infrastructure.clone());
        tokio::spawn(inf.run(infra_rx));
        let nets = config.networks.clone();
        let m = Manager(Arc::new(Inner {
            config_path,
            config: RwLock::new(config),
            networks: RwLock::new(Vec::new()),
            events,
            infra: infra_tx,
            logs,
            host_iface,
            started: std::time::Instant::now(),
            lifecycle: Mutex::new(()),
        }));
        for n in nets.into_iter().filter(|n| !n.stopped) {
            m.spawn_network(n).await;
        }
        m
    }

    async fn spawn_network(&self, n: NetworkConfig) {
        if self.network(&n.id).await.is_some() {
            return;
        }
        let data_dir = self.0.config.read().await.data_dir.clone();
        let (to_net, from_infra) = mpsc::channel(infra::QUEUE);
        let _ = self
            .0
            .infra
            .send(InfraMsg::Register {
                network: n.id.clone(),
                tx: to_net,
            })
            .await;
        let s = network::spawn(
            n,
            data_dir,
            self.0.events.clone(),
            self.0.infra.clone(),
            from_infra,
            self.0.host_iface,
        );
        self.0.networks.write().await.push(s);
    }

    pub async fn networks(&self) -> Vec<NetworkHandle> {
        self.0.networks.read().await.clone()
    }

    pub async fn network(&self, id: &str) -> Option<NetworkHandle> {
        self.0.networks.read().await.iter().find(|n| n.id == id).cloned()
    }

    /// The first network (the OTBR-compatible API's `/node`).
    pub async fn default_network(&self) -> Option<NetworkHandle> {
        self.0.networks.read().await.first().cloned()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ApiEvent> {
        self.0.events.subscribe()
    }

    pub fn emit(&self, kind: &str, data: serde_json::Value) {
        let _ = self.0.events.send(ApiEvent {
            network: None,
            kind: kind.into(),
            data,
        });
    }

    /// Adds a network and starts it.
    pub async fn add_network(&self, mut n: NetworkConfig) -> Result<(), String> {
        let _held = self.0.lifecycle.lock().await;
        n.stopped = false;
        {
            let mut c = self.0.config.write().await;
            let mut next = c.clone();
            next.networks.push(n.clone());
            next.check()?;
            next.save(&self.0.config_path)?;
            *c = next;
        }
        self.spawn_network(n).await;
        self.emit("networks", serde_json::json!({}));
        Ok(())
    }

    /// Changes a network's settings: it restarts with them, unless it is stopped (which a
    /// settings change leaves as it is).
    pub async fn update_network(&self, mut n: NetworkConfig) -> Result<(), String> {
        let _held = self.0.lifecycle.lock().await;
        {
            let mut c = self.0.config.write().await;
            let mut next = c.clone();
            let slot = next
                .networks
                .iter_mut()
                .find(|x| x.id == n.id)
                .ok_or("no such network")?;
            n.stopped = slot.stopped;
            *slot = n.clone();
            next.check()?;
            next.save(&self.0.config_path)?;
            *c = next;
        }
        self.stop_task(&n.id).await;
        if !n.stopped {
            self.spawn_network(n).await;
        }
        self.emit("networks", serde_json::json!({}));
        Ok(())
    }

    /// Stops a network and keeps it stopped, its radio closed, until it is started; or starts
    /// a stopped one. Returns once its task has ended (its radio closed) or been started.
    #[cfg(feature = "homesm-module")]
    pub async fn set_stopped(&self, id: &str, stopped: bool) -> Result<(), String> {
        let _held = self.0.lifecycle.lock().await;
        let n = self.mark_stopped(id, stopped).await?;
        if stopped {
            self.stop_task(id).await;
        } else {
            self.spawn_network(n).await;
        }
        self.emit("networks", serde_json::json!({}));
        Ok(())
    }

    /// Ends a network's task and starts it again; a stopped network is started.
    #[cfg(feature = "homesm-module")]
    pub async fn restart_network(&self, id: &str) -> Result<(), String> {
        let _held = self.0.lifecycle.lock().await;
        let n = self.mark_stopped(id, false).await?;
        self.stop_task(id).await;
        self.spawn_network(n).await;
        self.emit("networks", serde_json::json!({}));
        Ok(())
    }

    /// Stores whether a network is stopped; its settings.
    #[cfg(feature = "homesm-module")]
    async fn mark_stopped(&self, id: &str, stopped: bool) -> Result<NetworkConfig, String> {
        let mut c = self.0.config.write().await;
        let mut n = c
            .networks
            .iter()
            .find(|x| x.id == id)
            .cloned()
            .ok_or("no such network")?;
        if n.stopped != stopped {
            n.stopped = stopped;
            let mut next = c.clone();
            if let Some(slot) = next.networks.iter_mut().find(|x| x.id == id) {
                *slot = n.clone();
            }
            next.save(&self.0.config_path)?;
            *c = next;
        }
        Ok(n)
    }

    async fn stop_task(&self, id: &str) {
        let h = {
            let mut nets = self.0.networks.write().await;
            let pos = nets.iter().position(|x| x.id == id);
            pos.map(|p| nets.remove(p))
        };
        if let Some(h) = h {
            let _ = h.ask(network::Cmd::Shutdown).await;
        }
        let _ = self
            .0
            .infra
            .send(InfraMsg::Unregister {
                network: id.to_string(),
            })
            .await;
    }

    /// Removes a network (its state file is kept, renamed, for a later restore).
    pub async fn remove_network(&self, id: &str) -> Result<(), String> {
        let _held = self.0.lifecycle.lock().await;
        {
            let mut c = self.0.config.write().await;
            let mut next = c.clone();
            let before = next.networks.len();
            next.networks.retain(|x| x.id != id);
            if next.networks.len() == before {
                return Err("no such network".into());
            }
            next.save(&self.0.config_path)?;
            *c = next;
        }
        self.stop_task(id).await;
        let dir = self.0.config.read().await.data_dir.join("networks").join(id);
        if dir.exists() {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let _ = std::fs::rename(&dir, dir.with_file_name(format!("{id}.removed-{stamp}")));
        }
        self.emit("networks", serde_json::json!({}));
        Ok(())
    }

    pub async fn shutdown(&self) {
        let _held = self.0.lifecycle.lock().await;
        let ids: Vec<String> = self.networks().await.iter().map(|n| n.id.clone()).collect();
        for id in ids {
            self.stop_task(&id).await;
        }
    }

    pub fn logs(&self) -> Vec<String> {
        self.0
            .logs
            .lock()
            .map(|l| l.iter().cloned().collect())
            .unwrap_or_default()
    }
}

/// A writer for the log subscriber that keeps the last lines for the UI and writes them to
/// standard error.
#[derive(Clone)]
pub struct LogRing(pub Arc<StdMutex<VecDeque<String>>>);

impl std::io::Write for LogRing {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let _ = std::io::stderr().write_all(buf);
        if let Ok(mut l) = self.0.lock() {
            for line in String::from_utf8_lossy(buf).lines() {
                if line.is_empty() {
                    continue;
                }
                if l.len() >= LOG_LINES {
                    l.pop_front();
                }
                l.push_back(line.chars().take(400).collect());
            }
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogRing {
    type Writer = LogRing;
    fn make_writer(&'a self) -> LogRing {
        self.clone()
    }
}

#[cfg(all(test, feature = "homesm-module"))]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    /// The radio's next connection, within 10 s.
    async fn connected(radio: &TcpListener) -> Option<tokio::net::TcpStream> {
        let (s, _) = tokio::time::timeout(Duration::from_secs(10), radio.accept())
            .await
            .ok()?
            .ok()?;
        Some(s)
    }

    /// Whether the network closed its radio connection (what it sent before is skipped).
    async fn closed(mut s: tokio::net::TcpStream) -> bool {
        let mut buf = [0u8; 256];
        let end = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            match tokio::time::timeout_at(end, s.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => return true,
                Ok(Ok(_)) => {}
                Err(_) => return false,
            }
        }
    }

    #[tokio::test]
    async fn a_stopped_network_frees_its_radio_and_stays_stopped() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("thsm.toml");
        let radio = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = radio.local_addr().unwrap().port();
        let mut c = Config {
            data_dir: d.path().to_path_buf(),
            ..Config::default()
        };
        c.infrastructure.mdns = false;
        c.networks.push(NetworkConfig {
            id: "home".into(),
            name: "Home".into(),
            radio: format!("tcp://127.0.0.1:{port}"),
            ..Default::default()
        });
        c.save(&path).unwrap();
        let logs = Arc::new(StdMutex::new(VecDeque::new()));
        let m = Manager::start(path.clone(), c, logs.clone()).await;
        let link = connected(&radio).await.expect("the network opens its radio");

        // Stopped: no task, the radio closed, and so it is stored.
        m.set_stopped("home", true).await.unwrap();
        assert!(m.network("home").await.is_none());
        assert!(closed(link).await, "the stopped network closes its radio");
        assert!(Config::load(&path).unwrap().networks[0].stopped);
        // Stopping it again changes nothing; a network that is not there is refused.
        m.set_stopped("home", true).await.unwrap();
        assert!(m.set_stopped("nowhere", true).await.is_err());
        // A settings change keeps it stopped, whatever the settings say.
        let mut changed = Config::load(&path).unwrap().networks[0].clone();
        changed.name = "Home 2".into();
        changed.stopped = false;
        m.update_network(changed).await.unwrap();
        assert!(m.network("home").await.is_none());
        assert!(Config::load(&path).unwrap().networks[0].stopped);
        m.shutdown().await;

        // Started again, the program leaves it stopped.
        let m = Manager::start(path.clone(), Config::load(&path).unwrap(), logs.clone()).await;
        assert!(m.network("home").await.is_none());
        assert!(
            tokio::time::timeout(Duration::from_millis(500), radio.accept())
                .await
                .is_err(),
            "a stopped network does not open its radio"
        );

        // A restart starts it, and a start of a running network leaves its one task.
        m.restart_network("home").await.unwrap();
        let link = connected(&radio).await.expect("the network opens its radio");
        assert!(!Config::load(&path).unwrap().networks[0].stopped);
        m.set_stopped("home", false).await.unwrap();
        assert_eq!(m.networks().await.len(), 1);
        // A restart of a running network closes its radio and opens it again.
        m.restart_network("home").await.unwrap();
        assert!(closed(link).await);
        let _link = connected(&radio)
            .await
            .expect("the network opens its radio again");
        assert_eq!(m.networks().await.len(), 1);
        m.shutdown().await;
    }

    /// A radio (Spinel over TCP) that answers its probe and settings on one connection for a
    /// second, then hangs with the connection open.
    async fn answers_then_hangs(s: &mut tokio::net::TcpStream) {
        use thsm_proto::{hdlc, spinel};
        use tokio::io::AsyncWriteExt;
        let mut decoder = hdlc::Decoder::new();
        let end = tokio::time::Instant::now() + Duration::from_secs(1);
        let mut buf = [0u8; 512];
        while let Ok(Ok(n)) = tokio::time::timeout_at(end, s.read(&mut buf)).await {
            let mut out = Vec::new();
            for b in &buf[..n] {
                let Some(hdlc::Decoded::Frame(f)) = decoder.push(*b) else {
                    continue;
                };
                let Ok(p) = spinel::parse(f) else { continue };
                let (property, value) = match (p.command, p.property) {
                    (spinel::cmd::RESET, _) => (
                        spinel::prop::LAST_STATUS,
                        vec![spinel::status::RESET_SOFTWARE as u8],
                    ),
                    (spinel::cmd::PROP_VALUE_GET, Some(spinel::prop::NCP_VERSION)) => {
                        (spinel::prop::NCP_VERSION, b"TEST/1\0".to_vec())
                    }
                    (spinel::cmd::PROP_VALUE_GET, Some(p)) => (p, vec![0; 8]),
                    (_, Some(v)) => (v, p.value.to_vec()),
                    _ => continue,
                };
                let mut w = spinel::Writer::frame(p.tid, spinel::cmd::PROP_VALUE_IS, Some(property));
                w.data(&value);
                hdlc::encode_into(&w.finish(), &mut out);
            }
            let _ = s.write_all(&out).await;
        }
    }

    #[tokio::test]
    async fn a_radio_that_hangs_after_it_worked_is_opened_again() {
        let d = tempfile::tempdir().unwrap();
        let radio = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut c = Config {
            data_dir: d.path().to_path_buf(),
            ..Config::default()
        };
        c.infrastructure.mdns = false;
        c.networks.push(NetworkConfig {
            id: "home".into(),
            radio: format!("tcp://{}", radio.local_addr().unwrap()),
            ..Default::default()
        });
        let logs = Arc::new(StdMutex::new(VecDeque::new()));
        let m = Manager::start(d.path().join("thsm.toml"), c, logs).await;
        let mut link = connected(&radio).await.expect("the network opens its radio");
        answers_then_hangs(&mut link).await;
        let n = m.network("home").await.unwrap();
        assert_eq!(n.snapshot.borrow().radio.state, "ready");
        // An energy scan is asked for; no answer comes, and none to the resets after it.
        n.ask(|reply| crate::network::Cmd::Form {
            name: None,
            channel: None,
            pan_id: None,
            reply,
        })
        .await
        .unwrap();
        let again = tokio::time::timeout(Duration::from_secs(40), radio.accept()).await;
        assert!(again.is_ok(), "the radio is opened again");
        m.shutdown().await;
    }

    /// The register of the SRP server is not kept, so it comes back on another port: the change
    /// tells Thread devices to register again.
    #[tokio::test]
    async fn the_srp_server_comes_back_on_another_port() {
        let d = tempfile::tempdir().unwrap();
        let radio = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut c = Config {
            data_dir: d.path().to_path_buf(),
            ..Config::default()
        };
        c.infrastructure.mdns = false;
        c.networks.push(NetworkConfig {
            id: "home".into(),
            radio: format!("tcp://{}", radio.local_addr().unwrap()),
            ..Default::default()
        });
        let logs = Arc::new(StdMutex::new(VecDeque::new()));
        let state = d.path().join("networks/home/state.json");
        let mut ports = Vec::new();
        for _ in 0..3 {
            let m = Manager::start(d.path().join("thsm.toml"), c.clone(), logs.clone()).await;
            let _link = connected(&radio).await.expect("the network opens its radio");
            m.shutdown().await;
            let s: serde_json::Value = serde_json::from_slice(&std::fs::read(&state).unwrap()).unwrap();
            ports.push(s["srp_port"].as_u64());
            // The last port of the range is followed by the first.
            if ports.len() == 2 {
                let mut s = s;
                s["srp_port"] = 53554.into();
                std::fs::write(&state, s.to_string()).unwrap();
            }
        }
        assert_eq!(ports, [Some(53536), Some(53537), Some(53535)]);
    }
}
