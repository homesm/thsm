//! Set-up conversations: add a Thread network (its radio, then a new Thread network or one
//! restored from its dataset), change one (its radio or name, its channel, show its
//! credentials, or remove it), and let a device join with its joiner code.
//!
//! Each conversation is a task of its own; its first step answers `setup.start`, a step that
//! follows work (starting a radio, waiting for a joiner) is sent as `setup.updated`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use homesm_modkit::{Notifier, Reply};
use homesm_protocol::{Choice, RpcError, SetupStartParams, SetupStep, Step, StepKind, code};
use serde_json::{Map, Value, json};
use tokio::sync::{broadcast, mpsc};

use super::Internal;
use crate::config::{MAX_NETWORKS, NetworkConfig};
use crate::manager::Manager;
use crate::network::{Cmd, NetworkHandle};

pub const NETWORK_FLOW: &str = "network";
pub const SETTINGS_FLOW: &str = "network_settings";
pub const JOINER_FLOW: &str = "joiner";
/// A conversation left unanswered this long ends.
const IDLE: Duration = Duration::from_secs(30 * 60);
/// How long a new or changed network's radio has to answer.
const RADIO_WAIT: Duration = Duration::from_secs(40);
/// How long a network has to be up after it was formed or restored.
const ATTACH_WAIT: Duration = Duration::from_secs(30);
/// How long a joiner may take to join.
const JOINER_WINDOW_S: u32 = 300;
/// How long the commissioner may take to become active (petition, keep-alive).
const COMMISSIONER_WAIT: Duration = Duration::from_secs(15);
/// How long the network data with the new steering data takes to reach the routers.
const STEERING_SPREAD: Duration = Duration::from_secs(2);
/// The delay before a new channel applies (devices hear of it meanwhile).
const CHANNEL_DELAY_MS: u32 = 30_000;

type Input = (Map<String, Value>, Reply<SetupStep>);
/// The progress step a conversation works under, while it works.
type Working = Arc<Mutex<Option<SetupStep>>>;

/// What a conversation works with.
pub struct Context {
    pub m: Manager,
    pub notifier: Notifier,
    pub ended: mpsc::Sender<Internal>,
}

/// An open conversation.
pub struct Handle {
    flow_id: String,
    /// The network it was started on.
    network: Option<String>,
    inputs: mpsc::Sender<Input>,
    finished: Arc<AtomicBool>,
    working: Working,
    task: tokio::task::JoinHandle<()>,
}

impl Handle {
    pub fn flow_id(&self) -> &str {
        &self.flow_id
    }

    pub fn finished(&self) -> bool {
        self.finished.load(Ordering::Relaxed)
    }

    /// Whether it is working on the network now (a progress step: starting its radio, waiting
    /// for a joiner), rather than waiting for a person's answer.
    pub fn works_on(&self, network: &str) -> bool {
        !self.finished()
            && self.network.as_deref() == Some(network)
            && self.working.lock().is_ok_and(|w| w.is_some())
    }

    pub async fn step(&self, input: Map<String, Value>, reply: Reply<SetupStep>) {
        // While the conversation works (a progress step), an answer is no answer to what it
        // asks next: it gets the progress step back (HomeSM asks with an empty input for a step
        // the module sent by itself).
        let working = self.working.lock().ok().and_then(|w| w.clone());
        if let Some(step) = working {
            let _ = reply.send(Ok(step));
            return;
        }
        if let Err(mpsc::error::SendError((_, reply))) = self.inputs.send((input, reply)).await {
            let _ = reply.send(Err(RpcError::new(
                code::INVALID_PARAMS,
                "the set-up conversation has ended",
            )));
        }
    }

    pub fn abort(self) {
        self.task.abort();
    }
}

/// Starts a conversation; its first step answers `reply`. None when there is no such one.
pub fn start(params: &SetupStartParams, ctx: Context, reply: Reply<SetupStep>) -> Option<Handle> {
    let flow = params.flow.as_str();
    if ![NETWORK_FLOW, SETTINGS_FLOW, JOINER_FLOW].contains(&flow) {
        let _ = reply.send(Err(RpcError::new(
            code::INVALID_PARAMS,
            format!("no set-up conversation {flow}"),
        )));
        return None;
    }
    let flow_id = format!("f_{}", thsm_proto::hex::encode(&crate::random::bytes::<6>()));
    let (inputs, rx) = mpsc::channel(2);
    let finished = Arc::new(AtomicBool::new(false));
    let working: Working = Arc::new(Mutex::new(None));
    let c = Conversation {
        ctx,
        flow_id: flow_id.clone(),
        inputs: rx,
        finished: finished.clone(),
        working: working.clone(),
    };
    let network = params.network_id().map(str::to_string);
    let task = match flow {
        NETWORK_FLOW => tokio::spawn(c.add_network(reply)),
        SETTINGS_FLOW => tokio::spawn(c.settings(network.clone(), reply)),
        _ => tokio::spawn(c.joiner(network.clone(), reply)),
    };
    Some(Handle {
        flow_id,
        network,
        inputs,
        finished,
        working,
        task,
    })
}

struct Conversation {
    ctx: Context,
    flow_id: String,
    inputs: mpsc::Receiver<Input>,
    finished: Arc<AtomicBool>,
    working: Working,
}

impl Drop for Conversation {
    fn drop(&mut self) {
        self.finished.store(true, Ordering::Relaxed);
        let _ = self
            .ctx
            .ended
            .try_send(Internal::SetupEnded(self.flow_id.clone()));
    }
}

fn chosen(input: &Map<String, Value>) -> Option<String> {
    input
        .get("choice")
        .or_else(|| input.get("id"))
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn text(input: &Map<String, Value>, key: &str) -> String {
    input
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string()
}

/// A radio address as thsm stores it, from what people type: a serial port (`/dev/ttyS1`,
/// `COM3`), a network radio (`192.168.1.20:6638`, `tcp://host:port`) or a full address.
pub fn radio_address(s: &str) -> Result<String, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("Enter the radio's serial port or network address.".into());
    }
    let full = if s.contains("://") {
        s.to_string()
    } else if s.starts_with('/') || s.to_ascii_uppercase().starts_with("COM") {
        format!("serial://{s}?baud=460800")
    } else {
        match s.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() && p.parse::<u16>().is_ok_and(|p| p > 0) => format!("tcp://{s}"),
            _ => return Err("Add the port to the radio's network address: 192.168.1.20:6638.".into()),
        }
    };
    crate::config::RadioAddr::parse(&full).map_err(|e| format!("That radio address does not work: {e}."))?;
    Ok(full)
}

/// A radio address as people read it: the serial port or `host:port`.
pub fn radio_shown(address: &str) -> String {
    match crate::config::RadioAddr::parse(address) {
        Ok(crate::config::RadioAddr::Serial { path, .. }) => path,
        Ok(crate::config::RadioAddr::Tcp { host, port }) => format!("{host}:{port}"),
        Ok(crate::config::RadioAddr::Spawn { program, .. }) => program,
        Err(_) => address.to_string(),
    }
}

/// A network id from its name: `[a-z0-9-]`, at most 32, not one of `taken`.
fn new_id(name: &str, taken: &[String]) -> String {
    let mut base: String = name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    base.truncate(24);
    if base.is_empty() {
        base = "thread".into();
    }
    let mut id = base.clone();
    let mut n = 2;
    while taken.contains(&id) {
        id = format!("{base}-{n}");
        n += 1;
    }
    id
}

fn radio_form(name: &str, radio: &str, found: &[String]) -> Value {
    let hint = if found.is_empty() {
        "A radio with OpenThread RCP firmware: a serial port (/dev/ttyS1, /dev/ttyUSB0, COM3), or a network radio's address and port (192.168.1.20:6638).".to_string()
    } else {
        format!(
            "A radio with OpenThread RCP firmware: a serial port (found here: {}), or a network radio's address and port (192.168.1.20:6638).",
            found.join(", ")
        )
    };
    json!({
        "type": "object",
        "required": ["radio"],
        "order": ["name", "radio"],
        "properties": {
            "name": {"type": "string", "title": "Name", "maxLength": 60, "default": name},
            "radio": {"type": "string", "title": "Thread radio", "description": hint, "maxLength": 200, "default": radio}
        }
    })
}

fn how_choices() -> Vec<Choice> {
    vec![
        Choice::new("form", "Form a new Thread network")
            .text("New credentials. Matter devices you add through HomeSM join it."),
        Choice::new("restore", "Restore a Thread network from its dataset").text(
            "The active operational dataset (hex) another border router, Home Assistant or a phone exported: the network's devices stay on it.",
        ),
    ]
}

fn form_choices_form() -> Value {
    json!({
        "type": "object",
        "order": ["network_name", "channel"],
        "properties": {
            "network_name": {"type": "string", "title": "Thread network name", "description": "What phones and other border routers show; left empty, one is made up.", "maxLength": 16},
            "channel": {"type": "integer", "title": "Channel", "description": "11 to 26; left empty, one is chosen.", "minimum": 11, "maximum": 26}
        }
    })
}

fn dataset_form() -> Value {
    json!({
        "type": "object",
        "required": ["dataset"],
        "properties": {
            "dataset": {"type": "string", "title": "Active operational dataset (hex)", "minLength": 20, "maxLength": 1000}
        }
    })
}

impl Conversation {
    /// The step to send now; a progress step marks the conversation working until the next.
    fn step(&self, step: Step) -> SetupStep {
        let s = SetupStep::new(self.flow_id.clone(), step);
        if let Ok(mut w) = self.working.lock() {
            *w = (s.step.kind == StepKind::Progress).then(|| s.clone());
        }
        s
    }

    /// The next answer, or None when nobody answered for half an hour or the module stops.
    async fn next(&mut self) -> Option<Input> {
        tokio::time::timeout(IDLE, self.inputs.recv())
            .await
            .ok()
            .flatten()
    }

    fn later(&self, step: Step) {
        self.ctx.notifier.setup_updated(self.step(step));
    }

    /// Answers with an error step and waits for the way back; None when the conversation ends.
    async fn fail(&mut self, reply: Reply<SetupStep>, title: &str, why: String) -> Option<Reply<SetupStep>> {
        let _ = reply.send(Ok(self.step(Step::error(title, Some(why)))));
        self.next().await.map(|(_, back)| back)
    }

    async fn handle(&self, id: &str) -> Option<NetworkHandle> {
        self.ctx.m.network(id).await
    }

    /// Waits until the network's radio answers; why not otherwise.
    async fn radio_ready(&self, id: &str) -> Result<NetworkHandle, String> {
        let Some(h) = self.handle(id).await else {
            return Err("The network did not start.".into());
        };
        let mut w = h.snapshot.clone();
        let end = tokio::time::Instant::now() + RADIO_WAIT;
        loop {
            {
                let s = w.borrow_and_update();
                match s.radio.state.as_str() {
                    "ready" => break,
                    "failed" | "not set" => {
                        return Err(s
                            .last_error
                            .clone()
                            .unwrap_or_else(|| "The radio does not answer as an OpenThread RCP.".into()));
                    }
                    _ => {}
                }
            }
            if tokio::time::timeout_at(end, w.changed())
                .await
                .map_or(true, |r| r.is_err())
            {
                let why = h.snapshot.borrow().last_error.clone();
                return Err(why.unwrap_or_else(|| {
                    "The radio did not answer in 40 seconds: is it an OpenThread RCP (not Zigbee firmware), at 460,800 baud?".into()
                }));
            }
        }
        Ok(h)
    }

    /// Waits until the network is up (leader, router or child).
    async fn attached(&self, h: &NetworkHandle) -> bool {
        let mut w = h.snapshot.clone();
        let end = tokio::time::Instant::now() + ATTACH_WAIT;
        loop {
            if matches!(w.borrow_and_update().role.as_str(), "leader" | "router" | "child") {
                return true;
            }
            if tokio::time::timeout_at(end, w.changed())
                .await
                .map_or(true, |r| r.is_err())
            {
                return false;
            }
        }
    }

    fn running_text(h: &NetworkHandle) -> String {
        let s = h.snapshot.borrow();
        format!(
            "{} on channel {}, PAN ID 0x{:04x}. Matter devices you add through HomeSM join it; devices with a joiner code join through its settings.",
            s.network_name.as_deref().unwrap_or("The Thread network"),
            s.channel.map_or_else(|| "?".to_string(), |c| c.to_string()),
            s.pan_id.unwrap_or(0)
        )
    }

    /// Forms a new Thread network or restores one on a running radio; Ok with the done step.
    async fn bring_up(&mut self, h: &NetworkHandle, how: &str, mut reply: Reply<SetupStep>) -> Option<()> {
        loop {
            if how == "restore" {
                let _ = reply.send(Ok(self.step(Step::form(
                    "The Thread network's dataset",
                    Some("Paste the active operational dataset in hexadecimal (TLVs), as OTBR's `dataset active -x`, Home Assistant or a phone show it.".into()),
                    dataset_form(),
                ))));
                let (input, next) = self.next().await?;
                let parsed = thsm_proto::hex::decode(&text(&input, "dataset"))
                    .ok_or_else(|| "The dataset is hexadecimal: 0-9 and a-f.".to_string())
                    .and_then(|b| thsm_proto::meshcop::Dataset::parse(&b).map_err(|e| e.to_string()))
                    .and_then(|d| {
                        if d.is_complete_active() {
                            Ok(d)
                        } else {
                            Err("The dataset is not complete: it needs the network key, name, PAN ID, channel, prefixes, PSKc, security policy, channel mask and timestamp.".into())
                        }
                    });
                let d = match parsed {
                    Ok(d) => d,
                    Err(why) => {
                        reply = self.fail(next, "That dataset does not work", why).await?;
                        continue;
                    }
                };
                let set = h.ask(|r| Cmd::SetActiveDataset(d, r)).await;
                let started = match set {
                    Ok(()) => h.ask(Cmd::Start).await,
                    Err(e) => Err(e),
                };
                if let Err(e) = started {
                    reply = self.fail(next, "The dataset was not taken", e).await?;
                    continue;
                }
                let _ = next.send(Ok(self.step(Step::progress(
                    "Joining the Thread network",
                    Some("This takes up to half a minute.".into()),
                    0.0,
                ))));
            } else {
                let _ = reply.send(Ok(self.step(Step::form(
                    "The new Thread network",
                    Some("Both may stay empty.".into()),
                    form_choices_form(),
                ))));
                let (input, next) = self.next().await?;
                let name = Some(text(&input, "network_name")).filter(|n| !n.is_empty());
                let channel = input
                    .get("channel")
                    .and_then(Value::as_u64)
                    .and_then(|c| u8::try_from(c).ok())
                    .filter(|c| (11..=26).contains(c));
                let formed = h
                    .ask(|r| Cmd::Form {
                        name,
                        channel,
                        pan_id: None,
                        reply: r,
                    })
                    .await;
                if let Err(e) = formed {
                    reply = self.fail(next, "The network was not formed", e).await?;
                    continue;
                }
                let _ = next.send(Ok(self.step(Step::progress(
                    "Forming the Thread network",
                    None,
                    0.0,
                ))));
            }
            if self.attached(h).await {
                self.later(Step::done("The Thread network runs", Some(Self::running_text(h))));
                return Some(());
            }
            self.later(Step::error(
                "The Thread network did not come up",
                Some("Its radio answers, but the node did not start in half a minute. Look at the radio and try again.".into()),
            ));
            reply = self.next().await.map(|(_, back)| back)?;
        }
    }

    // ------------------------------------------------------------------ add a network

    async fn add_network(mut self, mut reply: Reply<SetupStep>) {
        let config = self.ctx.m.0.config.read().await.clone();
        if config.networks.len() >= MAX_NETWORKS {
            let _ = reply.send(Ok(self.step(Step::error(
                "No more Thread networks",
                Some(format!(
                    "This module runs at most {MAX_NETWORKS} networks, a radio each."
                )),
            ))));
            return;
        }
        let found = tokio::task::spawn_blocking(crate::rcp::serial_ports)
            .await
            .unwrap_or_default();
        let used: Vec<String> = config.networks.iter().map(|n| radio_shown(&n.radio)).collect();
        let free: Vec<String> = found.iter().filter(|p| !used.contains(p)).cloned().collect();
        let count = config.networks.len();
        let mut name = if count == 0 {
            "Thread".to_string()
        } else {
            format!("Thread {}", count + 1)
        };
        let mut radio = free.first().cloned().unwrap_or_default();
        let id = loop {
            let _ = reply.send(Ok(self.step(Step::form(
                "The Thread radio",
                Some("Each Thread network runs on its own radio with OpenThread RCP firmware: an SMHUB radio, an SLZB device or a USB stick.".into()),
                radio_form(&name, &radio, &free),
            ))));
            let Some((input, next)) = self.next().await else {
                return;
            };
            name = text(&input, "name");
            radio = text(&input, "radio");
            let address = match radio_address(&radio) {
                Ok(a) => a,
                Err(why) => {
                    let Some(back) = self.fail(next, "These settings do not work", why).await else {
                        return;
                    };
                    reply = back;
                    continue;
                }
            };
            let config = self.ctx.m.0.config.read().await.clone();
            if let Some(other) = config
                .networks
                .iter()
                .find(|n| radio_shown(&n.radio) == radio_shown(&address))
            {
                let why = format!("The network {} uses this radio.", other.name);
                let Some(back) = self.fail(next, "These settings do not work", why).await else {
                    return;
                };
                reply = back;
                continue;
            }
            let ids: Vec<String> = config.networks.iter().map(|n| n.id.clone()).collect();
            let ifaces: Vec<String> = config.networks.iter().map(|n| n.interface.clone()).collect();
            let n = NetworkConfig {
                id: new_id(if name.is_empty() { "thread" } else { &name }, &ids),
                name: if name.is_empty() {
                    "Thread".into()
                } else {
                    name.clone()
                },
                radio: address,
                interface: crate::config::free_interface(&ifaces),
                ..NetworkConfig::default()
            };
            let id = n.id.clone();
            if let Err(e) = self.ctx.m.add_network(n).await {
                let Some(back) = self.fail(next, "These settings do not work", e).await else {
                    return;
                };
                reply = back;
                continue;
            }
            let _ = next.send(Ok(self.step(Step::progress(
                "Starting the radio",
                Some("This takes a few seconds.".into()),
                0.0,
            ))));
            match self.radio_ready(&id).await {
                Ok(h) => {
                    if h.snapshot.borrow().has_dataset {
                        // The radio's network was stored before (a network added again).
                        let up = self.attached(&h).await;
                        if up {
                            self.later(Step::done(
                                "The Thread network runs",
                                Some(Self::running_text(&h)),
                            ));
                            return;
                        }
                    }
                    break id;
                }
                Err(why) => {
                    // Nothing was stored for it: it goes again.
                    let _ = self.ctx.m.remove_network(&id).await;
                    self.later(Step::error("The radio does not answer", Some(why)));
                    let Some((_, back)) = self.next().await else {
                        return;
                    };
                    reply = back;
                }
            }
        };
        let Some(h) = self.handle(&id).await else { return };
        self.later(Step::choice(
            "A new Thread network or an existing one?",
            Some("The radio answers.".into()),
            how_choices(),
        ));
        let Some((input, next)) = self.next().await else {
            return;
        };
        let how = chosen(&input).unwrap_or_else(|| "form".into());
        let _ = self.bring_up(&h, &how, next).await;
    }

    // ------------------------------------------------------------------ change a network

    async fn settings(mut self, network: Option<String>, reply: Reply<SetupStep>) {
        let config = self.ctx.m.0.config.read().await.clone();
        let Some(n) = network
            .as_deref()
            .and_then(|id| config.networks.iter().find(|n| n.id == id))
            .cloned()
        else {
            let _ = reply.send(Ok(self.step(Step::error(
                "Which network?",
                Some("This conversation changes one network: start it from the network.".into()),
            ))));
            return;
        };
        let h = self.handle(&n.id).await;
        let has_dataset = h.as_ref().is_some_and(|h| h.snapshot.borrow().has_dataset);
        let mut choices = Vec::new();
        // A stopped network's radio is closed: what needs the network waits until it is started.
        if has_dataset {
            choices.push(
                Choice::new("credentials", "Show its Thread credentials")
                    .text("The active dataset in hex, for a phone or another Matter controller."),
            );
            choices.push(
                Choice::new("channel", "Move it to another channel")
                    .text("Its devices move along, 30 seconds later."),
            );
        } else if !n.stopped {
            choices.extend(how_choices());
        }
        choices.push(
            Choice::new("change", "Change its radio or name")
                .text("The radio moved or has a new address; the Thread network stays the same."),
        );
        choices.push(
            Choice::new("remove", "Remove this network")
                .text("Its radio stops; its credentials stay stored in the data folder."),
        );
        choices.push(Choice::new("keep", "Leave it as it is"));
        let stopped = if n.stopped {
            " The network is stopped: start it to form, restore or move it."
        } else {
            ""
        };
        let _ = reply.send(Ok(self.step(Step::choice(
            format!("The Thread network {}", n.name),
            Some(format!("Its radio: {}.{stopped}", radio_shown(&n.radio))),
            choices,
        ))));
        let Some((input, mut next)) = self.next().await else {
            return;
        };
        match chosen(&input).as_deref() {
            Some(how @ ("form" | "restore")) => {
                let Some(h) = h else {
                    let _ = next.send(Ok(self.step(Step::error("The network is not running", None))));
                    return;
                };
                let how = how.to_string();
                let _ = self.bring_up(&h, &how, next).await;
            }
            Some("credentials") => {
                let tlvs = match &h {
                    Some(h) => h
                        .ask(Cmd::ActiveDataset)
                        .await
                        .ok()
                        .flatten()
                        .map(|d| thsm_proto::hex::encode(&d.bytes())),
                    None => None,
                };
                let step = match tlvs {
                    Some(t) => Step::done(
                        "The Thread credentials",
                        Some(format!(
                            "Active operational dataset (keep it private: it holds the network key):\n{t}"
                        )),
                    ),
                    None => Step::error("The network has no credentials yet", None),
                };
                let _ = next.send(Ok(self.step(step)));
            }
            Some("channel") => loop {
                let current = h.as_ref().and_then(|h| h.snapshot.borrow().channel).unwrap_or(15);
                let _ = next.send(Ok(self.step(Step::form(
                    "The new channel",
                    Some(format!("Now on channel {current}.")),
                    json!({"type": "object", "required": ["channel"], "properties": {
                        "channel": {"type": "integer", "title": "Channel", "minimum": 11, "maximum": 26, "default": current}}}),
                ))));
                let Some((input, answer)) = self.next().await else {
                    return;
                };
                let channel = input
                    .get("channel")
                    .and_then(Value::as_u64)
                    .and_then(|c| u8::try_from(c).ok())
                    .unwrap_or(0);
                let res = match &h {
                    Some(h) => {
                        h.ask(|r| Cmd::ChangeChannel {
                            channel,
                            delay_ms: Some(CHANNEL_DELAY_MS),
                            reply: r,
                        })
                        .await
                    }
                    None => Err("The network is not running.".into()),
                };
                match res {
                    Ok(_) => {
                        let _ = answer.send(Ok(self.step(Step::done(
                            format!("The network moves to channel {channel}"),
                            Some("In 30 seconds; its devices move along.".into()),
                        ))));
                        return;
                    }
                    Err(e) => {
                        let Some(back) = self.fail(answer, "The channel was not changed", e).await else {
                            return;
                        };
                        next = back;
                    }
                }
            },
            Some("change") => loop {
                let found = tokio::task::spawn_blocking(crate::rcp::serial_ports)
                    .await
                    .unwrap_or_default();
                let _ = next.send(Ok(self.step(Step::form(
                    "The Thread radio",
                    Some("The network starts again with these settings.".into()),
                    radio_form(&n.name, &radio_shown(&n.radio), &found),
                ))));
                let Some((input, answer)) = self.next().await else {
                    return;
                };
                let address = match radio_address(&text(&input, "radio")) {
                    Ok(a) => a,
                    Err(why) => {
                        let Some(back) = self.fail(answer, "These settings do not work", why).await else {
                            return;
                        };
                        next = back;
                        continue;
                    }
                };
                let mut changed = n.clone();
                changed.radio = address;
                let name = text(&input, "name");
                if !name.is_empty() {
                    changed.name = name;
                }
                changed.enabled = true;
                if let Err(e) = self.ctx.m.update_network(changed).await {
                    let Some(back) = self.fail(answer, "These settings do not work", e).await else {
                        return;
                    };
                    next = back;
                    continue;
                }
                let stopped = self
                    .ctx
                    .m
                    .0
                    .config
                    .read()
                    .await
                    .networks
                    .iter()
                    .any(|x| x.id == n.id && x.stopped);
                if stopped {
                    let _ = answer.send(Ok(self.step(Step::done(
                        "The new settings are saved",
                        Some("The network stays stopped until it is started.".into()),
                    ))));
                    return;
                }
                let _ = answer.send(Ok(self.step(Step::progress("Starting the radio", None, 0.0))));
                match self.radio_ready(&n.id).await {
                    Ok(h) => {
                        let text = if self.attached(&h).await {
                            Self::running_text(&h)
                        } else {
                            "The radio answers.".into()
                        };
                        self.later(Step::done("The network runs with its new settings", Some(text)));
                        return;
                    }
                    Err(why) => {
                        self.later(Step::error("The radio does not answer", Some(why)));
                        let Some((_, back)) = self.next().await else {
                            return;
                        };
                        next = back;
                    }
                }
            },
            Some("remove") => {
                let _ = next.send(Ok(self.step(Step::choice(
                    format!("Remove the network {}?", n.name),
                    Some("Its radio stops and its devices lose this border router. Its credentials stay in the data folder.".into()),
                    vec![Choice::new("remove", "Remove it"), Choice::new("keep", "Keep it")],
                ))));
                let Some((input, answer)) = self.next().await else {
                    return;
                };
                if chosen(&input).as_deref() != Some("remove") {
                    let _ = answer.send(Ok(self.step(Step::done("Nothing was changed", None))));
                    return;
                }
                let step = match self.ctx.m.remove_network(&n.id).await {
                    Ok(()) => Step::done(format!("The network {} was removed", n.name), None),
                    Err(e) => Step::error("The network was not removed", Some(e)),
                };
                let _ = answer.send(Ok(self.step(step)));
            }
            _ => {
                let _ = next.send(Ok(self.step(Step::done("Nothing was changed", None))));
            }
        }
    }

    // ------------------------------------------------------------------ a joiner

    async fn joiner(mut self, network: Option<String>, mut reply: Reply<SetupStep>) {
        let mut running = Vec::new();
        for h in self.ctx.m.networks().await {
            let up = matches!(h.snapshot.borrow().role.as_str(), "leader" | "router");
            if up {
                running.push(h);
            }
        }
        let h = match network.as_deref() {
            Some(id) => running.into_iter().find(|h| h.id == id),
            None if running.len() <= 1 => running.into_iter().next(),
            None => {
                let choices: Vec<Choice> = running
                    .iter()
                    .map(|h| Choice::new(h.id.clone(), h.snapshot.borrow().name.clone()))
                    .collect();
                let _ = reply.send(Ok(self.step(Step::choice(
                    "Which Thread network should it join?",
                    None,
                    choices,
                ))));
                let Some((input, next)) = self.next().await else {
                    return;
                };
                reply = next;
                let id = chosen(&input);
                running.into_iter().find(|h| Some(&h.id) == id.as_ref())
            }
        };
        let Some(h) = h else {
            let _ = reply.send(Ok(self.step(Step::error(
                "No Thread network is running",
                Some("Set up a Thread network first, or wait until its radio runs it.".into()),
            ))));
            return;
        };
        loop {
            let _ = reply.send(Ok(self.step(Step::form(
                "The device's joiner code",
                Some("For a Thread device that joins with a joiner code (PSKd), printed on it or in its app. A Matter device is added as a Matter device instead.".into()),
                json!({"type": "object", "required": ["code"], "order": ["code", "eui64"], "properties": {
                    "code": {"type": "string", "title": "Joiner code", "description": "6 to 32 characters: digits and capital letters except I, O, Q and Z.", "minLength": 6, "maxLength": 32},
                    "eui64": {"type": "string", "title": "EUI-64 (optional)", "description": "16 hexadecimal digits; left empty, any device with the code may join.", "maxLength": 23}}}),
            ))));
            let Some((input, next)) = self.next().await else {
                return;
            };
            let pskd = text(&input, "code").to_uppercase();
            let eui = text(&input, "eui64").replace([':', '-', ' '], "").to_lowercase();
            let eui64 = if eui.is_empty() {
                None
            } else {
                match thsm_proto::hex::decode_array::<8>(&eui) {
                    Some(e) => Some(e),
                    None => {
                        let why = "The EUI-64 is 16 hexadecimal digits, for example 00:12:4b:00:1c:a1:b2:c3."
                            .to_string();
                        let Some(back) = self.fail(next, "That does not work", why).await else {
                            return;
                        };
                        reply = back;
                        continue;
                    }
                }
            };
            let mut events = self.ctx.m.subscribe();
            let added = h
                .ask(|r| Cmd::AddJoiner {
                    eui64,
                    pskd,
                    timeout_s: JOINER_WINDOW_S,
                    reply: r,
                })
                .await;
            if let Err(e) = added {
                let Some(back) = self.fail(next, "The joiner was not added", e).await else {
                    return;
                };
                reply = back;
                continue;
            }
            // The network admits joiners once its commissioner is active and the steering data
            // reached the routers; only then is the person told to start.
            let _ = next.send(Ok(self.step(Step::progress(
                "Opening the network for the device",
                None,
                0.0,
            ))));
            if !self.commissioner_active(&h).await {
                self.later(Step::error(
                    "The network does not let devices in",
                    Some("Its commissioner did not start: another commissioner (a phone app, another border router) may hold the network.".into()),
                ));
                return;
            }
            self.later(Step::progress(
                "Waiting for the device",
                Some("Start joining on the device now (often in its app, or by its button). The network lets it in for 5 minutes.".into()),
                0.1,
            ));
            let step = self.wait_for_joiner(&h.id, &mut events).await;
            self.later(step);
            return;
        }
    }

    /// Waits until the network's commissioner is active, and a little for its steering data
    /// to reach the routers.
    async fn commissioner_active(&self, h: &NetworkHandle) -> bool {
        let mut w = h.snapshot.clone();
        let end = tokio::time::Instant::now() + COMMISSIONER_WAIT;
        loop {
            if w.borrow_and_update().commissioner == "active" {
                tokio::time::sleep(STEERING_SPREAD).await;
                return true;
            }
            if tokio::time::timeout_at(end, w.changed())
                .await
                .map_or(true, |r| r.is_err())
            {
                return false;
            }
        }
    }

    /// Follows the joiner until it has the credentials and attaches, fails, or the window ends.
    async fn wait_for_joiner(
        &self,
        id: &str,
        events: &mut broadcast::Receiver<crate::manager::ApiEvent>,
    ) -> Step {
        let end = tokio::time::Instant::now() + Duration::from_secs(u64::from(JOINER_WINDOW_S) + 30);
        let mut entrusted = false;
        loop {
            let ev = match tokio::time::timeout_at(end, events.recv()).await {
                Ok(Ok(ev)) => ev,
                Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
                Ok(Err(broadcast::error::RecvError::Closed)) | Err(_) => {
                    return if entrusted {
                        Step::done(
                            "The device has the network's credentials",
                            Some("It did not attach yet; it should within a minute.".into()),
                        )
                    } else {
                        Step::error(
                            "No device joined",
                            Some("No device with that code joined in 5 minutes. Check the code and start joining on the device again.".into()),
                        )
                    };
                }
            };
            if ev.network.as_deref() != Some(id) {
                continue;
            }
            match ev.kind.as_str() {
                "joiner" => match ev.data.get("state").and_then(Value::as_str) {
                    Some("connecting") => self.later(Step::progress("The device is joining", None, 0.3)),
                    Some("accepted") => {
                        let who = [ev.data.get("vendor"), ev.data.get("model")]
                            .into_iter()
                            .flatten()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(" ");
                        self.later(Step::progress(
                            "The device is accepted",
                            Some(if who.is_empty() {
                                "Sending it the network's credentials.".into()
                            } else {
                                format!("{who}: sending it the network's credentials.")
                            }),
                            0.6,
                        ));
                    }
                    Some("entrusted") => {
                        entrusted = true;
                        self.later(Step::progress(
                            "The device has the credentials",
                            Some("Waiting for it to attach.".into()),
                            0.8,
                        ));
                    }
                    Some("failed") => {
                        return Step::error(
                            "The device could not join",
                            Some("The secure session failed: most often the joiner code is wrong.".into()),
                        );
                    }
                    _ => {}
                },
                "device_joined" if entrusted => {
                    return Step::done(
                        "The device joined",
                        Some("It is on the Thread network now.".into()),
                    );
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn radios_ids_interfaces() {
        assert_eq!(
            radio_address("/dev/ttyS1").as_deref(),
            Ok("serial:///dev/ttyS1?baud=460800")
        );
        assert_eq!(radio_address("COM3").as_deref(), Ok("serial://COM3?baud=460800"));
        assert_eq!(
            radio_address("192.168.1.20:6638").as_deref(),
            Ok("tcp://192.168.1.20:6638")
        );
        assert_eq!(
            radio_address("tcp://slzb.local:6638").as_deref(),
            Ok("tcp://slzb.local:6638")
        );
        assert!(radio_address("192.168.1.20").is_err());
        assert!(radio_address("").is_err());
        assert_eq!(
            radio_address("spawn:///bin/sh?args=-c,id").is_ok(),
            cfg!(feature = "simulated-radio")
        );
        assert_eq!(radio_shown("serial:///dev/ttyS1?baud=460800"), "/dev/ttyS1");
        assert_eq!(radio_shown("tcp://10.0.0.2:6638"), "10.0.0.2:6638");
        assert_eq!(new_id("Thread", &[]), "thread");
        assert_eq!(new_id("Thread", &["thread".into()]), "thread-2");
        assert_eq!(new_id("Living room / upstairs!", &[]), "living-room-upstairs");
        assert_eq!(new_id("???", &[]), "thread");
        assert_eq!(crate::config::free_interface(&["wpan0".into()]), "wpan1");
    }
}
