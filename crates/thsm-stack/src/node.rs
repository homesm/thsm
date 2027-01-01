//! The node: its state, what goes in and out, the timers, and the public API.

use crate::random::Random;
use crate::security::KeyManager;
use crate::settings::Settings;
use crate::timer::{TimerId, Timers};
use crate::{addr, br, coap, diag, mac, mesh, meshcop, mle, netdata, radio};
use std::collections::VecDeque;
use std::net::{Ipv6Addr, SocketAddrV6};
use thsm_proto::mac::ExtAddr;
use thsm_proto::meshcop::Dataset;

/// Outputs waiting to be drained; more than this means the owner is not draining, and the
/// oldest host packets are dropped first.
pub const MAX_OUTPUTS: usize = 512;

/// Settings that could not be written are written again after this pause, doubling to the
/// maximum.
pub const PERSIST_RETRY_MIN_MS: u64 = 1000;
pub const PERSIST_RETRY_MAX_MS: u64 = 60_000;

/// Static choices for a node.
#[derive(Clone, Debug)]
pub struct Config {
    /// At most this many children (Thread allows 511).
    pub max_children: usize,
    /// The child timeout given to end devices that ask for none, seconds.
    pub default_child_timeout_s: u32,
    /// Whether this node may become a router (a border router always may).
    pub router_eligible: bool,
    /// The leader weight this node announces.
    pub leader_weight: u8,
    /// Routers wanted before REEDs stop upgrading (Thread: 16).
    pub router_upgrade_threshold: u8,
    /// Routers above which routers consider downgrading (Thread: 23).
    pub router_downgrade_threshold: u8,
    /// Whether this node is a border router: it publishes an OMR prefix and a route to the
    /// infrastructure link, and runs the border routing manager.
    pub border_router: bool,
    pub vendor_name: String,
    pub vendor_model: String,
    pub vendor_sw_version: String,
    /// The Thread stack version text in diagnostics.
    pub stack_version: String,
    /// Ports of services the owner hosts on this node (SRP, DNS): datagrams to them are
    /// handed out as [`Output::Udp`].
    pub udp_ports: Vec<u16>,
    /// In front of every log line of this node, for example `network home: `.
    pub log_prefix: String,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            max_children: 64,
            default_child_timeout_s: 240,
            router_eligible: true,
            leader_weight: 64,
            router_upgrade_threshold: 16,
            router_downgrade_threshold: 23,
            border_router: true,
            vendor_name: "HomeSM".into(),
            vendor_model: "thsm".into(),
            vendor_sw_version: env!("CARGO_PKG_VERSION").into(),
            stack_version: format!("thsm/{}", env!("CARGO_PKG_VERSION")),
            udp_ports: Vec::new(),
            log_prefix: String::new(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Disabled,
    Detached,
    Child,
    Router,
    Leader,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Role::Disabled => "disabled",
            Role::Detached => "detached",
            Role::Child => "child",
            Role::Router => "router",
            Role::Leader => "leader",
        }
    }
    pub fn is_attached(self) -> bool {
        matches!(self, Role::Child | Role::Router | Role::Leader)
    }
    pub fn is_router_or_leader(self) -> bool {
        matches!(self, Role::Router | Role::Leader)
    }
}

/// What the node asks its owner to do.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Output {
    /// Bytes for the RCP (already HDLC framed).
    Rcp(Vec<u8>),
    /// An IPv6 packet for the host's network interface.
    Host(Vec<u8>),
    /// An ICMPv6 message for the infrastructure interface (router advertisements and
    /// solicitations), as the ICMPv6 body: type, code, checksum (zero; the kernel fills it),
    /// data.
    Infra {
        dst: Ipv6Addr,
        icmp: Vec<u8>,
    },
    /// A UDP datagram for a service the owner hosts.
    Udp {
        local: SocketAddrV6,
        remote: SocketAddrV6,
        data: Vec<u8>,
    },
    /// The settings changed: write [`Node::settings`] and call [`Node::settings_written`], or
    /// [`Node::settings_not_written`] when that failed.
    Persist,
    /// A joiner's DTLS record for the commissioner's session (the owner runs DTLS).
    JoinerRecord(crate::meshcop::JoinerRecord),
    Event(Event),
}

/// Things that happened, for the faces (API events, MQTT, the module protocol).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Event {
    RoleChanged {
        role: Role,
        rloc16: u16,
    },
    PartitionChanged {
        partition_id: u32,
    },
    ChildAdded {
        ext: ExtAddr,
        rloc16: u16,
    },
    ChildRemoved {
        ext: ExtAddr,
        rloc16: u16,
    },
    RouterAdded {
        router_id: u8,
    },
    RouterRemoved {
        router_id: u8,
    },
    NetworkDataChanged,
    ActiveDatasetChanged,
    PendingDatasetChanged,
    RadioReady,
    RadioReset {
        status: String,
    },
    RadioFailed {
        reason: String,
    },
    EnergyScanDone {
        results: Vec<(u8, i8)>,
    },
    DiagnosticAnswer {
        from: Ipv6Addr,
        tlvs: Vec<u8>,
    },
    /// Something happened to a joiner: `joiner_id` when it concerns one, a `state`
    /// (`entrusted`: it has the network's credentials; `refused`: another commissioner is
    /// active), and a text for people.
    JoinerEvent {
        joiner_id: Option<[u8; 8]>,
        state: &'static str,
        text: String,
    },
    CommissionerStateChanged {
        active: bool,
    },
    /// A plain-words note for the log (the engine logs through `tracing` as well).
    Note(String),
}

/// One Thread network on one radio.
pub struct Node {
    pub(crate) cfg: Config,
    pub(crate) rng: Box<dyn Random>,
    pub(crate) now: u64,
    pub(crate) timers: Timers,
    pub(crate) radio: radio::Radio,
    pub(crate) out: VecDeque<Output>,
    pub(crate) settings_dirty: bool,
    /// The pause before the next try after a write that failed.
    persist_retry_ms: u64,

    // Identity and credentials.
    pub(crate) enabled: bool,
    pub(crate) ext_addr: ExtAddr,
    pub(crate) ml_iid: [u8; 8],
    pub(crate) active: Option<Dataset>,
    pub(crate) pending: Option<Dataset>,
    pub(crate) keys: KeyManager,

    // The subsystems.
    pub(crate) mac: mac::MacState,
    pub(crate) mesh: mesh::MeshState,
    pub(crate) mle: mle::MleState,
    pub(crate) netdata: netdata::NetdataState,
    pub(crate) addr: addr::AddrState,
    pub(crate) coap: coap::CoapState,
    pub(crate) meshcop: meshcop::MeshcopState,
    pub(crate) br: br::BrState,
    pub(crate) diag: diag::DiagState,
}

fn random_ext_addr(rng: &mut dyn Random) -> ExtAddr {
    let mut ext = [0u8; 8];
    rng.fill(&mut ext);
    ext[0] &= !0x01; // not a group address
    ext[0] |= 0x02; // locally administered
    ExtAddr(ext)
}

impl Node {
    pub fn new(cfg: Config, mut rng: Box<dyn Random>) -> Self {
        let ext_addr = random_ext_addr(rng.as_mut());
        let mut ml_iid = [0u8; 8];
        rng.fill(&mut ml_iid);
        Node {
            cfg,
            rng,
            now: 0,
            timers: Timers::default(),
            radio: radio::Radio::new(),
            out: VecDeque::new(),
            settings_dirty: false,
            persist_retry_ms: PERSIST_RETRY_MIN_MS,
            enabled: false,
            ext_addr,
            ml_iid,
            active: None,
            pending: None,
            keys: KeyManager::new([0; 16], 0),
            mac: mac::MacState::default(),
            mesh: mesh::MeshState::default(),
            mle: mle::MleState::default(),
            netdata: netdata::NetdataState::default(),
            addr: addr::AddrState::default(),
            coap: coap::CoapState::default(),
            meshcop: meshcop::MeshcopState::default(),
            br: br::BrState::default(),
            diag: diag::DiagState::default(),
        }
    }

    // ---- Outputs and time ------------------------------------------------------------

    pub(crate) fn emit(&mut self, o: Output) {
        if self.out.len() >= MAX_OUTPUTS {
            // Drop the oldest host packet first; never drop RCP bytes or persistence.
            if let Some(pos) = self
                .out
                .iter()
                .position(|x| matches!(x, Output::Host(_) | Output::Udp { .. }))
            {
                self.out.remove(pos);
            } else if let Some(pos) = self.out.iter().position(|x| matches!(x, Output::Event(_))) {
                self.out.remove(pos);
            }
        }
        self.out.push_back(o);
    }

    pub(crate) fn event(&mut self, e: Event) {
        self.emit(Output::Event(e));
    }

    pub(crate) fn persist(&mut self) {
        if !self.settings_dirty {
            self.settings_dirty = true;
            self.emit(Output::Persist);
        }
    }

    /// The next output, or `None`.
    pub fn poll_output(&mut self) -> Option<Output> {
        if !self.radio.out.is_empty() {
            return Some(Output::Rcp(std::mem::take(&mut self.radio.out)));
        }
        self.out.pop_front()
    }

    /// The earliest time (ms) the node must be called with [`Node::handle_timeout`].
    pub fn next_timeout(&self) -> Option<u64> {
        [self.timers.next(), self.radio.deadline()]
            .into_iter()
            .flatten()
            .min()
    }

    pub fn handle_timeout(&mut self, now: u64) {
        self.now = now;
        if self.radio.deadline().is_some_and(|t| t <= now) {
            self.radio.handle_timeout(now);
            self.process_radio_events();
        }
        for id in self.timers.take_expired(now) {
            match id {
                TimerId::RadioResponse | TimerId::RadioRecovery => {}
                TimerId::Attach => self.mle_attach_timer(),
                TimerId::Advertisement => self.mle_advertisement_timer(),
                TimerId::MleDelayed => self.mle_delayed_timer(),
                TimerId::Children => self.mle_children_timer(),
                TimerId::Routers => self.mle_routers_timer(),
                TimerId::KeepAlive => self.mle_keep_alive_timer(),
                TimerId::RouterSelection => self.mle_router_selection_timer(),
                TimerId::Mesh => self.mesh_timer(),
                TimerId::AddressResolver => self.addr_timer(),
                TimerId::Coap => self.coap_timer(),
                TimerId::NetworkData => self.netdata_timer(),
                TimerId::Dataset => self.dataset_timer(),
                TimerId::KeyRotation => self.key_rotation_timer(),
                TimerId::BorderRouting => self.br_timer(),
                TimerId::MeshCop => self.meshcop_timer(),
                TimerId::Persist => self.emit(Output::Persist),
                TimerId::Diagnostics => self.diag_timer(),
            }
        }
        self.after_input();
    }

    /// Work that follows every input: transmit what waits, store counters that came close.
    pub(crate) fn after_input(&mut self) {
        self.mac_pump();
        if self.enabled && self.keys.needs_store() {
            let (mac, mle) = self.keys.store_values();
            self.keys.stored_pending = Some((mac, mle));
            self.persist();
        }
    }

    // ---- Radio -------------------------------------------------------------------------

    /// Opens the radio: resets the RCP and configures it. Call again after reopening the port.
    pub fn start_radio(&mut self, now: u64) {
        self.now = now;
        self.radio_settings_from_state();
        self.radio.start(now);
    }

    /// Bytes read from the RCP.
    pub fn radio_input(&mut self, bytes: &[u8], now: u64) {
        self.now = now;
        self.radio.receive(bytes, now);
        self.process_radio_events();
        self.after_input();
    }

    pub(crate) fn process_radio_events(&mut self) {
        let mut guard = 0;
        while let Some(ev) = self.radio.events.pop_front() {
            guard += 1;
            if guard > 4096 {
                break;
            }
            match ev {
                radio::Event::Ready => {
                    self.event(Event::RadioReady);
                    self.mac_radio_ready();
                }
                radio::Event::UnexpectedReset { status } => {
                    nlog!(self, warn, "radio reset by itself ({status}); restoring it");
                    self.event(Event::RadioReset {
                        status: status.to_string(),
                    });
                }
                radio::Event::Restarting => {
                    // What the radio used last is not known (its acknowledgements, a frame on its
                    // way): it goes on from the stored value, as after a restart.
                    self.keys.continue_from_stored();
                    self.radio.desired.frame_counter.0 = self.keys.mac_counter;
                }
                radio::Event::Received(rx) => self.mac_receive(rx),
                radio::Event::TxDone { result, security } => self.mac_tx_done(result, security),
                radio::Event::EnergyScan { channel, max_rssi } => self.diag_energy_result(channel, max_rssi),
                radio::Event::Failed { reason } => {
                    nlog!(self, error, "radio failed: {reason}");
                    self.event(Event::RadioFailed { reason });
                }
                radio::Event::Log(l) => nlog!(self, debug, "RCP: {l}"),
            }
        }
    }

    /// Copies what the radio must hold (addresses, channel, keys) into its settings.
    pub(crate) fn radio_settings_from_state(&mut self) {
        let d = &mut self.radio.desired;
        d.ext_addr = self.ext_addr;
        d.short_addr = self.mle.rloc16;
        d.rx_on_when_idle = true;
        d.src_match_enabled = true;
        if let Some(a) = &self.active {
            d.pan_id = a.pan_id.unwrap_or(0xffff);
            d.channel = a.channel_number().unwrap_or(11);
        } else {
            d.pan_id = 0xffff;
            if d.channel == 0 {
                d.channel = 11;
            }
        }
        if self.active.is_some() {
            let k = self.keys.current();
            d.mac_key = Some(radio::MacKeyMaterial {
                key_id_mode: 1,
                key_index: crate::security::key_index(k.sequence),
                prev: self.keys.prev().mac,
                current: k.mac,
                next: self.keys.next().mac,
            });
        } else {
            d.mac_key = None;
        }
        d.frame_counter.0 = self.keys.mac_counter;
        let now = self.now;
        self.radio.sync(now);
    }

    // ---- Settings ----------------------------------------------------------------------

    /// What to store now.
    pub fn settings(&self) -> Settings {
        let (mac_fc, mle_fc) = self
            .keys
            .stored_pending
            .unwrap_or((self.keys.stored_mac, self.keys.stored_mle));
        let mut s = Settings::new();
        s.enabled = self.enabled;
        s.active_dataset = self.active.as_ref().map(|d| thsm_proto::hex::encode(&d.bytes()));
        s.pending_dataset = self
            .pending_with_time_left()
            .map(|d| thsm_proto::hex::encode(&d.bytes()));
        s.ext_address = Some(self.ext_addr.hex());
        s.ml_iid = Some(thsm_proto::hex::encode(&self.ml_iid));
        s.key_sequence = self.keys.sequence();
        s.mac_frame_counter = mac_fc;
        s.mle_frame_counter = mle_fc;
        s.role = Some(self.mle.role.name().to_string());
        s.rloc16 = Some(self.mle.rloc16);
        s.previous_partition_id = Some(self.mle.leader_data.partition_id);
        s.srp_port = self.netdata.last_srp_port;
        s.children = self.mle_child_infos();
        s.parent = self.mle.parent.as_ref().map(|p| crate::settings::ParentInfo {
            ext_address: p.ext.hex(),
            version: p.version,
        });
        s.border_router = self.br.settings();
        s
    }

    /// The owner wrote `s` (from [`Node::settings`]) durably.
    pub fn settings_written(&mut self, s: &Settings) {
        self.settings_dirty = false;
        self.persist_retry_ms = PERSIST_RETRY_MIN_MS;
        self.timers.stop(TimerId::Persist);
        self.keys.stored(s.mac_frame_counter, s.mle_frame_counter);
        if self
            .keys
            .stored_pending
            .is_some_and(|p| p.0 <= s.mac_frame_counter && p.1 <= s.mle_frame_counter)
        {
            self.keys.stored_pending = None;
        }
        // Frames held back for the store go out now.
        self.mac_pump();
    }

    /// The owner could not write the settings: [`Output::Persist`] comes again after a pause, and
    /// only then (frames wait meanwhile once the counters reach the stored values).
    pub fn settings_not_written(&mut self, now: u64) {
        self.timers.set(TimerId::Persist, now + self.persist_retry_ms);
        self.persist_retry_ms = (self.persist_retry_ms * 2).min(PERSIST_RETRY_MAX_MS);
    }

    /// Loads stored settings before the radio starts. Counters continue from the stored
    /// values, which are ahead of anything used.
    pub fn restore(&mut self, s: &Settings) -> Result<(), String> {
        if s.format > crate::settings::FORMAT {
            return Err(format!(
                "settings format {} is newer than this program's",
                s.format
            ));
        }
        if let Some(e) = s.ext_address.as_deref().and_then(ExtAddr::parse_hex) {
            self.ext_addr = e;
        }
        if let Some(i) = s.ml_iid.as_deref().and_then(thsm_proto::hex::decode_array::<8>) {
            self.ml_iid = i;
        }
        if let Some(a) = &s.active_dataset {
            let b = thsm_proto::hex::decode(a).ok_or("the stored active dataset is not hexadecimal")?;
            let d = Dataset::parse(&b).map_err(|e| e.to_string())?;
            if let Some(k) = d.network_key {
                self.keys = KeyManager::new(k, s.key_sequence);
            }
            if let Some(p) = &d.security_policy {
                self.keys.rotation_hours = p.rotation_hours;
            }
            self.active = Some(d);
        }
        if let Some(p) = &s.pending_dataset
            && let Some(b) = thsm_proto::hex::decode(p)
        {
            self.pending = Dataset::parse(&b).ok();
            // It takes effect after the time that was left when it was stored.
            if let Some(d) = &self.pending {
                let left = d.delay_timer.unwrap_or(meshcop::DEFAULT_DELAY_TIMER_MS);
                let at = self.now + u64::from(left);
                self.meshcop.pending_at = Some(at);
                self.timers.set(TimerId::Dataset, at);
            }
        }
        self.keys
            .restore_counters(s.mac_frame_counter, s.mle_frame_counter);
        self.mle.previous_partition_id = s.previous_partition_id;
        self.mle.restore_rloc16 = s.rloc16;
        self.mle.restore_role = s.role.clone();
        self.mle_restore_children(&s.children);
        self.br.restore(&s.border_router);
        self.netdata.last_srp_port = s.srp_port;
        self.enabled = s.enabled;
        Ok(())
    }

    // ---- Network control ---------------------------------------------------------------

    pub fn role(&self) -> Role {
        self.mle.role
    }

    pub fn rloc16(&self) -> u16 {
        self.mle.rloc16
    }

    pub fn ext_address(&self) -> ExtAddr {
        self.ext_addr
    }

    pub fn active_dataset(&self) -> Option<&Dataset> {
        self.active.as_ref()
    }

    pub fn pending_dataset(&self) -> Option<&Dataset> {
        self.pending.as_ref()
    }

    /// When the pending dataset becomes the active one (engine time, ms).
    pub fn pending_applies_at(&self) -> Option<u64> {
        self.meshcop.pending_at
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn radio_info(&self) -> &radio::Info {
        &self.radio.info
    }

    pub fn radio_stats(&self) -> radio::Stats {
        self.radio.stats
    }

    pub fn radio_is_ready(&self) -> bool {
        self.radio.is_ready()
    }

    /// Sets the active dataset while the node is stopped (OTBR's `PUT /node/dataset/active`).
    pub fn set_active_dataset(&mut self, d: Dataset) -> Result<(), String> {
        if self.enabled && self.mle.role != Role::Disabled {
            return Err("the network is running; stop it first or use a pending dataset".into());
        }
        let key = d.network_key.ok_or("the dataset has no network key")?;
        if self.active.is_none() || *self.keys.network_key() != key {
            // Another network, or one this node forgot: a new identity on it and counters from
            // zero. The address is new because no counter may repeat under one key and address.
            self.keys = KeyManager::new(key, 0);
            self.ext_addr = random_ext_addr(self.rng.as_mut());
            let mut ml = [0u8; 8];
            self.rng.fill(&mut ml);
            self.ml_iid = ml;
        }
        if let Some(p) = &d.security_policy {
            self.keys.rotation_hours = p.rotation_hours;
        }
        self.active = Some(d);
        self.mle.previous_partition_id = None;
        self.mle.restore_rloc16 = None;
        self.mle.restore_role = None;
        self.mle_clear_children();
        self.event(Event::ActiveDatasetChanged);
        self.persist();
        Ok(())
    }

    /// Starts the Thread network with the active dataset: attaches to it, and forms it when
    /// nobody answers (a border router never waits for another leader to exist).
    pub fn start(&mut self, now: u64) -> Result<(), String> {
        self.now = now;
        let d = self.active.as_ref().ok_or("there is no active dataset")?;
        if !d.is_complete_active() {
            return Err("the active dataset is not complete".into());
        }
        self.enabled = true;
        self.radio_settings_from_state();
        self.mle_start();
        self.br_start();
        self.persist();
        self.after_input();
        Ok(())
    }

    /// Stops the Thread network (keeps the dataset).
    pub fn stop(&mut self, now: u64) {
        self.now = now;
        self.br_stop();
        self.mle_stop();
        self.enabled = false;
        self.persist();
        self.after_input();
    }

    /// Forgets the network: stops it and clears the datasets and every table.
    pub fn factory_reset(&mut self, now: u64) {
        self.stop(now);
        self.active = None;
        self.pending = None;
        self.keys = KeyManager::new([0; 16], 0);
        self.mle_clear_children();
        self.mle.previous_partition_id = None;
        self.mle.restore_rloc16 = None;
        self.mle.restore_role = None;
        self.br = br::BrState::default();
        self.event(Event::ActiveDatasetChanged);
        self.persist();
    }

    // ---- IPv6 to and from the host -----------------------------------------------------

    /// An IPv6 packet from the host (the tun interface).
    pub fn host_input(&mut self, packet: &[u8], now: u64) {
        self.now = now;
        self.ip_from_host(packet);
        self.after_input();
    }

    /// A datagram from a service the owner hosts (the SRP server's answer).
    pub fn udp_send(&mut self, local: SocketAddrV6, remote: SocketAddrV6, data: &[u8], now: u64) {
        self.now = now;
        let src = if local.ip().is_unspecified() {
            match self.ip_source_for(remote.ip()) {
                Some(a) => a,
                None => return,
            }
        } else {
            *local.ip()
        };
        self.ip_send_udp(src, local.port(), *remote.ip(), remote.port(), data, 64);
        self.after_input();
    }

    /// An ICMPv6 message heard on the infrastructure link (router advertisements and
    /// solicitations), from `src`.
    pub fn infra_input(&mut self, src: Ipv6Addr, icmp: &[u8], now: u64) {
        self.now = now;
        self.br_infra_icmp(src, icmp);
        self.after_input();
    }

    /// The infrastructure interface's state: up, and its link-local and other addresses.
    pub fn infra_state(&mut self, up: bool, addresses: Vec<Ipv6Addr>, now: u64) {
        self.now = now;
        self.br_infra_state(up, addresses);
        self.after_input();
    }

    pub(crate) fn random_u64(&mut self, lo: u64, hi: u64) -> u64 {
        self.rng.range(lo, hi)
    }
}
