//! `thsm.toml`: what a person sets. The networks' state (datasets, counters) is not here but
//! in each network's `state.json`.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The most networks one thsm runs.
pub const MAX_NETWORKS: usize = 8;
/// `infrastructure.interface = "auto"`: the default route's interface, found at each start.
pub const AUTO_INTERFACE: &str = "auto";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Where state lives (networks' `state.json`, logs). Relative to the config file.
    pub data_dir: PathBuf,
    pub server: Server,
    pub auth: Auth,
    pub mqtt: Mqtt,
    pub infrastructure: Infrastructure,
    pub log: Log,
    #[serde(rename = "networks")]
    pub networks: Vec<NetworkConfig>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            data_dir: PathBuf::from("data"),
            server: Server::default(),
            auth: Auth::default(),
            mqtt: Mqtt::default(),
            infrastructure: Infrastructure::default(),
            log: Log::default(),
            networks: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Server {
    /// The web UI, the JSON API and the OTBR-compatible REST API.
    pub listen: String,
    /// An extra listener with the OTBR-compatible REST API only (Home Assistant's default
    /// port is 8081); empty for none.
    pub otbr_listen: String,
    /// Serve the web UI.
    pub ui: bool,
    /// Names on the internet this server is opened with (a reverse proxy's), besides its
    /// addresses and names of the home network.
    pub names: Vec<String>,
}

impl Default for Server {
    fn default() -> Self {
        Server {
            listen: "0.0.0.0:8091".into(),
            otbr_listen: "0.0.0.0:8081".into(),
            ui: true,
            names: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Auth {
    /// Argon2 hash of the administrator's password; empty for open access (on a trusted
    /// network only).
    pub password_hash: String,
    /// The OTBR-compatible REST API may change datasets (Home Assistant needs it); reads are
    /// always allowed, as OpenThread's border router allows them.
    pub otbr_writes: bool,
}

impl Default for Auth {
    fn default() -> Self {
        Auth {
            password_hash: String::new(),
            otbr_writes: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Mqtt {
    pub enabled: bool,
    /// `mqtt://host[:port]` (port 1883), or `mqtts://host[:port]` (TLS, port 8883; builds with
    /// the `mqtt-tls` feature).
    pub url: String,
    /// Empty for none; a password needs a user name.
    pub username: String,
    pub password: String,
    /// The broker's client identifier: one thsm per broker uses it.
    pub client_id: String,
    /// Topics start with `<base_topic>/bridge` (thsm) and `<base_topic>/<network id>` (each
    /// network).
    pub base_topic: String,
    /// Home Assistant MQTT discovery.
    pub discovery: bool,
    /// The first level of Home Assistant's discovery topics and of its `status` topic.
    pub discovery_prefix: String,
    /// TLS (`mqtts://`): the PEM file of the certificate authorities the broker's certificate
    /// is checked against.
    pub ca_file: String,
    /// TLS: this client's certificate and private key (PEM), for a broker that asks for one;
    /// both or neither.
    pub cert_file: String,
    pub key_file: String,
    /// Serve the requests that can strand a network's devices (a channel change, forming a
    /// new network over an existing one) from anything that may publish to the request
    /// topics.
    pub destructive_requests: bool,
}

impl Default for Mqtt {
    fn default() -> Self {
        Mqtt {
            enabled: false,
            url: "mqtt://127.0.0.1:1883".into(),
            username: String::new(),
            password: String::new(),
            client_id: "thsm".into(),
            base_topic: "thsm".into(),
            discovery: true,
            discovery_prefix: "homeassistant".into(),
            ca_file: String::new(),
            cert_file: String::new(),
            key_file: String::new(),
            destructive_requests: false,
        }
    }
}

/// Where the MQTT broker is.
#[cfg_attr(not(feature = "mqtt"), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Broker {
    pub host: String,
    pub port: u16,
    pub tls: bool,
}

#[cfg_attr(not(feature = "mqtt"), allow(dead_code))]
impl Mqtt {
    pub fn broker(&self) -> Result<Broker, String> {
        let url = self.url.trim();
        let (tls, rest) = match url.split_once("://") {
            Some(("mqtt" | "tcp", r)) => (false, r),
            Some(("mqtts" | "ssl", r)) => (true, r),
            Some((s, _)) => return Err(format!("the MQTT scheme {s:?} is not known (mqtt, mqtts)")),
            None => (false, url),
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.contains('@') {
            return Err("the MQTT user name and password go in username and password, not in the URL".into());
        }
        let default = if tls { 8883 } else { 1883 };
        let bad = || "the MQTT broker is mqtt://host:port or mqtts://host:port".to_string();
        let (host, port) = if let Some(r) = rest.strip_prefix('[') {
            let (h, after) = r.split_once(']').ok_or_else(bad)?;
            match after {
                "" => (h, default),
                p => (
                    h,
                    p.strip_prefix(':').and_then(|p| p.parse().ok()).ok_or_else(bad)?,
                ),
            }
        } else {
            match rest.split_once(':') {
                None => (rest, default),
                Some((h, p)) => (h, p.parse().map_err(|_| bad())?),
            }
        };
        let host_ok = !host.is_empty()
            && host.len() <= 253
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._:".contains(&b));
        if !host_ok || port == 0 {
            return Err(bad());
        }
        Ok(Broker {
            host: host.to_string(),
            port,
            tls,
        })
    }

    /// The settings MQTT needs to start.
    pub fn check(&self) -> Result<(), String> {
        let b = self.broker()?;
        let text = |s: &str, max: usize| s.len() <= max && !s.chars().any(char::is_control);
        if self.client_id.is_empty() || !text(&self.client_id, 128) || self.client_id.starts_with(' ') {
            return Err("the MQTT client id is 1 to 128 characters".into());
        }
        if !text(&self.username, 256) || !text(&self.password, 256) {
            return Err("the MQTT user name and password are at most 256 characters".into());
        }
        if self.username.is_empty() && !self.password.is_empty() {
            return Err("an MQTT password needs a user name".into());
        }
        let t = &self.base_topic;
        if t.is_empty()
            || !text(t, 64)
            || t.contains(['+', '#'])
            || t.starts_with('/')
            || t.ends_with('/')
            || t.contains("//")
        {
            return Err("the MQTT base topic is 1 to 64 characters without +, # or empty levels".into());
        }
        let p = &self.discovery_prefix;
        if p.is_empty()
            || p.len() > 64
            || !p
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err("the discovery prefix is 1 to 64 letters, digits, _ or -".into());
        }
        if self.cert_file.is_empty() != self.key_file.is_empty() {
            return Err("an MQTT client certificate needs its key, and a key its certificate".into());
        }
        let files = !self.ca_file.is_empty() || !self.cert_file.is_empty();
        if b.tls && self.ca_file.is_empty() {
            return Err("an mqtts:// broker needs ca_file (the certificate authorities, PEM)".into());
        }
        if !b.tls && files {
            return Err("ca_file, cert_file and key_file are for an mqtts:// broker".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Infrastructure {
    /// The interface to the home network (router advertisements, mDNS); empty for none
    /// (mesh only).
    pub interface: String,
    /// Advertise the networks with mDNS (`_meshcop._udp`) and publish SRP registrations.
    pub mdns: bool,
}

impl Default for Infrastructure {
    fn default() -> Self {
        Infrastructure {
            interface: String::new(),
            mdns: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Log {
    /// `error`, `warn`, `info`, `debug`, `trace`.
    pub level: String,
}

impl Default for Log {
    fn default() -> Self {
        Log { level: "info".into() }
    }
}

/// One Thread network on one radio.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkConfig {
    /// `[a-z0-9-]`, at most 32 characters; stable.
    pub id: String,
    /// The name people see (the Thread network name is in the dataset).
    pub name: String,
    /// `serial:///dev/ttyS2?baud=460800&flow=0` or `tcp://host:port`; with the feature
    /// `simulated-radio` also `spawn:///path/to/ot-rcp?args=1` (OpenThread's simulated RCP).
    pub radio: String,
    /// The host interface (Linux): `wpan0`, `wpan1`, …
    pub interface: String,
    /// Started at start-up.
    pub enabled: bool,
    /// Run the SRP server and the DNS-SD proxies for this network.
    pub srp: bool,
    /// Stopped on HomeSM's request (module role): the network does not run and its radio stays
    /// closed, also across restarts, until it is started.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub stopped: bool,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        NetworkConfig {
            id: String::new(),
            name: String::new(),
            radio: String::new(),
            interface: String::new(),
            enabled: true,
            srp: true,
            stopped: false,
        }
    }
}

/// The first `wpanN` none of `used` is.
pub fn free_interface(used: &[String]) -> String {
    (0..MAX_NETWORKS * 2)
        .map(|i| format!("wpan{i}"))
        .find(|w| !used.contains(w))
        .unwrap_or_else(|| "wpan99".into())
}

pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// What tells two radio addresses apart: the serial port, the host and port, or the program.
fn radio_key(s: &str) -> Option<String> {
    Some(match RadioAddr::parse(s).ok()? {
        RadioAddr::Serial { path, .. } => path,
        RadioAddr::Tcp { host, port } => format!("{}:{port}", host.to_lowercase()),
        RadioAddr::Spawn { program, args } => format!("{program} {}", args.join(" ")),
    })
}

/// How a radio is reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RadioAddr {
    Serial { path: String, baud: u32, flow: bool },
    Tcp { host: String, port: u16 },
    Spawn { program: String, args: Vec<String> },
}

impl RadioAddr {
    pub fn parse(s: &str) -> Result<RadioAddr, String> {
        let (scheme, rest) = s
            .split_once("://")
            .ok_or_else(|| format!("radio address {s:?} has no scheme"))?;
        let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
        // A key without `=` is a flag (`uart-flow-control`).
        let q: Vec<(&str, &str)> = query
            .split('&')
            .filter(|kv| !kv.is_empty())
            .map(|kv| kv.split_once('=').unwrap_or((kv, "")))
            .collect();
        let get = |k: &str| q.iter().find(|(a, _)| *a == k).map(|(_, v)| *v);
        match scheme {
            "serial" | "spinel+hdlc+uart" => {
                let baud = get("baud")
                    .or(get("uart-baudrate"))
                    .map(str::parse)
                    .transpose()
                    .map_err(|_| "bad baud rate".to_string())?
                    .unwrap_or(460_800);
                if !(9600..=4_000_000).contains(&baud) {
                    return Err("the baud rate must be 9,600 to 4,000,000".into());
                }
                let flow = get("flow")
                    .or(get("uart-flow-control"))
                    .is_some_and(|v| v == "1" || v == "true" || v.is_empty());
                Ok(RadioAddr::Serial {
                    path: path.to_string(),
                    baud,
                    flow,
                })
            }
            "tcp" => {
                let (host, port) = path.rsplit_once(':').ok_or("a TCP radio needs host:port")?;
                let port = port.parse().map_err(|_| "bad TCP port".to_string())?;
                Ok(RadioAddr::Tcp {
                    host: host.trim_matches(['[', ']']).to_string(),
                    port,
                })
            }
            // A program to start: in the simulator's builds only, because addresses come in through
            // the web API.
            "spawn" | "spinel+hdlc+forkpty" if cfg!(feature = "simulated-radio") => {
                let args = get("args")
                    .or(get("forkpty-arg"))
                    .map(|a| a.split(',').map(str::to_string).collect())
                    .unwrap_or_default();
                Ok(RadioAddr::Spawn {
                    program: path.to_string(),
                    args,
                })
            }
            other => Err(format!("radio scheme {other:?} is not known (serial, tcp)")),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Config, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => {
                let mut c: Config = toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
                c.check()?;
                if c.data_dir.is_relative()
                    && let Some(dir) = path.parent()
                {
                    c.data_dir = dir.join(&c.data_dir);
                }
                Ok(c)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut c = Config::default();
                if let Some(dir) = path.parent() {
                    c.data_dir = dir.join(&c.data_dir);
                }
                Ok(c)
            }
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    pub fn check(&self) -> Result<(), String> {
        if self.networks.len() > MAX_NETWORKS {
            return Err(format!("at most {MAX_NETWORKS} networks"));
        }
        let mut ids = std::collections::BTreeSet::new();
        for n in &self.networks {
            if !valid_id(&n.id) {
                return Err(format!("network id {:?}: use a-z, 0-9 and -, at most 32", n.id));
            }
            if !ids.insert(n.id.clone()) {
                return Err(format!("network id {:?} appears twice", n.id));
            }
            if !n.radio.is_empty() {
                RadioAddr::parse(&n.radio)?;
            }
            if !n.interface.is_empty()
                && (n.interface.len() > 15
                    || !n
                        .interface
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.'))
            {
                return Err(format!(
                    "network {}: the interface name {:?} is not one Linux takes",
                    n.id, n.interface
                ));
            }
        }
        // Two networks on one radio, or on one interface, break each other.
        for (i, a) in self.networks.iter().enumerate() {
            for b in &self.networks[..i] {
                if !a.radio.is_empty()
                    && radio_key(&a.radio).is_some()
                    && radio_key(&a.radio) == radio_key(&b.radio)
                {
                    return Err(format!("the networks {} and {} use the same radio", b.id, a.id));
                }
                if !a.interface.is_empty() && a.interface == b.interface {
                    return Err(format!(
                        "the networks {} and {} use the same interface {}",
                        b.id, a.id, a.interface
                    ));
                }
            }
        }
        if self.mqtt.enabled {
            self.mqtt.check()?;
        }
        Ok(())
    }

    /// Writes the config atomically.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let mut c = self.clone();
        if let Some(dir) = path.parent()
            && let Ok(rel) = c.data_dir.strip_prefix(dir)
        {
            c.data_dir = rel.to_path_buf();
        }
        let text = toml::to_string_pretty(&c).map_err(|e| e.to_string())?;
        crate::storage::write_atomic(path, text.as_bytes()).map_err(|e| format!("{}: {e}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn radio_addresses() {
        assert_eq!(
            RadioAddr::parse("serial:///dev/ttyS2?baud=460800").unwrap(),
            RadioAddr::Serial {
                path: "/dev/ttyS2".into(),
                baud: 460800,
                flow: false
            }
        );
        assert_eq!(
            RadioAddr::parse("spinel+hdlc+uart:///dev/ttyACM0?uart-baudrate=115200&uart-flow-control")
                .unwrap(),
            RadioAddr::Serial {
                path: "/dev/ttyACM0".into(),
                baud: 115200,
                flow: true
            }
        );
        assert_eq!(
            RadioAddr::parse("tcp://192.168.1.5:6638").unwrap(),
            RadioAddr::Tcp {
                host: "192.168.1.5".into(),
                port: 6638
            }
        );
        assert!(matches!(
            RadioAddr::parse("spinel+hdlc+uart:///dev/ttyS2"),
            Ok(RadioAddr::Serial { .. })
        ));
        assert!(RadioAddr::parse("bogus").is_err());
    }

    /// An address that starts a program is one for the simulator's builds only: the web API takes
    /// addresses from the home network.
    #[test]
    fn a_radio_address_starts_no_program() {
        for a in ["spawn:///bin/sh?args=-c,id", "spinel+hdlc+forkpty:///bin/sh"] {
            assert_eq!(
                RadioAddr::parse(a).is_ok(),
                cfg!(feature = "simulated-radio"),
                "{a}"
            );
            let c = Config {
                networks: vec![NetworkConfig {
                    id: "home".into(),
                    radio: a.into(),
                    ..Default::default()
                }],
                ..Default::default()
            };
            assert_eq!(c.check().is_ok(), cfg!(feature = "simulated-radio"), "{a}");
        }
    }

    #[test]
    fn mqtt_brokers() {
        let b = |url: &str| {
            Mqtt {
                url: url.into(),
                ..Default::default()
            }
            .broker()
        };
        let at = |host: &str, port, tls| Broker {
            host: host.into(),
            port,
            tls,
        };
        assert_eq!(b("mqtt://127.0.0.1:1883"), Ok(at("127.0.0.1", 1883, false)));
        assert_eq!(b("mqtt://broker.lan"), Ok(at("broker.lan", 1883, false)));
        assert_eq!(b("broker.lan:1884"), Ok(at("broker.lan", 1884, false)));
        assert_eq!(b("mqtts://broker.lan/"), Ok(at("broker.lan", 8883, true)));
        assert_eq!(b("mqtt://[fd00::1]:1883"), Ok(at("fd00::1", 1883, false)));
        assert_eq!(b("ssl://[fd00::1]"), Ok(at("fd00::1", 8883, true)));
        assert!(
            b("mqtt://user:secret@broker.lan")
                .unwrap_err()
                .contains("username")
        );
        assert!(b("ws://broker.lan").is_err());
        assert!(b("mqtt://broker.lan:0").is_err());
        assert!(b("mqtt://broker.lan:x").is_err());
        assert!(b("mqtt://").is_err());
        assert!(b("mqtt://fd00::1").is_err());
        assert!(b("mqtt://broker.lan/path").is_err());
    }

    #[test]
    fn mqtt_settings() {
        let ok = Mqtt::default();
        assert_eq!(ok.check(), Ok(()));
        let with = |f: fn(&mut Mqtt)| {
            let mut m = Mqtt::default();
            f(&mut m);
            m.check()
        };
        assert!(with(|m| m.client_id.clear()).is_err());
        assert!(with(|m| m.password = "secret".into()).is_err());
        assert!(
            with(|m| {
                m.username = "thsm".into();
                m.password = "secret".into();
            })
            .is_ok()
        );
        for bad in ["", "a/", "/a", "a//b", "a/+", "a/#"] {
            let m = Mqtt {
                base_topic: bad.into(),
                ..Default::default()
            };
            assert!(m.check().is_err(), "{bad:?}");
        }
        assert!(with(|m| m.base_topic = "site/thsm".into()).is_ok());
        assert!(with(|m| m.discovery_prefix = "home assistant".into()).is_err());
        assert!(with(|m| m.url = "mqtts://broker.lan".into()).is_err());
        assert!(
            with(|m| {
                m.url = "mqtts://broker.lan".into();
                m.ca_file = "/etc/ssl/ca.pem".into();
            })
            .is_ok()
        );
        assert!(with(|m| m.ca_file = "/etc/ssl/ca.pem".into()).is_err());
        assert!(
            with(|m| {
                m.url = "mqtts://broker.lan".into();
                m.ca_file = "/etc/ssl/ca.pem".into();
                m.cert_file = "/etc/thsm/cert.pem".into();
            })
            .is_err()
        );
    }

    #[test]
    fn round_trip() {
        let mut c = Config::default();
        c.networks.push(NetworkConfig {
            id: "home".into(),
            name: "Home".into(),
            radio: "serial:///dev/ttyS2".into(),
            interface: "wpan0".into(),
            ..Default::default()
        });
        let t = toml::to_string_pretty(&c).unwrap();
        assert!(!t.contains("stopped"), "a running network writes no stopped: {t}");
        let back: Config = toml::from_str(&t).unwrap();
        assert_eq!(back, c);
        assert!(back.check().is_ok());
        c.networks[0].stopped = true;
        let back: Config = toml::from_str(&toml::to_string_pretty(&c).unwrap()).unwrap();
        assert!(back.networks[0].stopped);
    }
}
