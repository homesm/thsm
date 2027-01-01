//! What thsm publishes: each network's state (`<base>/<id>/bridge/info`), thsm's own
//! `bridge/info`, events, request responses and Home Assistant discovery records.

use super::requests::{BRIDGE_OPERATIONS, NETWORK_OPERATIONS};
use super::topics::{self, Topics};
use crate::network::Snapshot;
use serde::Serialize;
use serde_json::{Value, json};

pub const IMPLEMENTATION: &str = "thsm";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const ONLINE: &str = r#"{"state":"online"}"#;
pub const OFFLINE: &str = r#"{"state":"offline"}"#;

/// A network's retained state: the snapshot without what changes all the time (uptime, frame
/// counters) and without connection settings (the radio's address). Published when it differs
/// from the last one published.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Info {
    pub implementation: &'static str,
    pub version: &'static str,
    pub network_id: String,
    pub name: String,
    pub availability_topic: String,
    pub supported_operations: &'static [&'static str],
    pub enabled: bool,
    pub role: String,
    pub rloc16: Option<u16>,
    pub ext_address: String,
    pub has_dataset: bool,
    pub network: NetworkInfo,
    pub radio: RadioInfo,
    pub routers: usize,
    pub children: usize,
    pub devices: usize,
    pub srp_hosts: usize,
    pub commissioner: String,
    pub joiners: usize,
    pub border_routing: bool,
    pub omr_prefixes: Vec<String>,
    pub border_agent_id: String,
    pub interface: String,
    pub interface_up: bool,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct NetworkInfo {
    pub name: Option<String>,
    pub channel: Option<u8>,
    pub pan_id: Option<u16>,
    pub extended_pan_id: Option<String>,
    pub mesh_local_prefix: Option<String>,
    pub partition_id: Option<u32>,
    pub leader_router_id: Option<u8>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct RadioInfo {
    pub state: String,
    pub version: String,
    pub eui64: String,
    pub spinel: String,
    pub rcp_api: Option<u32>,
    pub transmit_security: bool,
    pub resets: u64,
}

impl Info {
    pub fn new(s: &Snapshot, availability: &str) -> Info {
        Info {
            implementation: IMPLEMENTATION,
            version: VERSION,
            network_id: s.id.clone(),
            name: s.name.clone(),
            availability_topic: availability.to_string(),
            supported_operations: NETWORK_OPERATIONS,
            enabled: s.enabled,
            role: s.role.clone(),
            rloc16: s.rloc16,
            ext_address: s.ext_address.clone(),
            has_dataset: s.has_dataset,
            network: NetworkInfo {
                name: s.network_name.clone(),
                channel: s.channel,
                pan_id: s.pan_id,
                extended_pan_id: s.ext_pan_id.clone(),
                mesh_local_prefix: s.mesh_local_prefix.clone(),
                partition_id: s.partition_id,
                leader_router_id: s.leader_router_id,
            },
            radio: RadioInfo {
                state: s.radio.state.clone(),
                version: s.radio.version.clone(),
                eui64: s.radio.eui64.clone(),
                spinel: s.radio.spinel.clone(),
                rcp_api: s.radio.rcp_api,
                transmit_security: s.radio.transmit_security,
                resets: s.radio.resets,
            },
            routers: s.routers,
            children: s.children,
            devices: s.devices,
            srp_hosts: s.srp_hosts,
            commissioner: s.commissioner.clone(),
            joiners: s.joiners,
            border_routing: s.border_routing,
            omr_prefixes: s.omr_prefixes.clone(),
            border_agent_id: s.border_agent_id.clone(),
            interface: s.interface.clone(),
            interface_up: s.interface_up,
            last_error: s.last_error.clone(),
        }
    }

    /// Attached to a Thread network with a working radio.
    pub fn healthy(&self) -> bool {
        self.radio.state == "ready" && matches!(self.role.as_str(), "child" | "router" | "leader")
    }
}

/// thsm's retained `bridge/info`.
pub fn bridge_info(t: &Topics, ids: &[String], discovery: bool, destructive: bool) -> Value {
    let networks: Vec<Value> = ids
        .iter()
        .map(|id| json!({ "id": id, "base_topic": t.network_base(id) }))
        .collect();
    json!({
        "implementation": IMPLEMENTATION,
        "version": VERSION,
        "availability_topic": t.bridge("state"),
        "base_topic": t.base,
        "networks": networks,
        "supported_operations": BRIDGE_OPERATIONS,
        "network_operations": NETWORK_OPERATIONS,
        "mqtt": { "version": 4 },
        "config": {
            "homeassistant": {
                "enabled": discovery,
                "discovery_topic": t.prefix,
                "status_topic": t.status(),
            },
            "destructive_requests": destructive,
        },
    })
}

/// An event on a `bridge/event` topic.
pub fn event(kind: &str, data: Value) -> Value {
    json!({ "type": kind, "data": data })
}

/// A request's answer: `data` and `status` `ok`, or `status` `error` with `error`; the
/// request's `transaction` when it gave one.
pub fn response(data: Value, error: Option<&str>, transaction: &Value) -> Value {
    let mut v = json!({ "data": data, "status": if error.is_some() { "error" } else { "ok" } });
    if let Some(e) = error {
        v["error"] = json!(e);
    }
    if !transaction.is_null() {
        v["transaction"] = transaction.clone();
    }
    v
}

/// The name of a network's Home Assistant device.
pub fn device_name(s: &Snapshot) -> String {
    let name = if s.name.trim().is_empty() { &s.id } else { &s.name };
    format!("thsm {name}")
}

/// Availability from `{"state": …}`; an empty message (a cleared topic) renders nothing, which
/// Home Assistant ignores.
pub const AVAILABILITY_TEMPLATE: &str = "{{ value_json.state if value_json is defined else '' }}";

/// The Home Assistant entities of one network, by component and role. Removal clears exactly
/// these.
pub const ENTITIES: &[(&str, &str)] = &[
    ("binary_sensor", "connection_state"),
    ("sensor", "role"),
    ("sensor", "network_name"),
    ("sensor", "channel"),
    ("sensor", "pan_id"),
    ("sensor", "extended_pan_id"),
    ("sensor", "partition_id"),
    ("sensor", "routers"),
    ("sensor", "children"),
    ("sensor", "devices"),
    ("sensor", "srp_hosts"),
    ("sensor", "omr_prefix"),
    ("sensor", "radio_state"),
    ("sensor", "radio_firmware"),
    ("sensor", "last_error"),
    ("binary_sensor", "radio"),
    ("binary_sensor", "border_routing"),
    ("switch", "network"),
    ("switch", "commissioner"),
    ("button", "restart"),
];

/// The discovery topics of one network's entities.
pub fn discovery_topics(prefix: &str, id: &str) -> Vec<String> {
    ENTITIES
        .iter()
        .map(|(c, r)| topics::discovery(prefix, c, id, r))
        .collect()
}

pub fn origin() -> Value {
    json!({ "name": IMPLEMENTATION, "sw_version": VERSION })
}

/// A value that renders `None` (unknown in Home Assistant) for a cleared topic or a null.
fn guarded(value: &str, shown: &str) -> String {
    format!("{{{{ ({shown}) if value_json is defined and {value} is not none else 'None' }}}}")
}

/// A binary state: `ON`/`OFF`, nothing for a cleared topic.
fn on_off(condition: &str) -> String {
    format!("{{% if value_json is defined %}}{{{{ 'ON' if {condition} else 'OFF' }}}}{{% endif %}}")
}

/// One network's discovery records: (topic, payload). The network is one Home Assistant
/// device (its border router); every entity is available while thsm is connected.
pub fn discovery(t: &Topics, id: &str, device: &str) -> Vec<(String, Value)> {
    let block = json!({
        "identifiers": [format!("thsm_{id}")],
        "name": device,
        "manufacturer": IMPLEMENTATION,
        "model": "Thread border router",
        "sw_version": VERSION,
    });
    let info = t.network(id, "info");
    let availability = t.bridge("state");
    let request = |op: &str| t.network(id, &format!("request/{op}"));
    let sensor =
        |value: &str, shown: &str| json!({ "state_topic": info, "value_template": guarded(value, shown) });
    let plain = |value: &str| sensor(value, value);
    ENTITIES
        .iter()
        .filter_map(|&(component, role)| {
            let (name, fields) = match role {
                "connection_state" => (
                    "Connection state",
                    json!({
                        "state_topic": availability, "value_template": AVAILABILITY_TEMPLATE,
                        "payload_on": "online", "payload_off": "offline",
                        "device_class": "connectivity", "entity_category": "diagnostic",
                    }),
                ),
                "role" => (
                    "Role",
                    merge(
                        plain("value_json.role"),
                        json!({ "device_class": "enum", "icon": "mdi:lan",
                            "options": ["disabled", "detached", "child", "router", "leader"] }),
                    ),
                ),
                "network_name" => (
                    "Network name",
                    merge(
                        plain("value_json.network.name"),
                        json!({ "entity_category": "diagnostic", "icon": "mdi:label-outline" }),
                    ),
                ),
                "channel" => (
                    "Channel",
                    merge(
                        plain("value_json.network.channel"),
                        json!({ "entity_category": "diagnostic", "icon": "mdi:radio-tower" }),
                    ),
                ),
                // The PAN ID as the four hexadecimal digits Thread tools show.
                "pan_id" => (
                    "PAN ID",
                    merge(
                        sensor("value_json.network.pan_id", "'0x%04x' % value_json.network.pan_id"),
                        json!({ "entity_category": "diagnostic", "icon": "mdi:identifier" }),
                    ),
                ),
                "extended_pan_id" => (
                    "Extended PAN ID",
                    merge(
                        plain("value_json.network.extended_pan_id"),
                        json!({ "entity_category": "diagnostic", "icon": "mdi:identifier" }),
                    ),
                ),
                "partition_id" => (
                    "Partition ID",
                    merge(
                        plain("value_json.network.partition_id"),
                        json!({ "entity_category": "diagnostic", "icon": "mdi:identifier" }),
                    ),
                ),
                "routers" => (
                    "Routers",
                    merge(
                        plain("value_json.routers"),
                        json!({ "state_class": "measurement", "icon": "mdi:router-wireless" }),
                    ),
                ),
                "children" => (
                    "Children",
                    merge(
                        plain("value_json.children"),
                        json!({ "state_class": "measurement", "icon": "mdi:devices" }),
                    ),
                ),
                "devices" => (
                    "Devices",
                    merge(
                        plain("value_json.devices"),
                        json!({ "state_class": "measurement", "icon": "mdi:counter" }),
                    ),
                ),
                "srp_hosts" => (
                    "SRP hosts",
                    merge(
                        plain("value_json.srp_hosts"),
                        json!({ "state_class": "measurement", "icon": "mdi:dns-outline" }),
                    ),
                ),
                "omr_prefix" => (
                    "OMR prefix",
                    json!({
                        "state_topic": info,
                        "value_template": "{{ value_json.omr_prefixes[0] if value_json is defined and value_json.omr_prefixes else 'None' }}",
                        "entity_category": "diagnostic", "icon": "mdi:ip-network-outline",
                    }),
                ),
                "radio_state" => (
                    "Radio state",
                    merge(
                        plain("value_json.radio.state"),
                        json!({ "entity_category": "diagnostic", "icon": "mdi:chip" }),
                    ),
                ),
                "radio_firmware" => (
                    "Radio firmware",
                    json!({
                        "state_topic": info,
                        "value_template": "{{ value_json.radio.version[:255] if value_json is defined and value_json.radio.version else 'None' }}",
                        "entity_category": "diagnostic", "icon": "mdi:chip",
                    }),
                ),
                // A state is at most 255 characters.
                "last_error" => (
                    "Last error",
                    merge(
                        sensor("value_json.last_error", "value_json.last_error[:255]"),
                        json!({ "entity_category": "diagnostic", "icon": "mdi:alert-circle-outline" }),
                    ),
                ),
                "radio" => (
                    "Radio",
                    json!({
                        "state_topic": info, "value_template": on_off("value_json.radio.state == 'ready'"),
                        "device_class": "connectivity", "entity_category": "diagnostic",
                    }),
                ),
                "border_routing" => (
                    "Border routing",
                    json!({
                        "state_topic": info, "value_template": on_off("value_json.border_routing"),
                        "device_class": "running", "icon": "mdi:router-network",
                    }),
                ),
                // Starts or stops the Thread network (`enable`).
                "network" => (
                    "Thread network",
                    json!({
                        "state_topic": info, "value_template": on_off("value_json.enabled"),
                        "state_on": "ON", "state_off": "OFF",
                        "command_topic": request("enable"),
                        "payload_on": r#"{"enable": true}"#, "payload_off": r#"{"enable": false}"#,
                        "entity_category": "config", "icon": "mdi:power",
                    }),
                ),
                // On while petitioning or active.
                "commissioner" => (
                    "Commissioner",
                    json!({
                        "state_topic": info, "value_template": on_off("value_json.commissioner != 'disabled'"),
                        "state_on": "ON", "state_off": "OFF",
                        "command_topic": request("commissioner"),
                        "payload_on": r#"{"enable": true}"#, "payload_off": r#"{"enable": false}"#,
                        "entity_category": "config", "icon": "mdi:account-plus-outline",
                    }),
                ),
                "restart" => (
                    "Restart network",
                    json!({
                        "command_topic": request("restart"), "payload_press": "",
                        "device_class": "restart", "entity_category": "config",
                    }),
                ),
                _ => return None,
            };
            let mut p = json!({
                "name": name,
                "unique_id": format!("thsm_{id}_{role}"),
                "device": block,
                "origin": origin(),
            });
            // The connection state is the availability itself.
            if role != "connection_state" {
                p["availability_topic"] = json!(availability);
                p["availability_template"] = json!(AVAILABILITY_TEMPLATE);
            }
            Some((topics::discovery(&t.prefix, component, id, role), merge(p, fields)))
        })
        .collect()
}

fn merge(mut a: Value, b: Value) -> Value {
    if let (Value::Object(a), Value::Object(b)) = (&mut a, b) {
        a.extend(b);
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::RadioStatus;

    fn topics() -> Topics {
        Topics {
            base: "thsm".into(),
            prefix: "homeassistant".into(),
        }
    }

    fn snapshot() -> Snapshot {
        Snapshot {
            id: "home".into(),
            name: "Home".into(),
            enabled: true,
            radio: RadioStatus {
                address: "serial:///dev/ttyS1?baud=460800".into(),
                state: "ready".into(),
                version: "OPENTHREAD/1.4.0; EFR32".into(),
                frames_in: 10,
                frames_out: 20,
                ..Default::default()
            },
            role: "leader".into(),
            channel: Some(15),
            pan_id: Some(0x1234),
            ext_pan_id: Some("dead00beef00cafe".into()),
            routers: 1,
            uptime_s: 5,
            ..Default::default()
        }
    }

    #[test]
    fn info_leaves_out_what_changes_all_the_time_and_connection_settings() {
        let s = snapshot();
        let a = Info::new(&s, "thsm/bridge/state");
        let mut later = s.clone();
        later.uptime_s = 500;
        later.radio.frames_in = 1000;
        assert_eq!(a, Info::new(&later, "thsm/bridge/state"));
        later.children = 1;
        assert_ne!(a, Info::new(&later, "thsm/bridge/state"));
        let v = serde_json::to_value(&a).unwrap();
        assert_eq!(v["network"]["pan_id"], 0x1234);
        assert_eq!(v["radio"]["state"], "ready");
        assert_eq!(v["availability_topic"], "thsm/bridge/state");
        let text = v.to_string();
        assert!(!text.contains("ttyS1"), "{text}");
        assert!(!text.contains("uptime"), "{text}");
        assert!(a.healthy());
        let mut detached = s;
        detached.role = "detached".into();
        assert!(!Info::new(&detached, "x").healthy());
    }

    #[test]
    fn discovery_records_one_device_per_network() {
        let t = topics();
        let records = discovery(&t, "home", "thsm Home");
        assert_eq!(records.len(), ENTITIES.len());
        let topics: Vec<&String> = records.iter().map(|(t, _)| t).collect();
        assert_eq!(
            topics.iter().map(|t| t.as_str()).collect::<Vec<_>>(),
            discovery_topics("homeassistant", "home")
        );
        let mut ids = std::collections::BTreeSet::new();
        for (topic, p) in &records {
            assert!(
                topic.starts_with("homeassistant/") && topic.ends_with("/config"),
                "{topic}"
            );
            assert!(ids.insert(p["unique_id"].as_str().unwrap().to_string()));
            assert!(p["unique_id"].as_str().unwrap().starts_with("thsm_home_"));
            assert_eq!(p["device"]["identifiers"][0], "thsm_home");
            assert_eq!(p["device"]["name"], "thsm Home");
            assert_eq!(p["origin"]["name"], "thsm");
            assert!(p["name"].is_string());
            if p["unique_id"] != "thsm_home_connection_state" {
                assert_eq!(p["availability_topic"], "thsm/bridge/state");
            }
            if let Some(s) = p.get("state_topic") {
                assert!(s == "thsm/home/bridge/info" || s == "thsm/bridge/state", "{s}");
            }
            if let Some(c) = p.get("command_topic") {
                assert!(
                    c.as_str().unwrap().starts_with("thsm/home/bridge/request/"),
                    "{c}"
                );
            }
            // Each record is well within a packet.
            assert!(p.to_string().len() < 2048);
        }
        let by = |role: &str| {
            records
                .iter()
                .find(|(_, p)| p["unique_id"] == format!("thsm_home_{role}"))
                .map(|(_, p)| p.clone())
                .unwrap()
        };
        assert_eq!(by("network")["command_topic"], "thsm/home/bridge/request/enable");
        assert_eq!(by("commissioner")["payload_on"], r#"{"enable": true}"#);
        assert_eq!(by("restart")["command_topic"], "thsm/home/bridge/request/restart");
        assert_eq!(by("role")["device_class"], "enum");
        assert!(by("connection_state").get("availability_topic").is_none());
        assert!(
            by("pan_id")["value_template"]
                .as_str()
                .unwrap()
                .contains("0x%04x")
        );
    }

    #[test]
    fn envelopes() {
        assert_eq!(
            response(json!({}), None, &json!("t1")),
            json!({ "data": {}, "status": "ok", "transaction": "t1" })
        );
        assert_eq!(
            response(json!({}), Some("no"), &Value::Null),
            json!({ "data": {}, "status": "error", "error": "no" })
        );
        assert_eq!(event("role", json!({ "role": "leader" }))["type"], "role");
        let b = bridge_info(&topics(), &["home".to_string()], true, false);
        assert_eq!(b["networks"][0]["base_topic"], "thsm/home");
        assert_eq!(b["availability_topic"], "thsm/bridge/state");
        assert_eq!(
            b["config"]["homeassistant"]["status_topic"],
            "homeassistant/status"
        );
        let mut s = snapshot();
        assert_eq!(device_name(&s), "thsm Home");
        s.name.clear();
        assert_eq!(device_name(&s), "thsm home");
    }
}
