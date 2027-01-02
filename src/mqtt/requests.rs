//! Requests on `<base>/<id>/bridge/request/<op>` and `<base>/bridge/request/<op>`: the JSON
//! API's operations with the same fields and checks, answered on the matching `response`
//! topic. Credentials (datasets, backups) and resets are not served over MQTT.

use crate::network::{Cmd, NetworkHandle};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

/// A network's requests.
pub const NETWORK_OPERATIONS: &[&str] = &[
    "start",
    "stop",
    "enable",
    "restart",
    "form",
    "channel",
    "commissioner",
    "joiner/add",
    "joiner/remove",
    "energy_scan",
    "topology",
    "health_check",
];
/// thsm's own requests.
pub const BRIDGE_OPERATIONS: &[&str] = &["networks", "health_check"];
/// The longest request payload.
pub const MAX_REQUEST: usize = 4096;
/// The longest `transaction` text.
pub const MAX_TRANSACTION: usize = 128;

/// A network's request, checked.
#[derive(Debug, PartialEq, Eq)]
pub enum NetOp {
    Start,
    Stop,
    Restart,
    Form {
        name: Option<String>,
        channel: Option<u8>,
        pan_id: Option<u16>,
        replace: bool,
    },
    Channel {
        channel: u8,
        delay_s: Option<u32>,
    },
    Commissioner(bool),
    JoinerAdd {
        eui64: Option<[u8; 8]>,
        pskd: String,
        timeout_s: u32,
    },
    JoinerRemove {
        eui64: Option<[u8; 8]>,
    },
    EnergyScan {
        mask: u32,
        duration_ms: u16,
    },
    Topology,
    HealthCheck,
}

#[derive(Debug, PartialEq, Eq)]
pub enum BridgeOp {
    Networks,
    HealthCheck,
}

/// A request's payload as a JSON object: empty, or `""`, is `{}`.
pub fn body(payload: &[u8]) -> Result<Value, String> {
    if payload.len() > MAX_REQUEST {
        return Err(format!("a request is at most {MAX_REQUEST} bytes"));
    }
    if payload.iter().all(u8::is_ascii_whitespace) {
        return Ok(json!({}));
    }
    match serde_json::from_slice::<Value>(payload) {
        Ok(v @ Value::Object(_)) => Ok(v),
        Ok(Value::String(s)) if s.is_empty() => Ok(json!({})),
        Ok(_) => Err("a request is a JSON object".into()),
        Err(_) => Err("the request is not JSON".into()),
    }
}

/// The request's `transaction`, echoed in its response: text of at most 128 bytes or a safe
/// JSON integer, as zeesm takes it. Null when there is none.
pub fn transaction(body: &Value) -> Result<Value, String> {
    const SAFE: u64 = 9_007_199_254_740_991;
    match body.get("transaction") {
        None => Ok(Value::Null),
        Some(Value::String(s)) if s.len() <= MAX_TRANSACTION => Ok(json!(s)),
        Some(Value::Number(n))
            if n.as_u64().is_some_and(|v| v <= SAFE)
                || n.as_i64().is_some_and(|v| v.unsigned_abs() <= SAFE) =>
        {
            Ok(Value::Number(n.clone()))
        }
        Some(_) => Err("transaction is a text of at most 128 bytes or a whole number".into()),
    }
}

/// The fields of a request without its transaction; unknown fields are refused.
fn fields<T: DeserializeOwned>(op: &str, mut body: Value) -> Result<T, String> {
    if let Some(o) = body.as_object_mut() {
        o.remove("transaction");
    }
    serde_json::from_value(body).map_err(|e| format!("{op}: {e}"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enable {
    enable: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Form {
    name: Option<String>,
    channel: Option<u8>,
    pan_id: Option<u16>,
    #[serde(default)]
    replace_network: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Channel {
    channel: u8,
    delay_s: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JoinerAdd {
    eui64: Option<String>,
    pskd: String,
    timeout_s: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JoinerRemove {
    eui64: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Scan {
    channels: Vec<u8>,
    duration_ms: Option<u16>,
}

const DESTRUCTIVE: &str = "requests that can strand the network's devices are off over MQTT \
     ([mqtt].destructive_requests); use the web UI or the HTTP API";

/// The joiner's EUI-64: 16 hexadecimal digits (`:` and `-` allowed between them), or none,
/// `*` or `any` for any joiner.
pub fn parse_eui(s: Option<&str>) -> Result<Option<[u8; 8]>, String> {
    match s.map(str::trim) {
        None | Some("") | Some("*") | Some("any") => Ok(None),
        Some(x) => thsm_proto::hex::decode_array(&x.replace([':', '-'], ""))
            .map(Some)
            .ok_or_else(|| "the EUI-64 is 16 hexadecimal digits".to_string()),
    }
}

fn eui_text(e: Option<[u8; 8]>) -> Value {
    match e {
        Some(e) => json!(thsm_proto::hex::encode(&e)),
        None => json!("*"),
    }
}

/// Checks a network's request. `destructive`: `[mqtt].destructive_requests`.
pub fn network_op(op: &str, body: Value, destructive: bool) -> Result<NetOp, String> {
    Ok(match op {
        "start" => fields::<Empty>(op, body).map(|_| NetOp::Start)?,
        "stop" => fields::<Empty>(op, body).map(|_| NetOp::Stop)?,
        "enable" => {
            let e: Enable = fields(op, body)?;
            if e.enable { NetOp::Start } else { NetOp::Stop }
        }
        "restart" => fields::<Empty>(op, body).map(|_| NetOp::Restart)?,
        "form" => {
            let f: Form = fields(op, body)?;
            if let Some(c) = f.channel
                && !(11..=26).contains(&c)
            {
                return Err("the channel must be 11 to 26".into());
            }
            if f.name.as_ref().is_some_and(|x| x.is_empty() || x.len() > 16) {
                return Err("the network name is 1 to 16 bytes".into());
            }
            if f.replace_network && !destructive {
                return Err(DESTRUCTIVE.into());
            }
            NetOp::Form {
                name: f.name,
                channel: f.channel,
                pan_id: f.pan_id,
                replace: f.replace_network,
            }
        }
        "channel" => {
            let c: Channel = fields(op, body)?;
            if !(11..=26).contains(&c.channel) {
                return Err("the channel must be 11 to 26".into());
            }
            if !destructive {
                return Err(DESTRUCTIVE.into());
            }
            NetOp::Channel {
                channel: c.channel,
                delay_s: c.delay_s,
            }
        }
        "commissioner" => {
            let e: Enable = fields(op, body)?;
            NetOp::Commissioner(e.enable)
        }
        "joiner/add" => {
            // The joiner code is never repeated in an answer or the log.
            let j: JoinerAdd = fields(op, body).map_err(|_| {
                "joiner/add takes pskd (the joiner code) and optionally eui64 (16 hexadecimal digits, \
                 or \"*\" for any joiner) and timeout_s"
                    .to_string()
            })?;
            NetOp::JoinerAdd {
                eui64: parse_eui(j.eui64.as_deref())?,
                pskd: j.pskd.trim().to_uppercase(),
                timeout_s: j.timeout_s.unwrap_or(120),
            }
        }
        "joiner/remove" => {
            let j: JoinerRemove = fields(op, body)?;
            NetOp::JoinerRemove {
                eui64: parse_eui(j.eui64.as_deref())?,
            }
        }
        "energy_scan" => {
            let s: Scan = fields(op, body)?;
            let mask = if s.channels.is_empty() {
                thsm_proto::meshcop::CHANNELS_2_4_GHZ
            } else {
                s.channels
                    .iter()
                    .filter(|c| (11..=26).contains(*c))
                    .fold(0u32, |m, c| m | (1 << c))
            };
            NetOp::EnergyScan {
                mask,
                duration_ms: s.duration_ms.unwrap_or(300),
            }
        }
        "topology" => fields::<Empty>(op, body).map(|_| NetOp::Topology)?,
        "health_check" => fields::<Empty>(op, body).map(|_| NetOp::HealthCheck)?,
        "dataset" | "dataset/active" | "dataset/pending" | "backup" => {
            return Err(
                "the network's credentials are not given over MQTT; use the web UI or the HTTP API".into(),
            );
        }
        "factory_reset" | "remove" => {
            return Err("a network is not reset or removed over MQTT; use the web UI or the HTTP API".into());
        }
        _ => {
            return Err(format!(
                "unknown request {op:?}; a network's requests are {}",
                NETWORK_OPERATIONS.join(", ")
            ));
        }
    })
}

pub fn bridge_op(op: &str, body: Value) -> Result<BridgeOp, String> {
    match op {
        "networks" => fields::<Empty>(op, body).map(|_| BridgeOp::Networks),
        "health_check" => fields::<Empty>(op, body).map(|_| BridgeOp::HealthCheck),
        _ => Err(format!(
            "unknown request {op:?}; thsm's requests are {}",
            BRIDGE_OPERATIONS.join(", ")
        )),
    }
}

/// Runs a network's request; the answer's `data`.
pub async fn run(op: NetOp, h: &NetworkHandle) -> Result<Value, String> {
    let empty = |()| json!({});
    match op {
        NetOp::Start => h.ask(Cmd::Start).await.map(empty),
        NetOp::Stop => h.ask(Cmd::Stop).await.map(empty),
        NetOp::Restart => {
            h.ask(Cmd::Stop).await?;
            h.ask(Cmd::Start).await.map(empty)
        }
        NetOp::Form {
            name,
            channel,
            pan_id,
            replace,
        } => {
            if !replace && h.snapshot.borrow().has_dataset {
                return Err(
                    "the network has a dataset already; forming a new one strands its devices \
                     (replace_network: true replaces it)"
                        .into(),
                );
            }
            let d = h
                .ask(|reply| Cmd::Form {
                    name,
                    channel,
                    pan_id,
                    reply,
                })
                .await?;
            // The new network's identity, never its keys.
            Ok(json!({
                "network_name": d.network_name,
                "channel": d.channel_number(),
                "pan_id": d.pan_id,
                "extended_pan_id": d.ext_pan_id.map(|x| thsm_proto::hex::encode(&x)),
            }))
        }
        NetOp::Channel { channel, delay_s } => h
            .ask(|reply| Cmd::ChangeChannel {
                channel,
                delay_ms: delay_s.map(|s| s.saturating_mul(1000)),
                reply,
            })
            .await
            .map(|_| json!({ "channel": channel })),
        NetOp::Commissioner(true) => h.ask(Cmd::CommissionerStart).await.map(empty),
        NetOp::Commissioner(false) => h.ask(Cmd::CommissionerStop).await.map(empty),
        NetOp::JoinerAdd {
            eui64,
            pskd,
            timeout_s,
        } => h
            .ask(|reply| Cmd::AddJoiner {
                eui64,
                pskd,
                timeout_s,
                reply,
            })
            .await
            .map(|()| json!({ "eui64": eui_text(eui64), "timeout_s": timeout_s })),
        NetOp::JoinerRemove { eui64 } => h
            .ask(|reply| Cmd::RemoveJoiner { eui64, reply })
            .await
            .map(|()| json!({ "eui64": eui_text(eui64) })),
        NetOp::EnergyScan { mask, duration_ms } => h
            .ask(|reply| Cmd::EnergyScan {
                mask,
                duration_ms,
                reply,
            })
            .await
            .map(empty),
        NetOp::Topology => h.ask(Cmd::Topology).await.map(|q| json!({ "query": q })),
        NetOp::HealthCheck => {
            let healthy = {
                let s = h.snapshot.borrow();
                super::payload::Info::new(&s, "").healthy()
            };
            Ok(json!({ "healthy": healthy }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bodies() {
        assert_eq!(body(b"").unwrap(), json!({}));
        assert_eq!(body(b"  ").unwrap(), json!({}));
        assert_eq!(body(b"\"\"").unwrap(), json!({}));
        assert_eq!(body(br#"{"enable":true}"#).unwrap(), json!({ "enable": true }));
        assert!(body(b"[1]").is_err());
        assert!(body(b"{").is_err());
        assert!(body(b"5").is_err());
        assert!(body(&vec![b' '; MAX_REQUEST + 1]).is_err());
    }

    #[test]
    fn transactions() {
        assert_eq!(transaction(&json!({})).unwrap(), Value::Null);
        assert_eq!(transaction(&json!({ "transaction": "a" })).unwrap(), json!("a"));
        assert_eq!(transaction(&json!({ "transaction": 7 })).unwrap(), json!(7));
        assert_eq!(transaction(&json!({ "transaction": -7 })).unwrap(), json!(-7));
        assert!(transaction(&json!({ "transaction": "x".repeat(129) })).is_err());
        assert!(transaction(&json!({ "transaction": 1.5 })).is_err());
        assert!(transaction(&json!({ "transaction": 9_007_199_254_740_992u64 })).is_err());
        assert!(transaction(&json!({ "transaction": { "a": 1 } })).is_err());
    }

    #[test]
    fn network_requests() {
        let op = |o: &str, b: Value| network_op(o, b, false);
        assert_eq!(op("start", json!({})), Ok(NetOp::Start));
        assert_eq!(op("start", json!({ "transaction": "t" })), Ok(NetOp::Start));
        assert!(op("start", json!({ "now": true })).is_err());
        assert_eq!(op("enable", json!({ "enable": false })), Ok(NetOp::Stop));
        assert_eq!(op("enable", json!({ "enable": true })), Ok(NetOp::Start));
        assert!(op("enable", json!({})).is_err());
        assert_eq!(op("restart", json!({})), Ok(NetOp::Restart));
        assert_eq!(
            op("commissioner", json!({ "enable": true })),
            Ok(NetOp::Commissioner(true))
        );
        assert_eq!(op("topology", json!({})), Ok(NetOp::Topology));
        assert_eq!(op("health_check", json!({})), Ok(NetOp::HealthCheck));
        assert!(op("dataset", json!({})).unwrap_err().contains("credentials"));
        assert!(op("backup", json!({})).is_err());
        assert!(op("factory_reset", json!({})).is_err());
        assert!(op("ping", json!({})).unwrap_err().contains("joiner/add"));
    }

    #[test]
    fn forming_and_channels() {
        assert_eq!(
            network_op("form", json!({ "name": "home", "channel": 15 }), false),
            Ok(NetOp::Form {
                name: Some("home".into()),
                channel: Some(15),
                pan_id: None,
                replace: false
            })
        );
        assert!(network_op("form", json!({ "channel": 27 }), true).is_err());
        assert!(network_op("form", json!({ "name": "x".repeat(17) }), true).is_err());
        assert!(
            network_op("form", json!({ "replace_network": true }), false)
                .unwrap_err()
                .contains("destructive_requests")
        );
        assert!(matches!(
            network_op("form", json!({ "replace_network": true }), true),
            Ok(NetOp::Form { replace: true, .. })
        ));
        assert!(network_op("channel", json!({ "channel": 20 }), false).is_err());
        assert_eq!(
            network_op("channel", json!({ "channel": 20, "delay_s": 60 }), true),
            Ok(NetOp::Channel {
                channel: 20,
                delay_s: Some(60)
            })
        );
        assert!(network_op("channel", json!({ "channel": 10 }), true).is_err());
    }

    #[test]
    fn joiners() {
        let add = network_op(
            "joiner/add",
            json!({ "eui64": "00:12:4b:00:01:02:03:04", "pskd": " j01nme ", "timeout_s": 300 }),
            false,
        );
        assert_eq!(
            add,
            Ok(NetOp::JoinerAdd {
                eui64: Some([0x00, 0x12, 0x4b, 0, 1, 2, 3, 4]),
                pskd: "J01NME".into(),
                timeout_s: 300
            })
        );
        assert!(matches!(
            network_op("joiner/add", json!({ "pskd": "J01NME", "eui64": "*" }), false),
            Ok(NetOp::JoinerAdd {
                eui64: None,
                timeout_s: 120,
                ..
            })
        ));
        // A wrong field never repeats the joiner code.
        let e = network_op("joiner/add", json!({ "pskd": 123456, "extra": 1 }), false).unwrap_err();
        assert!(!e.contains("123456"), "{e}");
        assert!(network_op("joiner/add", json!({ "pskd": "J01NME", "eui64": "12" }), false).is_err());
        assert_eq!(
            network_op("joiner/remove", json!({}), false),
            Ok(NetOp::JoinerRemove { eui64: None })
        );
        assert_eq!(eui_text(None), json!("*"));
        assert_eq!(
            eui_text(Some([1, 2, 3, 4, 5, 6, 7, 8])),
            json!("0102030405060708")
        );
    }

    #[test]
    fn energy_scans() {
        assert_eq!(
            network_op("energy_scan", json!({}), false),
            Ok(NetOp::EnergyScan {
                mask: thsm_proto::meshcop::CHANNELS_2_4_GHZ,
                duration_ms: 300
            })
        );
        assert_eq!(
            network_op(
                "energy_scan",
                json!({ "channels": [11, 15, 40], "duration_ms": 100 }),
                false
            ),
            Ok(NetOp::EnergyScan {
                mask: (1 << 11) | (1 << 15),
                duration_ms: 100
            })
        );
    }

    #[test]
    fn bridge_requests() {
        assert_eq!(bridge_op("networks", json!({})), Ok(BridgeOp::Networks));
        assert_eq!(
            bridge_op("health_check", json!({ "transaction": 1 })),
            Ok(BridgeOp::HealthCheck)
        );
        assert!(bridge_op("networks", json!({ "x": 1 })).is_err());
        assert!(bridge_op("restart", json!({})).is_err());
    }
}
