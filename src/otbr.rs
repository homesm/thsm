//! The REST API of OpenThread's border router (ot-br-posix v2026.07.0), so that Home
//! Assistant's OTBR integration (python-otbr-api) and Matter controllers use thsm as they use
//! OTBR. Served at `/node…` and `/api/…` for the first network, and under `/networks/<id>`
//! for each network.

use crate::api::App;
use crate::network::Cmd;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::{Value, json};
use std::collections::HashMap;
use thsm_proto::hex;
use thsm_proto::meshcop::{Dataset, SecurityPolicy};
use thsm_proto::mle::Timestamp;

pub fn routes() -> Router<App> {
    Router::new()
        .route("/node", get(node).delete(node_delete))
        .route("/node/ba-id", get(ba_id))
        .route("/node/state", get(state).put(state_put).options(ok))
        .route("/node/ext-address", get(ext_address))
        .route("/node/network-name", get(network_name))
        .route("/node/leader-data", get(leader_data))
        .route("/node/num-of-router", get(num_of_router))
        .route("/node/ext-panid", get(ext_panid))
        .route("/node/rloc16", get(rloc16))
        .route("/node/rloc", get(rloc))
        .route("/node/dataset/active", get(active).put(active_put).options(ok))
        .route(
            "/node/dataset/pending",
            get(pending).put(pending_put).delete(pending_delete).options(ok),
        )
        .route(
            "/node/commissioner/state",
            get(commissioner_state).put(commissioner_state_put).options(ok),
        )
        .route(
            "/node/commissioner/joiner",
            get(joiners).post(joiner_add).delete(joiner_remove).options(ok),
        )
        .route("/node/coprocessor/version", get(coprocessor_version))
        .route(
            "/api/actions",
            get(api_actions).post(api_actions_post).delete(ok).options(ok),
        )
        .route("/api/devices", get(api_devices).delete(ok).options(ok))
        .route("/api/node", get(api_node))
        .route("/api/diagnostics", get(api_actions).delete(ok).options(ok))
}

async fn ok() -> StatusCode {
    StatusCode::OK
}

fn js(v: Value) -> Response {
    ([(header::CONTENT_TYPE, "application/json")], v.to_string()).into_response()
}

fn err(code: StatusCode, msg: &str) -> Response {
    (
        code,
        [(header::CONTENT_TYPE, "application/json")],
        json!({ "ErrorCode": code.as_u16(), "ErrorMessage": msg }).to_string(),
    )
        .into_response()
}

async fn net(app: &App, p: &HashMap<String, String>) -> Result<crate::network::NetworkHandle, Response> {
    let n = match p.get("net") {
        Some(id) => app.m.network(id).await,
        None => app.m.default_network().await,
    };
    n.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such network"))
}

fn may_write(app: &App) -> Result<(), Response> {
    if app.otbr_writes {
        Ok(())
    } else {
        Err(err(
            StatusCode::FORBIDDEN,
            "changes through this API are turned off",
        ))
    }
}

macro_rules! snap {
    ($app:expr, $p:expr) => {{
        let n = match net(&$app, &$p).await {
            Ok(n) => n,
            Err(r) => return r,
        };
        (n.clone(), n.snapshot.borrow().clone())
    }};
}

async fn node(State(app): State<App>, Path(p): Path<HashMap<String, String>>) -> Response {
    let (_, s) = snap!(app, p);
    js(node_json(&s))
}

fn node_json(s: &crate::network::Snapshot) -> Value {
    json!({
        "baId": s.border_agent_id.to_uppercase(),
        "state": s.role,
        "routerCount": s.routers,
        "rlocAddress": rloc_addr(s),
        "extAddress": s.ext_address.to_uppercase(),
        "networkName": s.network_name.clone().unwrap_or_default(),
        "rloc16": s.rloc16.unwrap_or(0xfffe),
        "leaderData": {
            "partitionId": s.partition_id.unwrap_or(0),
            "weighting": 64,
            "dataVersion": 0,
            "stableDataVersion": 0,
            "leaderRouterId": s.leader_router_id.unwrap_or(0),
        },
        "extPanId": s.ext_pan_id.clone().unwrap_or_default().to_uppercase(),
    })
}

fn rloc_addr(s: &crate::network::Snapshot) -> String {
    let (Some(p), Some(r)) = (&s.mesh_local_prefix, s.rloc16) else {
        return "::".into();
    };
    let Some(pfx) = thsm_proto::ip6::Prefix::parse(p) else {
        return "::".into();
    };
    thsm_proto::ip6::from_parts(&pfx.prefix64(), &thsm_proto::ip6::locator_iid(r)).to_string()
}

async fn node_delete(State(app): State<App>, Path(p): Path<HashMap<String, String>>) -> Response {
    if let Err(r) = may_write(&app) {
        return r;
    }
    let (n, _) = snap!(app, p);
    match n.ask(Cmd::FactoryReset).await {
        Ok(()) => StatusCode::OK.into_response(),
        Err(e) => err(StatusCode::CONFLICT, &e),
    }
}

async fn ba_id(State(app): State<App>, Path(p): Path<HashMap<String, String>>) -> Response {
    let (_, s) = snap!(app, p);
    js(json!(s.border_agent_id.to_uppercase()))
}

async fn state(State(app): State<App>, Path(p): Path<HashMap<String, String>>) -> Response {
    let (_, s) = snap!(app, p);
    js(json!(s.role))
}

async fn state_put(State(app): State<App>, Path(p): Path<HashMap<String, String>>, body: Bytes) -> Response {
    if let Err(r) = may_write(&app) {
        return r;
    }
    let (n, _) = snap!(app, p);
    let Ok(Value::String(v)) = serde_json::from_slice::<Value>(&body) else {
        return err(StatusCode::BAD_REQUEST, "expected \"enable\" or \"disable\"");
    };
    let r = match v.as_str() {
        "enable" => n.ask(Cmd::Start).await,
        "disable" => n.ask(Cmd::Stop).await,
        _ => return err(StatusCode::BAD_REQUEST, "expected \"enable\" or \"disable\""),
    };
    match r {
        Ok(()) => StatusCode::OK.into_response(),
        Err(e) => err(StatusCode::CONFLICT, &e),
    }
}

async fn ext_address(State(app): State<App>, Path(p): Path<HashMap<String, String>>) -> Response {
    let (_, s) = snap!(app, p);
    js(json!(s.ext_address.to_uppercase()))
}

async fn network_name(State(app): State<App>, Path(p): Path<HashMap<String, String>>) -> Response {
    let (_, s) = snap!(app, p);
    js(json!(s.network_name.clone().unwrap_or_default()))
}

async fn leader_data(State(app): State<App>, Path(p): Path<HashMap<String, String>>) -> Response {
    let (_, s) = snap!(app, p);
    js(node_json(&s)["leaderData"].clone())
}

async fn num_of_router(State(app): State<App>, Path(p): Path<HashMap<String, String>>) -> Response {
    let (_, s) = snap!(app, p);
    js(json!(s.routers))
}

async fn ext_panid(State(app): State<App>, Path(p): Path<HashMap<String, String>>) -> Response {
    let (_, s) = snap!(app, p);
    js(json!(s.ext_pan_id.as_deref().unwrap_or_default().to_uppercase()))
}

async fn rloc16(State(app): State<App>, Path(p): Path<HashMap<String, String>>) -> Response {
    let (_, s) = snap!(app, p);
    js(json!(s.rloc16.unwrap_or(0xfffe)))
}

async fn rloc(State(app): State<App>, Path(p): Path<HashMap<String, String>>) -> Response {
    let (_, s) = snap!(app, p);
    js(json!(rloc_addr(&s)))
}

async fn coprocessor_version(State(app): State<App>, Path(p): Path<HashMap<String, String>>) -> Response {
    let (_, s) = snap!(app, p);
    js(json!(s.radio.version))
}

fn wants_text(h: &HeaderMap) -> bool {
    h.get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/plain"))
}

fn is_text(h: &HeaderMap) -> bool {
    h.get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/plain"))
}

async fn active(State(app): State<App>, Path(p): Path<HashMap<String, String>>, h: HeaderMap) -> Response {
    let (n, _) = snap!(app, p);
    match n.ask(Cmd::ActiveDataset).await {
        Ok(Some(d)) => dataset_response(&d, &h, false),
        Ok(None) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

async fn pending(State(app): State<App>, Path(p): Path<HashMap<String, String>>, h: HeaderMap) -> Response {
    let (n, _) = snap!(app, p);
    match n.ask(Cmd::PendingDataset).await {
        Ok(Some(d)) => dataset_response(&d, &h, true),
        Ok(None) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

fn dataset_response(d: &Dataset, h: &HeaderMap, pending: bool) -> Response {
    if wants_text(h) {
        return (
            [(header::CONTENT_TYPE, "text/plain")],
            hex::encode_upper(&d.bytes()),
        )
            .into_response();
    }
    if pending {
        js(json!({
            "activeDataset": dataset_json(d),
            "pendingTimestamp": d.pending_timestamp.map(ts_json),
            "delay": d.delay_timer.unwrap_or(0),
        }))
    } else {
        js(dataset_json(d))
    }
}

async fn active_put(
    State(app): State<App>,
    Path(p): Path<HashMap<String, String>>,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = may_write(&app) {
        return r;
    }
    let (n, s) = snap!(app, p);
    if s.role != "disabled" {
        return err(
            StatusCode::CONFLICT,
            "the Thread network is running; disable it first",
        );
    }
    let existing = n.ask(Cmd::ActiveDataset).await.ok().flatten();
    let created = existing.is_none();
    let mut base = match existing {
        Some(d) => d,
        None => match n
            .ask(|r| Cmd::Form {
                name: None,
                channel: None,
                pan_id: None,
                reply: r,
            })
            .await
        {
            // A complete new dataset is the base, as OpenThread creates one.
            Ok(d) => {
                let _ = n.ask(Cmd::Stop).await;
                d
            }
            Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, &e),
        },
    };
    let update = if is_text(&h) {
        let Some(b) = hex::decode(String::from_utf8_lossy(&body).trim().trim_matches('"')) else {
            return err(StatusCode::BAD_REQUEST, "not hexadecimal TLVs");
        };
        match Dataset::parse(&b) {
            Ok(d) => d,
            Err(e) => return err(StatusCode::BAD_REQUEST, &e.to_string()),
        }
    } else {
        let Ok(v) = serde_json::from_slice::<Value>(&body) else {
            return err(StatusCode::BAD_REQUEST, "not JSON");
        };
        match dataset_from_json(&v) {
            Ok(d) => d,
            Err(e) => return err(StatusCode::BAD_REQUEST, &e),
        }
    };
    base.merge_from(&update);
    match n.ask(|r| Cmd::SetActiveDataset(base, r)).await {
        Ok(()) => (if created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        })
        .into_response(),
        Err(e) => err(StatusCode::CONFLICT, &e),
    }
}

async fn pending_put(
    State(app): State<App>,
    Path(p): Path<HashMap<String, String>>,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = may_write(&app) {
        return r;
    }
    let (n, _) = snap!(app, p);
    let existing = n.ask(Cmd::PendingDataset).await.ok().flatten();
    if existing.is_some() && h.get(header::IF_NONE_MATCH).is_some_and(|v| v == "*") {
        return err(
            StatusCode::PRECONDITION_FAILED,
            "a pending dataset is already in place",
        );
    }
    let d = if is_text(&h) {
        let Some(b) = hex::decode(String::from_utf8_lossy(&body).trim().trim_matches('"')) else {
            return err(StatusCode::BAD_REQUEST, "not hexadecimal TLVs");
        };
        match Dataset::parse(&b) {
            Ok(d) => d,
            Err(e) => return err(StatusCode::BAD_REQUEST, &e.to_string()),
        }
    } else {
        let Ok(v) = serde_json::from_slice::<Value>(&body) else {
            return err(StatusCode::BAD_REQUEST, "not JSON");
        };
        let mut d = match v.get("activeDataset").map(dataset_from_json).transpose() {
            Ok(d) => d.unwrap_or_default(),
            Err(e) => return err(StatusCode::BAD_REQUEST, &e),
        };
        let Some(delay) = v.get("delay").and_then(Value::as_u64) else {
            return err(StatusCode::BAD_REQUEST, "the pending dataset needs a delay");
        };
        d.delay_timer = Some(delay.min(u64::from(u32::MAX)) as u32);
        if let Some(t) = v.get("pendingTimestamp").and_then(ts_from_json) {
            d.pending_timestamp = Some(t);
        }
        d
    };
    match n.ask(|r| Cmd::SetPendingDataset(d, r)).await {
        Ok(_) => (if existing.is_none() {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        })
        .into_response(),
        Err(e) if e.contains("not running") => err(StatusCode::CONFLICT, &e),
        Err(e) => err(StatusCode::BAD_REQUEST, &e),
    }
}

async fn pending_delete(State(app): State<App>, Path(p): Path<HashMap<String, String>>) -> Response {
    if let Err(r) = may_write(&app) {
        return r;
    }
    let (_, s) = snap!(app, p);
    if s.role != "disabled" {
        return err(StatusCode::CONFLICT, "the Thread network is running");
    }
    StatusCode::OK.into_response()
}

async fn commissioner_state(State(app): State<App>, Path(p): Path<HashMap<String, String>>) -> Response {
    let (_, s) = snap!(app, p);
    js(json!(s.commissioner))
}

async fn commissioner_state_put(
    State(app): State<App>,
    Path(p): Path<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    if let Err(r) = may_write(&app) {
        return r;
    }
    let (n, _) = snap!(app, p);
    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let r = match v.as_str() {
        Some("enable") => n.ask(Cmd::CommissionerStart).await,
        Some("disable") => n.ask(Cmd::CommissionerStop).await,
        _ => return err(StatusCode::BAD_REQUEST, "expected \"enable\" or \"disable\""),
    };
    match r {
        Ok(()) => StatusCode::OK.into_response(),
        Err(e) => err(StatusCode::CONFLICT, &e),
    }
}

async fn joiners(State(app): State<App>, Path(p): Path<HashMap<String, String>>) -> Response {
    let (n, _) = snap!(app, p);
    let d = n.ask(Cmd::Details).await.map(|d| d.joiners).unwrap_or_default();
    js(json!(
        d.iter()
            .map(|j| json!({ "Eui64": j.get("eui64").cloned().unwrap_or(json!("*")), "JoinerId": "*", "Timeout": j.get("expires_in_s").cloned().unwrap_or(json!(0)) }))
            .collect::<Vec<_>>()
    ))
}

fn parse_eui(s: &str) -> Option<[u8; 8]> {
    if s == "*" {
        return None;
    }
    hex::decode_array(&s.replace([':', '-'], ""))
}

async fn joiner_add(State(app): State<App>, Path(p): Path<HashMap<String, String>>, body: Bytes) -> Response {
    if let Err(r) = may_write(&app) {
        return r;
    }
    let (n, _) = snap!(app, p);
    let Ok(v) = serde_json::from_slice::<Value>(&body) else {
        return err(StatusCode::BAD_REQUEST, "not JSON");
    };
    let pskd = v
        .get("Pskd")
        .or(v.get("pskd"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let eui = v
        .get("JoinerId")
        .or(v.get("Eui64"))
        .or(v.get("eui64"))
        .and_then(Value::as_str)
        .unwrap_or("*");
    let timeout = v
        .get("Timeout")
        .or(v.get("timeout"))
        .and_then(Value::as_u64)
        .unwrap_or(120) as u32;
    match n
        .ask(|r| Cmd::AddJoiner {
            eui64: parse_eui(eui),
            pskd,
            timeout_s: timeout,
            reply: r,
        })
        .await
    {
        Ok(()) => StatusCode::OK.into_response(),
        Err(e) => err(StatusCode::BAD_REQUEST, &e),
    }
}

async fn joiner_remove(
    State(app): State<App>,
    Path(p): Path<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    if let Err(r) = may_write(&app) {
        return r;
    }
    let (n, _) = snap!(app, p);
    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let eui = v.as_str().unwrap_or("*");
    match n
        .ask(|r| Cmd::RemoveJoiner {
            eui64: parse_eui(eui),
            reply: r,
        })
        .await
    {
        Ok(()) => StatusCode::OK.into_response(),
        Err(e) => err(StatusCode::CONFLICT, &e),
    }
}

/// The JSON:API collections of OTBR's newer REST: present (python-otbr-api detects the
/// camelCase key format by `GET /api/actions`), with the node and its neighbours as devices.
async fn api_actions() -> Response {
    (
        [(header::CONTENT_TYPE, "application/vnd.api+json")],
        json!({ "data": [], "meta": { "collection": { "offset": 0, "limit": 100, "total": 0 } } })
            .to_string(),
    )
        .into_response()
}

async fn api_actions_post() -> Response {
    err(StatusCode::NOT_IMPLEMENTED, "use thsm's own API for actions")
}

async fn api_node(State(app): State<App>, Path(p): Path<HashMap<String, String>>) -> Response {
    let (_, s) = snap!(app, p);
    let attrs = node_json(&s);
    ([(header::CONTENT_TYPE, "application/vnd.api+json")], json!({ "data": { "type": "threadDevice", "id": s.ext_address.to_uppercase(), "attributes": attrs } }).to_string()).into_response()
}

async fn api_devices(State(app): State<App>, Path(p): Path<HashMap<String, String>>) -> Response {
    let (n, s) = snap!(app, p);
    let mut data = vec![
        json!({ "type": "threadDevice", "id": s.ext_address.to_uppercase(), "attributes": { "extAddress": s.ext_address.to_uppercase(), "role": s.role, "rloc16": s.rloc16 } }),
    ];
    if let Ok(d) = n.ask(Cmd::Details).await {
        for c in d.children {
            data.push(json!({ "type": "threadDevice", "id": c.ext_address.to_uppercase(), "attributes": { "extAddress": c.ext_address.to_uppercase(), "role": "child", "rloc16": c.rloc16, "mode": c.mode } }));
        }
        for r in d.routers.iter().filter(|r| !r.is_self) {
            if let Some(e) = &r.ext_address {
                data.push(json!({ "type": "threadDevice", "id": e.to_uppercase(), "attributes": { "extAddress": e.to_uppercase(), "role": "router", "rloc16": r.rloc16 } }));
            }
        }
    }
    let total = data.len();
    (
        [(header::CONTENT_TYPE, "application/vnd.api+json")],
        json!({ "data": data, "meta": { "collection": { "offset": 0, "limit": 200, "total": total } } })
            .to_string(),
    )
        .into_response()
}

// ---- Dataset JSON (OTBR's camelCase form) ----------------------------------------------------

fn ts_json(t: Timestamp) -> Value {
    json!({ "seconds": t.seconds, "ticks": t.ticks, "authoritative": t.authoritative })
}

fn ts_from_json(v: &Value) -> Option<Timestamp> {
    let g = |k: &str, pk: &str| v.get(k).or(v.get(pk)).cloned();
    Some(Timestamp {
        seconds: g("seconds", "Seconds")?.as_u64()?,
        ticks: g("ticks", "Ticks").and_then(|x| x.as_u64()).unwrap_or(0) as u16,
        authoritative: g("authoritative", "Authoritative")
            .and_then(|x| x.as_bool())
            .unwrap_or(false),
    })
}

pub fn dataset_json(d: &Dataset) -> Value {
    let mut m = serde_json::Map::new();
    if let Some(t) = d.active_timestamp {
        m.insert("activeTimestamp".into(), ts_json(t));
    }
    if let Some(k) = d.network_key {
        m.insert("networkKey".into(), json!(hex::encode_upper(&k)));
    }
    if let Some(n) = &d.network_name {
        m.insert("networkName".into(), json!(n));
    }
    if let Some(x) = d.ext_pan_id {
        m.insert("extPanId".into(), json!(hex::encode_upper(&x)));
    }
    if let Some(p) = d.mesh_local_prefix {
        m.insert(
            "meshLocalPrefix".into(),
            json!(format!("{}/64", thsm_proto::ip6::from_parts(&p, &[0; 8]))),
        );
    }
    if let Some(p) = d.pan_id {
        m.insert("panId".into(), json!(p));
    }
    if let Some(c) = d.channel_number() {
        m.insert("channel".into(), json!(c));
    }
    if let Some(p) = d.pskc {
        m.insert("pskc".into(), json!(hex::encode_upper(&p)));
    }
    if let Some(s) = d.security_policy {
        m.insert(
            "securityPolicy".into(),
            json!({
                "rotationTime": s.rotation_hours, "obtainNetworkKey": s.obtain_network_key, "nativeCommissioning": s.native_commissioning,
                "routers": s.routers, "externalCommissioning": s.external_commissioning, "commercialCommissioning": s.commercial_commissioning,
                "autonomousEnrollment": s.autonomous_enrollment, "networkKeyProvisioning": s.network_key_provisioning,
                "tobleLink": s.toble_link, "nonCcmRouters": s.non_ccm_routers,
            }),
        );
    }
    if let Some(cm) = d.channel_mask.as_ref().and_then(|m| m.first()) {
        m.insert("channelMask".into(), json!(cm.mask));
    }
    Value::Object(m)
}

/// Reads OTBR's dataset JSON (camelCase, or the older PascalCase).
pub fn dataset_from_json(v: &Value) -> Result<Dataset, String> {
    let g = |k: &str, pk: &str| v.get(k).or(v.get(pk));
    let mut d = Dataset::default();
    if let Some(t) = g("activeTimestamp", "ActiveTimestamp") {
        d.active_timestamp = Some(ts_from_json(t).ok_or("bad activeTimestamp")?);
    }
    if let Some(k) = g("networkKey", "NetworkKey").and_then(Value::as_str) {
        d.network_key = Some(hex::decode_array(k).ok_or("networkKey must be 32 hexadecimal digits")?);
    }
    if let Some(n) = g("networkName", "NetworkName").and_then(Value::as_str) {
        if n.is_empty() || n.len() > 16 {
            return Err("networkName must be 1 to 16 bytes".into());
        }
        d.network_name = Some(n.to_string());
    }
    if let Some(x) = g("extPanId", "ExtPanId").and_then(Value::as_str) {
        d.ext_pan_id = Some(hex::decode_array(x).ok_or("extPanId must be 16 hexadecimal digits")?);
    }
    if let Some(p) = g("meshLocalPrefix", "MeshLocalPrefix").and_then(Value::as_str) {
        let pfx = thsm_proto::ip6::Prefix::parse(p)
            .or_else(|| p.parse().ok().map(|a| thsm_proto::ip6::Prefix::new(a, 64)))
            .ok_or("bad meshLocalPrefix")?;
        d.mesh_local_prefix = Some(pfx.prefix64());
    }
    if let Some(p) = g("panId", "PanId").and_then(Value::as_u64) {
        d.pan_id = Some(u16::try_from(p).map_err(|_| "bad panId")?);
    }
    if let Some(c) = g("channel", "Channel").and_then(Value::as_u64) {
        if !(11..=26).contains(&c) {
            return Err("channel must be 11 to 26".into());
        }
        d.channel = Some((0, c as u16));
    }
    if let Some(p) = g("pskc", "PSKc").and_then(Value::as_str) {
        d.pskc = Some(hex::decode_array(p).ok_or("pskc must be 32 hexadecimal digits")?);
    }
    if let Some(s) = g("securityPolicy", "SecurityPolicy") {
        let b = |k: &str, pk: &str, def: bool| s.get(k).or(s.get(pk)).and_then(Value::as_bool).unwrap_or(def);
        let def = SecurityPolicy::default();
        d.security_policy = Some(SecurityPolicy {
            rotation_hours: s
                .get("rotationTime")
                .or(s.get("RotationTime"))
                .and_then(Value::as_u64)
                .unwrap_or(672) as u16,
            obtain_network_key: b("obtainNetworkKey", "ObtainNetworkKey", def.obtain_network_key),
            native_commissioning: b(
                "nativeCommissioning",
                "NativeCommissioning",
                def.native_commissioning,
            ),
            routers: b("routers", "Routers", def.routers),
            external_commissioning: b(
                "externalCommissioning",
                "ExternalCommissioning",
                def.external_commissioning,
            ),
            commercial_commissioning: b(
                "commercialCommissioning",
                "CommercialCommissioning",
                def.commercial_commissioning,
            ),
            autonomous_enrollment: b(
                "autonomousEnrollment",
                "AutonomousEnrollment",
                def.autonomous_enrollment,
            ),
            network_key_provisioning: b(
                "networkKeyProvisioning",
                "NetworkKeyProvisioning",
                def.network_key_provisioning,
            ),
            toble_link: b("tobleLink", "TobleLink", def.toble_link),
            non_ccm_routers: b("nonCcmRouters", "NonCcmRouters", def.non_ccm_routers),
            version_threshold_for_routing: 0,
        });
    }
    if let Some(m) = g("channelMask", "ChannelMask").and_then(Value::as_u64) {
        d.channel_mask = Some(vec![thsm_proto::meshcop::ChannelMask {
            page: 0,
            mask: m as u32,
        }]);
    }
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dataset_json_round_trip() {
        let x = "0e080000000000010000000300001435060004001fffe00208dead00beef00cafe0708fddead00beef0000051000112233445566778899aabbccddeeff030f4f70656e5468726561642d31323334010212340410fc8b2a0f07e5d9e1cdc3c6b1d9a5c0ce0c0402a0f7f8";
        let d = Dataset::parse(&hex::decode(x).unwrap()).unwrap();
        let j = dataset_json(&d);
        assert_eq!(j["networkName"], "OpenThread-1234");
        assert_eq!(j["meshLocalPrefix"], "fdde:ad00:beef::/64");
        assert_eq!(j["channelMask"], 0x07ff_f800u32);
        let back = dataset_from_json(&j).unwrap();
        assert_eq!(back.bytes(), d.bytes());
    }
}
