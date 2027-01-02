//! The HTTP server: thsm's own JSON API with its event WebSocket (`/api/v1`), the
//! OTBR-compatible REST API (`/node`, `/api`, `/networks/<id>/…`), and the web UI.

use crate::config::{Config, NetworkConfig, RadioAddr, valid_id};
use crate::infra::InfraMsg;
use crate::manager::Manager;
use crate::network::Cmd;
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use thsm_proto::meshcop::Dataset;

/// Signed-in sessions kept at once, and how long one lasts.
pub const MAX_SESSIONS: usize = 32;
pub const SESSION_LIFETIME: Duration = Duration::from_secs(30 * 24 * 3600);
/// After a wrong password no other is checked for this long.
pub const WRONG_PASSWORD_PAUSE: Duration = Duration::from_millis(500);
/// Request bodies are at most this long.
pub const MAX_BODY: usize = 64 * 1024;
/// HTTP connections open at once on each listener; the next waits until one closes.
pub const MAX_CONNECTIONS: usize = 64;
/// A connection from which nothing comes for this long is ended. No request takes as long, and an
/// event subscriber answers a ping every 30 s.
pub const MAX_SILENCE: Duration = Duration::from_secs(120);
/// Event subscribers (`GET /api/v1/events`) at once; more get 503.
pub const MAX_SUBSCRIBERS: usize = 8;

#[derive(Clone)]
pub struct App {
    pub m: Manager,
    pub otbr_writes: bool,
    pub password_hash: Arc<Mutex<String>>,
    pub sessions: Arc<Mutex<Vec<(String, Instant)>>>,
    /// Whose turn it is to have a password checked.
    pub sign_in: Arc<tokio::sync::Mutex<()>>,
    pub ui_dir: Option<PathBuf>,
    /// `[server] names`.
    pub names: Arc<Vec<String>>,
    /// The places for event subscribers ([`MAX_SUBSCRIBERS`]).
    pub subscribers: Arc<tokio::sync::Semaphore>,
}

pub fn router(app: App, with_ui: bool) -> Router {
    let api = Router::new()
        .route("/api/v1/info", get(info))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/networks", get(networks).post(network_add))
        .route(
            "/api/v1/networks/{id}",
            get(network).put(network_update).delete(network_remove),
        )
        .route("/api/v1/networks/{id}/config", get(network_config))
        .route("/api/v1/networks/{id}/details", get(details))
        .route("/api/v1/networks/{id}/form", post(form))
        .route("/api/v1/networks/{id}/start", post(start))
        .route("/api/v1/networks/{id}/stop", post(stop))
        .route("/api/v1/networks/{id}/factory-reset", post(factory_reset))
        .route("/api/v1/networks/{id}/dataset", get(dataset))
        .route(
            "/api/v1/networks/{id}/dataset/active",
            axum::routing::put(dataset_put),
        )
        .route("/api/v1/networks/{id}/channel", post(channel))
        .route("/api/v1/networks/{id}/joiners", post(joiner_add))
        .route(
            "/api/v1/networks/{id}/joiners/{eui}",
            axum::routing::delete(joiner_remove),
        )
        .route("/api/v1/networks/{id}/commissioner", post(commissioner))
        .route("/api/v1/networks/{id}/energy-scan", post(energy_scan))
        .route("/api/v1/networks/{id}/ping", post(ping))
        .route("/api/v1/networks/{id}/topology", post(topology))
        .route("/api/v1/networks/{id}/diagnostics", post(diagnostics))
        .route("/api/v1/networks/{id}/services", get(services))
        .route("/api/v1/networks/{id}/backup", get(backup))
        .route("/api/v1/border-routers", get(border_routers))
        .route("/api/v1/radios", get(radios))
        .route("/api/v1/interfaces", get(interfaces))
        .route("/api/v1/settings", get(settings).put(settings_put))
        .route("/api/v1/logs", get(logs))
        .route("/api/v1/events", get(events))
        .layer(middleware::from_fn_with_state(app.clone(), auth));
    let otbr = crate::otbr::routes();
    let mut r = api.merge(otbr.clone()).nest("/networks/{net}", otbr);
    if with_ui {
        r = r.fallback(ui);
    }
    r.layer(axum::extract::DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::from_fn_with_state(app.clone(), no_foreign_page))
        .with_state(app)
}

/// The OTBR-compatible REST API alone (its own port).
pub fn otbr_router(app: App) -> Router {
    otbr_routes(app.clone()).layer(middleware::from_fn_with_state(app, no_foreign_page))
}

fn otbr_routes(app: App) -> Router {
    let otbr = crate::otbr::routes();
    otbr.clone()
        .nest("/networks/{net}", otbr)
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY))
        .with_state(app)
}

/// The Thread credentials socket of the HomeSM module role: the OTBR-compatible reads (the
/// `App` it is given refuses writes), per network, and `GET /networks`, the list.
#[cfg_attr(any(not(feature = "homesm-module"), not(unix)), allow(dead_code))]
pub fn credentials_router(app: App) -> Router {
    otbr_routes(app.clone()).merge(
        Router::new()
            .route("/networks", get(credential_networks))
            .with_state(app),
    )
}

#[cfg_attr(any(not(feature = "homesm-module"), not(unix)), allow(dead_code))]
async fn credential_networks(State(app): State<App>) -> Response {
    let mut v = Vec::new();
    for n in app.m.networks().await {
        let s = n.snapshot.borrow().clone();
        v.push(json!({
            "id": s.id,
            "name": s.name,
            "state": s.role,
            "networkName": s.network_name,
            "extPanId": s.ext_pan_id.as_deref().map(str::to_uppercase),
            "panId": s.pan_id,
            "channel": s.channel,
            "hasDataset": s.has_dataset,
        }));
    }
    Json(v).into_response()
}

fn bad(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({ "error": msg.into() }))).into_response()
}

fn session_token(h: &HeaderMap) -> Option<String> {
    if let Some(v) = h.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok())
        && let Some(t) = v.strip_prefix("Bearer ")
    {
        return Some(t.trim().to_string());
    }
    let cookies = h.get(header::COOKIE).and_then(|v| v.to_str().ok())?;
    cookies
        .split(';')
        .find_map(|c| c.trim().strip_prefix("thsm_session=").map(str::to_string))
}

impl App {
    fn open_access(&self) -> bool {
        self.password_hash.lock().map(|h| h.is_empty()).unwrap_or(false)
    }

    fn signed_in(&self, h: &HeaderMap) -> bool {
        if self.open_access() {
            return true;
        }
        let Some(t) = session_token(h) else { return false };
        let Ok(mut s) = self.sessions.lock() else {
            return false;
        };
        s.retain(|(_, at)| at.elapsed() < SESSION_LIFETIME);
        s.iter().any(|(x, _)| constant_eq(x.as_bytes(), t.as_bytes()))
    }
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Whether `host` (a `Host` header) leads to this machine by itself: an address, a name without
/// a dot, one that is never registered on the internet, or one of `names`. Any other may
/// belong to a web page that made its name lead here.
fn known_host(host: &str, names: &[String]) -> bool {
    const HOME: [&str; 5] = [".local", ".localhost", ".lan", ".home.arpa", ".internal"];
    let Ok(a) = host.parse::<axum::http::uri::Authority>() else {
        return false;
    };
    let name = a.host().trim_matches(['[', ']']).to_ascii_lowercase();
    let name = name.strip_suffix('.').unwrap_or(&name);
    !name.is_empty()
        && (!name.contains('.')
            || name.parse::<std::net::IpAddr>().is_ok()
            || HOME.iter().any(|s| name.ends_with(s))
            || names.iter().any(|n| n.eq_ignore_ascii_case(name)))
}

/// Why a request is refused as one of a web page from elsewhere, open in a browser at home:
/// such a page is named in `Origin`, or its own name stands in `Host`. Programs send no
/// `Origin`.
fn foreign_page(h: &HeaderMap, names: &[String]) -> Option<&'static str> {
    let text = |name| h.get(name).map(|v| v.to_str().unwrap_or_default());
    let host = text(header::HOST);
    if host.is_some_and(|h| !known_host(h, names)) {
        return Some("this name is not known here; add it to names under [server] in thsm.toml");
    }
    let origin = text(header::ORIGIN)?;
    let page = origin.strip_prefix("http://").or(origin.strip_prefix("https://"));
    let own = page.zip(host).is_some_and(|(p, h)| p.eq_ignore_ascii_case(h));
    (!own).then_some("requests of other web pages are refused")
}

async fn no_foreign_page(State(app): State<App>, req: Request, next: Next) -> Response {
    if let Some(why) = foreign_page(req.headers(), &app.names) {
        return bad(StatusCode::FORBIDDEN, why);
    }
    next.run(req).await
}

async fn auth(State(app): State<App>, req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let public = path == "/api/v1/info" || path.starts_with("/api/v1/auth/");
    if !public && path.starts_with("/api/v1/") && !app.signed_in(req.headers()) {
        return bad(StatusCode::UNAUTHORIZED, "sign in first");
    }
    next.run(req).await
}

async fn info(State(app): State<App>, h: HeaderMap) -> Response {
    let nets: Vec<String> = app.m.networks().await.iter().map(|n| n.id.clone()).collect();
    Json(json!({
        "name": "thsm",
        "version": env!("CARGO_PKG_VERSION"),
        "networks": nets,
        "auth": { "required": !app.open_access(), "signed_in": app.signed_in(&h) },
        "host": { "os": std::env::consts::OS, "thread_interface": app.m.0.host_iface },
        "uptime_s": app.m.0.started.elapsed().as_secs(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct Login {
    password: String,
}

/// Checks a password when it is this request's turn (`sign_in`): a check takes 8 MiB, and the
/// half second after a wrong one holds up all others, however many connections guess. Both
/// go on when the request is dropped.
async fn checked(sign_in: Arc<tokio::sync::Mutex<()>>, password: String, hash: String) -> bool {
    let turn = sign_in.lock_owned().await;
    let check = tokio::spawn(async move {
        let ok = tokio::task::spawn_blocking(move || crate::password::verify(&password, &hash))
            .await
            .unwrap_or(false);
        if !ok {
            tokio::time::sleep(WRONG_PASSWORD_PAUSE).await;
        }
        drop(turn);
        ok
    });
    check.await.unwrap_or(false)
}

async fn login(State(app): State<App>, Json(l): Json<Login>) -> Response {
    let hash = app.password_hash.lock().map(|h| h.clone()).unwrap_or_default();
    if hash.is_empty() {
        return Json(json!({ "token": "" })).into_response();
    }
    if !checked(app.sign_in.clone(), l.password, hash).await {
        return bad(StatusCode::UNAUTHORIZED, "wrong password");
    }
    let token = thsm_proto::hex::encode(&crate::random::bytes::<24>());
    if let Ok(mut s) = app.sessions.lock() {
        if s.len() >= MAX_SESSIONS {
            s.remove(0);
        }
        s.push((token.clone(), Instant::now()));
    }
    let cookie = format!(
        "thsm_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}",
        SESSION_LIFETIME.as_secs()
    );
    ([(header::SET_COOKIE, cookie)], Json(json!({ "token": token }))).into_response()
}

async fn logout(State(app): State<App>, h: HeaderMap) -> Response {
    if let Some(t) = session_token(&h)
        && let Ok(mut s) = app.sessions.lock()
    {
        s.retain(|(x, _)| *x != t);
    }
    (
        [(header::SET_COOKIE, "thsm_session=; Path=/; Max-Age=0".to_string())],
        Json(json!({})),
    )
        .into_response()
}

async fn networks(State(app): State<App>) -> Response {
    let mut v = Vec::new();
    for n in app.m.networks().await {
        v.push(serde_json::to_value(&**n.snapshot.borrow()).unwrap_or(Value::Null));
    }
    Json(v).into_response()
}

async fn handle(app: &App, id: &str) -> Result<crate::network::NetworkHandle, Response> {
    app.m
        .network(id)
        .await
        .ok_or_else(|| bad(StatusCode::NOT_FOUND, "no such network"))
}

macro_rules! h {
    ($app:expr, $id:expr) => {
        match handle(&$app, &$id).await {
            Ok(h) => h,
            Err(r) => return r,
        }
    };
}

fn answer<T: serde::Serialize>(r: Result<T, String>) -> Response {
    match r {
        Ok(v) => Json(serde_json::to_value(v).unwrap_or(Value::Null)).into_response(),
        Err(e) => bad(StatusCode::CONFLICT, e),
    }
}

async fn network(State(app): State<App>, Path(id): Path<String>) -> Response {
    let n = h!(app, id);
    let s = n.snapshot.borrow().clone();
    Json(serde_json::to_value(&*s).unwrap_or(Value::Null)).into_response()
}

async fn network_config(State(app): State<App>, Path(id): Path<String>) -> Response {
    let c = app.m.0.config.read().await;
    match c.networks.iter().find(|n| n.id == id) {
        Some(n) => Json(n.clone()).into_response(),
        None => bad(StatusCode::NOT_FOUND, "no such network"),
    }
}

fn check_network(n: &NetworkConfig) -> Result<(), String> {
    if !valid_id(&n.id) {
        return Err("the id is a-z, 0-9 and -, at most 32 characters".into());
    }
    if n.name.chars().count() > 60 {
        return Err("the name is at most 60 characters".into());
    }
    if !n.radio.is_empty() {
        RadioAddr::parse(&n.radio)?;
    }
    if n.interface.len() > 15
        || !n
            .interface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("the interface name is up to 15 letters and digits".into());
    }
    Ok(())
}

async fn network_add(State(app): State<App>, Json(mut n): Json<NetworkConfig>) -> Response {
    if n.interface.is_empty() {
        let used: Vec<String> = app
            .m
            .0
            .config
            .read()
            .await
            .networks
            .iter()
            .map(|x| x.interface.clone())
            .collect();
        n.interface = crate::config::free_interface(&used);
    }
    if let Err(e) = check_network(&n) {
        return bad(StatusCode::BAD_REQUEST, e);
    }
    if app.m.network(&n.id).await.is_some() {
        return bad(StatusCode::CONFLICT, "a network with this id exists");
    }
    answer(app.m.add_network(n).await)
}

async fn network_update(
    State(app): State<App>,
    Path(id): Path<String>,
    Json(mut n): Json<NetworkConfig>,
) -> Response {
    n.id = id;
    if let Err(e) = check_network(&n) {
        return bad(StatusCode::BAD_REQUEST, e);
    }
    answer(app.m.update_network(n).await)
}

async fn network_remove(State(app): State<App>, Path(id): Path<String>) -> Response {
    answer(app.m.remove_network(&id).await)
}

async fn details(State(app): State<App>, Path(id): Path<String>) -> Response {
    let n = h!(app, id);
    answer(n.ask(Cmd::Details).await)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct FormReq {
    name: Option<String>,
    channel: Option<u8>,
    pan_id: Option<u16>,
}

async fn form(State(app): State<App>, Path(id): Path<String>, body: Option<Json<FormReq>>) -> Response {
    let n = h!(app, id);
    let f = body.map(|b| b.0).unwrap_or_default();
    if let Some(c) = f.channel
        && !(11..=26).contains(&c)
    {
        return bad(StatusCode::BAD_REQUEST, "the channel must be 11 to 26");
    }
    if f.name.as_ref().is_some_and(|x| x.is_empty() || x.len() > 16) {
        return bad(StatusCode::BAD_REQUEST, "the network name is 1 to 16 bytes");
    }
    answer(
        n.ask(|r| Cmd::Form {
            name: f.name,
            channel: f.channel,
            pan_id: f.pan_id,
            reply: r,
        })
        .await
        .map(|d| crate::otbr::dataset_json(&d)),
    )
}

async fn start(State(app): State<App>, Path(id): Path<String>) -> Response {
    let n = h!(app, id);
    answer(n.ask(Cmd::Start).await)
}

async fn stop(State(app): State<App>, Path(id): Path<String>) -> Response {
    let n = h!(app, id);
    answer(n.ask(Cmd::Stop).await)
}

async fn factory_reset(State(app): State<App>, Path(id): Path<String>) -> Response {
    let n = h!(app, id);
    answer(n.ask(Cmd::FactoryReset).await)
}

fn dataset_view(d: &Dataset) -> Value {
    json!({
        "tlvs": thsm_proto::hex::encode(&d.bytes()),
        "fields": crate::otbr::dataset_json(d),
        // A pending dataset: the time left until it applies, and its timestamp.
        "delay_ms": d.delay_timer,
        "pending_timestamp": d.pending_timestamp.map(|t| t.seconds),
    })
}

async fn dataset(State(app): State<App>, Path(id): Path<String>) -> Response {
    let n = h!(app, id);
    let a = n.ask(Cmd::ActiveDataset).await.ok().flatten();
    let p = n.ask(Cmd::PendingDataset).await.ok().flatten();
    Json(json!({ "active": a.as_ref().map(dataset_view), "pending": p.as_ref().map(dataset_view) }))
        .into_response()
}

#[derive(Deserialize)]
struct DatasetReq {
    tlvs: Option<String>,
    fields: Option<Value>,
}

async fn dataset_put(State(app): State<App>, Path(id): Path<String>, Json(r): Json<DatasetReq>) -> Response {
    let n = h!(app, id);
    let d = match (r.tlvs, r.fields) {
        (Some(t), _) => match thsm_proto::hex::decode(t.trim()).map(|b| Dataset::parse(&b)) {
            Some(Ok(d)) => d,
            Some(Err(e)) => return bad(StatusCode::BAD_REQUEST, e.to_string()),
            None => return bad(StatusCode::BAD_REQUEST, "the TLVs are not hexadecimal"),
        },
        (None, Some(f)) => match crate::otbr::dataset_from_json(&f) {
            Ok(d) => d,
            Err(e) => return bad(StatusCode::BAD_REQUEST, e),
        },
        _ => return bad(StatusCode::BAD_REQUEST, "give tlvs or fields"),
    };
    if !d.is_complete_active() {
        return bad(
            StatusCode::BAD_REQUEST,
            "the dataset is not complete (key, name, PAN, channel, prefixes, PSKc, policy, mask, timestamp)",
        );
    }
    answer(n.ask(|r| Cmd::SetActiveDataset(d, r)).await)
}

#[derive(Deserialize)]
struct ChannelReq {
    channel: u8,
    delay_s: Option<u32>,
}

async fn channel(State(app): State<App>, Path(id): Path<String>, Json(c): Json<ChannelReq>) -> Response {
    let n = h!(app, id);
    answer(
        n.ask(|r| Cmd::ChangeChannel {
            channel: c.channel,
            delay_ms: c.delay_s.map(|s| s.saturating_mul(1000)),
            reply: r,
        })
        .await,
    )
}

#[derive(Deserialize)]
struct JoinerReq {
    eui64: Option<String>,
    pskd: String,
    timeout_s: Option<u32>,
}

fn parse_eui(s: Option<&str>) -> Result<Option<[u8; 8]>, String> {
    match s.map(str::trim) {
        None | Some("") | Some("*") | Some("any") => Ok(None),
        Some(x) => thsm_proto::hex::decode_array(&x.replace([':', '-'], ""))
            .map(Some)
            .ok_or_else(|| "the EUI-64 is 16 hexadecimal digits".to_string()),
    }
}

async fn joiner_add(State(app): State<App>, Path(id): Path<String>, Json(j): Json<JoinerReq>) -> Response {
    let n = h!(app, id);
    let eui = match parse_eui(j.eui64.as_deref()) {
        Ok(e) => e,
        Err(e) => return bad(StatusCode::BAD_REQUEST, e),
    };
    let pskd = j.pskd.trim().to_uppercase();
    answer(
        n.ask(|r| Cmd::AddJoiner {
            eui64: eui,
            pskd,
            timeout_s: j.timeout_s.unwrap_or(120),
            reply: r,
        })
        .await,
    )
}

async fn joiner_remove(State(app): State<App>, Path((id, eui)): Path<(String, String)>) -> Response {
    let n = h!(app, id);
    let eui = match parse_eui(Some(&eui)) {
        Ok(e) => e,
        Err(e) => return bad(StatusCode::BAD_REQUEST, e),
    };
    answer(n.ask(|r| Cmd::RemoveJoiner { eui64: eui, reply: r }).await)
}

#[derive(Deserialize)]
struct EnableReq {
    enable: bool,
}

async fn commissioner(State(app): State<App>, Path(id): Path<String>, Json(e): Json<EnableReq>) -> Response {
    let n = h!(app, id);
    answer(if e.enable {
        n.ask(Cmd::CommissionerStart).await
    } else {
        n.ask(Cmd::CommissionerStop).await
    })
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ScanReq {
    channels: Vec<u8>,
    duration_ms: Option<u16>,
}

async fn energy_scan(
    State(app): State<App>,
    Path(id): Path<String>,
    body: Option<Json<ScanReq>>,
) -> Response {
    let n = h!(app, id);
    let s = body.map(|b| b.0).unwrap_or_default();
    let mask = if s.channels.is_empty() {
        thsm_proto::meshcop::CHANNELS_2_4_GHZ
    } else {
        s.channels
            .iter()
            .filter(|c| (11..=26).contains(*c))
            .fold(0u32, |m, c| m | (1 << c))
    };
    answer(
        n.ask(|r| Cmd::EnergyScan {
            mask,
            duration_ms: s.duration_ms.unwrap_or(300),
            reply: r,
        })
        .await,
    )
}

#[derive(Deserialize)]
struct PingReq {
    address: String,
    size: Option<usize>,
}

async fn ping(State(app): State<App>, Path(id): Path<String>, Json(p): Json<PingReq>) -> Response {
    let n = h!(app, id);
    let Ok(dst) = p.address.parse() else {
        return bad(StatusCode::BAD_REQUEST, "not an IPv6 address");
    };
    answer(
        n.ask(|r| Cmd::Ping {
            dst,
            size: p.size.unwrap_or(16).min(1200),
            reply: r,
        })
        .await,
    )
}

async fn topology(State(app): State<App>, Path(id): Path<String>) -> Response {
    let n = h!(app, id);
    answer(n.ask(Cmd::Topology).await)
}

#[derive(Deserialize)]
struct DiagReq {
    address: String,
    /// Network Diagnostic TLV types; the default asks for the usual set.
    types: Option<Vec<u8>>,
}

/// Default diagnostic set: ext address, RLOC16, mode, route64, leader data, network data,
/// IPv6 addresses, MAC counters, child table, version, vendor name and model.
const DIAG_DEFAULT: &[u8] = &[0, 1, 2, 5, 6, 7, 8, 9, 16, 24, 25, 26];

async fn diagnostics(State(app): State<App>, Path(id): Path<String>, Json(d): Json<DiagReq>) -> Response {
    let n = h!(app, id);
    let Ok(dst) = d.address.parse() else {
        return bad(StatusCode::BAD_REQUEST, "not an IPv6 address");
    };
    let mut types = d.types.unwrap_or_else(|| DIAG_DEFAULT.to_vec());
    types.truncate(32);
    answer(n.ask(|r| Cmd::DiagGet { dst, types, reply: r }).await)
}

async fn services(State(app): State<App>, Path(id): Path<String>) -> Response {
    let (tx, rx) = tokio::sync::oneshot::channel();
    if app
        .m
        .0
        .infra
        .send(InfraMsg::SrpHosts {
            network: id,
            reply: tx,
        })
        .await
        .is_err()
    {
        return bad(StatusCode::SERVICE_UNAVAILABLE, "the services are not running");
    }
    match tokio::time::timeout(Duration::from_secs(5), rx).await {
        Ok(Ok(v)) => Json(v).into_response(),
        _ => bad(StatusCode::SERVICE_UNAVAILABLE, "the services did not answer"),
    }
}

async fn border_routers(State(app): State<App>) -> Response {
    let (tx, rx) = tokio::sync::oneshot::channel();
    if app
        .m
        .0
        .infra
        .send(InfraMsg::BorderRouters { reply: tx })
        .await
        .is_err()
    {
        return Json(json!([])).into_response();
    }
    match tokio::time::timeout(Duration::from_secs(5), rx).await {
        Ok(Ok(v)) => Json(v).into_response(),
        _ => Json(json!([])).into_response(),
    }
}

async fn backup(State(app): State<App>, Path(id): Path<String>) -> Response {
    let n = h!(app, id);
    match n.ask(Cmd::Backup).await {
        Ok(b) => (
            [
                (header::CONTENT_TYPE, "application/json".to_string()),
                (
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"thsm-{id}.json\""),
                ),
            ],
            b,
        )
            .into_response(),
        Err(e) => bad(StatusCode::CONFLICT, e),
    }
}

async fn interfaces() -> Response {
    let list = tokio::task::spawn_blocking(crate::netif::infrastructure_interfaces)
        .await
        .unwrap_or_default();
    let default = crate::netif::default_route_interface();
    Json(
        list.into_iter()
            .map(|(name, addrs)| {
                json!({
                    "name": name,
                    "default_route": name == default,
                    "addresses": addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
                })
            })
            .collect::<Vec<_>>(),
    )
    .into_response()
}

async fn radios() -> Response {
    let ports = tokio::task::spawn_blocking(crate::rcp::serial_ports)
        .await
        .unwrap_or_default();
    Json(json!({ "serial_ports": ports, "bauds": [115_200, 230_400, 460_800, 921_600] })).into_response()
}

async fn settings(State(app): State<App>) -> Response {
    let c = app.m.0.config.read().await.clone();
    let mut v = serde_json::to_value(&c).unwrap_or(Value::Null);
    if let Some(m) = v.get_mut("mqtt").and_then(Value::as_object_mut) {
        let set = m
            .get("password")
            .and_then(Value::as_str)
            .is_some_and(|p| !p.is_empty());
        m.insert("password".into(), json!(if set { "********" } else { "" }));
    }
    if let Some(a) = v.get_mut("auth").and_then(Value::as_object_mut) {
        let set = a
            .get("password_hash")
            .and_then(Value::as_str)
            .is_some_and(|p| !p.is_empty());
        a.remove("password_hash");
        a.insert("password_set".into(), json!(set));
    }
    if let Some(o) = v.as_object_mut() {
        o.remove("networks");
    }
    Json(v).into_response()
}

#[derive(Deserialize)]
struct SettingsReq {
    server: Option<crate::config::Server>,
    mqtt: Option<crate::config::Mqtt>,
    infrastructure: Option<crate::config::Infrastructure>,
    log: Option<crate::config::Log>,
    /// A new administrator password; empty removes it (open access).
    password: Option<String>,
    otbr_writes: Option<bool>,
}

async fn settings_put(State(app): State<App>, Json(s): Json<SettingsReq>) -> Response {
    let mut c = app.m.0.config.write().await;
    let mut next: Config = c.clone();
    if let Some(x) = s.server {
        next.server = x;
    }
    if let Some(mut x) = s.mqtt {
        if x.password == "********" {
            x.password = next.mqtt.password.clone();
        }
        next.mqtt = x;
    }
    if let Some(x) = s.infrastructure {
        next.infrastructure = x;
    }
    if let Some(x) = s.log {
        next.log = x;
    }
    if let Some(w) = s.otbr_writes {
        next.auth.otbr_writes = w;
    }
    if let Some(p) = s.password {
        if p.is_empty() {
            next.auth.password_hash.clear();
        } else {
            if p.len() < 8 {
                return bad(StatusCode::BAD_REQUEST, "the password is at least 8 characters");
            }
            match crate::password::hash(&p) {
                Ok(h) => next.auth.password_hash = h,
                Err(e) => return bad(StatusCode::INTERNAL_SERVER_ERROR, e),
            }
        }
        if let Ok(mut ph) = app.password_hash.lock() {
            *ph = next.auth.password_hash.clone();
        }
    }
    if let Err(e) = next.check().and_then(|()| next.save(&app.m.0.config_path)) {
        return bad(StatusCode::BAD_REQUEST, e);
    }
    *c = next;
    Json(json!({ "saved": true, "restart_needed": true })).into_response()
}

async fn logs(State(app): State<App>) -> Response {
    Json(app.m.logs()).into_response()
}

async fn events(State(app): State<App>, ws: WebSocketUpgrade) -> Response {
    let Ok(place) = app.subscribers.clone().try_acquire_owned() else {
        return bad(StatusCode::SERVICE_UNAVAILABLE, "too many event subscribers");
    };
    ws.on_upgrade(move |s| async move {
        events_ws(app, s).await;
        drop(place);
    })
}

async fn events_ws(app: App, mut s: WebSocket) {
    let mut rx = app.m.subscribe();
    let mut nets = Vec::new();
    for n in app.m.networks().await {
        nets.push(serde_json::to_value(&**n.snapshot.borrow()).unwrap_or(Value::Null));
    }
    let hello = json!({ "kind": "hello", "networks": nets });
    if s.send(WsMessage::Text(hello.to_string().into())).await.is_err() {
        return;
    }
    let mut tick = tokio::time::interval(Duration::from_secs(30));
    loop {
        tokio::select! {
            e = rx.recv() => match e {
                Ok(ev) => {
                    let mut v = serde_json::to_value(&ev).unwrap_or(Value::Null);
                    // Each event carries the network's state after it.
                    if let Some(id) = &ev.network
                        && let Some(n) = app.m.network(id).await
                        && let Some(o) = v.as_object_mut()
                    {
                        o.insert("snapshot".into(), serde_json::to_value(&**n.snapshot.borrow()).unwrap_or(Value::Null));
                    }
                    if s.send(WsMessage::Text(v.to_string().into())).await.is_err() {
                        return;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    let _ = s.send(WsMessage::Text(json!({ "kind": "gap" }).to_string().into())).await;
                }
                Err(_) => return,
            },
            m = s.recv() => match m {
                Some(Ok(WsMessage::Close(_))) | None | Some(Err(_)) => return,
                _ => {}
            },
            _ = tick.tick() => {
                if s.send(WsMessage::Ping(Vec::new().into())).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// The web UI's files (single-page: unknown paths get `index.html`).
async fn ui(State(app): State<App>, req: Request) -> Response {
    let Some(dir) = &app.ui_dir else {
        return (StatusCode::NOT_FOUND, "the web UI is not installed").into_response();
    };
    let path = req.uri().path().trim_start_matches('/');
    let rel: PathBuf = path
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".." && *s != ".")
        .collect();
    let mut file = dir.join(&rel);
    if path.is_empty() || !file.is_file() {
        file = dir.join("index.html");
    }
    // The build leaves `.br` and `.gz` copies next to each file: sent as they are, when the
    // browser takes them.
    let accept = req
        .headers()
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mut encoding = None;
    for (token, ext) in [("br", "br"), ("gzip", "gz")] {
        if accept
            .split(',')
            .any(|e| e.split(';').next().is_some_and(|n| n.trim() == token))
        {
            let mut p = file.clone().into_os_string();
            p.push(".");
            p.push(ext);
            let p = PathBuf::from(p);
            if p.is_file() {
                encoding = Some((token, p));
                break;
            }
        }
    }
    let read_from = encoding.as_ref().map_or(&file, |(_, p)| p);
    match tokio::fs::read(read_from).await {
        Ok(b) => {
            let ct = match file.extension().and_then(|e| e.to_str()) {
                Some("html") => "text/html; charset=utf-8",
                Some("js") => "text/javascript",
                Some("css") => "text/css",
                Some("svg") => "image/svg+xml",
                Some("png") => "image/png",
                Some("json") => "application/json",
                Some("ico") => "image/x-icon",
                Some("woff2") => "font/woff2",
                _ => "application/octet-stream",
            };
            let cache = if ct.starts_with("text/html") {
                "no-cache"
            } else {
                "public, max-age=31536000, immutable"
            };
            let mut r = ([(header::CONTENT_TYPE, ct), (header::CACHE_CONTROL, cache)], b).into_response();
            r.headers_mut()
                .insert(header::VARY, header::HeaderValue::from_static("accept-encoding"));
            if let Some((token, _)) = encoding {
                r.headers_mut()
                    .insert(header::CONTENT_ENCODING, header::HeaderValue::from_static(token));
            }
            r
        }
        Err(_) => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

#[allow(dead_code)]
fn query_map(q: Option<&str>) -> HashMap<String, String> {
    q.unwrap_or_default()
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Guesses on several connections, given up or not, are checked one after the other, each
    /// wrong one followed by the pause.
    #[tokio::test]
    async fn passwords_are_checked_one_at_a_time() {
        let sign_in: Arc<tokio::sync::Mutex<()>> = Arc::default();
        let hash = crate::password::hash("right").unwrap();
        let begun = Instant::now();
        let mut guesses = Vec::new();
        for _ in 0..4 {
            guesses.push(tokio::spawn(checked(
                sign_in.clone(),
                "wrong".into(),
                hash.clone(),
            )));
        }
        // The first is being checked; its connection closes.
        tokio::time::sleep(WRONG_PASSWORD_PAUSE / 5).await;
        assert!(sign_in.try_lock().is_err(), "a check is under way");
        guesses.remove(0).abort();
        for g in guesses {
            assert!(!g.await.unwrap());
        }
        assert!(begun.elapsed() >= WRONG_PASSWORD_PAUSE * 4);
        assert!(checked(sign_in, "right".into(), hash).await);
    }

    /// The status of a request with these headers to a server with thsm's routes.
    async fn status(at: std::net::SocketAddr, request: &str, headers: &[String]) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(at).await.unwrap();
        let h: String = headers.iter().map(|h| format!("{h}\r\n")).collect();
        let r = format!("{request} HTTP/1.1\r\nConnection: close\r\nContent-Length: 0\r\n{h}\r\n");
        s.write_all(r.as_bytes()).await.unwrap();
        let mut a = String::new();
        s.read_to_string(&mut a).await.unwrap();
        a.split(' ').nth(1).unwrap().parse().unwrap()
    }

    /// A web page from elsewhere neither changes nor reads anything here, on both listeners;
    /// thsm's own page, and programs on the home network, do.
    #[tokio::test]
    async fn a_foreign_web_page_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let mut c = Config {
            data_dir: d.path().to_path_buf(),
            ..Config::default()
        };
        c.infrastructure.mdns = false;
        let logs = Arc::new(Mutex::new(std::collections::VecDeque::new()));
        let m = Manager::start(d.path().join("thsm.toml"), c, logs).await;
        let app = App {
            m: m.clone(),
            otbr_writes: true,
            password_hash: Arc::default(),
            sessions: Arc::default(),
            sign_in: Arc::default(),
            ui_dir: None,
            names: Arc::new(vec!["thread.example.org".into()]),
            subscribers: Arc::new(tokio::sync::Semaphore::new(1)),
        };
        let reset = "POST /api/v1/networks/none/factory-reset";
        let joiner = "POST /node/commissioner/joiner";
        for (router, requests) in [
            (
                router(app.clone(), false),
                vec![reset, joiner, "GET /api/v1/info"],
            ),
            (otbr_router(app), vec![joiner, "GET /node"]),
        ] {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let at = l.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(l, router).await });
            for r in requests {
                for host in [
                    "192.168.1.5:8091",
                    "[fd00::5]:8091",
                    "hub",
                    "hub.local:8091",
                    "Hub.Lan",
                    "thread.example.org",
                ] {
                    let host_h = format!("Host: {host}");
                    assert_ne!(
                        status(at, r, std::slice::from_ref(&host_h)).await,
                        403,
                        "{r} {host}"
                    );
                    let own = format!("Origin: http://{host}");
                    assert_ne!(status(at, r, &[host_h.clone(), own]).await, 403, "{r} {host}");
                    for o in ["https://evil.example", "null", "http://hub:9999"] {
                        let foreign = format!("Origin: {o}");
                        assert_eq!(status(at, r, &[host_h.clone(), foreign]).await, 403, "{r} {o}");
                    }
                }
                for host in [
                    "evil.example:8091",
                    "192.168.1.5.evil.example",
                    "hub.local.evil.example",
                ] {
                    let own = format!("Origin: http://{host}");
                    let h = [format!("Host: {host}"), own];
                    assert_eq!(status(at, r, &h[..1]).await, 403, "{r} {host}");
                    assert_eq!(status(at, r, &h).await, 403, "{r} {host}");
                }
            }
        }
        m.shutdown().await;
    }
}
