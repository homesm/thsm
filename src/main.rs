//! thsm: a Thread border router.
//!
//! `thsm run [--config <file>]` runs it standalone (web UI, JSON API, OTBR-compatible REST
//! API, MQTT); `thsm module --endpoint <socket> --data <folder>` runs it as HomeSM's Thread
//! module.

// Handlers answer errors with a ready HTTP response.
#![allow(clippy::result_large_err)]

mod api;
mod commissioner;
mod config;
mod diag;
#[cfg(feature = "homesm-module")]
mod homesm;
mod infra;
mod limited;
mod manager;
#[cfg(feature = "mqtt")]
mod mqtt;
mod netif;
mod network;
mod otbr;
mod password;
mod random;
mod rcp;
mod storage;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

fn usage() -> ! {
    eprintln!(
        "thsm {}\n\nusage:\n  thsm run [--config <thsm.toml>]\n  thsm module --endpoint <socket> --data <folder> [--memory-mib <n>] [--core-uid <uid>]\n  thsm version",
        env!("CARGO_PKG_VERSION")
    );
    std::process::exit(2)
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("run") | None => run(&args),
        Some("module") => {
            #[cfg(feature = "homesm-module")]
            {
                std::process::exit(homesm::main(&args));
            }
            #[cfg(not(feature = "homesm-module"))]
            {
                eprintln!("this build has no HomeSM module role");
                std::process::exit(2);
            }
        }
        Some("version") | Some("--version") => println!("thsm {}", env!("CARGO_PKG_VERSION")),
        _ => usage(),
    }
}

fn run(args: &[String]) {
    let path = PathBuf::from(arg(args, "--config").unwrap_or_else(|| "thsm.toml".into()));
    let cfg = match config::Config::load(&path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("thsm: {e}");
            std::process::exit(1);
        }
    };
    let logs = Arc::new(Mutex::new(std::collections::VecDeque::new()));
    let level = std::env::var("THSM_LOG").unwrap_or_else(|_| cfg.log.level.clone());
    let filter = tracing_subscriber::EnvFilter::try_new(format!(
        "{level},hyper=warn,axum=warn,tungstenite=warn,rumqttc=warn"
    ))
    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(false)
        .with_writer(manager::LogRing(logs.clone()))
        .try_init();
    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("thsm: {e}");
            std::process::exit(1);
        }
    };
    let code = rt.block_on(async move { serve(path, cfg, logs).await });
    std::process::exit(code);
}

async fn serve(
    path: PathBuf,
    cfg: config::Config,
    logs: Arc<Mutex<std::collections::VecDeque<String>>>,
) -> i32 {
    if let Err(e) = std::fs::create_dir_all(&cfg.data_dir) {
        tracing::error!("data folder {}: {e}", cfg.data_dir.display());
        return 1;
    }
    tracing::info!(
        "thsm {} starting with {} network(s)",
        env!("CARGO_PKG_VERSION"),
        cfg.networks.len()
    );
    let ui_dir = std::env::var_os("THSM_UI").map(PathBuf::from).or_else(|| {
        let exe = std::env::current_exe().ok()?;
        let dir = exe.parent()?;
        [
            dir.join("ui"),
            dir.join("../share/thsm/ui"),
            PathBuf::from("ui/dist"),
        ]
        .into_iter()
        .find(|d| d.join("index.html").is_file())
    });
    let server = cfg.server.clone();
    let otbr_writes = cfg.auth.otbr_writes;
    let password_hash = Arc::new(Mutex::new(cfg.auth.password_hash.clone()));
    #[cfg(feature = "mqtt")]
    let mqtt_cfg = cfg.mqtt.clone();
    let m = manager::Manager::start(path, cfg, logs).await;
    let app = api::App {
        m: m.clone(),
        otbr_writes,
        password_hash,
        sessions: Arc::new(Mutex::new(Vec::new())),
        sign_in: Arc::default(),
        ui_dir: if server.ui { ui_dir } else { None },
        names: Arc::new(server.names.clone()),
        subscribers: Arc::new(tokio::sync::Semaphore::new(api::MAX_SUBSCRIBERS)),
    };
    match tokio::net::TcpListener::bind(&server.listen).await {
        Ok(l) => {
            tracing::info!("web UI and API on http://{}", server.listen);
            let r = api::router(app.clone(), server.ui);
            tokio::spawn(async move {
                if let Err(e) = axum::serve(listener(l), r).await {
                    tracing::error!("HTTP server: {e}");
                }
            });
        }
        Err(e) => {
            tracing::error!("cannot listen on {}: {e}", server.listen);
            return 1;
        }
    }
    if !server.otbr_listen.is_empty() && server.otbr_listen != server.listen {
        match tokio::net::TcpListener::bind(&server.otbr_listen).await {
            Ok(l) => {
                tracing::info!("OTBR-compatible REST API on http://{}", server.otbr_listen);
                let r = api::otbr_router(app.clone());
                tokio::spawn(async move {
                    if let Err(e) = axum::serve(listener(l), r).await {
                        tracing::error!("OTBR REST server: {e}");
                    }
                });
            }
            Err(e) => tracing::warn!(
                "cannot listen on {} for the OTBR REST API: {e}",
                server.otbr_listen
            ),
        }
    }
    #[cfg(feature = "mqtt")]
    if mqtt_cfg.enabled {
        tokio::spawn(mqtt::run(mqtt_cfg, m.clone()));
    }
    wait_for_stop().await;
    tracing::info!("stopping");
    m.shutdown().await;
    0
}

fn listener(l: tokio::net::TcpListener) -> limited::Limited<tokio::net::TcpListener> {
    limited::Limited::new(l, api::MAX_CONNECTIONS).ending_silent(api::MAX_SILENCE)
}

async fn wait_for_stop() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
