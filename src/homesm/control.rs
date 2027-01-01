//! Stopping, starting and restarting a network on HomeSM's request (HomeSM's module protocol,
//! "Stopping and starting a network"): `operation.start` with the kind `network_stop`,
//! `network_start` or `network_restart` and the network's id as `options.network`.
//!
//! A stop ends the network's task: its state is stored and its radio, the simulated RCP's
//! process and the host interface are closed before the stop is `done`. The network stays
//! stopped (`stopped` in `thsm.toml`) when the module or the machine starts again, until a
//! start or a restart. Those end `done` once the network runs (leader, router or child), or
//! `failed` with the reason in plain words.

use std::time::Duration;

use homesm_protocol::{NetworkState, OperationKind};

use crate::manager::Manager;

/// How long a started network has for its radio to answer and its node to come up: the set-up
/// conversations' 40 s for the radio and 30 s for the network.
const START_WAIT: Duration = Duration::from_secs(70);

/// What HomeSM asked of a network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask {
    Stop,
    Start,
    Restart,
}

impl Ask {
    /// The ask an operation's kind is; None for the module's other operations.
    pub fn of(kind: &OperationKind) -> Option<Ask> {
        match kind {
            OperationKind::NetworkStop => Some(Ask::Stop),
            OperationKind::NetworkStart => Some(Ask::Start),
            OperationKind::NetworkRestart => Some(Ask::Restart),
            _ => None,
        }
    }

    /// The operation's first words, while it works.
    pub fn working(self, title: &str) -> String {
        match self {
            Ask::Stop => format!("Stopping “{title}”."),
            Ask::Start => format!("Starting “{title}”."),
            Ask::Restart => format!("Restarting “{title}”."),
        }
    }
}

/// Does what was asked; what the outcome rests on, or why it failed, in plain words.
pub async fn run(m: Manager, id: String, title: String, ask: Ask) -> Result<String, String> {
    match ask {
        Ask::Stop => {
            m.set_stopped(&id, true)
                .await
                .map_err(|e| format!("“{title}” was not stopped: {e}."))?;
            Ok(format!(
                "“{title}” is stopped and its radio is free; it stays stopped until it is started."
            ))
        }
        Ask::Start => {
            m.set_stopped(&id, false)
                .await
                .map_err(|e| format!("“{title}” was not started: {e}."))?;
            running(&m, &id, &title).await
        }
        Ask::Restart => {
            m.restart_network(&id)
                .await
                .map_err(|e| format!("“{title}” was not restarted: {e}."))?;
            running(&m, &id, &title).await
        }
    }
}

/// Waits until the network runs; why not otherwise.
async fn running(m: &Manager, id: &str, title: &str) -> Result<String, String> {
    let Some(h) = m.network(id).await else {
        return Err(format!("“{title}” was stopped while it started."));
    };
    let mut w = h.snapshot.clone();
    let end = tokio::time::Instant::now() + START_WAIT;
    loop {
        {
            let s = w.borrow_and_update();
            let (state, detail) = super::network_state(&s);
            if state == NetworkState::Running {
                return Ok(format!("“{title}” runs."));
            }
            match s.radio.state.as_str() {
                "failed" | "not set" => {
                    return Err(format!(
                        "“{title}” did not start: {}",
                        detail.unwrap_or_else(|| "its radio does not answer.".into())
                    ));
                }
                "ready" if !s.has_dataset => {
                    return Err(format!(
                        "The radio of “{title}” answers, but holds no Thread network yet: form one or restore one in the network's settings."
                    ));
                }
                _ => {}
            }
        }
        match tokio::time::timeout_at(end, w.changed()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Err(format!("“{title}” stopped while it started.")),
            Err(_) => {
                let s = w.borrow();
                return Err(if s.radio.state == "ready" {
                    format!(
                        "The radio of “{title}” answers, but the Thread network did not come up in {} seconds.",
                        START_WAIT.as_secs()
                    )
                } else {
                    format!(
                        "The radio of “{title}” did not answer in {} seconds: check that it is plugged in or switched on, can be reached, and runs OpenThread RCP firmware.{}",
                        START_WAIT.as_secs(),
                        s.last_error
                            .as_ref()
                            .map(|e| format!(" ({e})"))
                            .unwrap_or_default()
                    )
                });
            }
        }
    }
}
