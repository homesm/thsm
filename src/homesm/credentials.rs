//! The Thread credentials for HomeSM's Matter module (mtsm): a local socket next to the module
//! endpoint, `<runtime dir>/modules/thread-credentials.sock`, speaking HTTP/1.1 with the
//! OTBR-compatible REST API's reads, per network under `/networks/<id>` (and for the first
//! network at `/`), plus `GET /networks`, the list. Nothing changes through it.
//!
//! The socket's file is the module's own user's only (mode 0600): the core and its modules run
//! as that user. Unix only; on Windows there is none.

use crate::manager::Manager;

/// The socket's file name, next to the module endpoint.
#[cfg(unix)]
pub const SOCKET_NAME: &str = "thread-credentials.sock";
/// Connections open at once (the Matter module needs one).
#[cfg(unix)]
pub const MAX_CONNECTIONS: usize = 8;

/// The running socket; dropping it stops the server and removes the file.
pub struct Credentials {
    #[cfg(unix)]
    task: tokio::task::JoinHandle<()>,
    #[cfg(unix)]
    path: std::path::PathBuf,
}

impl Drop for Credentials {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            self.task.abort();
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Starts the socket next to `endpoint` (a Unix socket path); None when it cannot run.
pub fn start(endpoint: &str, m: Manager) -> Option<Credentials> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::path::Path::new(endpoint).parent()?;
        let path = dir.join(SOCKET_NAME);
        // The kit binds the module endpoint in the same folder, after this.
        if let Err(e) = std::fs::create_dir_all(dir) {
            tracing::warn!("no Thread credentials socket in {}: {e}", dir.display());
            return None;
        }
        let _ = std::fs::remove_file(&path);
        let listener = match tokio::net::UnixListener::bind(&path) {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!("no Thread credentials socket at {}: {e}", path.display());
                return None;
            }
        };
        if let Err(e) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)) {
            tracing::warn!("the Thread credentials socket stays closed: {e}");
            let _ = std::fs::remove_file(&path);
            return None;
        }
        let app = crate::api::App {
            m,
            otbr_writes: false,
            password_hash: std::sync::Arc::new(std::sync::Mutex::new(String::new())),
            sessions: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            sign_in: Default::default(),
            ui_dir: None,
            names: Default::default(),
            subscribers: std::sync::Arc::new(tokio::sync::Semaphore::new(0)),
        };
        let router = crate::api::credentials_router(app);
        tracing::info!("Thread credentials for the Matter module at {}", path.display());
        let task = tokio::spawn(async move {
            if let Err(e) = axum::serve(crate::limited::Limited::new(listener, MAX_CONNECTIONS), router).await
            {
                tracing::warn!("the Thread credentials socket stopped: {e}");
            }
        });
        Some(Credentials { task, path })
    }
    #[cfg(not(unix))]
    {
        let _ = (endpoint, m);
        None
    }
}
