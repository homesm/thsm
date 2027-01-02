//! The byte stream to a radio co-processor: a serial port, a TCP connection (a network radio
//! such as an SLZB device), or a child process (OpenThread's simulated `ot-rcp`, with the feature
//! `simulated-radio`).

use crate::config::RadioAddr;
use std::pin::Pin;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub type Reader = Pin<Box<dyn AsyncRead + Send>>;
pub type Writer = Pin<Box<dyn AsyncWrite + Send>>;

/// An open radio: its two halves, and the child process to keep alive (spawned radios).
pub struct Opened {
    pub reader: Reader,
    pub writer: Writer,
    pub child: Option<tokio::process::Child>,
    pub description: String,
}

pub async fn open(addr: &RadioAddr) -> std::io::Result<Opened> {
    match addr {
        RadioAddr::Serial { path, baud, flow } => {
            use tokio_serial::SerialPortBuilderExt;
            let fc = if *flow {
                tokio_serial::FlowControl::Hardware
            } else {
                tokio_serial::FlowControl::None
            };
            let port = tokio_serial::new(path, *baud)
                .flow_control(fc)
                .timeout(Duration::from_millis(100))
                .open_native_async()?;
            let (r, w) = tokio::io::split(port);
            Ok(Opened {
                reader: Box::pin(r),
                writer: Box::pin(w),
                child: None,
                description: format!("{path} at {baud} baud"),
            })
        }
        RadioAddr::Tcp { host, port } => {
            let s = tokio::time::timeout(
                Duration::from_secs(5),
                tokio::net::TcpStream::connect((host.as_str(), *port)),
            )
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "the radio does not answer"))??;
            s.set_nodelay(true)?;
            let sock = socket2::SockRef::from(&s);
            let ka = socket2::TcpKeepalive::new()
                .with_time(Duration::from_secs(30))
                .with_interval(Duration::from_secs(10));
            let _ = sock.set_tcp_keepalive(&ka);
            let (r, w) = s.into_split();
            Ok(Opened {
                reader: Box::pin(r),
                writer: Box::pin(w),
                child: None,
                description: format!("tcp {host}:{port}"),
            })
        }
        RadioAddr::Spawn { program, args } => {
            let mut c = tokio::process::Command::new(program);
            c.args(args)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true);
            let mut child = c.spawn()?;
            let stdin = child
                .stdin
                .take()
                .ok_or_else(|| std::io::Error::other("no stdin"))?;
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| std::io::Error::other("no stdout"))?;
            Ok(Opened {
                reader: Box::pin(stdout),
                writer: Box::pin(stdin),
                child: Some(child),
                description: format!("{program} {}", args.join(" ")),
            })
        }
    }
}

/// Reads into `buf`; 0 bytes means the radio went away.
pub async fn read(r: &mut Reader, buf: &mut [u8]) -> std::io::Result<usize> {
    r.read(buf).await
}

pub async fn write_all(w: &mut Writer, data: &[u8]) -> std::io::Result<()> {
    w.write_all(data).await?;
    w.flush().await
}

/// Serial ports of this machine, for the UI's radio search.
pub fn serial_ports() -> Vec<String> {
    match tokio_serial::available_ports() {
        Ok(v) => v.into_iter().map(|p| p.port_name).collect(),
        Err(_) => Vec::new(),
    }
}
