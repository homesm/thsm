//! A listener that holds a bounded number of connections open: the next connection is accepted
//! when one closes, and one from which nothing comes for a while can be ended. Wraps any axum
//! listener (TCP, Unix socket).

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::serve::Listener;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, Sleep};

pub struct Limited<L> {
    inner: L,
    permits: Arc<Semaphore>,
    silence: Option<Duration>,
}

impl<L> Limited<L> {
    pub fn new(inner: L, max: usize) -> Limited<L> {
        Limited {
            inner,
            permits: Arc::new(Semaphore::new(max.max(1))),
            silence: None,
        }
    }

    /// Ends a connection from which nothing came for `silence`: a phone that left the network
    /// keeps no place.
    pub fn ending_silent(mut self, silence: Duration) -> Limited<L> {
        self.silence = Some(silence);
        self
    }
}

/// A connection, holding its place until it is dropped.
pub struct LimitedIo<I> {
    io: I,
    /// How long nothing may come, and when that is over.
    silence: Option<(Duration, Pin<Box<Sleep>>)>,
    _permit: OwnedSemaphorePermit,
}

impl<I> LimitedIo<I> {
    fn new(io: I, silence: Option<Duration>, permit: OwnedSemaphorePermit) -> LimitedIo<I> {
        LimitedIo {
            io,
            silence: silence.map(|d| (d, Box::pin(tokio::time::sleep(d)))),
            _permit: permit,
        }
    }

    /// The end of a connection that waits and has been silent for too long.
    fn silent(&mut self, cx: &mut Context<'_>) -> Option<io::Error> {
        let (_, end) = self.silence.as_mut()?;
        end.as_mut()
            .poll(cx)
            .is_ready()
            .then(|| io::ErrorKind::TimedOut.into())
    }
}

impl<L> Listener for Limited<L>
where
    L: Listener,
{
    type Io = LimitedIo<L::Io>;
    type Addr = L::Addr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let permit = match self.permits.clone().acquire_owned().await {
            Ok(p) => p,
            // The semaphore is never closed.
            Err(_) => std::future::pending().await,
        };
        let (io, addr) = self.inner.accept().await;
        (LimitedIo::new(io, self.silence, permit), addr)
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for LimitedIo<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let r = Pin::new(&mut self.io).poll_read(cx, buf);
        if r.is_pending() {
            return self.silent(cx).map_or(Poll::Pending, |e| Poll::Ready(Err(e)));
        }
        if let Some((d, end)) = &mut self.silence {
            end.as_mut().reset(Instant::now() + *d);
        }
        r
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for LimitedIo<I> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.io).poll_write(cx, buf) {
            Poll::Pending => self.silent(cx).map_or(Poll::Pending, |e| Poll::Ready(Err(e))),
            r => r,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.io).poll_write_vectored(cx, bufs) {
            Poll::Pending => self.silent(cx).map_or(Poll::Pending, |e| Poll::Ready(Err(e))),
            r => r,
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const SILENCE: Duration = Duration::from_secs(120);

    async fn connection() -> (tokio::io::DuplexStream, LimitedIo<tokio::io::DuplexStream>) {
        let (far, near) = tokio::io::duplex(16);
        let permit = Arc::new(Semaphore::new(1)).acquire_owned().await.unwrap();
        (far, LimitedIo::new(near, Some(SILENCE), permit))
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_connection_ends_and_one_that_speaks_stays() {
        let (mut far, mut io) = connection().await;
        for _ in 0..3 {
            tokio::time::sleep(SILENCE - Duration::from_secs(20)).await;
            far.write_all(b"x").await.unwrap();
            assert_eq!(io.read(&mut [0; 8]).await.unwrap(), 1);
        }
        let begun = Instant::now();
        let r = tokio::time::timeout(SILENCE * 9, io.read(&mut [0; 8])).await;
        assert_eq!(r.expect("it ends").unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(begun.elapsed().as_secs(), SILENCE.as_secs());
    }

    #[tokio::test(start_paused = true)]
    async fn one_that_takes_no_answer_ends() {
        let (_far, mut io) = connection().await;
        let r = tokio::time::timeout(SILENCE * 9, io.write_all(&[0; 64])).await;
        assert_eq!(r.expect("it ends").unwrap_err().kind(), io::ErrorKind::TimedOut);
    }
}
