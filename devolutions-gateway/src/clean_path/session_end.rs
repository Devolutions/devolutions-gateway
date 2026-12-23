//! The end of a session with credential injection, for every connection it holds.
//!
//! The protocol crates run tasks of their own that share a connection with the relay, so a connection may
//! outlive the relay that is dropped: until a silent target answers, or a client reads. Each connection of
//! a session is guarded here, and fails once the session is over, whichever task holds it.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::{CancellationToken, DropGuard, WaitForCancellationFutureOwned};

/// How long the connections have for their last messages, such as an LDAP unbind, after a relay that ended by
/// itself.
const GRACE: Duration = Duration::from_secs(5);

/// Ends the connections it guards when dropped.
pub(crate) struct SessionEnd(DropGuard);

impl SessionEnd {
    pub(crate) fn new() -> Self {
        Self(CancellationToken::new().drop_guard())
    }

    /// Guards the connections of one session.
    pub(crate) fn guard(&self) -> ConnectionGuard {
        ConnectionGuard(self.0.token().clone())
    }

    /// Ends the connections after [`GRACE`].
    pub(crate) fn after_grace(self) {
        tokio::spawn(async move {
            tokio::time::sleep(GRACE).await;
            drop(self);
        });
    }
}

#[derive(Clone)]
pub(crate) struct ConnectionGuard(CancellationToken);

impl ConnectionGuard {
    pub(crate) fn guard<S>(&self, inner: S) -> Guarded<S> {
        Guarded {
            inner,
            token: self.0.clone(),
            read_end: Box::pin(self.0.clone().cancelled_owned()),
            write_end: Box::pin(self.0.clone().cancelled_owned()),
        }
    }
}

/// A connection that fails once its session is over.
pub(crate) struct Guarded<S> {
    inner: S,
    token: CancellationToken,
    /// One for each direction: they may wait in different tasks, and each future wakes one.
    read_end: Pin<Box<WaitForCancellationFutureOwned>>,
    write_end: Pin<Box<WaitForCancellationFutureOwned>>,
}

fn unless_ended<T>(
    token: &CancellationToken,
    end: &mut Pin<Box<WaitForCancellationFutureOwned>>,
    cx: &mut Context<'_>,
    poll: impl FnOnce(&mut Context<'_>) -> Poll<io::Result<T>>,
) -> Poll<io::Result<T>> {
    let ended = || {
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "the session is over",
        )))
    };
    if token.is_cancelled() {
        return ended();
    }
    match poll(cx) {
        Poll::Pending if end.as_mut().poll(cx).is_ready() => ended(),
        result => result,
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Guarded<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let inner = Pin::new(&mut this.inner);
        unless_ended(&this.token, &mut this.read_end, cx, |cx| inner.poll_read(cx, buf))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Guarded<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let inner = Pin::new(&mut this.inner);
        unless_ended(&this.token, &mut this.write_end, cx, |cx| inner.poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let inner = Pin::new(&mut this.inner);
        unless_ended(&this.token, &mut this.write_end, cx, |cx| inner.poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let inner = Pin::new(&mut this.inner);
        unless_ended(&this.token, &mut this.write_end, cx, |cx| inner.poll_shutdown(cx))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    // oracle: mutant that wakes one direction only
    #[tokio::test]
    async fn the_end_of_a_session_wakes_the_tasks_that_hold_its_connection() {
        let end = SessionEnd::new();
        let (stream, mut peer) = tokio::io::duplex(16);
        let (mut reader, mut writer) = tokio::io::split(end.guard().guard(stream));
        let reading = tokio::spawn(async move { reader.read_u8().await });
        let writing = tokio::spawn(async move { writer.write_all(&[0; 64]).await });
        // Both wait: the peer neither writes nor reads.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!reading.is_finished() && !writing.is_finished());

        drop(end);

        let ended = tokio::time::timeout(Duration::from_secs(5), async { (reading.await, writing.await) })
            .await
            .expect("both tasks wake up");
        assert!(ended.0.expect("no panic").is_err());
        assert!(ended.1.expect("no panic").is_err());
        // The connection is closed: the peer reads what was written, then its end.
        let mut rest = Vec::new();
        peer.read_to_end(&mut rest).await.expect("read to the end");
    }

    #[tokio::test(start_paused = true)]
    async fn a_relay_that_ended_by_itself_leaves_time_for_the_last_message() {
        let end = SessionEnd::new();
        let (stream, mut peer) = tokio::io::duplex(16);
        let mut stream = end.guard().guard(stream);

        end.after_grace();

        stream.write_all(b"unbind").await.expect("within the grace period");
        let mut last = [0; 6];
        peer.read_exact(&mut last).await.expect("the last message");
        tokio::time::sleep(GRACE * 2).await;
        stream.write_all(b"late").await.expect_err("the session is over");
    }
}
