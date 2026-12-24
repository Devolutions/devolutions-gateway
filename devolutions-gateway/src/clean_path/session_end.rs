//! The end of a session with credential injection, for every connection it holds.
//!
//! The protocol crates run tasks of their own that share a connection with the relay, so a connection may
//! outlive the relay that is dropped: until a silent target answers, or a client reads. Each connection of
//! a session is guarded here, and fails once the session is over, whichever task holds it.

use std::io;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::sync::Notify;
use tokio_util::sync::{CancellationToken, DropGuard, WaitForCancellationFutureOwned};

use crate::ending::{self, CopyError, Watched, while_moving};

/// How long a client has to log in to a WinRM or MS-RPC session.
pub(super) const LOGIN_TIMEOUT: Duration = Duration::from_secs(120);

/// Runs the WinRM `relay`, whose crate has no limit for this, and gives it up when `logged_in` is not notified in
/// time: a client that never logs in would otherwise hold the session and its connection to the target for ever.
pub(super) async fn unless_login_is_late(
    relay: impl Future<Output = anyhow::Result<()>>,
    logged_in: &Notify,
) -> anyhow::Result<()> {
    // Boxed: the relays are large.
    let mut relay = Box::pin(relay);
    tokio::select! {
        result = &mut relay => return result,
        login = tokio::time::timeout(LOGIN_TIMEOUT, logged_in.notified()) => {
            if login.is_err() {
                info!("The client did not log in in time");
                return Ok(());
            }
        }
    }
    relay.await
}

/// Ends the connections it guards when dropped.
pub(crate) struct SessionEnd {
    end: DropGuard,
    /// Notified whenever a connection of the session moves.
    moves: Arc<Notify>,
}

impl SessionEnd {
    pub(crate) fn new() -> Self {
        Self {
            end: CancellationToken::new().drop_guard(),
            moves: Arc::default(),
        }
    }

    /// Guards the connections of one session.
    pub(crate) fn guard(&self) -> ConnectionGuard {
        ConnectionGuard {
            token: self.end.token().clone(),
            moves: Arc::clone(&self.moves),
        }
    }

    /// Ends the connections once nothing moves any more: after a relay that ended by itself, the last messages,
    /// such as an LDAP unbind, are still on their way.
    pub(crate) fn after_grace(self) {
        tokio::spawn(async move {
            let Self { end, moves } = self;
            while_moving(&moves, std::future::pending::<()>()).await;
            drop(end);
        });
    }
}

/// Runs `relay` with the streams it takes for `client` and `target`, and gives it up some time after the client
/// left, once nothing moves.
///
/// For a relay that does not read its client while it logs in to the target, and so would wait for a silent
/// target on behalf of nobody.
pub(super) async fn end_with_client<C, T, F>(
    client: C,
    target: T,
    relay: impl FnOnce(tokio::io::DuplexStream, Watched<T>) -> F,
) -> anyhow::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    F: Future<Output = anyhow::Result<()>>,
{
    let moves = Arc::new(Notify::new());
    let (relay_stream, stream) = tokio::io::duplex(256 * 1024);
    let (mut client_reader, mut client_writer) = tokio::io::split(Watched::new(client, &moves));
    let (mut reader, mut writer) = tokio::io::split(stream);
    let client_left = Notify::new();

    let requests = async {
        let copied = ending::copy(&mut client_reader, &mut writer).await;
        if !matches!(copied, Err(CopyError::Destination(_))) {
            client_left.notify_one();
        }
        let _ = writer.shutdown().await;
        // What the client still sends is for nobody, but its connection would be reset if it was not read.
        ending::discard(&mut client_reader).await;
    };
    let answers = async {
        if let Err(CopyError::Destination(_)) = ending::copy(&mut reader, &mut client_writer).await {
            client_left.notify_one();
        }
        let _ = client_writer.shutdown().await;
    };
    let mut pumps = pin!(async { tokio::join!(requests, answers) });

    // Boxed: the relays are large.
    let mut relay = Box::pin(relay(relay_stream, Watched::new(target, &moves)));
    let mut pumped = false;
    let result = tokio::select! {
        result = relay.as_mut() => result,
        () = async {
            pumps.as_mut().await;
            pumped = true;
            std::future::pending().await
        } => unreachable!("never ends"),
        () = async {
            client_left.notified().await;
            while_moving(&moves, std::future::pending::<()>()).await;
        } => {
            debug!("The client left before the relay was done");
            return Ok(());
        }
    };
    drop(relay);

    if !pumped {
        while_moving(&moves, pumps).await;
    }
    result
}

#[derive(Clone)]
pub(crate) struct ConnectionGuard {
    token: CancellationToken,
    moves: Arc<Notify>,
}

impl ConnectionGuard {
    pub(crate) fn guard<S>(&self, inner: S) -> Guarded<S> {
        Guarded {
            inner: Watched::new(inner, &self.moves),
            token: self.token.clone(),
            read_end: Box::pin(self.token.clone().cancelled_owned()),
            write_end: Box::pin(self.token.clone().cancelled_owned()),
        }
    }
}

/// A connection that fails once its session is over.
pub(crate) struct Guarded<S> {
    inner: Watched<S>,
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
    use std::time::Duration;

    use tokio::io::AsyncReadExt as _;

    use super::*;
    use crate::ending::PATIENCE;

    // oracle: mutant that waits for the copies again once they are done
    #[tokio::test]
    async fn a_relay_may_end_after_its_client_and_its_last_answer() {
        let (client, peer) = tokio::io::duplex(16);
        drop(peer);

        let relay = end_with_client(client, tokio::io::empty(), |mut stream, _| async move {
            stream.shutdown().await?;
            tokio::time::sleep(Duration::from_millis(100)).await;
            anyhow::bail!("the result of the relay")
        });

        let error = tokio::time::timeout(PATIENCE / 2, relay)
            .await
            .expect("nothing is left to wait for")
            .expect_err("the relay failed");
        assert_eq!(error.to_string(), "the result of the relay");
    }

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
    async fn a_relay_does_not_outlive_its_client() {
        let (client, peer) = tokio::io::duplex(16);
        let relay = tokio::spawn(end_with_client(client, tokio::io::empty(), |stream, _| async move {
            // Waits for the target, without reading its client.
            let _stream = stream;
            std::future::pending().await
        }));
        tokio::time::sleep(PATIENCE * 100).await;
        assert!(!relay.is_finished(), "the client is still there");

        drop(peer);

        tokio::time::timeout(PATIENCE * 2, relay)
            .await
            .expect("the relay ends with its client")
            .expect("no panic")
            .expect("no failure");
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_client_gets_the_last_answers() {
        let (client, mut peer) = tokio::io::duplex(16);
        let answer = vec![7; 100_000];
        let sent = answer.clone();
        let relay = tokio::spawn(end_with_client(
            client,
            tokio::io::empty(),
            |mut stream, _| async move {
                stream.write_all(&sent).await?;
                Ok(())
            },
        ));
        tokio::time::sleep(PATIENCE / 2).await;

        let mut received = Vec::new();
        peer.read_to_end(&mut received).await.expect("read to the end");

        assert_eq!(received, answer);
        relay.await.expect("no panic").expect("no failure");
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
        tokio::time::sleep(PATIENCE * 2).await;
        stream.write_all(b"late").await.expect_err("the session is over");
    }

    /// Reads everything from `peer`, with a pause before each read, and returns how much there was.
    async fn read_slowly(mut peer: tokio::io::DuplexStream) -> usize {
        let mut received = 0;
        let mut buf = [0; 16];
        loop {
            tokio::time::sleep(PATIENCE / 2).await;
            match peer.read(&mut buf).await.expect("read") {
                0 => return received,
                n => received += n,
            }
        }
    }

    // oracle: mutant that ends the connections a fixed time after the relay
    #[tokio::test(start_paused = true)]
    async fn a_slow_peer_gets_what_a_relay_that_ended_left() {
        let end = SessionEnd::new();
        let (stream, peer) = tokio::io::duplex(16);
        let mut stream = end.guard().guard(stream);
        end.after_grace();

        let writing = tokio::spawn(async move { stream.write_all(&[7; 100]).await });

        assert_eq!(read_slowly(peer).await, 100);
        writing.await.expect("no panic").expect("written in time");
    }

    // oracle: mutant that gives the relay up a fixed time after the client left
    #[tokio::test(start_paused = true)]
    async fn a_slow_target_gets_what_a_client_sent_before_it_left() {
        let (client, mut client_peer) = tokio::io::duplex(1024);
        let (target, target_peer) = tokio::io::duplex(16);
        let relay = tokio::spawn(end_with_client(client, target, |mut client, mut target| async move {
            tokio::io::copy(&mut client, &mut target).await?;
            Ok(())
        }));

        client_peer.write_all(&[7; 100]).await.expect("send");
        drop(client_peer);

        assert_eq!(read_slowly(target_peer).await, 100);
        relay.await.expect("no panic").expect("no failure");
    }
}
