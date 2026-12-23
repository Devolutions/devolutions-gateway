//! The end of a relay between two connections.
//!
//! A TCP connection closed before everything it received is read, or that receives something afterwards, is
//! reset, and the peer loses what it did not read yet. So a relay that ends by itself first ends its sending
//! halves, then reads until the peers close too: as long as something moves, though not for ever.

use std::io;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::sync::Notify;

/// How long nothing may move at the end of a relay.
pub(crate) const PATIENCE: Duration = Duration::from_secs(5);

/// How long the end of a relay may take, whatever moves.
pub(crate) const LONGEST: Duration = Duration::from_secs(30);

const COPY_BUFFER_LEN: usize = 16 * 1024;

/// Runs `work` as long as `moves` is notified; `None` when it took too long.
pub(crate) async fn while_moving<T>(moves: &Notify, work: impl Future<Output = T>) -> Option<T> {
    let mut work = pin!(work);
    let mut longest = pin!(tokio::time::sleep(LONGEST));
    loop {
        tokio::select! {
            biased;
            result = &mut work => return Some(result),
            () = &mut longest => return None,
            () = moves.notified() => {}
            () = tokio::time::sleep(PATIENCE) => return None,
        }
    }
}

/// A stream that notifies `moves` whenever its peer sends or takes something.
pub(crate) struct Watched<S> {
    inner: S,
    moves: Arc<Notify>,
}

impl<S> Watched<S> {
    pub(crate) fn new(inner: S, moves: &Arc<Notify>) -> Self {
        Self {
            inner,
            moves: Arc::clone(moves),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        if buf.filled().len() > before {
            self.moves.notify_one();
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let written = ready!(Pin::new(&mut self.inner).poll_write(cx, buf))?;
        self.moves.notify_one();
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Which side of a copy failed.
#[derive(Debug)]
pub(crate) enum CopyError {
    /// Everything read before was written.
    Source(io::Error),
    Destination(io::Error),
}

/// Copies until `reader` ends, and flushes whenever it has nothing more for now.
///
/// Unlike with [`tokio::io::copy`], a reader that fails does not drop what it gave before.
pub(crate) async fn copy(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
) -> Result<(), CopyError> {
    let mut buf = vec![0; COPY_BUFFER_LEN];
    let mut needs_flush = false;
    loop {
        let read = std::future::poll_fn(|cx| {
            let mut read_buf = ReadBuf::new(&mut buf);
            match Pin::new(&mut *reader).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
                Poll::Ready(Err(error)) => Poll::Ready(Err(CopyError::Source(error))),
                Poll::Pending => {
                    if needs_flush {
                        ready!(Pin::new(&mut *writer).poll_flush(cx)).map_err(CopyError::Destination)?;
                        needs_flush = false;
                    }
                    Poll::Pending
                }
            }
        })
        .await?;
        if read == 0 {
            return Ok(());
        }
        writer.write_all(&buf[..read]).await.map_err(CopyError::Destination)?;
        needs_flush = true;
    }
}

/// Reads until `reader` ends, for nobody.
pub(crate) async fn discard(reader: &mut (impl AsyncRead + Unpin)) {
    let mut buf = vec![0; COPY_BUFFER_LEN];
    while matches!(reader.read(&mut buf).await, Ok(1..)) {}
}

/// Closes `stream` without a reset: ends its sending half, and reads until the peer closes too.
pub(crate) async fn close(stream: &mut (impl AsyncRead + AsyncWrite + Unpin)) {
    let (mut reader, mut writer) = tokio::io::split(stream);
    tokio::join!(
        async {
            let _ = writer.shutdown().await;
        },
        // At the same time: the peer may read only once it could write.
        discard(&mut reader),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    // oracle: mutant that limits the end by its length alone
    #[tokio::test(start_paused = true)]
    async fn work_goes_on_while_something_moves_but_not_for_ever() {
        let moves = Arc::new(Notify::new());
        let start = tokio::time::Instant::now();
        assert!(while_moving(&moves, std::future::pending::<()>()).await.is_none());
        assert_eq!(start.elapsed(), PATIENCE);

        let peer = Arc::clone(&moves);
        let moving = tokio::spawn(async move {
            loop {
                tokio::time::sleep(PATIENCE / 2).await;
                peer.notify_one();
            }
        });
        let start = tokio::time::Instant::now();
        assert_eq!(
            while_moving(&moves, tokio::time::sleep(PATIENCE * 3)).await,
            Some(()),
            "work that moves goes on"
        );
        assert!(while_moving(&moves, std::future::pending::<()>()).await.is_none());
        assert_eq!(start.elapsed(), PATIENCE * 3 + LONGEST);
        moving.abort();
    }

    /// Gives some bytes, then fails.
    struct Failing(Option<&'static [u8]>);

    impl AsyncRead for Failing {
        fn poll_read(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            match self.0.take() {
                Some(data) => {
                    buf.put_slice(data);
                    Poll::Ready(Ok(()))
                }
                None => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
            }
        }
    }

    // oracle: tokio::io::copy, which drops them
    #[tokio::test]
    async fn a_reader_that_fails_does_not_lose_what_it_gave() {
        let (mut near, mut far) = tokio::io::duplex(2);
        let copying = tokio::spawn(async move { copy(&mut Failing(Some(b"last words")), &mut near).await });

        let mut received = Vec::new();
        far.read_to_end(&mut received).await.expect("read to the end");

        assert_eq!(received, b"last words");
        assert!(matches!(copying.await.expect("no panic"), Err(CopyError::Source(_))));
    }
}
