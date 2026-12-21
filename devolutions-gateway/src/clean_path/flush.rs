//! A stream that flushes every write, for a writer that never flushes over a transport that
//! buffers, such as the WebSocket of a clean path session.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A stream whose writes complete only once flushed, for a writer that never flushes.
pub(super) struct FlushOnWrite<S> {
    inner: S,
    /// Bytes the inner stream took whose flush is not done yet.
    unflushed: Option<usize>,
}

impl<S> FlushOnWrite<S> {
    pub(super) fn new(inner: S) -> Self {
        Self { inner, unflushed: None }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FlushOnWrite<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FlushOnWrite<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        // UNTESTED: a write that waits on its flush reports the count the inner stream took, without
        // writing again, when the caller polls again with the same buffer as `AsyncWriteExt::write_all` does.
        // Check that the writer still writes through `write_all` when changing it.
        let written = match self.unflushed {
            Some(written) => written,
            None => {
                let written = ready!(Pin::new(&mut self.inner).poll_write(cx, buf))?;
                self.unflushed = Some(written);
                written
            }
        };
        ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        self.unflushed = None;
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
