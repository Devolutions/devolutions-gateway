//! Tells a client that left without closing its WebSocket from a session that failed.
//!
//! A closed laptop, a killed browser or a lost network ends the TCP connection without the closing handshake
//! ([RFC 6455] §7.1.7). It is no fault of the Gateway or of the target, and must not be reported as one.
//!
//! [RFC 6455]: https://www.rfc-editor.org/rfc/rfc6455#section-7.1.7

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Starts the text of a client's own failure, and is part of no other error.
const MARK: &str = "the client left without closing its WebSocket";

#[derive(Debug, thiserror::Error)]
#[error("{mark}: {0}", mark = MARK)]
struct ClientLeft(#[source] io::Error);

/// Whether `error` comes from a client that left, through a [`MarkedClient`].
///
/// It looks at the text, because some protocol crates keep only the text of the errors they pass on.
pub(crate) fn client_left(error: &anyhow::Error) -> bool {
    format!("{error:#}").contains(MARK)
}

/// The stream of a WebSocket client, whose errors say when the client left.
pub(crate) struct MarkedClient<S>(pub(crate) S);

fn mark<T>(result: io::Result<T>) -> io::Result<T> {
    result.map_err(|error| {
        if crate::proxy::is_really_an_error(&error) {
            error
        } else {
            // The errors of a WebSocket have no kind of their own.
            io::Error::new(io::ErrorKind::ConnectionReset, ClientLeft(error))
        }
    })
}

impl<S: AsyncRead + Unpin> AsyncRead for MarkedClient<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf).map(mark)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MarkedClient<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf).map(mark)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx).map(mark)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx).map(mark)
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;
    use rstest::rstest;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio_test::io::Builder;
    use tungstenite::error::ProtocolError;

    use super::*;

    // oracle: spec RFC 6455 §7.1.7, and the errors a lost TCP connection gives on Linux and on Windows
    #[rstest]
    #[case::no_close_frame(tungstenite::Error::Protocol(ProtocolError::ResetWithoutClosingHandshake), true)]
    #[case::reset(tungstenite::Error::Io(io::ErrorKind::ConnectionReset.into()), true)]
    #[case::broken_pipe(tungstenite::Error::Io(io::ErrorKind::BrokenPipe.into()), true)]
    #[case::bad_frame(tungstenite::Error::Protocol(ProtocolError::NonZeroReservedBits), false)]
    #[tokio::test]
    async fn only_a_client_that_left_is_marked(#[case] error: tungstenite::Error, #[case] left: bool) {
        // As the WebSocket stream reports it.
        let error = io::Error::other(axum::Error::new(error));
        let mut client = MarkedClient(Builder::new().read_error(error).build());

        let error = client.read_u8().await.expect_err("the client fails");
        assert_eq!(client_left(&anyhow::Error::new(error).context("relay")), left);
    }

    // oracle: mutant that marks what fails after the client, or beside it
    #[tokio::test]
    async fn the_failure_of_the_target_is_not_the_client_leaving() {
        let mut target = Builder::new()
            .write_error(io::ErrorKind::ConnectionReset.into())
            .build();

        let error = target
            .write_all(b"login")
            .await
            .context("TDS relay")
            .expect_err("the target fails");
        assert!(!client_left(&error));
    }

    // oracle: ironmsrpc-proxy, whose errors have no source
    #[test]
    fn a_client_that_left_is_known_from_the_text_alone() {
        let error = mark::<()>(Err(io::ErrorKind::ConnectionReset.into())).expect_err("marked");

        assert!(client_left(&anyhow::anyhow!("transport: I/O error: {error}")));
    }
}
