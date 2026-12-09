use std::net::Ipv4Addr;

use anyhow::Context as _;
use futures_util::{Sink, Stream};
use proptest::collection::size_range;
use proptest::prelude::*;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite;
use tokio_tungstenite::tungstenite::Bytes;
use transport::ErasedReadWrite;

/// For sane Debug display
#[derive(PartialEq, Eq, PartialOrd, Ord, Clone)]
pub struct Payload(pub Vec<u8>);

impl core::fmt::Debug for Payload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "0x")?;
        for v in self.0.iter().take(15) {
            write!(f, "{v:X?}")?;
        }
        write!(f, "..")
    }
}

const SMALL_MINIMUM_SIZE: usize = 32;
const SMALL_MAXIMUM_SIZE: usize = 256;

prop_compose! {
    pub fn small_payload()(data in any_with::<Vec<u8>>(size_range(SMALL_MINIMUM_SIZE..SMALL_MAXIMUM_SIZE).lift())) -> Payload {
        Payload(data)
    }
}

const INTERMEDIATE_MINIMUM_SIZE: usize = 256;
const INTERMEDIATE_MAXIMUM_SIZE: usize = 24 * 256 * 144; // approximately the size of a 144p 24bpp BMP image

prop_compose! {
    pub fn payload()(data in any_with::<Vec<u8>>(size_range(INTERMEDIATE_MINIMUM_SIZE..INTERMEDIATE_MAXIMUM_SIZE).lift())) -> Payload {
        Payload(data)
    }
}

const LARGE_MINIMUM_SIZE: usize = 24 * 1920 * 1080; // approximately the size of a 1080p 24bpp BMP image
const LARGE_MAXIMUM_SIZE: usize = 24 * 3840 * 2160; // approximately the size of a 4K 24bpp BMP image

prop_compose! {
    pub fn large_payload()(data in any_with::<Vec<u8>>(size_range(LARGE_MINIMUM_SIZE..LARGE_MAXIMUM_SIZE).lift())) -> Payload {
        Payload(data)
    }
}

#[derive(Debug, Clone, Copy)]
pub enum TransportKind {
    Tcp,
    Ws,
}

pub fn transport_kind() -> impl Strategy<Value = TransportKind> {
    prop_oneof![Just(TransportKind::Tcp), Just(TransportKind::Ws)]
}

impl TransportKind {
    pub async fn connect(self, port: u16) -> anyhow::Result<ErasedReadWrite> {
        match self {
            TransportKind::Ws => ws_connect(port).await,
            TransportKind::Tcp => tcp_connect(port).await,
        }
    }

    pub async fn accept(self, port: u16) -> anyhow::Result<ErasedReadWrite> {
        match self {
            TransportKind::Ws => ws_accept(port).await,
            TransportKind::Tcp => tcp_accept(port).await,
        }
    }
}

pub async fn ws_accept(port: u16) -> anyhow::Result<ErasedReadWrite> {
    use tokio_tungstenite::accept_async;

    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    let (stream, _addr) = listener.accept().await?;
    let ws = accept_async(stream)
        .await
        .context("WebSocket handshake failed (accept)")?;

    Ok(Box::new(websocket_compat(ws)))
}

pub async fn ws_connect(port: u16) -> anyhow::Result<ErasedReadWrite> {
    use tokio_tungstenite::client_async;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;

    let stream = TcpStream::connect(("127.0.0.1", port)).await?;

    let req = format!("ws://127.0.0.1:{port}").into_client_request()?;
    let (ws, ..) = client_async(req, stream)
        .await
        .context("WebSocket handshake failed (connect)")?;

    Ok(Box::new(websocket_compat(ws)))
}

pub async fn tcp_accept(port: u16) -> anyhow::Result<ErasedReadWrite> {
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    let (stream, _addr) = listener.accept().await?;
    Ok(Box::new(stream))
}

pub async fn tcp_connect(port: u16) -> anyhow::Result<ErasedReadWrite> {
    let stream = TcpStream::connect(("127.0.0.1", port)).await?;
    Ok(Box::new(stream))
}

pub async fn write_payload<W: AsyncWrite + Unpin>(writer: &mut W, payload: &[u8]) -> anyhow::Result<()> {
    use tokio::io::AsyncWriteExt;

    let mut cursor = 0;
    while cursor < payload.len() {
        let from = cursor;
        let to = core::cmp::min(payload.len(), cursor + 9999);
        writer
            .write_all(&payload[from..to])
            .await
            .context("write_all operation")?;
        cursor = to;
    }
    writer.flush().await.context("flush operation")?;

    Ok(())
}

pub async fn read_assert_payload<R: AsyncRead + Unpin>(reader: &mut R, expected_payload: &[u8]) -> anyhow::Result<()> {
    use tokio::io::AsyncReadExt;

    let mut buf = [0; 5120];
    let mut current_idx = 0;
    loop {
        if current_idx == expected_payload.len() {
            break;
        }

        let n = reader.read(&mut buf).await.context("read operation")?;
        if n == 0 {
            anyhow::bail!(
                "Read {current_idx} bytes, but expected exactly {} bytes",
                expected_payload.len()
            );
        }

        let from = current_idx;
        let to = current_idx + n;

        if to > expected_payload.len() {
            anyhow::bail!("Received too much bytes");
        }

        if expected_payload[from..to] != buf[..n] {
            anyhow::bail!("Received bytes didn't match expected payload ({from}..{to})");
        }

        current_idx += n;
    }

    Ok(())
}

/// Returns `number` distinct ports that are free for TCP and UDP on loopback when probed.
///
/// The ports are released before returning, so another socket could claim one before the intended process binds it.
/// The OS gives every bind to port 0 and every outgoing connection a port from its ephemeral range, so these ports come from below it.
/// All calls in a process share one cursor, so concurrent tests never receive the same port.
pub fn find_unused_ports(number: usize) -> Vec<u16> {
    use std::hash::{BuildHasher as _, RandomState};
    use std::net::{SocketAddr, UdpSocket};
    use std::sync::LazyLock;
    use std::sync::atomic::{AtomicU64, Ordering};

    // UNTESTED: the range stays below the default ephemeral ranges, which start at 32768 on Linux and 49152 on macOS and Windows.
    // A port inside them can be taken by any bind to port 0 or outgoing connection before its listener binds it.
    // When changing the range, check it against the ephemeral range of every CI platform.
    const FIRST_PORT: u16 = 20000;
    const PORT_COUNT: u16 = 32768 - FIRST_PORT;

    // A random start keeps test processes running at the same time on one machine from walking the same sequence.
    static CURSOR: LazyLock<AtomicU64> = LazyLock::new(|| AtomicU64::new(RandomState::new().hash_one(())));

    let mut ports = Vec::with_capacity(number);
    let mut probed = 0;

    while ports.len() < number {
        assert!(probed < PORT_COUNT, "fewer than {number} loopback ports are unused");
        probed += 1;

        let offset = CURSOR.fetch_add(1, Ordering::Relaxed) % u64::from(PORT_COUNT);
        let port = FIRST_PORT + u16::try_from(offset).expect("offset is below PORT_COUNT");

        // UNTESTED: ports are probed on loopback only.
        // On Windows, a listener on a wildcard address makes the firewall ask for elevation once per executable path,
        // and every worktree builds new paths.
        // When changing this probe, keep binding to 127.0.0.1.
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));

        // Unlike std's listener on Unix, this socket does not set SO_REUSEADDR, just as the Devolutions Gateway listener,
        // so a port still held by a connection in TIME_WAIT counts as used.
        let tcp_is_free = tokio::net::TcpSocket::new_v4()
            .and_then(|socket| socket.bind(addr))
            .is_ok();

        if tcp_is_free && UdpSocket::bind(addr).is_ok() {
            ports.push(port);
        }
    }

    ports
}

pub fn websocket_compat_read<S>(stream: S) -> impl AsyncRead + Unpin + Send + 'static
where
    S: Stream<Item = Result<tungstenite::Message, tungstenite::Error>> + Unpin + Send + 'static,
{
    use futures_util::StreamExt as _;

    let compat = stream.filter_map(|item| {
        let mapped = item
            .map(|msg| match msg {
                tungstenite::Message::Text(s) => Some(transport::WsReadMsg::Payload(Bytes::from(s))),
                tungstenite::Message::Binary(data) => Some(transport::WsReadMsg::Payload(data)),
                tungstenite::Message::Ping(_) | tungstenite::Message::Pong(_) => None,
                tungstenite::Message::Close(_) => Some(transport::WsReadMsg::Close),
                tungstenite::Message::Frame(_) => unreachable!("raw frames are never returned when reading"),
            })
            .transpose();

        core::future::ready(mapped)
    });

    transport::WsStream::new(compat)
}

pub fn websocket_compat_write<S>(sink: S) -> impl AsyncWrite + Unpin + Send + 'static
where
    S: Sink<tungstenite::Message, Error = tungstenite::Error> + Unpin + Send + 'static,
{
    use futures_util::SinkExt as _;

    let compat = sink.with(|item| {
        futures_util::future::ready(Ok::<_, tungstenite::Error>(tungstenite::Message::Binary(Bytes::from(
            item,
        ))))
    });

    transport::WsStream::new(compat)
}

pub fn websocket_compat<S>(ws: S) -> impl AsyncRead + AsyncWrite + Unpin + Send + 'static
where
    S: Stream<Item = Result<tungstenite::Message, tungstenite::Error>>
        + Sink<tungstenite::Message, Error = tungstenite::Error>
        + Unpin
        + Send
        + 'static,
{
    use futures_util::{SinkExt as _, StreamExt as _};

    let compat = ws
        .filter_map(|item| {
            let mapped = item
                .map(|msg| match msg {
                    tungstenite::Message::Text(s) => Some(transport::WsReadMsg::Payload(Bytes::from(s))),
                    tungstenite::Message::Binary(data) => Some(transport::WsReadMsg::Payload(data)),
                    tungstenite::Message::Ping(_) | tungstenite::Message::Pong(_) => None,
                    tungstenite::Message::Close(_) => Some(transport::WsReadMsg::Close),
                    tungstenite::Message::Frame(_) => unreachable!("raw frames are never returned when reading"),
                })
                .transpose();

            core::future::ready(mapped)
        })
        .with(|item| {
            futures_util::future::ready(Ok::<_, tungstenite::Error>(tungstenite::Message::Binary(Bytes::from(
                item,
            ))))
        });

    transport::WsStream::new(compat)
}
