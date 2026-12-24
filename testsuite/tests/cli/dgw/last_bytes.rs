//! What a side sent last reaches a peer that is behind, on real sockets: a TCP connection that is closed too
//! early is reset, and the peer loses what it did not read yet.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Context as _;
use futures_util::{AsyncReadExt as _, AsyncWriteExt as _, SinkExt as _, StreamExt as _};
use rstest::rstest;
use testsuite::loopback;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::Notify;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;

use super::clean_path::{PROXY_PASSWORD, PROXY_USERNAME, SshTarget, TIMEOUT, provision, start_gateway};
use super::jet_fwd::{SESSION_ID, unsigned_token, websocket};

/// More than the sockets and the Gateway hold for a peer that does not read.
const SENT: usize = 900_000;

/// How much a slow peer reads at once, and how long it waits before it reads again.
const SLOW_READ: usize = 8 * 1024;
const PAUSE: Duration = Duration::from_millis(5);

/// Less than what the sockets and the Gateway hold.
const ON_THE_WAY: usize = 64 * 1024;

const SMALL_RECEIVE_BUFFER: u32 = 4096;

#[derive(Clone, Copy, Debug)]
enum Route {
    Forward,
    CleanPath,
}

fn association_token(port: u16, jet_ap: &str) -> String {
    unsigned_token(
        "ASSOCIATION",
        &serde_json::json!({
            "dst_hst": format!("127.0.0.1:{port}"),
            "exp": 9999999999u64,
            "jet_aid": SESSION_ID,
            "jet_ap": jet_ap,
            "jet_cm": "fwd",
            "jet_rec": "none",
            "jti": uuid::Uuid::new_v4().to_string(),
            "nbf": 0,
        }),
    )
}

/// Opens the WebSocket of `route` from a socket with a small receive buffer.
async fn connect(route: Route, http_port: u16, token: &str) -> anyhow::Result<WebSocketStream<TcpStream>> {
    let path = match route {
        Route::Forward => format!("/jet/fwd/tcp/{SESSION_ID}?token={token}"),
        Route::CleanPath => "/jet/cleanpath".to_owned(),
    };
    let stream = loopback::connect_with(http_port, |socket| socket.set_recv_buffer_size(SMALL_RECEIVE_BUFFER)).await?;
    let url = format!("ws://127.0.0.1:{http_port}{path}");
    let (mut ws, _) = tokio::time::timeout(TIMEOUT, tokio_tungstenite::client_async(url, stream))
        .await
        .context("the WebSocket handshake timed out")??;
    if let Route::CleanPath = route {
        let request = serde_json::to_vec(&serde_json::json!({ "version": 1, "token": token, "security": "none" }))?;
        let mut message = u32::try_from(request.len())?.to_be_bytes().to_vec();
        message.extend_from_slice(&request);
        ws.send(Message::Binary(message.into())).await?;
        let mut answer = Vec::new();
        while answer.len() < 4 || answer.len() < 4 + usize::try_from(u32::from_be_bytes(answer[..4].try_into()?))? {
            let message = tokio::time::timeout(TIMEOUT, ws.next())
                .await
                .context("the clean path response timed out")?
                .context("no response")??;
            answer.extend_from_slice(&message.into_data());
        }
        let answer: serde_json::Value = serde_json::from_slice(&answer[4..])?;
        anyhow::ensure!(answer.get("error").is_none(), "{answer}");
    }
    Ok(ws)
}

struct SlowTarget {
    reading: tokio::task::JoinHandle<()>,
    received: Arc<AtomicUsize>,
}

impl SlowTarget {
    /// Waits for the end of the connection.
    async fn has_received(self, expected: usize) -> anyhow::Result<()> {
        let end = tokio::time::timeout(TIMEOUT, self.reading).await;
        let received = self.received.load(Ordering::SeqCst);
        end.with_context(|| format!("no end after {received} bytes of {expected}"))??;
        anyhow::ensure!(received == expected, "ended after {received} bytes of {expected}");
        Ok(())
    }
}

/// A target that takes one connection, reads slowly until its end and returns how much it got, while it never
/// stops sending.
async fn slow_target() -> anyhow::Result<(u16, SlowTarget)> {
    let socket = TcpSocket::new_v4()?;
    socket.set_recv_buffer_size(SMALL_RECEIVE_BUFFER)?;
    socket.bind(([127, 0, 0, 1], 0).into())?;
    let listener = socket.listen(1)?;
    let port = listener.local_addr()?.port();
    let received = Arc::<AtomicUsize>::default();
    let count = Arc::clone(&received);
    let reading = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let (mut reader, mut writer) = stream.into_split();
        let sending = tokio::spawn(async move {
            while writer.write_all(&[1; 1024]).await.is_ok() {
                tokio::time::sleep(PAUSE).await;
            }
        });
        let mut buf = vec![0; SLOW_READ];
        while let Ok(n @ 1..) = reader.read(&mut buf).await {
            count.fetch_add(n, Ordering::SeqCst);
            tokio::time::sleep(PAUSE).await;
        }
        sending.abort();
    });
    Ok((port, SlowTarget { reading, received }))
}

// oracle: mutant that closes both connections once the client left
#[rstest]
#[case(Route::Forward)]
#[case(Route::CleanPath)]
#[tokio::test]
async fn a_slow_target_gets_everything_from_a_client_that_left(#[case] route: Route) -> anyhow::Result<()> {
    let (port, target) = slow_target().await?;
    let (config_handle, _process) = start_gateway().await?;
    let mut ws = connect(route, config_handle.http_port(), &association_token(port, "unknown")).await?;

    for chunk in vec![7; SENT].chunks(16 * 1024) {
        ws.feed(Message::Binary(chunk.to_vec().into())).await?;
    }
    let (mut ws_tx, mut ws_rx) = ws.split();
    // It reads meanwhile, so that its own end does not reset the connection.
    let reading = tokio::spawn(async move { while let Some(Ok(_)) = ws_rx.next().await {} });
    ws_tx.close().await?;

    target.has_received(SENT).await?;
    reading.abort();
    Ok(())
}

// oracle: mutant that closes both connections once the target left
#[rstest]
#[case(Route::Forward)]
#[case(Route::CleanPath)]
#[tokio::test]
async fn a_slow_client_gets_everything_from_a_target_that_left(#[case] route: Route) -> anyhow::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let nearly_done = Arc::new(Notify::new());
    let target_leaves = Arc::clone(&nearly_done);
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        stream.write_all(&vec![7; SENT]).await?;
        stream.shutdown().await?;
        // Once the rest is on its way to the client, the target takes nothing more.
        let mut buf = vec![0; SLOW_READ];
        tokio::select! {
            () = async { while let Ok(1..) = stream.read(&mut buf).await {} } => {}
            () = target_leaves.notified() => {}
        }
        anyhow::Ok(())
    });
    let (config_handle, _process) = start_gateway().await?;
    let ws = connect(route, config_handle.http_port(), &association_token(port, "unknown")).await?;

    let (mut ws_tx, mut ws_rx) = ws.split();
    let sending = tokio::spawn(async move {
        while ws_tx.send(Message::Binary(vec![1; 1024].into())).await.is_ok() {
            tokio::time::sleep(PAUSE).await;
        }
    });
    let mut received = 0;
    let reading = async {
        while let Some(Ok(message)) = ws_rx.next().await {
            if let Message::Binary(data) = message {
                received += data.len();
                if received >= SENT - ON_THE_WAY {
                    nearly_done.notify_one();
                }
            }
            tokio::time::sleep(PAUSE * 2).await;
        }
    };
    tokio::time::timeout(TIMEOUT, reading).await?;

    assert_eq!(received, SENT);
    sending.abort();
    Ok(())
}

// oracle: mutant that ends the injected session's connections before the client read the last answers
#[rstest]
#[case(Route::Forward)]
#[case(Route::CleanPath)]
#[tokio::test]
async fn a_slow_client_gets_everything_from_an_injected_target_that_left(#[case] route: Route) -> anyhow::Result<()> {
    let target = SshTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(target.port, "ssh");
    provision(config_handle.http_port(), &token, None).await?;
    let ws = connect(route, config_handle.http_port(), &token).await?;

    // The SSH client reads at once, so its stream is the one that is slow.
    let (ours, theirs) = tokio::io::duplex(SLOW_READ);
    // Tells what the client received from the Gateway, and how that ended.
    let slow_client = tokio::spawn(async move {
        let (mut ws_tx, mut ws_rx) = ws.split();
        let (mut reader, mut writer) = tokio::io::split(ours);
        let to_gateway = async {
            let mut buf = vec![0; SLOW_READ];
            while let Ok(n @ 1..) = reader.read(&mut buf).await {
                if ws_tx.send(Message::Binary(buf[..n].to_vec().into())).await.is_err() {
                    break;
                }
            }
            let _ = ws_tx.close().await;
        };
        let from_gateway = async {
            let started = std::time::Instant::now();
            let (mut received, mut messages, mut longest_wait) = (0, 0, Duration::ZERO);
            let end = loop {
                let waiting = std::time::Instant::now();
                let message = ws_rx.next().await;
                longest_wait = longest_wait.max(waiting.elapsed());
                let message = match message {
                    Some(Ok(message)) => message,
                    end => break format!("{end:?}"),
                };
                received += message.len();
                messages += 1;
                if let Message::Close(frame) = &message {
                    break format!("{frame:?}");
                }
                if let Message::Binary(data) = message
                    && writer.write_all(&data).await.is_err()
                {
                    break "the SSH client left".to_owned();
                }
                tokio::time::sleep(PAUSE * 4).await;
            };
            let _ = writer.shutdown().await;
            format!(
                "{received} bytes in {messages} messages and {:?}, waiting up to {longest_wait:?} for one, then: {end}",
                started.elapsed()
            )
        };
        tokio::join!(to_gateway, from_gateway).1
    });
    let config = ironssh_tokio::Config::new(
        ironssh_tokio::Credentials::password(PROXY_USERNAME, PROXY_PASSWORD),
        ironssh_tokio::HostKeyPolicy::AcceptAny,
    );
    let ssh = tokio::time::timeout(TIMEOUT, ironssh_tokio::Client::connect_stream(theirs, config)).await??;
    let output = match tokio::time::timeout(TIMEOUT, ssh.exec(&format!("print {SENT} and leave"))).await {
        Ok(Ok(output)) => output,
        failure => {
            drop(ssh);
            let received = tokio::time::timeout(TIMEOUT, slow_client).await;
            anyhow::bail!("{failure:?}; from the Gateway: {received:?}");
        }
    };

    assert_eq!(output.stdout.len(), SENT);
    assert_eq!(output.exit_status, Some(0));
    Ok(())
}

/// Opens a JMUX tunnel to any port of this machine.
pub(crate) async fn jmux(http_port: u16) -> anyhow::Result<ironmsrpc_async::jmux::Jmux> {
    let token = unsigned_token(
        "JMUX",
        &serde_json::json!({
            "dst_hst": "tcp://127.0.0.1:0",
            "exp": 9999999999u64,
            "jet_aid": SESSION_ID,
            "jet_ap": "unknown",
            "jet_rec": "none",
            "jti": uuid::Uuid::new_v4().to_string(),
            "nbf": 0,
        }),
    );
    let socket = websocket(&format!("ws://127.0.0.1:{http_port}/jet/jmux?token={token}")).await?;
    let (mux, driver) = ironmsrpc_async::jmux::connect(socket);
    tokio::spawn(driver);
    Ok(mux)
}

// oracle: mutant that stops reading from the targets once the tunnel is closed
#[tokio::test]
async fn a_slow_target_gets_everything_from_a_jmux_tunnel_that_closed() -> anyhow::Result<()> {
    let (port, target) = slow_target().await?;
    let (config_handle, _process) = start_gateway().await?;
    let mux = jmux(config_handle.http_port()).await?;
    let mut channel = tokio::time::timeout(TIMEOUT, mux.open(&format!("tcp://127.0.0.1:{port}"))).await??;

    channel.write_all(&vec![7; SENT]).await?;
    channel.close().await?;
    drop((channel, mux));

    target.has_received(SENT).await?;
    Ok(())
}

// oracle: mutant that keeps a closed channel's target until it ends its side
#[tokio::test]
async fn a_target_that_never_stops_sending_is_let_go_with_its_jmux_channel() -> anyhow::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let target = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        while stream.write_all(&[1; 64 * 1024]).await.is_ok() {}
    });
    let (config_handle, _process) = start_gateway().await?;
    let mux = jmux(config_handle.http_port()).await?;
    let mut channel = tokio::time::timeout(TIMEOUT, mux.open(&format!("tcp://127.0.0.1:{port}"))).await??;
    channel.read_exact(&mut [0; 16]).await?;

    drop(channel);

    tokio::time::timeout(TIMEOUT, target)
        .await
        .context("the Gateway still holds the connection to the target")??;
    drop(mux);
    Ok(())
}
