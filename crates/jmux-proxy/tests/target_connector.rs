use std::time::Duration;

use jmux_proto::{Bytes, BytesMut, DistantChannelId, Header, LocalChannelId, Message, ReasonCode};
use jmux_proxy::{DestinationUrl, JmuxConfig, JmuxProxy, TrafficEvent};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::timeout;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);
const NO_EVENT_TIMEOUT: Duration = Duration::from_millis(100);

async fn send_message(writer: &mut (impl AsyncWrite + Unpin), message: Message) {
    let mut bytes = BytesMut::new();
    message.encode(&mut bytes).expect("encode JMUX message");
    writer.write_all(&bytes).await.expect("send JMUX message");
}

async fn receive_message(reader: &mut (impl AsyncRead + Unpin)) -> Message {
    timeout(TEST_TIMEOUT, async {
        let mut header = [0; Header::SIZE];
        reader.read_exact(&mut header).await.expect("read JMUX header");
        let message_size = usize::from(u16::from_be_bytes([header[1], header[2]]));
        let mut body = vec![0; message_size - Header::SIZE];
        reader.read_exact(&mut body).await.expect("read JMUX body");

        let mut bytes = BytesMut::with_capacity(message_size);
        bytes.extend_from_slice(&header);
        bytes.extend_from_slice(&body);
        Message::decode(bytes.freeze()).expect("decode JMUX message")
    })
    .await
    .expect("JMUX response timed out")
}

async fn assert_no_traffic_event(receiver: &mut mpsc::UnboundedReceiver<TrafficEvent>) {
    match timeout(NO_EVENT_TIMEOUT, receiver.recv()).await {
        Err(_) => {}
        Ok(Some(event)) => panic!("unexpected traffic event: {event:?}"),
        Ok(None) => panic!("traffic event callback dropped"),
    }
}

#[tokio::test]
async fn override_stream_carries_channel_data() {
    let (proxy_stream, peer_stream) = tokio::io::duplex(8192);
    let (proxy_reader, proxy_writer) = tokio::io::split(proxy_stream);
    let (mut peer_reader, mut peer_writer) = tokio::io::split(peer_stream);
    let (traffic_tx, mut traffic_rx) = mpsc::unbounded_channel();
    let proxy = JmuxProxy::new(Box::new(proxy_reader), Box::new(proxy_writer))
        .with_config(JmuxConfig::permissive())
        .with_outgoing_traffic_event_callback(move |event| {
            traffic_tx.send(event).expect("capture traffic event");
        })
        .with_target_connector_override(|_| async move {
            let (target_stream, mut target_peer) = tokio::io::duplex(64);
            tokio::spawn(async move {
                let mut payload = [0; 4];
                target_peer.read_exact(&mut payload).await.expect("read target data");
                let mut eof_probe = [0u8; 1];
                assert_eq!(target_peer.read(&mut eof_probe).await.expect("read target EOF"), 0);
                target_peer.write_all(&payload).await.expect("echo target data");
            });
            Ok(Some(target_stream))
        });
    let _proxy_task = tokio::spawn(proxy.run());

    send_message(
        &mut peer_writer,
        Message::open(
            LocalChannelId::from(7),
            4096,
            DestinationUrl::new("tcp", "agent.example", 443),
        ),
    )
    .await;

    let Message::OpenSuccess(open_success) = receive_message(&mut peer_reader).await else {
        panic!("expected OPEN SUCCESS");
    };
    let local_id = DistantChannelId::from(open_success.sender_channel_id);

    send_message(&mut peer_writer, Message::data(local_id, Bytes::from_static(b"ping"))).await;
    send_message(&mut peer_writer, Message::eof(local_id)).await;
    let Message::Data(data) = receive_message(&mut peer_reader).await else {
        panic!("expected CHANNEL DATA");
    };
    assert_eq!(data.recipient_channel_id, 7);
    assert_eq!(data.transfer_data, b"ping"[..]);

    let Message::Close(close) = receive_message(&mut peer_reader).await else {
        panic!("expected CHANNEL CLOSE");
    };
    assert_eq!(close.recipient_channel_id, 7);
    send_message(&mut peer_writer, Message::close(local_id)).await;
    assert_no_traffic_event(&mut traffic_rx).await;
}

#[tokio::test]
async fn resolution_failures_free_id_and_keep_direct_fallback() {
    let (proxy_stream, peer_stream) = tokio::io::duplex(8192);
    let (proxy_reader, proxy_writer) = tokio::io::split(proxy_stream);
    let (mut peer_reader, mut peer_writer) = tokio::io::split(peer_stream);
    let (traffic_tx, mut traffic_rx) = mpsc::unbounded_channel();
    let proxy = JmuxProxy::new(Box::new(proxy_reader), Box::new(proxy_writer))
        .with_config(JmuxConfig::permissive())
        .with_outgoing_traffic_event_callback(move |event| {
            traffic_tx.send(event).expect("capture traffic event");
        })
        .with_target_connector_override(|destination| async move {
            if destination.host() == "fail.example" {
                anyhow::bail!("agent error");
            }
            Ok(None::<tokio::io::DuplexStream>)
        });
    let _proxy_task = tokio::spawn(proxy.run());

    send_message(
        &mut peer_writer,
        Message::open(
            LocalChannelId::from(11),
            4096,
            DestinationUrl::new("tcp", "fail.example", 443),
        ),
    )
    .await;

    let Message::OpenFailure(open_failure) = receive_message(&mut peer_reader).await else {
        panic!("expected OPEN FAILURE");
    };
    assert_eq!(open_failure.reason_code, ReasonCode::GENERAL_FAILURE);
    assert_eq!(open_failure.description, "target connection failed");
    assert_no_traffic_event(&mut traffic_rx).await;

    send_message(
        &mut peer_writer,
        Message::open(
            LocalChannelId::from(12),
            4096,
            DestinationUrl::new("tcp", "127.0.0.1", 0),
        ),
    )
    .await;
    assert!(matches!(
        receive_message(&mut peer_reader).await,
        Message::OpenFailure(_)
    ));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind direct target");
    let target_port = listener.local_addr().expect("read direct target address").port();

    send_message(
        &mut peer_writer,
        Message::open(
            LocalChannelId::from(13),
            4096,
            DestinationUrl::new("tcp", "127.0.0.1", target_port),
        ),
    )
    .await;
    let Message::OpenSuccess(open_success) = receive_message(&mut peer_reader).await else {
        panic!("expected OPEN SUCCESS");
    };
    // The failed channel released ID 0 for reuse.
    assert_eq!(open_success.sender_channel_id, 0);
}

/// A target that fails: every write does, and possibly every read.
#[derive(Clone, Copy)]
struct BrokenTarget {
    /// Fails reads with `TimedOut`; otherwise they never complete.
    read_fails: bool,
}

impl AsyncRead for BrokenTarget {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.read_fails {
            std::task::Poll::Ready(Err(std::io::ErrorKind::TimedOut.into()))
        } else {
            std::task::Poll::Pending
        }
    }
}

impl AsyncWrite for BrokenTarget {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// Runs a proxy whose targets are all `target`, and returns the peer's side and the proxy's task.
fn proxy_to(target: BrokenTarget) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<Result<(), String>>) {
    let (proxy_stream, peer_stream) = tokio::io::duplex(8192);
    let (proxy_reader, proxy_writer) = tokio::io::split(proxy_stream);
    let proxy = JmuxProxy::new(Box::new(proxy_reader), Box::new(proxy_writer))
        .with_config(JmuxConfig::permissive())
        .with_target_connector_override(move |_| async move { Ok(Some(target)) });
    let task = tokio::spawn(async move { proxy.run().await.map_err(|error| format!("{error:#}")) });
    (peer_stream, task)
}

fn open(peer_id: u32, maximum_packet_size: u16) -> Message {
    Message::open(
        LocalChannelId::from(peer_id),
        maximum_packet_size,
        DestinationUrl::new("tcp", "agent.example", 443),
    )
}

// oracle: contract docs/JMUX-spec.md, a channel's failure closes that channel only
#[tokio::test]
async fn a_failed_channel_leaves_the_others_usable() {
    for read_fails in [true, false] {
        let (mut peer, _task) = proxy_to(BrokenTarget { read_fails });

        for peer_id in 1..=3 {
            send_message(&mut peer, open(peer_id, 4096)).await;
            let Message::OpenSuccess(success) = receive_message(&mut peer).await else {
                panic!("expected OPEN SUCCESS for channel {peer_id}");
            };
            if !read_fails {
                let id = DistantChannelId::from(success.sender_channel_id);
                send_message(&mut peer, Message::data(id, Bytes::from_static(b"ping"))).await;
            }
            let Message::Close(close) = receive_message(&mut peer).await else {
                panic!("expected CHANNEL CLOSE for channel {peer_id}");
            };
            assert_eq!(close.recipient_channel_id, peer_id);

            // Until the peer closes it as well, the ID stays with this channel.
            send_message(&mut peer, open(peer_id + 100, 4096)).await;
            let Message::OpenSuccess(other) = receive_message(&mut peer).await else {
                panic!("expected OPEN SUCCESS beside channel {peer_id}");
            };
            assert_ne!(other.sender_channel_id, success.sender_channel_id);
            if !read_fails {
                let id = DistantChannelId::from(other.sender_channel_id);
                send_message(&mut peer, Message::data(id, Bytes::from_static(b"ping"))).await;
            }
            assert!(matches!(receive_message(&mut peer).await, Message::Close(_)));

            // Then the next channel gets it.
            for id in [other.sender_channel_id, success.sender_channel_id] {
                send_message(&mut peer, Message::close(DistantChannelId::from(id))).await;
            }
        }
    }
}

// oracle: contract docs/JMUX-spec.md, the channels end with the connection that carries them
#[tokio::test]
async fn the_proxy_ends_with_its_peer_whatever_the_targets_do() {
    let (mut peer, task) = proxy_to(BrokenTarget { read_fails: false });
    send_message(&mut peer, open(1, 4096)).await;
    assert!(matches!(receive_message(&mut peer).await, Message::OpenSuccess(_)));

    drop(peer);

    timeout(TEST_TIMEOUT, task)
        .await
        .expect("the proxy outlived its peer")
        .expect("no panic")
        .expect("a clean end");
}

// oracle: contract docs/JMUX-spec.md, the packet size bounds a whole message, header included
#[tokio::test]
async fn a_packet_size_without_room_for_data_is_refused() {
    let (mut peer, _task) = proxy_to(BrokenTarget { read_fails: false });

    for size in [0, 7, 8] {
        send_message(&mut peer, open(1, size)).await;
        let message = receive_message(&mut peer).await;
        assert!(matches!(message, Message::OpenFailure(_)), "{size}: {message:?}");
    }

    send_message(&mut peer, open(1, 9)).await;
    assert!(matches!(receive_message(&mut peer).await, Message::OpenSuccess(_)));
}
