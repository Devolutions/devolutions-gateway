use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use jmux_proto::{Bytes, BytesMut, DistantChannelId, Header, LocalChannelId, Message, ReasonCode};
use jmux_proxy::{DestinationUrl, JmuxConfig, JmuxProxy, TrafficEvent};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, mpsc};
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

    // A target gets some time to close too.
    timeout(TEST_TIMEOUT * 2, task)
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

// oracle: JMUX-spec.md, each channel has its own window; the data sent here is far below the window the proxy gave.
#[tokio::test]
async fn a_target_that_stops_reading_leaves_the_other_channels_usable() {
    let (proxy_stream, peer_stream) = tokio::io::duplex(8192);
    let (proxy_reader, proxy_writer) = tokio::io::split(proxy_stream);
    let (mut peer_reader, mut peer_writer) = tokio::io::split(peer_stream);
    let proxy = JmuxProxy::new(Box::new(proxy_reader), Box::new(proxy_writer))
        .with_config(JmuxConfig::permissive())
        .with_target_connector_override(|destination| async move {
            let stalled = destination.host() == "stalled.example";
            let (target_stream, mut target_peer) = tokio::io::duplex(64);
            tokio::spawn(async move {
                if stalled {
                    core::future::pending::<()>().await;
                }
                let mut payload = [0; 4];
                target_peer.read_exact(&mut payload).await.expect("read target data");
                target_peer.write_all(&payload).await.expect("echo target data");
                core::future::pending::<()>().await;
            });
            Ok(Some(target_stream))
        });
    let _proxy_task = tokio::spawn(proxy.run());

    let mut channels = Vec::new();
    for (id, host) in [(7, "stalled.example"), (8, "healthy.example")] {
        let open = Message::open(LocalChannelId::from(id), 4096, DestinationUrl::new("tcp", host, 443));
        send_message(&mut peer_writer, open).await;
        let Message::OpenSuccess(open_success) = receive_message(&mut peer_reader).await else {
            panic!("expected OPEN SUCCESS");
        };
        assert!(open_success.initial_window_size > PACKETS * PAYLOAD);
        channels.push(DistantChannelId::from(open_success.sender_channel_id));
    }

    const PACKETS: u32 = 400;
    const PAYLOAD: u32 = 4000;
    let payload = Bytes::from(vec![0; usize::try_from(PAYLOAD).expect("small")]);
    timeout(TEST_TIMEOUT, async {
        for _ in 0..PACKETS {
            send_message(&mut peer_writer, Message::data(channels[0], payload.clone())).await;
        }
        send_message(
            &mut peer_writer,
            Message::data(channels[1], Bytes::from_static(b"ping")),
        )
        .await;
    })
    .await
    .expect("the tunnel stopped reading");

    loop {
        match receive_message(&mut peer_reader).await {
            Message::Data(data) => {
                assert_eq!(data.recipient_channel_id, 8);
                assert_eq!(data.transfer_data, b"ping"[..]);
                break;
            }
            Message::WindowAdjust(adjust) => assert_eq!(adjust.recipient_channel_id, 7),
            other => panic!("unexpected message: {other:?}"),
        }
    }
}

/// Opens a channel to a target that sends what it reads to the returned receiver, one permit of `reads` per KiB.
async fn open_slow_target() -> (
    tokio::io::ReadHalf<tokio::io::DuplexStream>,
    tokio::io::WriteHalf<tokio::io::DuplexStream>,
    DistantChannelId,
    u32,
    Arc<Semaphore>,
    mpsc::UnboundedReceiver<Vec<u8>>,
) {
    let reads = Arc::new(Semaphore::new(0));
    let (taken_tx, taken_rx) = mpsc::unbounded_channel();
    let (proxy_stream, peer_stream) = tokio::io::duplex(8192);
    let (proxy_reader, proxy_writer) = tokio::io::split(proxy_stream);
    let (mut peer_reader, mut peer_writer) = tokio::io::split(peer_stream);
    let target_reads = Arc::clone(&reads);
    let proxy = JmuxProxy::new(Box::new(proxy_reader), Box::new(proxy_writer))
        .with_config(JmuxConfig::permissive())
        .with_target_connector_override(move |_| {
            let (reads, taken_tx) = (Arc::clone(&target_reads), taken_tx.clone());
            async move {
                let (target_stream, mut target_peer) = tokio::io::duplex(1024);
                tokio::spawn(async move {
                    loop {
                        reads.acquire().await.expect("never closed").forget();
                        let mut block = vec![0; 1024];
                        let read = target_peer.read(&mut block).await.expect("read target data");
                        block.truncate(read);
                        if read == 0 || taken_tx.send(block).is_err() {
                            break;
                        }
                    }
                });
                Ok(Some(target_stream))
            }
        });
    tokio::spawn(proxy.run());

    let open = Message::open(
        LocalChannelId::from(7),
        4096,
        DestinationUrl::new("tcp", "slow.example", 443),
    );
    send_message(&mut peer_writer, open).await;
    let Message::OpenSuccess(open_success) = receive_message(&mut peer_reader).await else {
        panic!("expected OPEN SUCCESS");
    };
    (
        peer_reader,
        peer_writer,
        DistantChannelId::from(open_success.sender_channel_id),
        open_success.initial_window_size,
        reads,
        taken_rx,
    )
}

const SLOW_PAYLOAD: usize = 4000;

/// A payload no other packet has.
fn numbered_payload(index: usize) -> Bytes {
    let number = u32::try_from(index).expect("small").to_be_bytes();
    number.iter().copied().cycle().take(SLOW_PAYLOAD).collect()
}

// oracle: JMUX-spec.md, the window is what may be sent before it is adjusted; what the target did not take is in memory.
#[tokio::test]
async fn the_window_is_given_back_only_once_the_target_took_the_data() {
    let (mut peer_reader, mut peer_writer, channel, window, reads, _taken) = open_slow_target().await;
    assert_eq!(window, 4 * 1024 * 1024);

    let packets = usize::try_from(window).expect("small") / SLOW_PAYLOAD;
    for index in 0..packets {
        timeout(
            TEST_TIMEOUT,
            send_message(&mut peer_writer, Message::data(channel, numbered_payload(index))),
        )
        .await
        .expect("a whole window is accepted at once");
    }

    timeout(Duration::from_millis(300), receive_message(&mut peer_reader))
        .await
        .expect_err("the target took nothing");

    reads.add_permits(1024);
    let Message::WindowAdjust(adjust) = timeout(TEST_TIMEOUT, receive_message(&mut peer_reader))
        .await
        .expect("the target took 1 MiB")
    else {
        panic!("expected WINDOW ADJUST");
    };
    assert_eq!(adjust.recipient_channel_id, 7);
    assert!(adjust.window_adjustment <= 1024 * 1024 + 1024);
}

// oracle: JMUX-spec.md lets the receiver ignore the excess; this side keeps it, as its documentation says.
#[tokio::test]
async fn a_peer_that_exceeds_the_window_loses_nothing() {
    let (mut peer_reader, mut peer_writer, channel, window, reads, mut taken) = open_slow_target().await;
    let window = usize::try_from(window).expect("small");
    let packets = window * 2 / SLOW_PAYLOAD;
    let accepted = Arc::new(AtomicUsize::new(0));
    let sent = Arc::clone(&accepted);
    tokio::spawn(async move { while peer_reader.read_u8().await.is_ok() {} });
    let sender = tokio::spawn(async move {
        for index in 0..packets {
            send_message(&mut peer_writer, Message::data(channel, numbered_payload(index))).await;
            sent.fetch_add(SLOW_PAYLOAD, Ordering::SeqCst);
        }
        peer_writer
    });

    tokio::time::sleep(Duration::from_millis(500)).await;
    let held = accepted.load(Ordering::SeqCst);
    assert!(
        (window..window + 64 * 1024).contains(&held),
        "{held} bytes accepted for a window of {window}"
    );

    reads.add_permits(Semaphore::MAX_PERMITS);
    let expected = (0..packets).flat_map(numbered_payload).collect::<Vec<u8>>();
    let mut received = Vec::new();
    timeout(TEST_TIMEOUT, async {
        while received.len() < expected.len() {
            received.extend(taken.recv().await.expect("target data"));
        }
    })
    .await
    .expect("the data the target takes frees the tunnel");
    assert!(received == expected, "the target gets every byte, in order");
    let _peer_writer = sender.await.expect("sender");
}

type PeerReader = tokio::io::ReadHalf<tokio::io::DuplexStream>;
type PeerWriter = tokio::io::WriteHalf<tokio::io::DuplexStream>;

/// Opens a channel to a target that does not read yet, and sends it `payload`.
///
/// Returns the proxy, the target, and the JMUX peer.
async fn unread_channel(
    payload: &'static [u8],
) -> (
    tokio::task::JoinHandle<anyhow::Result<()>>,
    tokio::io::DuplexStream,
    (PeerReader, PeerWriter),
) {
    let (proxy_stream, peer_stream) = tokio::io::duplex(8192);
    let (proxy_reader, proxy_writer) = tokio::io::split(proxy_stream);
    let (mut peer_reader, mut peer_writer) = tokio::io::split(peer_stream);
    let (target_tx, mut target_rx) = mpsc::unbounded_channel();
    let proxy = JmuxProxy::new(Box::new(proxy_reader), Box::new(proxy_writer))
        .with_config(JmuxConfig::permissive())
        .with_target_connector_override(move |_| {
            let (target_stream, target_peer) = tokio::io::duplex(8);
            target_tx.send(target_peer).expect("hand over the target");
            async move { Ok(Some(target_stream)) }
        });
    let proxy_task = tokio::spawn(proxy.run());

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
    send_message(&mut peer_writer, Message::data(local_id, Bytes::from_static(payload))).await;
    // The proxy takes the data, and waits for the target.
    tokio::time::sleep(NO_EVENT_TIMEOUT).await;

    let target = target_rx.recv().await.expect("the target");
    (proxy_task, target, (peer_reader, peer_writer))
}

const PAYLOAD: &[u8] = b"more than the target holds unread";

/// What the target gets until its connection closes.
async fn read_to_end(mut target: tokio::io::DuplexStream) -> Vec<u8> {
    let mut received = Vec::new();
    timeout(TEST_TIMEOUT, target.read_to_end(&mut received))
        .await
        .expect("the connection to the target is still open")
        .expect("read what the target got");
    received
}

// oracle: a proxy that is stopped keeps no connection
#[tokio::test(start_paused = true)]
async fn stopping_the_proxy_closes_a_target_that_does_not_read() {
    let (proxy_task, target, _peer) = unread_channel(PAYLOAD).await;

    proxy_task.abort();
    let _ = proxy_task.await;
    tokio::time::sleep(NO_EVENT_TIMEOUT).await;

    // Only what the connection held already.
    assert_eq!(read_to_end(target).await, PAYLOAD[..8]);
}

// oracle: a tunnel without a peer is over
#[tokio::test(start_paused = true)]
async fn a_target_that_does_not_read_does_not_hold_a_closed_tunnel() {
    let (proxy_task, _target, peer) = unread_channel(PAYLOAD).await;

    drop(peer);

    timeout(Duration::from_secs(60), proxy_task)
        .await
        .expect("the proxy still runs")
        .expect("no panic")
        .expect("no failure");
}

// oracle: a slow target gets everything the peer sent before it left
#[tokio::test(start_paused = true)]
async fn a_slow_target_gets_what_was_sent_before_the_tunnel_closed() {
    let (proxy_task, mut target, peer) = unread_channel(PAYLOAD).await;

    drop(peer);

    let mut received = Vec::new();
    loop {
        // Longer in total than what a target that takes nothing gets.
        tokio::time::sleep(Duration::from_secs(20)).await;
        let mut part = [0; 8];
        match timeout(TEST_TIMEOUT, target.read(&mut part))
            .await
            .expect("read")
            .expect("read")
        {
            0 => break,
            n => received.extend_from_slice(&part[..n]),
        }
    }
    assert_eq!(received, PAYLOAD);
    timeout(TEST_TIMEOUT, proxy_task)
        .await
        .expect("the proxy still runs")
        .expect("no panic")
        .expect("no failure");
}
