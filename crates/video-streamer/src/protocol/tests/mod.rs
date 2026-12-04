use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Context as _;
use bytes::Bytes;
use futures_util::{Sink, Stream, StreamExt as _, stream};
use tokio::sync::{mpsc, oneshot};

use super::message::{ClientMessage, ServerMessage, decode_client_message};
use super::segments::SessionSegments;
use super::transport::CodecTransport;
use super::*;
use crate::normalizer::{SegmentEvent, SegmentInfo};
use crate::session::{RecordingEvent, ShadowProtocolVersion};

struct ChannelTransport {
    incoming: mpsc::UnboundedReceiver<Result<Bytes, std::io::Error>>,
    outgoing: mpsc::UnboundedSender<Bytes>,
}

struct ClientSender(mpsc::UnboundedSender<Result<Bytes, std::io::Error>>);

impl ClientSender {
    fn send(&self, message: Bytes) -> Result<(), mpsc::error::SendError<Result<Bytes, std::io::Error>>> {
        self.0.send(Ok(message))
    }

    fn send_error(&self, error: std::io::Error) -> Result<(), mpsc::error::SendError<Result<Bytes, std::io::Error>>> {
        self.0.send(Err(error))
    }
}

impl Stream for ChannelTransport {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.incoming.poll_recv(cx)
    }
}

impl Sink<Bytes> for ChannelTransport {
    type Error = std::io::Error;

    fn poll_ready(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn start_send(self: Pin<&mut Self>, message: Bytes) -> Result<(), Self::Error> {
        self.outgoing
            .send(message)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "test receiver closed"))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}

fn channel_transport() -> (ChannelTransport, ClientSender, mpsc::UnboundedReceiver<Bytes>) {
    let (client_sender, incoming) = mpsc::unbounded_channel();
    let (outgoing, client_receiver) = mpsc::unbounded_channel();
    (
        ChannelTransport { incoming, outgoing },
        ClientSender(client_sender),
        client_receiver,
    )
}

async fn receive_response(receiver: &mut mpsc::UnboundedReceiver<Bytes>) -> Bytes {
    tokio::time::timeout(Duration::from_secs(1), receiver.recv())
        .await
        .expect("timed out waiting for server response")
        .expect("server response channel closed")
}

/// Keeps the test sources readable: a source is the closure that starts it.
fn recording_source<F>(start: F) -> F {
    start
}

fn spawn_v2_session<F, Fut, S>(transport: ChannelTransport, source: F) -> tokio::task::JoinHandle<anyhow::Result<()>>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = anyhow::Result<S>> + Send + 'static,
    S: Stream<Item = anyhow::Result<RecordingEvent>> + Send + 'static,
{
    tokio::spawn(stream_segments(
        transport,
        source,
        SessionConfig::default(),
        ShadowProtocolVersion::V2,
    ))
}

fn segment_source(events: impl IntoIterator<Item = anyhow::Result<SegmentEvent>>) -> Vec<anyhow::Result<SegmentEvent>> {
    events.into_iter().collect()
}

async fn stream_segment_source<T, E, S>(transport: T, source: S) -> anyhow::Result<()>
where
    T: Stream<Item = Result<Bytes, E>> + Sink<Bytes, Error = E> + Unpin,
    E: Error + Send + Sync + 'static,
    S: Stream<Item = anyhow::Result<SegmentEvent>> + Send + 'static,
{
    stream_versioned_segment_source(transport, source, ShadowProtocolVersion::V2).await
}

async fn stream_versioned_segment_source<T, E, S>(
    transport: T,
    source: S,
    version: ShadowProtocolVersion,
) -> anyhow::Result<()>
where
    T: Stream<Item = Result<Bytes, E>> + Sink<Bytes, Error = E> + Unpin,
    E: Error + Send + Sync + 'static,
    S: Stream<Item = anyhow::Result<SegmentEvent>> + Send + 'static,
{
    let mut transport = CodecTransport::new(transport);
    let mut segments = SessionSegments::new(crate::normalizer::test_session(source), version);
    receive_expected_request(&mut transport, ClientMessage::Start)
        .await?
        .ok_or_else(|| anyhow::anyhow!("test transport closed before Start"))?;

    let stream_result = run_started_session(&mut transport, &mut segments).await;
    let shutdown_result = segments.into_inner().shutdown().await;

    match (stream_result, shutdown_result) {
        (Err(error), _) => Err(error),
        (Ok(()), Err(error)) => Err(error),
        (Ok(()), Ok(())) => Ok(()),
    }
}

struct DropSignal(Option<oneshot::Sender<()>>);

impl Drop for DropSignal {
    fn drop(&mut self) {
        if let Some(sender) = self.0.take() {
            let _ = sender.send(());
        }
    }
}

#[tokio::test]
async fn invalid_initial_request_does_not_start_or_poll_source() {
    let start_calls = Arc::new(AtomicUsize::new(0));
    let poll_calls = Arc::new(AtomicUsize::new(0));
    let source = {
        let start_calls = Arc::clone(&start_calls);
        let poll_calls = Arc::clone(&poll_calls);
        recording_source(move || {
            start_calls.fetch_add(1, Ordering::SeqCst);
            async move {
                Ok::<_, anyhow::Error>(stream::poll_fn(move |_cx| {
                    poll_calls.fetch_add(1, Ordering::SeqCst);
                    Poll::Pending
                }))
            }
        })
    };
    let (transport, client_sender, mut client_receiver) = channel_transport();
    client_sender
        .send(Bytes::from_static(b"\x01"))
        .expect("send invalid initial Pull");
    let task = spawn_v2_session(transport, source);

    assert_eq!(receive_response(&mut client_receiver).await[0], 2);
    assert!(task.await.expect("stream task panicked").is_err());
    assert_eq!(start_calls.load(Ordering::SeqCst), 0);
    assert_eq!(poll_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn undecodable_request_while_idle_sends_one_error() {
    let source =
        recording_source(|| async { Ok::<_, anyhow::Error>(stream::empty::<anyhow::Result<RecordingEvent>>()) });
    let (transport, client_sender, mut client_receiver) = channel_transport();
    client_sender
        .send(Bytes::from_static(b"\x00\x01"))
        .expect("send undecodable request");
    let task = spawn_v2_session(transport, source);

    assert_eq!(receive_response(&mut client_receiver).await[0], 2);
    assert!(task.await.expect("stream task panicked").is_err());
    assert!(client_receiver.try_recv().is_err());
}

#[tokio::test]
async fn transport_error_while_idle_returns_without_response() {
    let source =
        recording_source(|| async { Ok::<_, anyhow::Error>(stream::empty::<anyhow::Result<RecordingEvent>>()) });
    let (transport, client_sender, mut client_receiver) = channel_transport();
    client_sender
        .send_error(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "transport failed",
        ))
        .expect("send transport error");
    let task = spawn_v2_session(transport, source);

    assert!(task.await.expect("stream task panicked").is_err());
    assert!(client_receiver.try_recv().is_err());
}

#[tokio::test]
async fn valid_start_launches_source_before_polling_the_underlying_source() {
    let start_calls = Arc::new(AtomicUsize::new(0));
    let (polled_sender, polled_receiver) = oneshot::channel();
    let (release_sender, mut release_receiver) = oneshot::channel();
    let (dropped_sender, dropped_receiver) = oneshot::channel();
    let source = {
        let start_calls = Arc::clone(&start_calls);
        recording_source(move || {
            start_calls.fetch_add(1, Ordering::SeqCst);
            async move {
                let drop_signal = DropSignal(Some(dropped_sender));
                let mut polled_sender = Some(polled_sender);
                let mut emitted = false;
                Ok::<_, anyhow::Error>(stream::poll_fn(move |cx| {
                    let _ = &drop_signal;
                    if let Some(sender) = polled_sender.take() {
                        let _ = sender.send(());
                    }
                    if emitted {
                        return Poll::Ready(None);
                    }
                    match Pin::new(&mut release_receiver).poll(cx) {
                        Poll::Ready(_) => {
                            emitted = true;
                            Poll::Ready(Some(Ok(RecordingEvent::SessionEnded)))
                        }
                        Poll::Pending => Poll::Pending,
                    }
                }))
            }
        })
    };
    let (transport, client_sender, mut client_receiver) = channel_transport();
    let task = spawn_v2_session(transport, source);

    assert_eq!(start_calls.load(Ordering::SeqCst), 0);
    client_sender.send(Bytes::from_static(b"\x00")).expect("send Start");
    assert_eq!(
        receive_response(&mut client_receiver).await,
        Bytes::from_static(b"\x01{\"codec\":\"vp8\"}")
    );
    polled_receiver.await.expect("underlying source was polled");
    assert_eq!(start_calls.load(Ordering::SeqCst), 1);

    client_sender.send(Bytes::from_static(b"\x01")).expect("send Pull");
    release_sender.send(()).expect("release source");
    assert_eq!(
        receive_response(&mut client_receiver).await,
        Bytes::from_static(b"\x03")
    );
    task.await
        .expect("stream task panicked")
        .expect("stream session failed");
    dropped_receiver.await.expect("running source was dropped");
}

#[tokio::test]
async fn aborting_running_session_drops_source() {
    let (polled_sender, polled_receiver) = oneshot::channel();
    let (dropped_sender, dropped_receiver) = oneshot::channel();
    let source = recording_source(move || async move {
        let drop_signal = DropSignal(Some(dropped_sender));
        let mut polled_sender = Some(polled_sender);
        Ok::<_, anyhow::Error>(stream::poll_fn(move |_cx| {
            let _ = &drop_signal;
            if let Some(sender) = polled_sender.take() {
                let _ = sender.send(());
            }
            Poll::Pending
        }))
    });
    let (transport, client_sender, _client_receiver) = channel_transport();
    let task = spawn_v2_session(transport, source);

    client_sender.send(Bytes::from_static(b"\x00")).expect("send Start");
    polled_receiver.await.expect("underlying source was polled");
    task.abort();
    assert!(task.await.expect_err("aborted stream must not finish").is_cancelled());
    dropped_receiver.await.expect("running source was dropped");
}

#[tokio::test]
async fn disconnect_before_start_does_not_start_source() {
    let start_calls = Arc::new(AtomicUsize::new(0));
    let source = {
        let start_calls = Arc::clone(&start_calls);
        recording_source(move || {
            start_calls.fetch_add(1, Ordering::SeqCst);
            async { Ok::<_, anyhow::Error>(stream::empty::<anyhow::Result<RecordingEvent>>()) }
        })
    };
    let (transport, client_sender, _client_receiver) = channel_transport();
    drop(client_sender);
    let task = spawn_v2_session(transport, source);

    task.await
        .expect("stream task panicked")
        .expect("disconnect should end the stream cleanly");
    assert_eq!(start_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn pull_sent_during_launch_is_unread_after_stream_end() {
    let (started_sender, started_receiver) = oneshot::channel();
    let (release_sender, release_receiver) = oneshot::channel();
    let source = recording_source(move || async move {
        started_sender.send(()).expect("signal startup");
        release_receiver.await.expect("release startup");
        Ok::<_, anyhow::Error>(stream::iter([Ok(RecordingEvent::SessionEnded)]))
    });
    let (transport, client_sender, mut client_receiver) = channel_transport();
    let task = spawn_v2_session(transport, source);

    client_sender.send(Bytes::from_static(b"\x00")).expect("send Start");
    client_sender
        .send(Bytes::from_static(b"\x01"))
        .expect("send unread Pull");
    started_receiver.await.expect("startup was polled");
    assert!(
        client_receiver.try_recv().is_err(),
        "launch must not respond before the source is ready"
    );
    release_sender.send(()).expect("release startup");

    assert_eq!(
        receive_response(&mut client_receiver).await,
        Bytes::from_static(b"\x01{\"codec\":\"vp8\"}")
    );
    assert_eq!(
        receive_response(&mut client_receiver).await,
        Bytes::from_static(b"\x03")
    );
    task.await
        .expect("stream task panicked")
        .expect("stream session failed");
    assert_eq!(client_receiver.recv().await, None);
}

#[tokio::test]
async fn startup_failure_rejects_the_accepted_start_only() {
    let (started_sender, started_receiver) = oneshot::channel();
    let (release_sender, release_receiver) = oneshot::channel();
    let source = recording_source(move || async move {
        started_sender.send(()).expect("signal startup");
        release_receiver.await.expect("release startup");
        Err::<stream::Empty<anyhow::Result<RecordingEvent>>, _>(anyhow::anyhow!("startup failed"))
    });
    let (transport, client_sender, mut client_receiver) = channel_transport();
    let task = spawn_v2_session(transport, source);

    client_sender.send(Bytes::from_static(b"\x00")).expect("send Start");
    client_sender
        .send(Bytes::from_static(b"\x01"))
        .expect("send unread Pull");
    started_receiver.await.expect("startup was polled");
    release_sender.send(()).expect("release startup");

    assert_eq!(receive_response(&mut client_receiver).await[0], 2);
    assert!(
        client_receiver.try_recv().is_err(),
        "unread Pull must not receive a startup error"
    );
    assert!(task.await.expect("stream task panicked").is_err());
    assert_eq!(client_receiver.recv().await, None);
}

#[tokio::test]
async fn abort_during_startup_drops_pending_source() {
    let (dropped_sender, dropped_receiver) = oneshot::channel();
    let (started_sender, started_receiver) = oneshot::channel();
    let source = recording_source(move || async move {
        let _drop_signal = DropSignal(Some(dropped_sender));
        started_sender.send(()).expect("signal startup");
        futures_util::future::pending::<()>().await;
        Ok::<_, anyhow::Error>(stream::empty::<anyhow::Result<RecordingEvent>>())
    });
    let (transport, client_sender, _client_receiver) = channel_transport();
    let task = spawn_v2_session(transport, source);

    client_sender.send(Bytes::from_static(b"\x00")).expect("send Start");
    started_receiver.await.expect("startup was polled");
    task.abort();
    assert!(task.await.expect_err("aborted stream must not finish").is_cancelled());
    dropped_receiver.await.expect("pending source was dropped");
}

#[test]
fn client_messages_require_one_complete_transport_message() {
    assert_eq!(
        decode_client_message(b"\x00").expect("decode start"),
        ClientMessage::Start
    );
    assert_eq!(
        decode_client_message(b"\x01").expect("decode pull"),
        ClientMessage::Pull
    );
    assert_eq!(
        decode_client_message(b"\x02").expect("decode pull or key frame"),
        ClientMessage::PullOrKeyFrame
    );
    assert!(decode_client_message(b"\x03").is_err());
    assert!(decode_client_message(b"\x00\x01").is_err());
    assert!(decode_client_message(b"").is_err());
}

#[tokio::test]
async fn multi_segment_protocol_transcript_is_stable() {
    let source = segment_source([
        Ok(SegmentEvent::Begin(SegmentInfo {
            sequence: 0,
            width: 640,
            height: 480,
        })),
        Ok(SegmentEvent::Data(Bytes::from_static(b"first"))),
        Ok(SegmentEvent::End),
        Ok(SegmentEvent::Begin(SegmentInfo {
            sequence: 1,
            width: 800,
            height: 600,
        })),
        Ok(SegmentEvent::Data(Bytes::from_static(b"second"))),
        Ok(SegmentEvent::End),
    ]);
    let (transport, client_sender, mut client_receiver) = channel_transport();
    let task = tokio::spawn(stream_segment_source(transport, stream::iter(source)));

    client_sender.send(Bytes::from_static(b"\x00")).expect("send Start");
    assert_eq!(
        receive_response(&mut client_receiver).await,
        Bytes::from_static(b"\x01{\"codec\":\"vp8\"}")
    );

    for expected in [
        Bytes::from_static(b"\x00first"),
        Bytes::from_static(b"\x04{\"codec\":\"vp8\"}"),
        Bytes::from_static(b"\x00second"),
        Bytes::from_static(b"\x03"),
    ] {
        client_sender.send(Bytes::from_static(b"\x01")).expect("send Pull");
        assert_eq!(receive_response(&mut client_receiver).await, expected);
    }

    task.await
        .expect("stream task panicked")
        .expect("stream session failed");
}

#[derive(Debug, Eq, PartialEq)]
enum V1ServerMessage {
    Chunk(Vec<u8>),
    Metadata(String),
    Error(String),
    StreamEnded,
}

/// Decodes a server message the way V1 clients do: any type code other than 0-3 is fatal.
fn decode_v1_server_message(message: &[u8]) -> anyhow::Result<V1ServerMessage> {
    let (&type_code, payload) = message.split_first().context("empty server message")?;
    let text = |payload: &[u8]| String::from_utf8(payload.to_vec()).context("invalid UTF-8 payload");
    match type_code {
        0 => Ok(V1ServerMessage::Chunk(payload.to_vec())),
        1 => Ok(V1ServerMessage::Metadata(text(payload)?)),
        2 => Ok(V1ServerMessage::Error(text(payload)?)),
        3 => {
            anyhow::ensure!(payload.is_empty(), "invalid stream-ended message");
            Ok(V1ServerMessage::StreamEnded)
        }
        _ => anyhow::bail!("unknown server message type {type_code}"),
    }
}

fn two_segment_source() -> Vec<anyhow::Result<SegmentEvent>> {
    segment_source([
        Ok(SegmentEvent::Begin(SegmentInfo {
            sequence: 0,
            width: 640,
            height: 480,
        })),
        Ok(SegmentEvent::Data(Bytes::from_static(b"first"))),
        Ok(SegmentEvent::End),
        Ok(SegmentEvent::Begin(SegmentInfo {
            sequence: 1,
            width: 800,
            height: 600,
        })),
        Ok(SegmentEvent::Data(Bytes::from_static(b"second"))),
        Ok(SegmentEvent::End),
    ])
}

#[tokio::test]
async fn v1_transcript_ends_at_the_first_segment_boundary() {
    let (transport, client_sender, mut client_receiver) = channel_transport();
    let task = tokio::spawn(stream_versioned_segment_source(
        transport,
        stream::iter(two_segment_source()),
        ShadowProtocolVersion::V1,
    ));

    client_sender.send(Bytes::from_static(b"\x00")).expect("send Start");
    let mut transcript = vec![receive_response(&mut client_receiver).await];
    for _ in 0..2 {
        client_sender.send(Bytes::from_static(b"\x01")).expect("send Pull");
        transcript.push(receive_response(&mut client_receiver).await);
    }
    task.await
        .expect("stream task panicked")
        .expect("stream session failed");

    let decoded = transcript
        .iter()
        .map(|message| decode_v1_server_message(message))
        .collect::<anyhow::Result<Vec<_>>>()
        .expect("V1 clients decode every message");
    assert_eq!(
        decoded,
        [
            V1ServerMessage::Metadata(r#"{"codec":"vp8"}"#.to_owned()),
            V1ServerMessage::Chunk(b"first".to_vec()),
            V1ServerMessage::StreamEnded,
        ]
    );
    assert!(client_receiver.recv().await.is_none(), "no message after StreamEnded");
}

#[tokio::test]
async fn v1_transcript_without_segments_ends_after_metadata() {
    let (transport, client_sender, mut client_receiver) = channel_transport();
    let task = tokio::spawn(stream_versioned_segment_source(
        transport,
        stream::iter(segment_source([])),
        ShadowProtocolVersion::V1,
    ));

    client_sender.send(Bytes::from_static(b"\x00")).expect("send Start");
    let metadata = receive_response(&mut client_receiver).await;
    client_sender.send(Bytes::from_static(b"\x01")).expect("send Pull");
    let end = receive_response(&mut client_receiver).await;
    task.await
        .expect("stream task panicked")
        .expect("stream session failed");

    assert_eq!(
        [&metadata, &end].map(|message| decode_v1_server_message(message).expect("V1 clients decode it")),
        [
            V1ServerMessage::Metadata(r#"{"codec":"vp8"}"#.to_owned()),
            V1ServerMessage::StreamEnded,
        ]
    );
}

#[tokio::test]
async fn v1_failure_inside_a_segment_sends_error_without_stream_end() {
    let (transport, client_sender, mut client_receiver) = channel_transport();
    let source = segment_source([
        Ok(SegmentEvent::Begin(SegmentInfo {
            sequence: 0,
            width: 640,
            height: 480,
        })),
        Ok(SegmentEvent::Data(Bytes::from_static(b"first"))),
        Err(anyhow::anyhow!("test segment failure")),
    ]);
    let task = tokio::spawn(stream_versioned_segment_source(
        transport,
        stream::iter(source),
        ShadowProtocolVersion::V1,
    ));

    client_sender.send(Bytes::from_static(b"\x00")).expect("send Start");
    let mut transcript = vec![receive_response(&mut client_receiver).await];
    for _ in 0..2 {
        client_sender.send(Bytes::from_static(b"\x01")).expect("send Pull");
        transcript.push(receive_response(&mut client_receiver).await);
    }
    assert!(task.await.expect("stream task panicked").is_err());
    assert_eq!(
        client_receiver.recv().await,
        None,
        "error must not be followed by StreamEnded"
    );

    let decoded = transcript
        .iter()
        .map(|message| decode_v1_server_message(message))
        .collect::<anyhow::Result<Vec<_>>>()
        .expect("V1 clients decode every message");
    assert_eq!(
        decoded,
        [
            V1ServerMessage::Metadata(r#"{"codec":"vp8"}"#.to_owned()),
            V1ServerMessage::Chunk(b"first".to_vec()),
            V1ServerMessage::Error(r#"{"error":"UnexpectedError"}"#.to_owned()),
        ]
    );
}

#[tokio::test]
async fn v1_segments_refuse_to_continue_after_the_stream_ended() {
    let mut segments = SessionSegments::new(stream::iter(two_segment_source()), ShadowProtocolVersion::V1);

    assert_eq!(
        segments.next().await.expect("first data"),
        ServerMessage::Chunk(Bytes::from_static(b"first"))
    );
    assert_eq!(segments.next().await.expect("stream end"), ServerMessage::StreamEnded);
    assert!(segments.next().await.is_err());
}

#[tokio::test]
async fn buffered_pulls_are_served_in_order() {
    let (transport, client_sender, mut client_receiver) = channel_transport();
    let source = segment_source([
        Ok(SegmentEvent::Begin(SegmentInfo {
            sequence: 0,
            width: 640,
            height: 480,
        })),
        Ok(SegmentEvent::Data(Bytes::from_static(b"first"))),
        Ok(SegmentEvent::Data(Bytes::from_static(b"second"))),
        Ok(SegmentEvent::End),
    ]);
    client_sender.send(Bytes::from_static(b"\x00")).expect("send Start");
    for _ in 0..3 {
        client_sender.send(Bytes::from_static(b"\x01")).expect("send Pull");
    }
    let task = tokio::spawn(stream_segment_source(transport, stream::iter(source)));

    assert_eq!(receive_response(&mut client_receiver).await[0], 1);
    assert_eq!(
        receive_response(&mut client_receiver).await,
        Bytes::from_static(b"\x00first")
    );
    assert_eq!(
        receive_response(&mut client_receiver).await,
        Bytes::from_static(b"\x00second")
    );
    assert_eq!(
        receive_response(&mut client_receiver).await,
        Bytes::from_static(b"\x03")
    );
    task.await
        .expect("stream task panicked")
        .expect("stream session failed");
}

#[tokio::test]
async fn buffered_pull_is_read_after_the_current_media_response() {
    let (media_waiting_sender, media_waiting_receiver) = oneshot::channel();
    let (media_release_sender, media_release_receiver) = oneshot::channel();
    let source = stream::iter([Ok(SegmentEvent::Begin(SegmentInfo {
        sequence: 0,
        width: 640,
        height: 480,
    }))])
    .chain(stream::once(async move {
        media_waiting_sender.send(()).expect("signal pending media");
        media_release_receiver.await.expect("release media");
        Ok(SegmentEvent::Data(Bytes::from_static(b"chunk")))
    }))
    .chain(stream::iter([Ok(SegmentEvent::End)]));
    let (transport, client_sender, mut client_receiver) = channel_transport();
    client_sender.send(Bytes::from_static(b"\x00")).expect("send Start");
    let task = tokio::spawn(stream_segment_source(transport, source));

    assert_eq!(receive_response(&mut client_receiver).await[0], 1);
    client_sender.send(Bytes::from_static(b"\x01")).expect("send Pull");
    media_waiting_receiver.await.expect("media was polled");
    client_sender
        .send(Bytes::from_static(b"\x01"))
        .expect("send buffered Pull");
    assert!(client_receiver.try_recv().is_err());
    media_release_sender.send(()).expect("release media");
    assert_eq!(
        receive_response(&mut client_receiver).await,
        Bytes::from_static(b"\x00chunk")
    );
    assert_eq!(
        receive_response(&mut client_receiver).await,
        Bytes::from_static(b"\x03")
    );
    task.await
        .expect("stream task panicked")
        .expect("stream session failed");
}

#[tokio::test]
async fn stream_end_answers_current_request_only() {
    let (transport, client_sender, mut client_receiver) = channel_transport();
    client_sender.send(Bytes::from_static(b"\x00")).expect("send Start");
    client_sender
        .send(Bytes::from_static(b"\x01"))
        .expect("send unread Pull");
    let source = stream::empty::<anyhow::Result<SegmentEvent>>();
    let task = tokio::spawn(stream_segment_source(transport, source));

    assert_eq!(
        receive_response(&mut client_receiver).await,
        Bytes::from_static(b"\x01{\"codec\":\"vp8\"}")
    );
    assert_eq!(
        receive_response(&mut client_receiver).await,
        Bytes::from_static(b"\x03")
    );
    task.await
        .expect("stream task panicked")
        .expect("stream session failed");
    assert_eq!(client_receiver.recv().await, None);
}

#[tokio::test]
async fn each_request_receives_exactly_one_response() {
    let (transport, client_sender, mut client_receiver) = channel_transport();
    let source = segment_source([
        Ok(SegmentEvent::Begin(SegmentInfo {
            sequence: 0,
            width: 640,
            height: 480,
        })),
        Ok(SegmentEvent::Data(Bytes::from_static(b"chunk"))),
        Ok(SegmentEvent::End),
    ]);
    let task = tokio::spawn(stream_segment_source(transport, stream::iter(source)));

    client_sender.send(Bytes::from_static(b"\x00")).expect("send Start");
    assert_eq!(receive_response(&mut client_receiver).await[0], 1);
    assert!(
        client_receiver.try_recv().is_err(),
        "server sent a response without another request"
    );

    client_sender
        .send(Bytes::from_static(b"\x01"))
        .expect("send first Pull");
    assert_eq!(
        receive_response(&mut client_receiver).await,
        Bytes::from_static(b"\x00chunk")
    );
    assert!(
        client_receiver.try_recv().is_err(),
        "server sent a response without another request"
    );

    client_sender
        .send(Bytes::from_static(b"\x01"))
        .expect("send final Pull");
    assert_eq!(
        receive_response(&mut client_receiver).await,
        Bytes::from_static(b"\x03")
    );
    task.await
        .expect("stream task panicked")
        .expect("stream session failed");
}

#[tokio::test]
async fn segment_failure_sends_one_error_for_the_current_request() {
    let (transport, client_sender, mut client_receiver) = channel_transport();
    let source = segment_source([Err(anyhow::anyhow!("test segment failure"))]);
    let task = tokio::spawn(stream_segment_source(transport, stream::iter(source)));

    client_sender.send(Bytes::from_static(b"\x00")).expect("send Start");
    client_sender
        .send(Bytes::from_static(b"\x01"))
        .expect("send unread Pull");
    assert_eq!(
        receive_response(&mut client_receiver).await,
        Bytes::from_static(b"\x01{\"codec\":\"vp8\"}")
    );
    let response = receive_response(&mut client_receiver).await;
    assert_eq!(response[0], 2);
    assert!(task.await.expect("stream task panicked").is_err());
    assert_eq!(
        client_receiver.recv().await,
        None,
        "error must not be followed by StreamEnded"
    );
}

/// What reaches the server while the media for the current Pull is still pending.
#[derive(Clone, Copy, Debug)]
enum Interruption {
    UndecodableRequest,
    StartInRunningState,
    TransportError,
    Disconnect,
}

#[tokio::test]
async fn interruptions_wait_for_the_current_media_response() {
    for interruption in [
        Interruption::UndecodableRequest,
        Interruption::StartInRunningState,
        Interruption::TransportError,
        Interruption::Disconnect,
    ] {
        let (media_waiting_sender, media_waiting_receiver) = oneshot::channel();
        let (media_release_sender, media_release_receiver) = oneshot::channel();
        let source = stream::iter([Ok(SegmentEvent::Begin(SegmentInfo {
            sequence: 0,
            width: 640,
            height: 480,
        }))])
        .chain(stream::once(async move {
            media_waiting_sender.send(()).expect("signal pending media");
            media_release_receiver.await.expect("release media");
            Ok(SegmentEvent::Data(Bytes::from_static(b"chunk")))
        }))
        .chain(stream::pending());
        let (transport, client_sender, mut client_receiver) = channel_transport();
        let task = tokio::spawn(stream_segment_source(transport, source));

        client_sender.send(Bytes::from_static(b"\x00")).expect("send Start");
        assert_eq!(
            receive_response(&mut client_receiver).await,
            Bytes::from_static(b"\x01{\"codec\":\"vp8\"}")
        );
        client_sender.send(Bytes::from_static(b"\x01")).expect("send Pull");
        media_waiting_receiver.await.expect("media was polled");

        match interruption {
            Interruption::UndecodableRequest => {
                client_sender.send(Bytes::from_static(b"\xFF")).expect("send request");
                client_sender
                    .send(Bytes::from_static(b"\x01"))
                    .expect("send unread Pull");
            }
            Interruption::StartInRunningState => {
                client_sender.send(Bytes::from_static(b"\x00")).expect("send request");
                client_sender
                    .send(Bytes::from_static(b"\x01"))
                    .expect("send unread Pull");
            }
            Interruption::TransportError => client_sender
                .send_error(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "transport failed",
                ))
                .expect("send transport error"),
            Interruption::Disconnect => drop(client_sender),
        }
        assert!(client_receiver.try_recv().is_err(), "{interruption:?}: answered early");
        media_release_sender.send(()).expect("release media");

        assert_eq!(
            receive_response(&mut client_receiver).await,
            Bytes::from_static(b"\x00chunk"),
            "{interruption:?}"
        );
        let result = task.await.expect("stream task panicked");
        match interruption {
            Interruption::UndecodableRequest | Interruption::StartInRunningState => {
                // Only the bad request is rejected; the Pull queued after it is never read.
                assert_eq!(receive_response(&mut client_receiver).await[0], 2, "{interruption:?}");
                assert!(result.is_err(), "{interruption:?}");
            }
            Interruption::TransportError => assert!(result.is_err(), "{interruption:?}"),
            Interruption::Disconnect => result.expect("disconnect should end the stream cleanly"),
        }
        assert_eq!(client_receiver.recv().await, None, "{interruption:?}");
    }
}

#[tokio::test]
async fn non_contiguous_segment_sequences_are_rejected() {
    let first_is_not_zero = vec![Ok(SegmentEvent::Begin(SegmentInfo {
        sequence: 1,
        width: 640,
        height: 480,
    }))];
    let gap = vec![
        Ok(SegmentEvent::Begin(SegmentInfo {
            sequence: 0,
            width: 640,
            height: 480,
        })),
        Ok(SegmentEvent::End),
        Ok(SegmentEvent::Begin(SegmentInfo {
            sequence: 2,
            width: 800,
            height: 600,
        })),
    ];

    for events in [first_is_not_zero, gap] {
        let mut segments = SessionSegments::new(stream::iter(events), ShadowProtocolVersion::V2);

        let error = segments.next().await.expect_err("non-contiguous sequence must fail");

        assert!(
            format!("{error:#}").contains("segment sequence is not contiguous"),
            "{error:#}"
        );
    }
}

fn spawn_v3_session<S>(
    transport: ChannelTransport,
    source: S,
) -> (tokio::task::JoinHandle<anyhow::Result<()>>, mpsc::Receiver<()>)
where
    S: Stream<Item = anyhow::Result<SegmentEvent>> + Send + 'static,
{
    spawn_v3_session_with(transport, source, |_| {})
}

fn spawn_v3_session_with<S>(
    transport: ChannelTransport,
    source: S,
    prepare: impl FnOnce(&NormalizedSession),
) -> (tokio::task::JoinHandle<anyhow::Result<()>>, mpsc::Receiver<()>)
where
    S: Stream<Item = anyhow::Result<SegmentEvent>> + Send + 'static,
{
    let (session, key_frame_requests) = crate::normalizer::test_session_with_requests(source);
    prepare(&session);
    let task = tokio::spawn(async move {
        let mut transport = CodecTransport::new(transport);
        let mut segments = SessionSegments::new(session, ShadowProtocolVersion::V3);
        receive_expected_request(&mut transport, ClientMessage::Start)
            .await?
            .context("test transport closed before Start")?;
        let stream_result = run_started_session(&mut transport, &mut segments).await;
        let shutdown_result = segments.into_inner().shutdown().await;
        stream_result.and(shutdown_result)
    });
    (task, key_frame_requests)
}

fn first_segment_begin() -> anyhow::Result<SegmentEvent> {
    Ok(SegmentEvent::Begin(SegmentInfo {
        sequence: 0,
        width: 640,
        height: 480,
    }))
}

async fn start_and_send_pull_or_key_frame(
    client_sender: &ClientSender,
    client_receiver: &mut mpsc::UnboundedReceiver<Bytes>,
) {
    client_sender.send(Bytes::from_static(b"\x00")).expect("send Start");
    receive_response(client_receiver).await;
    client_sender
        .send(Bytes::from_static(b"\x02"))
        .expect("send PullOrKeyFrame");
}

async fn receive_key_frame_request(key_frame_requests: &mut mpsc::Receiver<()>) {
    tokio::time::timeout(Duration::from_secs(1), key_frame_requests.recv())
        .await
        .expect("timed out waiting for a key-frame request")
        .expect("key-frame request channel closed");
}

// oracle: intent devolutions-gateway/src/streaming.intent.md §synthetic-key-frames
#[tokio::test]
async fn v2_rejects_pull_or_key_frame() {
    let source = stream::iter([first_segment_begin()]).chain(stream::pending());
    let (transport, client_sender, mut client_receiver) = channel_transport();
    let task = tokio::spawn(stream_versioned_segment_source(
        transport,
        source,
        ShadowProtocolVersion::V2,
    ));

    start_and_send_pull_or_key_frame(&client_sender, &mut client_receiver).await;

    assert_eq!(
        receive_response(&mut client_receiver).await,
        Bytes::from_static(b"\x02{\"error\":\"UnexpectedError\"}")
    );
    assert!(task.await.expect("stream task panicked").is_err());
}

// oracle: intent devolutions-gateway/src/streaming.intent.md §synthetic-key-frames
#[tokio::test]
async fn pull_or_key_frame_answers_with_ready_data_first() {
    let source = stream::iter([
        first_segment_begin(),
        Ok(SegmentEvent::Data(Bytes::from_static(b"new"))),
    ])
    .chain(stream::pending());
    let (transport, client_sender, mut client_receiver) = channel_transport();
    let (task, mut key_frame_requests) = spawn_v3_session(transport, source);

    start_and_send_pull_or_key_frame(&client_sender, &mut client_receiver).await;

    assert_eq!(
        receive_response(&mut client_receiver).await,
        Bytes::from_static(b"\x00new")
    );
    assert!(key_frame_requests.try_recv().is_err(), "ready data needs no key frame");
    task.abort();
}

// oracle: intent devolutions-gateway/src/streaming.intent.md §synthetic-key-frames
#[tokio::test]
async fn pull_or_key_frame_asks_for_a_key_frame_when_nothing_is_ready() {
    let (source_sender, mut source_receiver) = mpsc::unbounded_channel();
    source_sender.send(first_segment_begin()).expect("queue segment begin");
    let source = stream::poll_fn(move |cx| source_receiver.poll_recv(cx));
    let (transport, client_sender, mut client_receiver) = channel_transport();
    let (task, mut key_frame_requests) = spawn_v3_session(transport, source);

    start_and_send_pull_or_key_frame(&client_sender, &mut client_receiver).await;
    receive_key_frame_request(&mut key_frame_requests).await;
    source_sender
        .send(Ok(SegmentEvent::Data(Bytes::from_static(b"key"))))
        .expect("queue key frame");

    assert_eq!(
        receive_response(&mut client_receiver).await,
        Bytes::from_static(b"\x00key")
    );
    task.abort();
}

// oracle: intent devolutions-gateway/src/streaming.intent.md §synthetic-key-frames
#[tokio::test]
async fn a_turned_down_key_frame_request_is_asked_again() {
    let source = stream::iter([first_segment_begin()]).chain(stream::pending());
    let (transport, client_sender, mut client_receiver) = channel_transport();
    let (task, mut key_frame_requests) = spawn_v3_session(transport, source);

    start_and_send_pull_or_key_frame(&client_sender, &mut client_receiver).await;

    receive_key_frame_request(&mut key_frame_requests).await;
    receive_key_frame_request(&mut key_frame_requests).await;
    task.abort();
}

// oracle: intent devolutions-gateway/src/streaming.intent.md §synthetic-key-frames
#[tokio::test]
async fn pull_or_key_frame_asks_as_soon_as_the_budget_allows() {
    const BUDGET_WAIT: Duration = Duration::from_millis(400);

    let source = stream::iter([first_segment_begin()]).chain(stream::pending());
    let (transport, client_sender, mut client_receiver) = channel_transport();
    let allowed_at = std::time::Instant::now() + BUDGET_WAIT;
    let (task, mut key_frame_requests) = spawn_v3_session_with(transport, source, |session| {
        session.set_next_key_frame_allowed_at(allowed_at);
    });

    start_and_send_pull_or_key_frame(&client_sender, &mut client_receiver).await;

    receive_key_frame_request(&mut key_frame_requests).await;
    assert!(
        allowed_at <= std::time::Instant::now(),
        "asked before the budget allowed a key frame"
    );
    task.abort();
}
