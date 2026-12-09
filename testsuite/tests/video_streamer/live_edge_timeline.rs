use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use cadeau::xmf::recorder::Recorder;
use cadeau::xmf::vpx::{VpxCodec, VpxDecoder};
use futures_util::{Sink, Stream};
use tokio::sync::mpsc;
use video_streamer::{RecordingClip, RecordingEvent, SessionConfig, ShadowProtocolVersion, StartAt, stream_session};
use webm_iterable::WebmIterator;
use webm_iterable::matroska_spec::{MatroskaSpec, SimpleBlock};

use super::init_xmf;

const WIDTH: usize = 320;
const HEIGHT: usize = 240;

// Requests follow the player's order: `Start` first, then one `Pull` after each server message until `StreamEnded`.
// The server answers `Start` with `Metadata` and returns after sending `StreamEnded`, dropping its request channel.
// Queuing a `Pull` before `Metadata` arrives would put the server one answer ahead of the test.
// The test's next `Pull` could then be sent to a channel the server already closed.
const START: &[u8] = &[0];
const PULL: &[u8] = &[1];
const CHUNK: u8 = 0;
const METADATA: u8 = 1;
const STREAM_ENDED: u8 = 3;
const SEGMENT_STARTED: u8 = 4;

struct ChannelTransport {
    incoming: mpsc::UnboundedReceiver<Result<Bytes, io::Error>>,
    outgoing: mpsc::UnboundedSender<Bytes>,
}

impl Stream for ChannelTransport {
    type Item = Result<Bytes, io::Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.get_mut().incoming.poll_recv(cx)
    }
}

impl Sink<Bytes> for ChannelTransport {
    type Error = io::Error;

    fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn start_send(self: Pin<&mut Self>, item: Bytes) -> Result<(), Self::Error> {
        self.outgoing
            .send(item)
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}

struct GrowingClip {
    data: Arc<Vec<u8>>,
    visible: Arc<AtomicUsize>,
    position: usize,
}

impl Read for GrowingClip {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let end = self.visible.load(Ordering::Acquire).min(self.data.len());
        let read = end.saturating_sub(self.position).min(buffer.len());
        buffer[..read].copy_from_slice(&self.data[self.position..self.position + read]);
        self.position += read;
        Ok(read)
    }
}

impl Seek for GrowingClip {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        let SeekFrom::Start(offset) = position else {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "only absolute seeks"));
        };
        self.position = usize::try_from(offset).map_err(io::Error::other)?;
        Ok(offset)
    }
}

/// Records frames at the requested timestamps by letting each `update_frame` flush the previous pending frame,
/// then advances the recorder clock by `tail_ms` and calls `timeout()` to flush the final frame.
fn record_sequence(frame_rate: u32, frames: &[(u64, u8)], tail_ms: u64) -> Vec<u8> {
    assert!(!frames.is_empty());
    let dir = tempfile::tempdir().expect("create temp dir");
    let path = dir.path().join("clip.webm");
    let mut recorder = Recorder::builder(WIDTH, HEIGHT)
        .frame_rate(frame_rate)
        .current_time(frames[0].0)
        .init(&path)
        .expect("init recorder");
    for &(timestamp_ms, grey) in frames {
        recorder.set_current_time(timestamp_ms);
        let picture = vec![grey; WIDTH * HEIGHT * 4];
        recorder
            .update_frame(&picture, 0, 0, WIDTH, HEIGHT, WIDTH * 4)
            .expect("update frame");
    }
    let last_ts = frames.last().expect("non-empty").0;
    recorder.set_current_time(last_ts + tail_ms);
    recorder.timeout();
    drop(recorder);
    std::fs::read(&path).expect("read clip")
}

/// Byte offset where the `index`-th video block (0-based) starts.
fn block_offset(clip: &[u8], index: usize) -> usize {
    let mut blocks = 0;
    let mut iterator = WebmIterator::new(Cursor::new(clip), &[]);
    loop {
        let offset = iterator.last_emitted_tag_offset();
        match iterator.next() {
            Some(Ok(MatroskaSpec::SimpleBlock(_))) => {
                if blocks == index {
                    return iterator.last_emitted_tag_offset();
                }
                blocks += 1;
            }
            Some(Ok(_)) => {}
            Some(Err(error)) => panic!("clip does not parse after offset {offset}: {error}"),
            None => panic!("clip has only {blocks} blocks"),
        }
    }
}

struct OutputFrame {
    timestamp: u64,
    key_frame: bool,
    data: Vec<u8>,
}

fn output_frames(segment: &[u8]) -> Vec<OutputFrame> {
    let mut cluster_timestamp = 0u64;
    let mut frames = Vec::new();
    for tag in WebmIterator::new(Cursor::new(segment), &[]) {
        match tag {
            Ok(MatroskaSpec::Timestamp(timestamp)) => cluster_timestamp = timestamp,
            Ok(tag @ MatroskaSpec::SimpleBlock(_)) => {
                let block = SimpleBlock::try_from(&tag).expect("simple block");
                let mut data = block.read_frame_data().expect("frame data");
                assert_eq!(data.len(), 1, "laced block");
                frames.push(OutputFrame {
                    timestamp: cluster_timestamp.saturating_add_signed(i64::from(block.timestamp)),
                    key_frame: block.keyframe,
                    data: data.remove(0).data.to_vec(),
                });
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    frames
}

/// Decodes every frame from scratch and returns each picture's average Y luma.
fn decode_mean_lumas(frames: &[OutputFrame]) -> Vec<u8> {
    let mut decoder = VpxDecoder::builder()
        .threads(1)
        .width(0)
        .height(0)
        .codec(VpxCodec::VP8)
        .build()
        .expect("build decoder");
    let mut lumas = Vec::with_capacity(frames.len());
    for (index, frame) in frames.iter().enumerate() {
        decoder
            .decode(&frame.data)
            .unwrap_or_else(|error| panic!("output frame {index} does not decode: {error}"));
        let picture = decoder
            .next_frame()
            .unwrap_or_else(|error| panic!("output frame {index} has no picture: {error}"));
        assert_eq!(
            (picture.width(), picture.height()),
            (
                u32::try_from(WIDTH).expect("small"),
                u32::try_from(HEIGHT).expect("small")
            )
        );
        let planes = picture.i420_planes().expect("I420 planes");
        let (sum, count) = planes.y.rows().fold((0u64, 0u64), |(sum, count), row| {
            (
                sum + row.iter().map(|&pixel| u64::from(pixel)).sum::<u64>(),
                count + u64::try_from(row.len()).expect("small"),
            )
        });
        lumas.push(u8::try_from(sum / count).expect("luma fits in u8"));
    }
    lumas
}

fn assert_lumas_close(actual: &[u8], expected: &[u8]) {
    assert_eq!(
        actual.len(),
        expected.len(),
        "frame count mismatch: {actual:?} vs {expected:?}"
    );
    for (index, (&got, &want)) in actual.iter().zip(expected).enumerate() {
        let diff = got.abs_diff(want);
        assert!(
            diff <= 15,
            "frame {index} luma {got} does not match expected {want} (diff {diff})"
        );
    }
}

/// Streams one live-edge clip while keeping the session open until `expected_live_frames` arrive on the wire.
///
/// Only after those frames are delivered live does the producer send `ClipEnded` and `SessionEnded`,
/// proving the frames are emitted without waiting for end-of-stream flushing.
async fn stream_live_and_verify_before_eof(
    clip: Vec<u8>,
    visible_at_join: usize,
    releases: Vec<(Duration, usize)>,
    expected_live_frames: usize,
    adaptive_frame_skip: bool,
) -> (Vec<u8>, Duration) {
    let data = Arc::new(clip);
    let visible = Arc::new(AtomicUsize::new(visible_at_join));
    let (event_sender, mut event_receiver) = mpsc::unbounded_channel();
    for event in [
        RecordingEvent::ClipStarted {
            sequence: 0,
            start_at: StartAt::LiveEdge,
            clip: RecordingClip::new(GrowingClip {
                data: Arc::clone(&data),
                visible: Arc::clone(&visible),
                position: 0,
            }),
        },
        RecordingEvent::DataAvailable,
        RecordingEvent::CaughtUp,
    ] {
        event_sender.send(Ok(event)).expect("queue event");
    }
    let start_source = move || async move { Ok(futures_util::stream::poll_fn(move |cx| event_receiver.poll_recv(cx))) };

    let (client_sender, client_receiver) = mpsc::unbounded_channel();
    let (server_sender, mut server_receiver) = mpsc::unbounded_channel();
    let transport = ChannelTransport {
        incoming: client_receiver,
        outgoing: server_sender,
    };
    client_sender.send(Ok(Bytes::from_static(START))).expect("send Start");

    let config = SessionConfig {
        encoder_threads: 1,
        adaptive_frame_skip,
    };
    let server = tokio::spawn(stream_session(
        start_source,
        transport,
        config,
        ShadowProtocolVersion::V2,
    ));

    let mut segment = Vec::new();
    let mut release_started = None;
    let mut ended_sent = false;
    let mut live_elapsed = Duration::ZERO;
    let mut producer_task = None;

    loop {
        let message = tokio::time::timeout(Duration::from_secs(30), server_receiver.recv())
            .await
            .expect("server message in time")
            .expect("server message");
        let kind = *message.first().expect("non-empty message");
        let payload = &message[1..];
        match kind {
            CHUNK => segment.extend_from_slice(payload),
            METADATA => {}
            STREAM_ENDED => break,
            other => panic!("unexpected server message {other}"),
        }

        let delivered = output_frames(&segment).len();
        if release_started.is_none() && delivered >= 1 {
            release_started = Some(Instant::now());
            let visible = Arc::clone(&visible);
            let event_sender = event_sender.clone();
            let releases = releases.clone();
            producer_task = Some(tokio::spawn(async move {
                for (delay, offset) in releases {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    visible.store(offset, Ordering::Release);
                    event_sender
                        .send(Ok(RecordingEvent::DataAvailable))
                        .expect("queue DataAvailable");
                }
            }));
        }
        if !ended_sent && delivered >= expected_live_frames {
            live_elapsed = release_started.expect("release started").elapsed();
            ended_sent = true;
            if let Some(task) = producer_task.take() {
                task.await.expect("join producer");
            }
            event_sender
                .send(Ok(RecordingEvent::ClipEnded))
                .expect("queue ClipEnded");
            event_sender
                .send(Ok(RecordingEvent::SessionEnded))
                .expect("queue SessionEnded");
        }
        client_sender.send(Ok(Bytes::from_static(PULL))).expect("send Pull");
    }

    assert!(
        ended_sent,
        "stream ended before {expected_live_frames} live frames arrived"
    );
    drop(client_sender);
    server.await.expect("join server").expect("stream session");
    (segment, live_elapsed)
}

// oracle: mutant a recorder's held pending frame locking the cut before an 18 s still screen or adaptive skip dropping the click
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs XMF; run by the XMF step of the CI tests job"]
async fn live_edge_join_with_held_pending_frame_delivers_click_live_without_replaying_stillness() {
    init_xmf();

    // Matches cadeau's 1-frame pending buffer: preview at 1_000, held frame at 1_150, fresh click after 18.1 s stillness.
    let clip = record_sequence(10, &[(0, 20), (1_000, 70), (1_150, 130), (19_250, 210)], 100);
    let source_timestamps: Vec<u64> = output_frames(&clip).iter().map(|frame| frame.timestamp).collect();
    assert_eq!(source_timestamps.len(), 4, "source blocks: {source_timestamps:?}");
    assert!(
        source_timestamps[3] - source_timestamps[2] >= 18_000,
        "fixture must contain the 18 s source stillness gap: {source_timestamps:?}"
    );

    let join_offset = block_offset(&clip, 2);
    let end_offset = clip.len();

    // Run with production-default adaptive_frame_skip=true and verify all 3 frames arrive before EOF.
    let (segment, elapsed) =
        stream_live_and_verify_before_eof(clip, join_offset, vec![(Duration::ZERO, end_offset)], 3, true).await;

    let frames = output_frames(&segment);
    let timestamps: Vec<u64> = frames.iter().map(|frame| frame.timestamp).collect();
    assert_eq!(frames.len(), 3, "expected preview, held, fresh: {timestamps:?}");
    assert!(frames[0].key_frame);
    assert_eq!(timestamps[..2], [0, 30]);
    assert!(timestamps.windows(2).all(|pair| pair[0] < pair[1]), "{timestamps:?}");
    let elapsed_ms = u64::try_from(elapsed.as_millis()).expect("short test");
    assert!(
        elapsed < Duration::from_secs(5),
        "live delivery waited too long ({elapsed:?}) instead of cutting stillness"
    );
    assert!(
        timestamps[2] <= 30 + elapsed_ms + 100 && timestamps[2] < 5_000,
        "fresh frame replayed the 18 s stillness: {timestamps:?} (elapsed {elapsed_ms} ms)"
    );

    let lumas = decode_mean_lumas(&frames);
    assert_lumas_close(&lumas, &[70, 130, 210]);
}

// oracle: mutant adaptive frame skip dropping a trailing live click whose projected output is below processing time
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs XMF; run by the XMF step of the CI tests job"]
async fn adaptive_frame_skip_delivers_trailing_click_after_stillness_and_slow_consumer() {
    init_xmf();

    // Three-frame pattern: preview at 1_000, first live frame after 18 s stillness, then a sole click 40 ms later.
    let clip = record_sequence(30, &[(0, 20), (1_000, 70), (19_000, 140), (19_040, 220)], 40);
    let source_timestamps: Vec<u64> = output_frames(&clip).iter().map(|frame| frame.timestamp).collect();
    assert_eq!(source_timestamps.len(), 4, "source blocks: {source_timestamps:?}");
    assert!(
        source_timestamps[2] - source_timestamps[1] >= 17_000,
        "fixture must contain the 18 s stillness before the first live frame: {source_timestamps:?}"
    );
    let join_offset = block_offset(&clip, 2);
    let first_live_end = block_offset(&clip, 3);
    let end_offset = clip.len();

    // Release frame 2 and frame 3 in separate turns so frame 3 is a trailing click that arrives on its own.
    let (segment, elapsed) = stream_live_and_verify_before_eof(
        clip,
        join_offset,
        vec![
            (Duration::ZERO, first_live_end),
            (Duration::from_millis(40), end_offset),
        ],
        3,
        true,
    )
    .await;

    assert!(elapsed < Duration::from_secs(5), "took too long: {elapsed:?}");
    let frames = output_frames(&segment);
    let timestamps: Vec<u64> = frames.iter().map(|frame| frame.timestamp).collect();
    assert_eq!(frames.len(), 3, "trailing click was dropped: {timestamps:?}");
    assert_eq!(timestamps[..2], [0, 30]);
    assert_eq!(
        timestamps[2] - timestamps[1],
        source_timestamps[3] - source_timestamps[2]
    );
    assert_lumas_close(&decode_mean_lumas(&frames), &[70, 140, 220]);
}

// oracle: mutant a live-edge clip with no frames before CaughtUp bypassing the live ceiling
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs XMF; run by the XMF step of the CI tests job"]
async fn live_edge_clip_empty_before_caught_up_still_cuts_held_frame_gap() {
    init_xmf();

    let clip = record_sequence(10, &[(0, 40), (1_150, 120), (19_250, 220)], 100);
    let source_timestamps: Vec<u64> = output_frames(&clip).iter().map(|frame| frame.timestamp).collect();
    assert_eq!(source_timestamps.len(), 3, "source blocks: {source_timestamps:?}");
    assert!(
        source_timestamps[2] - source_timestamps[1] >= 18_000,
        "fixture must contain the 18 s gap: {source_timestamps:?}"
    );

    let data = Arc::new(clip);
    let visible = Arc::new(AtomicUsize::new(0));
    let (event_sender, mut event_receiver) = mpsc::unbounded_channel();
    for event in [
        RecordingEvent::ClipStarted {
            sequence: 0,
            start_at: StartAt::LiveEdge,
            clip: RecordingClip::new(GrowingClip {
                data: Arc::clone(&data),
                visible: Arc::clone(&visible),
                position: 0,
            }),
        },
        RecordingEvent::DataAvailable,
        RecordingEvent::CaughtUp,
        // Two barrier DataAvailable events ensure CaughtUp has been processed by the capacity-1 worker channel
        // before the held + fresh batch becomes visible.
        RecordingEvent::DataAvailable,
        RecordingEvent::DataAvailable,
    ] {
        event_sender.send(Ok(event)).expect("queue event");
    }
    let release_data = Arc::clone(&data);
    let release_visible = Arc::clone(&visible);
    let release_sender = event_sender.clone();
    let mut released = false;
    let start_source = move || async move {
        Ok(futures_util::stream::poll_fn(move |cx| {
            let poll = event_receiver.poll_recv(cx);
            if matches!(poll, Poll::Pending) && !released {
                released = true;
                release_visible.store(release_data.len(), Ordering::Release);
                release_sender
                    .send(Ok(RecordingEvent::DataAvailable))
                    .expect("queue live batch");
                return event_receiver.poll_recv(cx);
            }
            poll
        }))
    };

    let (client_sender, client_receiver) = mpsc::unbounded_channel();
    let (server_sender, mut server_receiver) = mpsc::unbounded_channel();
    let transport = ChannelTransport {
        incoming: client_receiver,
        outgoing: server_sender,
    };
    client_sender.send(Ok(Bytes::from_static(START))).expect("send Start");

    let started = Instant::now();
    let server = tokio::spawn(stream_session(
        start_source,
        transport,
        SessionConfig {
            encoder_threads: 1,
            adaptive_frame_skip: true,
        },
        ShadowProtocolVersion::V2,
    ));

    let mut segment = Vec::new();
    let mut ended = false;
    loop {
        let message = tokio::time::timeout(Duration::from_secs(30), server_receiver.recv())
            .await
            .expect("server message in time")
            .expect("server message");
        let kind = *message.first().expect("non-empty message");
        let payload = &message[1..];
        match kind {
            CHUNK => segment.extend_from_slice(payload),
            METADATA => {}
            STREAM_ENDED => break,
            other => panic!("unexpected server message {other}"),
        }
        if !ended && output_frames(&segment).len() >= 3 {
            ended = true;
            event_sender
                .send(Ok(RecordingEvent::ClipEnded))
                .expect("queue ClipEnded");
            event_sender
                .send(Ok(RecordingEvent::SessionEnded))
                .expect("queue SessionEnded");
        }
        client_sender.send(Ok(Bytes::from_static(PULL))).expect("send Pull");
    }

    drop(client_sender);
    server.await.expect("join server").expect("stream session");

    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_secs(5), "took too long: {elapsed:?}");
    let frames = output_frames(&segment);
    let timestamps: Vec<u64> = frames.iter().map(|frame| frame.timestamp).collect();
    assert_eq!(frames.len(), 3, "{timestamps:?}");
    assert_eq!(timestamps[0], 0);
    assert!(timestamps.windows(2).all(|pair| pair[0] < pair[1]), "{timestamps:?}");
    assert!(
        timestamps[2] < 5_000,
        "empty-before-CaughtUp live-edge clip replayed 18 s stillness: {timestamps:?}"
    );
    assert_lumas_close(&decode_mean_lumas(&frames), &[40, 120, 220]);
}

// oracle: mutant adaptive frame skip dropping the only live update right after a viewer joins
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs XMF; run by the XMF step of the CI tests job"]
async fn adaptive_frame_skip_delivers_single_live_update_after_join() {
    init_xmf();

    let clip = record_sequence(30, &[(0, 30), (1_000, 100), (1_040, 220)], 40);
    let source_timestamps: Vec<u64> = output_frames(&clip).iter().map(|frame| frame.timestamp).collect();
    assert_eq!(source_timestamps.len(), 3, "source blocks: {source_timestamps:?}");
    let join_offset = block_offset(&clip, 2);
    let end_offset = clip.len();

    let (segment, _) =
        stream_live_and_verify_before_eof(clip, join_offset, vec![(Duration::ZERO, end_offset)], 2, true).await;

    let frames = output_frames(&segment);
    let timestamps: Vec<u64> = frames.iter().map(|frame| frame.timestamp).collect();
    let expected_gap = (source_timestamps[2] - source_timestamps[1]).clamp(1, 30);
    assert_eq!(timestamps, vec![0, expected_gap]);
    assert!(frames[0].key_frame);

    let lumas = decode_mean_lumas(&frames);
    assert_lumas_close(&lumas, &[100, 220]);
}

// oracle: mutant a StartAt::Beginning follow-up clip compressing batched arrivals after CaughtUp
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs XMF; run by the XMF step of the CI tests job"]
async fn second_clip_starting_at_beginning_preserves_pacing_across_batched_arrivals() {
    init_xmf();

    let clip0 = record_sequence(1, &[(0, 40), (1_000, 90)], 1_000);
    let clip1 = record_sequence(1, &[(0, 50), (1_000, 110), (2_000, 170), (3_000, 230)], 1_000);
    let clip1_source_ts: Vec<u64> = output_frames(&clip1).iter().map(|frame| frame.timestamp).collect();
    assert_eq!(clip1_source_ts.len(), 4, "clip 1 source blocks: {clip1_source_ts:?}");
    assert!(
        clip1_source_ts.windows(2).all(|pair| pair[1] - pair[0] >= 900),
        "clip 1 fixture must have >= 900 ms source gaps: {clip1_source_ts:?}"
    );

    let clip0_data = Arc::new(clip0);
    let clip0_visible = Arc::new(AtomicUsize::new(clip0_data.len()));
    let clip1_data = Arc::new(clip1);
    let clip1_first_frame_end = block_offset(&clip1_data, 1);
    let clip1_visible = Arc::new(AtomicUsize::new(clip1_first_frame_end));

    let (event_sender, mut event_receiver) = mpsc::unbounded_channel();
    for event in [
        RecordingEvent::ClipStarted {
            sequence: 0,
            start_at: StartAt::LiveEdge,
            clip: RecordingClip::new(GrowingClip {
                data: Arc::clone(&clip0_data),
                visible: Arc::clone(&clip0_visible),
                position: 0,
            }),
        },
        RecordingEvent::DataAvailable,
        RecordingEvent::CaughtUp,
        RecordingEvent::ClipEnded,
        RecordingEvent::ClipStarted {
            sequence: 1,
            start_at: StartAt::Beginning,
            clip: RecordingClip::new(GrowingClip {
                data: Arc::clone(&clip1_data),
                visible: Arc::clone(&clip1_visible),
                position: 0,
            }),
        },
        RecordingEvent::DataAvailable,
        RecordingEvent::CaughtUp,
        // Two no-op DataAvailable barriers ensure CaughtUp has been popped and executed by the capacity-1
        // worker channel before the remaining frames of clip 1 become visible.
        RecordingEvent::DataAvailable,
        RecordingEvent::DataAvailable,
    ] {
        event_sender.send(Ok(event)).expect("queue event");
    }
    let release_clip1_data = Arc::clone(&clip1_data);
    let release_clip1_visible = Arc::clone(&clip1_visible);
    let release_sender = event_sender.clone();
    let mut released_clip1_batch = false;
    let start_source = move || async move {
        Ok(futures_util::stream::poll_fn(move |cx| {
            let poll = event_receiver.poll_recv(cx);
            if matches!(poll, Poll::Pending) && !released_clip1_batch {
                released_clip1_batch = true;
                release_clip1_visible.store(release_clip1_data.len(), Ordering::Release);
                for event in [
                    RecordingEvent::DataAvailable,
                    RecordingEvent::ClipEnded,
                    RecordingEvent::SessionEnded,
                ] {
                    release_sender.send(Ok(event)).expect("queue clip 1 batch");
                }
                return event_receiver.poll_recv(cx);
            }
            poll
        }))
    };

    let (client_sender, client_receiver) = mpsc::unbounded_channel();
    let (server_sender, mut server_receiver) = mpsc::unbounded_channel();
    let transport = ChannelTransport {
        incoming: client_receiver,
        outgoing: server_sender,
    };
    client_sender.send(Ok(Bytes::from_static(START))).expect("send Start");

    let config = SessionConfig {
        encoder_threads: 1,
        adaptive_frame_skip: true,
    };
    let server = tokio::spawn(stream_session(
        start_source,
        transport,
        config,
        ShadowProtocolVersion::V2,
    ));

    let mut segments: Vec<Vec<u8>> = vec![Vec::new()];

    loop {
        let message = tokio::time::timeout(Duration::from_secs(30), server_receiver.recv())
            .await
            .expect("server message in time")
            .expect("server message");
        let kind = *message.first().expect("non-empty message");
        let payload = &message[1..];
        match kind {
            CHUNK => segments.last_mut().expect("active segment").extend_from_slice(payload),
            METADATA => {}
            SEGMENT_STARTED => segments.push(Vec::new()),
            STREAM_ENDED => break,
            other => panic!("unexpected server message {other}"),
        }
        client_sender.send(Ok(Bytes::from_static(PULL))).expect("send Pull");
    }

    drop(client_sender);
    server.await.expect("join server").expect("stream session");

    assert_eq!(segments.len(), 2);
    let clip1_frames = output_frames(&segments[1]);
    let clip1_timestamps: Vec<u64> = clip1_frames.iter().map(|frame| frame.timestamp).collect();
    let expected_clip1_ts: Vec<u64> = clip1_source_ts.iter().map(|&ts| ts - clip1_source_ts[0]).collect();
    assert_eq!(clip1_timestamps, expected_clip1_ts);
    assert!(clip1_frames[0].key_frame);
    assert_lumas_close(&decode_mean_lumas(&clip1_frames), &[50, 110, 170, 230]);
}

// oracle: mutant arrival jitter ratcheting the live timeline slower than the recording
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs XMF; run by the XMF step of the CI tests job"]
async fn live_edge_uneven_arrivals_keep_recorded_pacing() {
    init_xmf();

    let clip = record_sequence(
        5,
        &[(0, 30), (200, 70), (400, 110), (600, 150), (800, 190), (1_000, 230)],
        200,
    );
    let source_timestamps: Vec<u64> = output_frames(&clip).iter().map(|frame| frame.timestamp).collect();
    assert_eq!(source_timestamps.len(), 6, "source blocks: {source_timestamps:?}");
    let step_1_to_2 = source_timestamps[2] - source_timestamps[1];
    let step_2_to_3 = source_timestamps[3] - source_timestamps[2];
    let step_3_to_4 = source_timestamps[4] - source_timestamps[3];
    let step_4_to_5 = source_timestamps[5] - source_timestamps[4];
    assert!(step_1_to_2 >= 200 && step_2_to_3 >= 200, "{source_timestamps:?}");

    let join_offset = block_offset(&clip, 1);
    let releases = vec![
        (Duration::ZERO, block_offset(&clip, 2)),
        // Frame 2 arrives 150 ms late relative to its recorded step.
        (Duration::from_millis(step_1_to_2 + 150), block_offset(&clip, 3)),
        // Frame 3 catches back up by 150 ms.
        (
            Duration::from_millis(step_2_to_3.saturating_sub(150)),
            block_offset(&clip, 4),
        ),
        (Duration::from_millis(step_3_to_4), block_offset(&clip, 5)),
        (Duration::from_millis(step_4_to_5), clip.len()),
    ];

    let (segment, _) = stream_live_and_verify_before_eof(clip, join_offset, releases, 6, false).await;

    let frames = output_frames(&segment);
    let timestamps: Vec<u64> = frames.iter().map(|frame| frame.timestamp).collect();
    assert_eq!(frames.len(), 6, "{timestamps:?}");
    assert!(timestamps.windows(2).all(|pair| pair[0] < pair[1]), "{timestamps:?}");
    for index in 1..timestamps.len() {
        assert_eq!(
            timestamps[index] - timestamps[1],
            source_timestamps[index] - source_timestamps[1],
            "frame {index} drifted from recorded pacing: out={timestamps:?}, src={source_timestamps:?}"
        );
    }

    let lumas = decode_mean_lumas(&frames);
    assert_lumas_close(&lumas, &[30, 70, 110, 150, 190, 230]);
}
