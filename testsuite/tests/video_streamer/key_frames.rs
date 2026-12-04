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
const SOURCE_FRAMES: usize = 5;
/// Source frames recorded before the screen goes still; the rest arrive after the synthetic key frames.
const FRAMES_BEFORE_STILL: usize = 3;
const SYNTHETIC_KEY_FRAMES: usize = 2;
/// The byte budget the intent gives synthetic key frames, per second.
const SYNTHETIC_KEY_FRAME_BUDGET: u64 = 300_000;

const START: &[u8] = &[0];
const PULL_OR_KEY_FRAME: &[u8] = &[2];
const CHUNK: u8 = 0;
const METADATA: u8 = 1;
const STREAM_ENDED: u8 = 3;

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

/// A recording file that the producer is still appending to: only the first `visible` bytes are readable.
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

/// A flat grey picture, a different grey for each second.
fn flat_picture(second: usize, bytes: usize) -> Vec<u8> {
    let value = u8::try_from(20 + second * 40).expect("small value");
    vec![value; bytes]
}

/// A picture of noise, which compresses badly, so its key frames are large.
fn noisy_picture(second: usize, bytes: usize) -> Vec<u8> {
    let mut state = u32::try_from(second).expect("small") + 1;
    (0..bytes)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            state.to_be_bytes()[0]
        })
        .collect()
}

/// Records one distinct picture per second, like a 1 fps recorder.
fn record_clip(width: usize, height: usize, picture: fn(usize, usize) -> Vec<u8>) -> Vec<u8> {
    let dir = tempfile::tempdir().expect("create temp dir");
    let path = dir.path().join("clip.webm");
    let mut recorder = Recorder::builder(width, height)
        .frame_rate(1)
        .current_time(0)
        .init(&path)
        .expect("init recorder");
    for second in 0..SOURCE_FRAMES {
        recorder.set_current_time(u64::try_from(second).expect("small") * 1000);
        recorder
            .update_frame(&picture(second, width * height * 4), 0, 0, width, height, width * 4)
            .expect("update frame");
        recorder.timeout();
    }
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

/// The complete frames of a WebM stream that may still be growing.
fn output_frames(segment: &[u8]) -> Vec<OutputFrame> {
    let mut cluster_timestamp = 0;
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

/// How many frames the viewer gets before the screen goes still.
fn shown_before_still(start_at: StartAt) -> usize {
    match start_at {
        StartAt::Beginning => FRAMES_BEFORE_STILL,
        // Only the latest picture, as a preview.
        StartAt::LiveEdge => 1,
    }
}

struct Streamed {
    /// The WebM bytes the viewer got.
    segment: Vec<u8>,
    /// When each output frame was complete at the viewer.
    arrivals: Vec<Instant>,
}

/// Streams a recording to one V3 viewer that only sends `PullOrKeyFrame`.
///
/// No new frame arrives after the first `FRAMES_BEFORE_STILL`. The viewer then waits `wait` before it asks for the
/// last of `synthetic_key_frames` more frames; once it has them, the rest of the clip is appended and the session ends.
async fn stream_through_a_still_screen(
    clip: Vec<u8>,
    start_at: StartAt,
    synthetic_key_frames: usize,
    wait: Duration,
) -> Streamed {
    let data = Arc::new(clip);
    let visible = Arc::new(AtomicUsize::new(block_offset(&data, FRAMES_BEFORE_STILL)));
    let (event_sender, mut event_receiver) = mpsc::unbounded_channel();
    for event in [
        RecordingEvent::ClipStarted {
            sequence: 0,
            start_at,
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
        adaptive_frame_skip: false,
    };
    let server = tokio::spawn(stream_session(
        start_source,
        transport,
        config,
        ShadowProtocolVersion::V3,
    ));

    let frames_when_still_ends = shown_before_still(start_at) + synthetic_key_frames;
    let mut segment = Vec::new();
    let mut arrivals = Vec::new();
    let mut resumed = false;
    let mut waited = false;
    loop {
        let message = tokio::time::timeout(Duration::from_secs(30), server_receiver.recv())
            .await
            .expect("server message in time")
            .expect("server message");
        let (kind, payload) = message.split_first().expect("server message has a kind");
        match *kind {
            CHUNK => segment.extend_from_slice(payload),
            METADATA => {}
            STREAM_ENDED => break,
            other => panic!("unexpected server message {other}"),
        }
        let frames = output_frames(&segment).len();
        arrivals.resize(frames, Instant::now());
        if !waited && frames_when_still_ends - 1 <= frames {
            waited = true;
            tokio::time::sleep(wait).await;
        }
        if !resumed && frames_when_still_ends <= frames {
            resumed = true;
            visible.store(data.len(), Ordering::Release);
            for event in [
                RecordingEvent::DataAvailable,
                RecordingEvent::ClipEnded,
                RecordingEvent::SessionEnded,
            ] {
                event_sender.send(Ok(event)).expect("queue event");
            }
        }
        client_sender
            .send(Ok(Bytes::from_static(PULL_OR_KEY_FRAME)))
            .expect("send PullOrKeyFrame");
    }
    drop(client_sender);
    server.await.expect("join server").expect("stream session");
    Streamed { segment, arrivals }
}

/// Decodes every frame in order and returns the average brightness of each picture.
fn decoded_brightness(frames: &[OutputFrame]) -> Vec<i64> {
    let mut decoder = VpxDecoder::builder()
        .threads(1)
        .width(0)
        .height(0)
        .codec(VpxCodec::VP8)
        .build()
        .expect("build decoder");
    frames
        .iter()
        .enumerate()
        .map(|(index, frame)| {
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
            let luma = picture.i420_planes().expect("I420 picture").y;
            let sum: i64 = luma
                .rows()
                .flat_map(|row| &row[..luma.width()])
                .map(|value| i64::from(*value))
                .sum();
            sum / i64::try_from(luma.width() * luma.height()).expect("small picture")
        })
        .collect()
}

/// Checks what a viewer of a still screen got: `shown` frames, then synthetic key frames, then the source again.
fn assert_playable_through_a_still_screen(segment: &[u8], shown: usize) {
    let frames = output_frames(segment);
    let resumed_at = shown + SYNTHETIC_KEY_FRAMES;
    let source_frames_after_still = SOURCE_FRAMES - FRAMES_BEFORE_STILL;
    assert!(
        resumed_at + source_frames_after_still <= frames.len(),
        "got {} frames",
        frames.len()
    );
    // The frames that follow the last source frame of the still screen can only be synthetic.
    assert!(frames[shown..resumed_at].iter().all(|frame| frame.key_frame));

    // A player needs every frame later than the one before it, also when the source resumes.
    let timestamps: Vec<u64> = frames.iter().map(|frame| frame.timestamp).collect();
    assert!(timestamps.is_sorted_by(|a, b| a < b), "{timestamps:?}");

    let brightness = decoded_brightness(&frames);
    let still = brightness[shown - 1];
    for synthetic in &brightness[shown..resumed_at] {
        assert!(
            (synthetic - still).abs() <= 2,
            "a synthetic key frame does not show the still picture: {brightness:?}"
        );
    }
    // Each recorded picture is at least 20 brighter than the one before it.
    let resumed = &brightness[resumed_at - 1..resumed_at + source_frames_after_still];
    assert!(
        resumed.windows(2).all(|pair| pair[0] + 20 <= pair[1]),
        "the pictures recorded after the still screen are not shown in order: {brightness:?}"
    );
}

// oracle: intent devolutions-gateway/src/streaming.intent.md §synthetic-key-frames
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs XMF; run by the XMF step of the CI tests job"]
async fn a_still_screen_answers_pull_or_key_frame_with_playable_key_frames() {
    init_xmf();
    let start_at = StartAt::Beginning;

    let streamed = stream_through_a_still_screen(
        record_clip(WIDTH, HEIGHT, flat_picture),
        start_at,
        SYNTHETIC_KEY_FRAMES,
        Duration::ZERO,
    )
    .await;

    assert_playable_through_a_still_screen(&streamed.segment, shown_before_still(start_at));
}

// oracle: intent devolutions-gateway/src/streaming.intent.md §synthetic-key-frames
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs XMF; run by the XMF step of the CI tests job"]
async fn a_viewer_that_joins_a_still_screen_gets_playable_key_frames() {
    init_xmf();
    let start_at = StartAt::LiveEdge;

    let streamed = stream_through_a_still_screen(
        record_clip(WIDTH, HEIGHT, flat_picture),
        start_at,
        SYNTHETIC_KEY_FRAMES,
        Duration::ZERO,
    )
    .await;

    assert_playable_through_a_still_screen(&streamed.segment, shown_before_still(start_at));
}

// oracle: intent devolutions-gateway/src/streaming.intent.md §synthetic-key-frames
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs XMF; run by the XMF step of the CI tests job"]
async fn synthetic_key_frames_wait_for_the_byte_budget_and_source_frames_do_not() {
    const KEY_FRAMES: usize = 4;

    init_xmf();
    let start_at = StartAt::Beginning;
    let shown = shown_before_still(start_at);

    let streamed = stream_through_a_still_screen(
        record_clip(1280, 720, noisy_picture),
        start_at,
        KEY_FRAMES,
        Duration::ZERO,
    )
    .await;

    let frames = output_frames(&streamed.segment);
    let arrivals = &streamed.arrivals;
    let budget_wait = |frame: &OutputFrame| {
        Duration::from_millis(u64::try_from(frame.data.len()).expect("small frame") * 1000 / SYNTHETIC_KEY_FRAME_BUDGET)
    };
    let synthetic = &frames[shown..shown + KEY_FRAMES];

    // Each key frame but the last one makes the next one wait.
    let waited: Duration = synthetic[..KEY_FRAMES - 1].iter().map(budget_wait).sum();
    let took = arrivals[shown + KEY_FRAMES - 1] - arrivals[shown];
    // The viewer sees a key frame a little after it was made, so two arrivals can be a little closer than the wait.
    assert!(
        waited <= took + Duration::from_millis(50),
        "waited {took:?} of {waited:?}"
    );

    // The last key frame closed the budget, and the source frame that follows must not wait for it.
    let last_wait = budget_wait(&synthetic[KEY_FRAMES - 1]);
    assert!(
        Duration::from_millis(200) <= last_wait,
        "the key frames are too small to tell: {last_wait:?}"
    );
    let source_took = arrivals[shown + KEY_FRAMES] - arrivals[shown + KEY_FRAMES - 1];
    assert!(
        source_took < last_wait / 2,
        "a source frame took {source_took:?} while the budget was closed for {last_wait:?}"
    );
}

/// Streams a clip through a still screen, then hands over the rest of the recording in one late batch.
///
/// The viewer plays a frame when the stream says so. So from the moment it is live, the stream may not run ahead of
/// real time by more than the small lead a frame may keep: the viewer waits that long and then stays behind.
async fn assert_never_ahead_of_real_time(start_at: StartAt) {
    init_xmf();
    let clip = record_clip(WIDTH, HEIGHT, flat_picture);
    let shown = shown_before_still(start_at);

    let streamed =
        stream_through_a_still_screen(clip, start_at, SYNTHETIC_KEY_FRAMES, Duration::from_millis(1_650)).await;

    let timestamps: Vec<u64> = output_frames(&streamed.segment)
        .iter()
        .map(|frame| frame.timestamp)
        .collect();
    assert!(timestamps.is_sorted_by(|a, b| a < b), "{timestamps:?}");
    assert_eq!(
        timestamps.len(),
        shown + SYNTHETIC_KEY_FRAMES + SOURCE_FRAMES - FRAMES_BEFORE_STILL
    );
    assert_eq!(streamed.arrivals.len(), timestamps.len());

    // The last frame shown before the still screen is where the viewer became live.
    let live = shown - 1;
    for index in live + 1..timestamps.len() {
        let stream_moved = Duration::from_millis(timestamps[index] - timestamps[live]);
        let time_passed = streamed.arrivals[index] - streamed.arrivals[live];
        assert!(
            stream_moved <= time_passed + Duration::from_millis(200),
            "frame {index} of {timestamps:?}: the stream moved {stream_moved:?} in {time_passed:?}"
        );
    }

    // The key frames kept the stream moving through the still screen, so the viewer has no gap to wait through.
    let still_ended = shown + SYNTHETIC_KEY_FRAMES - 1;
    let stream_moved = Duration::from_millis(timestamps[still_ended] - timestamps[live]);
    let time_passed = streamed.arrivals[still_ended] - streamed.arrivals[live];
    assert!(
        time_passed <= stream_moved + Duration::from_millis(500),
        "the stream moved {stream_moved:?} through a still screen of {time_passed:?}"
    );
}

// oracle: mutant a late batch of recorded frames keeping recorded times that real time has not reached yet
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs XMF; run by the XMF step of the CI tests job"]
async fn a_viewer_that_replayed_the_recording_never_runs_ahead_of_real_time() {
    assert_never_ahead_of_real_time(StartAt::Beginning).await;
}

// oracle: mutant the first live frame anchoring the segment although it was recorded long before it arrived
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs XMF; run by the XMF step of the CI tests job"]
async fn a_viewer_that_joined_a_still_screen_never_runs_ahead_of_real_time() {
    assert_never_ahead_of_real_time(StartAt::LiveEdge).await;
}
