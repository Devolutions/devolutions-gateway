use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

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

/// Records one distinct picture per second, like a 1 fps recorder.
fn record_clip() -> Vec<u8> {
    let dir = tempfile::tempdir().expect("create temp dir");
    let path = dir.path().join("clip.webm");
    let mut recorder = Recorder::builder(WIDTH, HEIGHT)
        .frame_rate(1)
        .current_time(0)
        .init(&path)
        .expect("init recorder");
    for second in 0..SOURCE_FRAMES {
        recorder.set_current_time(u64::try_from(second).expect("small") * 1000);
        let value = u8::try_from(20 + second * 40).expect("small value");
        let picture = vec![value; WIDTH * HEIGHT * 4];
        recorder
            .update_frame(&picture, 0, 0, WIDTH, HEIGHT, WIDTH * 4)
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

/// Streams a recording to one V3 viewer that only sends `PullOrKeyFrame`, and returns the WebM bytes it got.
///
/// No new frame arrives after the first `FRAMES_BEFORE_STILL`. The viewer then waits `wait` before it asks for the
/// last of `SYNTHETIC_KEY_FRAMES` more frames; once it has them, the rest of the clip is appended and the session ends.
async fn stream_through_a_still_screen(clip: Vec<u8>, wait: Duration) -> Vec<u8> {
    let data = Arc::new(clip);
    let visible = Arc::new(AtomicUsize::new(block_offset(&data, FRAMES_BEFORE_STILL)));
    let (event_sender, mut event_receiver) = mpsc::unbounded_channel();
    for event in [
        RecordingEvent::ClipStarted {
            sequence: 0,
            start_at: StartAt::Beginning,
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

    let mut segment = Vec::new();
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
        if !waited && frames >= FRAMES_BEFORE_STILL + SYNTHETIC_KEY_FRAMES - 1 {
            waited = true;
            tokio::time::sleep(wait).await;
        }
        if !resumed && frames >= FRAMES_BEFORE_STILL + SYNTHETIC_KEY_FRAMES {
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
    segment
}

// oracle: intent devolutions-gateway/src/streaming.intent.md §synthetic-key-frames
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs XMF; run by the XMF step of the CI tests job"]
async fn a_still_screen_answers_pull_or_key_frame_with_playable_key_frames() {
    init_xmf();
    let clip = record_clip();

    let segment = stream_through_a_still_screen(clip, Duration::ZERO).await;

    let frames = output_frames(&segment);
    assert!(
        frames.len() >= SOURCE_FRAMES + SYNTHETIC_KEY_FRAMES,
        "got {} frames",
        frames.len()
    );
    // The frames that follow the last source frame of the still screen can only be synthetic.
    let synthetic = &frames[FRAMES_BEFORE_STILL..FRAMES_BEFORE_STILL + SYNTHETIC_KEY_FRAMES];
    assert!(synthetic.iter().all(|frame| frame.key_frame));

    // A player needs every frame later than the one before it, also when the source resumes.
    let timestamps: Vec<u64> = frames.iter().map(|frame| frame.timestamp).collect();
    assert!(timestamps.is_sorted_by(|a, b| a < b), "{timestamps:?}");

    let mut decoder = VpxDecoder::builder()
        .threads(1)
        .width(0)
        .height(0)
        .codec(VpxCodec::VP8)
        .build()
        .expect("build decoder");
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
    }
}

// oracle: mutant synthetic key frames taking time on the output timeline while recorded frames are late
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs XMF; run by the XMF step of the CI tests job"]
async fn source_frames_that_arrive_late_keep_their_recorded_times() {
    init_xmf();
    let clip = record_clip();

    let recorded: Vec<u64> = output_frames(&clip).iter().map(|frame| frame.timestamp).collect();
    assert_eq!(recorded.len(), SOURCE_FRAMES);

    // The frame recorded one second after the last one shown reaches the viewer 1.5 seconds late.
    let segment = stream_through_a_still_screen(clip, Duration::from_millis(1_500)).await;

    let timestamps: Vec<u64> = output_frames(&segment).iter().map(|frame| frame.timestamp).collect();
    assert!(timestamps.is_sorted_by(|a, b| a < b), "{timestamps:?}");
    for time in &recorded {
        let since_first_frame = time - recorded[0];
        assert!(
            timestamps.contains(&since_first_frame),
            "no frame at {since_first_frame} ms: {timestamps:?}"
        );
    }
}
