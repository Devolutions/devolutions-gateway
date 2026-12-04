use std::io::{self, SeekFrom, Write};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::Context;
use bytes::{Bytes, BytesMut};
use cadeau::xmf::vpx::{VpxCodec, VpxEncoder, VpxEncoderPreset, VpxImage};
use ebml_iterable::error::TagIteratorError;
use ebml_iterable::{PositionedTag, TagDecoder};
use futures_util::{Stream, StreamExt};
use tokio::sync::mpsc;
use webm_iterable::matroska_spec::{Master, MatroskaSpec, SimpleBlock};
use webm_iterable::{WebmWriter, WriteOptions};

use crate::decoder::{Dimensions, InputDecoder};
use crate::session::{RecordingClip, RecordingEvent, SessionConfig, StartAt};
use crate::streamer::block_tag::{VideoBlock, is_vpx_key_frame};

const OUTPUT_CHANNEL_CAPACITY: usize = 4;
const OUTPUT_CHUNK_SIZE: usize = 64 * 1024;
const INPUT_CHANNEL_CAPACITY: usize = 1;
const INPUT_CHUNK_SIZE: usize = 64 * 1024;
const MAX_TAG_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;
const MAX_INPUT_BUFFER_BYTES: usize = MAX_TAG_PAYLOAD_BYTES + 16;
const OUTPUT_BITRATE: u32 = 256 * 1024;
const VPX_EFLAG_FORCE_KF: u32 = 0x0000_0001;
const WEBM_TIMESTAMP_SCALE_NS: u64 = 1_000_000;
const MAX_WEBM_BLOCK_TIMESTAMP: u64 = 32_767;
const MAX_CONSECUTIVE_FRAME_SKIPS: u32 = 1;
const FIRST_FRAME_DURATION_MS: u64 = 30;
const MAX_FRAME_DURATION_MS: u64 = 1_000;
// One frame at 30 fps: the first live frame shows right after the picture the viewer joined on.
const MAX_FIRST_LIVE_FRAME_GAP: RecordedSpan = RecordedSpan(30);

/// How far ahead of the viewer a live frame may keep its recorded place.
///
/// Frames reach Gateway a little early or a little late. Holding each early one back to the viewer's time, and
/// never giving that time back, made the stream run slower than the recording.
const MAX_LIVE_LEAD: Duration = Duration::from_millis(100);
// Media Foundation waits for 256 KiB per read, so at this rate a still screen fills one read in about a second.
const SYNTHETIC_KEY_FRAME_BYTES_PER_SECOND: u64 = 300_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SegmentInfo {
    pub sequence: u64,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum SegmentEvent {
    Begin(SegmentInfo),
    Data(Bytes),
    End,
}

/// What the viewer's side and the normalizer worker both know about the viewer's key-frame request.
///
/// One lock guards it together with the two steps that must not interleave: the viewer taking output, and the
/// worker deciding to make a key frame because no output is waiting.
#[derive(Default)]
struct KeyFrameRequest {
    wanted: bool,
    next_allowed_at: Option<Instant>,
}

#[derive(Clone, Default)]
struct SharedKeyFrameRequest(Arc<Mutex<KeyFrameRequest>>);

impl SharedKeyFrameRequest {
    fn lock(&self) -> MutexGuard<'_, KeyFrameRequest> {
        // The state is two plain values, so it stays usable after a panic elsewhere.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub(crate) struct NormalizedSession {
    receiver: mpsc::Receiver<anyhow::Result<SegmentEvent>>,
    key_frame_requests: mpsc::Sender<()>,
    key_frame_request: SharedKeyFrameRequest,
    supervisor: Option<tokio::task::JoinHandle<()>>,
}

impl Stream for NormalizedSession {
    type Item = anyhow::Result<SegmentEvent>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        // Output the viewer takes answers its request. Withdrawing it under the lock keeps the worker from seeing
        // the freed slot while the request still looks open, and making a key frame nobody waits for.
        let mut request = this.key_frame_request.lock();
        let poll = this.receiver.poll_recv(cx);
        if matches!(poll, Poll::Ready(Some(_))) {
            request.wanted = false;
        }
        poll
    }
}

impl NormalizedSession {
    /// Asks for a key frame of the current picture when no new source frame has arrived.
    ///
    /// The channel wakes the normalizer; the flag says whether the caller still waits, so a request that is
    /// still in flight after [`Self::key_frame_answered`] makes no key frame.
    ///
    /// The request is dropped when one is already waiting, when there is no picture yet, or when the byte budget
    /// for synthetic key frames does not allow one yet; the caller asks again while it still waits.
    pub(crate) fn request_key_frame(&self) {
        self.key_frame_request.lock().wanted = true;
        let _ = self.key_frame_requests.try_send(());
    }

    /// Withdraws the request once the caller got its answer, so a request still in flight makes no key frame.
    pub(crate) fn key_frame_answered(&self) {
        self.key_frame_request.lock().wanted = false;
    }

    /// When the byte budget allows the next synthetic key frame; a request sent earlier is dropped.
    pub(crate) fn next_key_frame_allowed_at(&self) -> Option<Instant> {
        self.key_frame_request.lock().next_allowed_at
    }

    #[cfg(test)]
    pub(crate) fn set_next_key_frame_allowed_at(&self, at: Instant) {
        self.key_frame_request.lock().next_allowed_at = Some(at);
    }

    pub(crate) async fn shutdown(mut self) -> anyhow::Result<()> {
        self.receiver.close();
        let supervisor = self.supervisor.take().context("normalizer supervisor is missing")?;
        supervisor.await.context("normalizer supervisor failed")
    }
}

impl Drop for NormalizedSession {
    fn drop(&mut self) {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.abort();
        }
    }
}

#[cfg(test)]
pub(crate) fn test_session<S>(stream: S) -> NormalizedSession
where
    S: Stream<Item = anyhow::Result<SegmentEvent>> + Send + 'static,
{
    test_session_with_requests(stream).0
}

#[cfg(test)]
pub(crate) fn test_session_with_requests<S>(stream: S) -> (NormalizedSession, mpsc::Receiver<()>)
where
    S: Stream<Item = anyhow::Result<SegmentEvent>> + Send + 'static,
{
    let (sender, receiver) = mpsc::channel(OUTPUT_CHANNEL_CAPACITY);
    let (key_frame_requests, request_receiver) = mpsc::channel(1);
    let supervisor = tokio::spawn(async move {
        tokio::pin!(stream);
        loop {
            tokio::select! {
                event = stream.next() => {
                    let Some(event) = event else { break };
                    if sender.send(event).await.is_err() {
                        break;
                    }
                }
                () = sender.closed() => break,
            }
        }
    });
    (
        NormalizedSession {
            receiver,
            key_frame_requests,
            key_frame_request: SharedKeyFrameRequest::default(),
            supervisor: Some(supervisor),
        },
        request_receiver,
    )
}

enum InputEvent {
    Recording(anyhow::Result<RecordingEvent>),
    KeyFrameRequested,
}

pub(crate) fn normalize<S>(source: S, config: SessionConfig) -> NormalizedSession
where
    S: Stream<Item = anyhow::Result<RecordingEvent>> + Send + 'static,
{
    let (output_sender, output_receiver) = mpsc::channel(OUTPUT_CHANNEL_CAPACITY);
    let (input_sender, input_receiver) = mpsc::channel(INPUT_CHANNEL_CAPACITY);
    let (key_frame_requests, mut request_receiver) = mpsc::channel(1);
    let key_frame_request = SharedKeyFrameRequest::default();
    let worker_key_frame_request = key_frame_request.clone();

    let supervisor = tokio::spawn(async move {
        let worker_sender = output_sender.clone();
        let mut worker = tokio::task::spawn_blocking(move || {
            normalize_events(input_receiver, worker_sender, config, &worker_key_frame_request)
        });
        let mut forward = Box::pin(async move {
            tokio::pin!(source);
            loop {
                let event = tokio::select! {
                    // A recording event goes first: a key frame made before a waiting clip change would show
                    // the picture of the clip that just ended.
                    biased;
                    event = source.next() => match event {
                        Some(event) => InputEvent::Recording(event),
                        None => break,
                    },
                    Some(()) = request_receiver.recv() => InputEvent::KeyFrameRequested,
                };
                if input_sender.send(event).await.is_err() {
                    break;
                }
            }
        });

        tokio::select! {
            result = &mut worker => publish_worker_result(result, &output_sender).await,
            () = output_sender.closed() => {
                drop(forward);
                let _ = worker.await;
            }
            () = &mut forward => {
                drop(forward);
                publish_worker_result(worker.await, &output_sender).await;
            }
        };
    });

    NormalizedSession {
        receiver: output_receiver,
        key_frame_requests,
        key_frame_request,
        supervisor: Some(supervisor),
    }
}

async fn publish_worker_result(
    result: Result<anyhow::Result<()>, tokio::task::JoinError>,
    sender: &mpsc::Sender<anyhow::Result<SegmentEvent>>,
) {
    let error = match result {
        Ok(Ok(())) => return,
        Ok(Err(error)) => error.context("session normalization failed"),
        Err(error) => anyhow::Error::new(error).context("normalizer worker failed"),
    };
    let _ = sender.send(Err(error)).await;
}

fn normalize_events(
    mut receiver: mpsc::Receiver<InputEvent>,
    sender: mpsc::Sender<anyhow::Result<SegmentEvent>>,
    config: SessionConfig,
    key_frame_request: &SharedKeyFrameRequest,
) -> anyhow::Result<()> {
    let mut phase = SessionPhase::AwaitClip;
    let mut next_segment_sequence = 0;
    let mut last_synthetic_key_frame = None;

    while let Some(event) = receiver.blocking_recv() {
        let event = match event {
            InputEvent::Recording(event) => event,
            InputEvent::KeyFrameRequested => {
                if let SessionPhase::InClip(clip) = &mut phase {
                    clip.provide_key_frame(key_frame_request, &mut last_synthetic_key_frame)?;
                }
                continue;
            }
        };
        match event.context("recording source failed")? {
            RecordingEvent::ClipStarted {
                sequence,
                start_at,
                clip,
            } => {
                anyhow::ensure!(
                    matches!(phase, SessionPhase::AwaitClip),
                    "clip {sequence} started before the previous clip ended"
                );
                let mut clip_normalizer =
                    ClipNormalizer::new(sequence, start_at, clip, sender.clone(), config, next_segment_sequence)?;
                clip_normalizer.scan_available()?;
                phase = SessionPhase::InClip(Box::new(clip_normalizer));
            }
            RecordingEvent::DataAvailable => {
                let SessionPhase::InClip(clip) = &mut phase else {
                    anyhow::bail!("data availability arrived outside a clip");
                };
                clip.scan_available()?;
            }
            RecordingEvent::CaughtUp => {
                let SessionPhase::InClip(clip) = &mut phase else {
                    anyhow::bail!("caught-up arrived outside a clip");
                };
                clip.caught_up()?;
            }
            RecordingEvent::ClipEnded => {
                let SessionPhase::InClip(current) = std::mem::replace(&mut phase, SessionPhase::AwaitClip) else {
                    anyhow::bail!("clip end arrived outside a clip");
                };
                next_segment_sequence = (*current).finish()?;
            }
            RecordingEvent::SessionEnded => {
                anyhow::ensure!(
                    matches!(phase, SessionPhase::AwaitClip),
                    "session ended before the active clip ended"
                );
                phase = SessionPhase::Ended;
                break;
            }
        }
    }

    anyhow::ensure!(
        matches!(phase, SessionPhase::Ended),
        "recording source ended before the session end event"
    );
    Ok(())
}

enum SessionPhase {
    AwaitClip,
    InClip(Box<ClipNormalizer>),
    Ended,
}

#[derive(Clone, Copy)]
struct SourceVideo {
    track: u64,
    codec: VpxCodec,
}

#[derive(Default)]
struct TrackEntryState {
    track: Option<u64>,
    track_type: Option<u64>,
    codec_id: Option<String>,
}

/// When a frame was recorded, on the recording's own timeline.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct AbsoluteTime(u64);

/// How far apart two frames were recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct RecordedSpan(u64);

/// When a frame plays, on the viewer's timeline of one output segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct RelativeTime(u64);

impl AbsoluteTime {
    fn since(self, earlier: Self) -> RecordedSpan {
        RecordedSpan(self.0.saturating_sub(earlier.0))
    }
}

impl RecordedSpan {
    fn as_millis(self) -> u64 {
        self.0
    }
}

impl RelativeTime {
    const ZERO: Self = Self(0);

    fn after_recorded(self, span: RecordedSpan) -> Self {
        Self(self.0.saturating_add(span.0))
    }

    fn after_elapsed(self, elapsed: Duration) -> Self {
        Self(
            self.0
                .saturating_add(u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)),
        )
    }

    fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }

    fn ms_since(self, earlier: Self) -> u64 {
        self.0.saturating_sub(earlier.0)
    }

    fn checked_ms_since(self, earlier: Self) -> Option<u64> {
        self.0.checked_sub(earlier.0)
    }

    fn as_u64(self) -> u64 {
        self.0
    }
}

/// Ties the recording's timeline to the viewer's: the frame recorded at `cut` plays at `base`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Anchor {
    cut: AbsoluteTime,
    base: RelativeTime,
}

impl Anchor {
    fn output_of(self, timestamp: AbsoluteTime) -> RelativeTime {
        self.base.after_recorded(timestamp.since(self.cut))
    }
}

/// Where the viewer is in the stream: the last frame it showed on arrival, plus the real time passed since.
///
/// A live viewer plays a frame when the stream says so, and runs dry between frames. A frame placed after this clock
/// makes the viewer wait. A short wait is given back when a later frame comes late; a long one keeps the viewer
/// behind for good.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LiveClock {
    started_at: Instant,
    started_output: RelativeTime,
}

impl LiveClock {
    fn output_at(self, now: Instant) -> RelativeTime {
        self.started_output
            .after_elapsed(now.saturating_duration_since(self.started_at))
    }
}

/// How a segment's output times follow from the recording's times.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SegmentAnchor {
    /// The viewer is still catching up with what was recorded before it joined, faster than real time.
    Replaying(Anchor),
    /// A live-edge viewer got the picture that was already on screen when it joined.
    ///
    /// That picture can be much older than the join: on a still screen its time says when it was drawn, not when
    /// the viewer arrived. So the cut waits for the first frame recorded after it.
    AwaitingFirstLiveFrame {
        preview: AbsoluteTime,
        clock: LiveClock,
    },
    Live {
        anchor: Anchor,
        clock: LiveClock,
    },
}

/// Places the frames of one output segment on the viewer's timeline.
///
/// Output times only go up. Once the segment is live, no frame is placed further ahead of the viewer than
/// [`MAX_LIVE_LEAD`], apart from the one frame time the first live frame gets.
#[derive(Debug)]
struct OutputTimeline {
    anchor: SegmentAnchor,
    last_output: Option<RelativeTime>,
    last_recorded: Option<AbsoluteTime>,
}

impl OutputTimeline {
    /// The timeline of a segment that opens with `first_frame`.
    fn opening_with(first_frame: AbsoluteTime, origin: FrameOrigin, phase: &ClipPhase, now: Instant) -> Self {
        match (origin, phase) {
            (FrameOrigin::LiveEdgePicture, _) => Self::previewing(first_frame, now),
            (FrameOrigin::Recorded, ClipPhase::History(_)) => Self::replaying_from(first_frame),
            (FrameOrigin::Recorded, ClipPhase::Live) => Self::live_from(first_frame, now),
        }
    }

    fn replaying_from(first_frame: AbsoluteTime) -> Self {
        Self {
            anchor: SegmentAnchor::Replaying(Anchor {
                cut: first_frame,
                base: RelativeTime::ZERO,
            }),
            last_output: None,
            last_recorded: None,
        }
    }

    fn live_from(first_frame: AbsoluteTime, now: Instant) -> Self {
        Self {
            anchor: SegmentAnchor::Live {
                anchor: Anchor {
                    cut: first_frame,
                    base: RelativeTime::ZERO,
                },
                clock: LiveClock {
                    started_at: now,
                    started_output: RelativeTime::ZERO,
                },
            },
            last_output: None,
            last_recorded: None,
        }
    }

    fn previewing(picture: AbsoluteTime, now: Instant) -> Self {
        Self {
            anchor: SegmentAnchor::AwaitingFirstLiveFrame {
                preview: picture,
                clock: LiveClock {
                    started_at: now,
                    started_output: RelativeTime::ZERO,
                },
            },
            last_output: None,
            last_recorded: None,
        }
    }

    /// The viewer has caught up with the recording: from now on frames arrive as they are recorded.
    fn go_live(&mut self, now: Instant) {
        if let SegmentAnchor::Replaying(anchor) = self.anchor {
            self.anchor = SegmentAnchor::Live {
                anchor,
                clock: LiveClock {
                    started_at: now,
                    started_output: self.last_output.unwrap_or(RelativeTime::ZERO),
                },
            };
        }
    }

    fn place(&mut self, timestamp: AbsoluteTime, now: Instant) -> RelativeTime {
        let went_back = self
            .last_recorded
            .is_some_and(|last_recorded| timestamp < last_recorded);
        self.last_recorded = Some(timestamp);

        let wanted = match (self.anchor, self.last_output) {
            (SegmentAnchor::Replaying(_), Some(last_output)) if went_back => {
                // The same holds while replaying: without a new cut, the frames after it would go out 1 ms apart.
                let base = last_output.next();
                self.anchor = SegmentAnchor::Replaying(Anchor { cut: timestamp, base });
                base
            }
            (SegmentAnchor::Replaying(anchor), _) => anchor.output_of(timestamp),
            (SegmentAnchor::AwaitingFirstLiveFrame { .. }, None) => RelativeTime::ZERO,
            (SegmentAnchor::AwaitingFirstLiveFrame { preview, .. }, Some(last_output)) => {
                // A frame recorded no later than the joined picture still goes out after it, and the frames
                // that follow keep their gaps from where it really went out.
                let base = last_output
                    .after_recorded(timestamp.since(preview).min(MAX_FIRST_LIVE_FRAME_GAP))
                    .max(last_output.next());
                self.anchor = SegmentAnchor::Live {
                    anchor: Anchor { cut: timestamp, base },
                    clock: LiveClock {
                        started_at: now,
                        started_output: base,
                    },
                };
                base
            }
            (SegmentAnchor::Live { clock, .. }, Some(last_output)) if went_back => {
                // A recorded time that went back no longer says where its frame belongs. Without a new cut,
                // the frames after it would go out 1 ms apart until the recording passed the old place again.
                let base = last_output.next();
                self.anchor = SegmentAnchor::Live {
                    anchor: Anchor { cut: timestamp, base },
                    clock,
                };
                base
            }
            (SegmentAnchor::Live { anchor, clock }, _) => {
                let wanted = anchor.output_of(timestamp);
                let live = clock.output_at(now);
                if live.after_elapsed(MAX_LIVE_LEAD) < wanted {
                    // The frames before this one reached us later than it did, so its recorded place is ahead
                    // of the viewer by the difference, and the viewer would wait that long and stay behind.
                    self.anchor = SegmentAnchor::Live {
                        anchor: Anchor {
                            cut: timestamp,
                            base: live,
                        },
                        clock,
                    };
                    live
                } else {
                    wanted
                }
            }
        };
        self.take(wanted, now)
    }

    /// Places a key frame of the picture already on screen: it plays now.
    fn place_current_picture(&mut self, now: Instant) -> anyhow::Result<RelativeTime> {
        let clock = match self.anchor {
            SegmentAnchor::Replaying(_) => anyhow::bail!("a segment that is still replaying has no current picture"),
            SegmentAnchor::AwaitingFirstLiveFrame { clock, .. } | SegmentAnchor::Live { clock, .. } => clock,
        };
        Ok(self.take(clock.output_at(now), now))
    }

    fn take(&mut self, wanted: RelativeTime, now: Instant) -> RelativeTime {
        let output = match self.last_output {
            // Moving the anchor for a late frame would also delay every frame that follows it.
            Some(last_output) if wanted <= last_output => last_output.next(),
            _ => wanted,
        };
        self.last_output = Some(output);

        let (SegmentAnchor::AwaitingFirstLiveFrame { clock, .. } | SegmentAnchor::Live { clock, .. }) =
            &mut self.anchor
        else {
            return output;
        };
        // A late frame plays at once, so the viewer is at that frame now. A frame ahead of the viewer plays when
        // the viewer reaches it, and restarting the clock there would count its wait as time the viewer played.
        if output < clock.output_at(now) {
            *clock = LiveClock {
                started_at: now,
                started_output: output,
            };
        }
        output
    }
}

/// Where a frame handed to the output comes from.
#[derive(Clone, Copy)]
enum FrameOrigin {
    Recorded,
    /// The picture a live-edge viewer joins on: the last one recorded before it arrived.
    LiveEdgePicture,
}

struct PendingFrame {
    data: Vec<u8>,
    timestamp: AbsoluteTime,
    codec: VpxCodec,
    key_frame: bool,
}

enum ClipPhase {
    History(HistoryPolicy),
    Live,
}

enum HistoryPolicy {
    EmitAll,
    KeepLatestGop,
}

#[derive(Clone, Copy)]
struct ReplayPoint {
    block_offset: u64,
    cluster_timestamp: u64,
}

struct PendingBlockGroup {
    offset: u64,
    block: Option<Vec<u8>>,
}

struct ClipNormalizer {
    clip_sequence: u64,
    clip: RecordingClip,
    reader_head: u64,
    decoder: TagDecoder<MatroskaSpec>,
    input: BytesMut,
    source_video: Option<SourceVideo>,
    track_entry: Option<TrackEntryState>,
    pending_block_group: Option<PendingBlockGroup>,
    cluster_timestamp: Option<u64>,
    timestamp_scale_ns: u64,
    phase: ClipPhase,
    replay_point: Option<ReplayPoint>,
    complete_boundary: u64,
    input_decoder: Option<InputDecoder>,
    output_segment: Option<OutputSegment>,
    next_segment_sequence: u64,
    processing_time: Duration,
    first_frame_timestamp: Option<AbsoluteTime>,
    frames_since_last_encode: u32,
    source_frames_processed: u64,
    sender: mpsc::Sender<anyhow::Result<SegmentEvent>>,
    config: SessionConfig,
}

#[derive(Clone, Copy)]
struct SyntheticKeyFrame {
    sent_at: Instant,
    bytes: u64,
}

impl SyntheticKeyFrame {
    fn next_allowed_at(self) -> Instant {
        // Rounding down would let small key frames through faster than the budget allows.
        let spacing_ms = self
            .bytes
            .saturating_mul(1000)
            .div_ceil(SYNTHETIC_KEY_FRAME_BYTES_PER_SECOND);
        self.sent_at + Duration::from_millis(spacing_ms)
    }
}

impl ClipNormalizer {
    fn new(
        clip_sequence: u64,
        start_at: StartAt,
        mut clip: RecordingClip,
        sender: mpsc::Sender<anyhow::Result<SegmentEvent>>,
        config: SessionConfig,
        next_segment_sequence: u64,
    ) -> anyhow::Result<Self> {
        let reader_head = clip.seek(SeekFrom::Start(0))?;
        anyhow::ensure!(reader_head == 0, "recording clip did not seek to its beginning");
        let phase = match start_at {
            StartAt::Beginning => ClipPhase::History(HistoryPolicy::EmitAll),
            StartAt::LiveEdge => ClipPhase::History(HistoryPolicy::KeepLatestGop),
        };
        Ok(Self {
            clip_sequence,
            clip,
            reader_head,
            decoder: new_decoder(),
            input: BytesMut::new(),
            source_video: None,
            track_entry: None,
            pending_block_group: None,
            cluster_timestamp: None,
            timestamp_scale_ns: WEBM_TIMESTAMP_SCALE_NS,
            phase,
            replay_point: None,
            complete_boundary: reader_head,
            input_decoder: None,
            output_segment: None,
            next_segment_sequence,
            processing_time: Duration::ZERO,
            first_frame_timestamp: None,
            frames_since_last_encode: 0,
            source_frames_processed: 0,
            sender,
            config,
        })
    }

    /// Answers a key-frame request: new source frames first, otherwise a key frame of the current picture.
    ///
    /// Synthetic key frames share a byte budget, so each one waits until the previous one has had time to drain.
    fn provide_key_frame(
        &mut self,
        key_frame_request: &SharedKeyFrameRequest,
        last_synthetic_key_frame: &mut Option<SyntheticKeyFrame>,
    ) -> anyhow::Result<()> {
        if !matches!(self.phase, ClipPhase::Live) || self.sender.is_closed() {
            return Ok(());
        }

        let processed_before = self.source_frames_processed;
        self.scan_available()?;
        if self.source_frames_processed != processed_before {
            return Ok(());
        }
        if last_synthetic_key_frame.is_some_and(|previous| Instant::now() < previous.next_allowed_at()) {
            return Ok(());
        }
        let (Some(segment), Some(picture)) = (
            self.output_segment.as_mut(),
            self.input_decoder.as_ref().and_then(InputDecoder::picture),
        ) else {
            return Ok(());
        };
        {
            // UNTESTED: output the viewer has not taken yet answers its request, so no key frame is made on top of
            // it. The viewer takes output under the same lock, so it cannot take the last of it between these two
            // checks. When changing this, check that a request handled while output is queued, or just after the
            // viewer took it, makes no key frame.
            let mut request = key_frame_request.lock();
            if !request.wanted || self.sender.capacity() < self.sender.max_capacity() {
                return Ok(());
            }
            request.wanted = false;
        }

        let (timestamp, bytes) = segment.encode_current_picture(picture)?;
        trace!(timestamp = timestamp.as_u64(), bytes, "Sent a synthetic key frame");
        let key_frame = SyntheticKeyFrame {
            sent_at: Instant::now(),
            bytes,
        };
        key_frame_request.lock().next_allowed_at = Some(key_frame.next_allowed_at());
        *last_synthetic_key_frame = Some(key_frame);
        Ok(())
    }

    fn scan_available(&mut self) -> anyhow::Result<()> {
        let mut process_frame = Self::process_frame;
        self.scan_available_with(&mut process_frame)
    }

    fn scan_available_with<F>(&mut self, process_frame: &mut F) -> anyhow::Result<()>
    where
        F: FnMut(&mut Self, PendingFrame) -> anyhow::Result<()>,
    {
        loop {
            if self.sender.is_closed() {
                return Ok(());
            }

            while let Some(positioned) = self.decoder.decode(&mut self.input)? {
                if self.sender.is_closed() {
                    return Ok(());
                }
                self.handle_tag_with(positioned, process_frame)?;
            }

            if self.sender.is_closed() {
                return Ok(());
            }
            if self.input.len() >= MAX_INPUT_BUFFER_BYTES {
                anyhow::bail!("recording input exceeds the resource limit");
            }

            let read_limit = (MAX_INPUT_BUFFER_BYTES - self.input.len()).min(INPUT_CHUNK_SIZE);
            anyhow::ensure!(read_limit > 0, "recording input cannot make progress");
            let mut buffer = vec![0; read_limit];
            let read = self.clip.read(&mut buffer)?;
            if read == 0 {
                return Ok(());
            }
            self.reader_head = self
                .reader_head
                .checked_add(u64::try_from(read).context("recording reader position overflow")?)
                .context("recording reader position overflow")?;
            self.input.extend_from_slice(&buffer[..read]);
        }
    }

    fn caught_up(&mut self) -> anyhow::Result<()> {
        let mut decode_frame = Self::decode_frame;
        let mut show_live_edge_picture = Self::show_live_edge_picture;
        self.caught_up_with(&mut decode_frame, &mut show_live_edge_picture)
    }

    /// Ends the history phase.
    ///
    /// For a live-edge viewer, the frames of the latest group of pictures are only decoded, to rebuild the current
    /// picture, and only the last one is processed. Its picture becomes the first output key frame, so the viewer
    /// starts at the live picture instead of replaying the group.
    fn caught_up_with<D, F>(&mut self, decode_frame: &mut D, process_frame: &mut F) -> anyhow::Result<()>
    where
        D: FnMut(&mut Self, PendingFrame) -> anyhow::Result<()>,
        F: FnMut(&mut Self, PendingFrame) -> anyhow::Result<()>,
    {
        let history = match std::mem::replace(&mut self.phase, ClipPhase::Live) {
            ClipPhase::History(history) => history,
            ClipPhase::Live => anyhow::bail!("clip {} sent caught-up twice", self.clip_sequence),
        };
        if let Some(segment) = self.output_segment.as_mut() {
            segment.timeline.go_live(Instant::now());
        }
        if matches!(history, HistoryPolicy::KeepLatestGop)
            && let Some(replay_point) = self.replay_point
        {
            let mut latest = None;
            let mut keep_latest = |this: &mut Self, frame: PendingFrame| match latest.replace(frame) {
                Some(previous) => decode_frame(this, previous),
                None => Ok(()),
            };
            self.replay_latest_gop_with(replay_point, &mut keep_latest)?;
            if let Some(latest) = latest {
                process_frame(self, latest)?;
            }
        }
        Ok(())
    }

    fn finish(mut self) -> anyhow::Result<u64> {
        anyhow::ensure!(
            matches!(self.phase, ClipPhase::Live),
            "clip {} ended before caught-up",
            self.clip_sequence
        );
        self.scan_available()?;
        if self.sender.is_closed() {
            return Ok(self.next_segment_sequence);
        }
        loop {
            if self.sender.is_closed() {
                return Ok(self.next_segment_sequence);
            }
            match self.decoder.decode_eof(&mut self.input) {
                Ok(Some(positioned)) => self.handle_tag(positioned)?,
                Ok(None) if self.decoder.is_finished() => break,
                Ok(None) => continue,
                Err(TagIteratorError::UnexpectedEOF { .. }) => {
                    debug!(
                        clip_sequence = self.clip_sequence,
                        bytes = self.input.len(),
                        "Discard incomplete trailing EBML element"
                    );
                    self.input.clear();
                    self.pending_block_group = None;
                    self.track_entry = None;
                    break;
                }
                Err(error) => return Err(error.into()),
            }
        }

        if let Some(segment) = self.output_segment.take() {
            segment.finish()?;
        }
        Ok(self.next_segment_sequence)
    }

    fn handle_tag(&mut self, positioned: PositionedTag<MatroskaSpec>) -> anyhow::Result<()> {
        let mut process_frame = Self::process_frame;
        self.handle_tag_with(positioned, &mut process_frame)
    }

    fn handle_tag_with<F>(
        &mut self,
        positioned: PositionedTag<MatroskaSpec>,
        process_frame: &mut F,
    ) -> anyhow::Result<()>
    where
        F: FnMut(&mut Self, PendingFrame) -> anyhow::Result<()>,
    {
        let offset = u64::try_from(positioned.offset).context("recording tag offset overflow")?;
        match positioned.tag {
            MatroskaSpec::TrackEntry(Master::Start) => {
                anyhow::ensure!(self.track_entry.is_none(), "nested video track entry");
                self.track_entry = Some(TrackEntryState::default());
            }
            MatroskaSpec::TrackEntry(Master::End) => {
                let track_entry = self
                    .track_entry
                    .take()
                    .context("track entry end arrived without a start")?;
                self.finish_track_entry(track_entry)?;
            }
            MatroskaSpec::TrackNumber(value) => {
                if let Some(track_entry) = &mut self.track_entry {
                    track_entry.track = Some(value);
                }
            }
            MatroskaSpec::TrackType(value) => {
                if let Some(track_entry) = &mut self.track_entry {
                    track_entry.track_type = Some(value);
                }
            }
            MatroskaSpec::CodecID(value) => {
                if let Some(track_entry) = &mut self.track_entry {
                    track_entry.codec_id = Some(value);
                }
            }
            MatroskaSpec::TimestampScale(value) => {
                self.timestamp_scale_ns = value;
            }
            MatroskaSpec::Cluster(Master::Start) => self.cluster_timestamp = None,
            MatroskaSpec::Timestamp(value) => self.cluster_timestamp = Some(value),
            MatroskaSpec::BlockGroup(Master::Start) => {
                anyhow::ensure!(self.pending_block_group.is_none(), "nested block group");
                self.pending_block_group = Some(PendingBlockGroup { offset, block: None });
            }
            MatroskaSpec::Block(data) => {
                let group = self
                    .pending_block_group
                    .as_mut()
                    .context("block arrived outside a block group")?;
                anyhow::ensure!(
                    group.block.replace(data).is_none(),
                    "block group contains multiple blocks"
                );
            }
            MatroskaSpec::BlockGroup(Master::End) => {
                let group = self
                    .pending_block_group
                    .take()
                    .context("block group end arrived without a start")?;
                let data = group.block.context("block group does not contain a block")?;
                self.handle_block_with(
                    MatroskaSpec::BlockGroup(Master::Full(vec![MatroskaSpec::Block(data)])),
                    group.offset,
                    process_frame,
                )?;
                self.complete_boundary = decoder_position(&self.decoder)?;
            }
            MatroskaSpec::SimpleBlock(data) => {
                self.handle_block_with(MatroskaSpec::SimpleBlock(data), offset, process_frame)?;
                self.complete_boundary = decoder_position(&self.decoder)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn finish_track_entry(&mut self, track_entry: TrackEntryState) -> anyhow::Result<()> {
        if track_entry.track_type != Some(1) {
            return Ok(());
        }
        anyhow::ensure!(self.source_video.is_none(), "multiple video tracks are not supported");
        let track = track_entry.track.context("video track number is missing")?;
        let codec_id = track_entry.codec_id.context("video codec ID is missing")?;
        let codec = match codec_id.as_str() {
            "V_VP8" | "vp8" => VpxCodec::VP8,
            "V_VP9" | "vp9" => VpxCodec::VP9,
            _ => anyhow::bail!("unsupported video codec: {codec_id}"),
        };
        self.source_video = Some(SourceVideo { track, codec });
        Ok(())
    }

    fn handle_block_with<F>(
        &mut self,
        tag: MatroskaSpec,
        block_offset: u64,
        process_frame: &mut F,
    ) -> anyhow::Result<()>
    where
        F: FnMut(&mut Self, PendingFrame) -> anyhow::Result<()>,
    {
        let cluster_timestamp = self.cluster_timestamp;
        let Some(frame) = self.frame_from_block(tag, cluster_timestamp)? else {
            return Ok(());
        };

        if matches!(&self.phase, ClipPhase::History(HistoryPolicy::KeepLatestGop)) {
            if frame.key_frame {
                self.replay_point = Some(ReplayPoint {
                    block_offset,
                    cluster_timestamp: cluster_timestamp.context("cluster timestamp is missing")?,
                });
            }
            return Ok(());
        }

        process_frame(self, frame)
    }

    fn frame_from_block(
        &self,
        tag: MatroskaSpec,
        cluster_timestamp: Option<u64>,
    ) -> anyhow::Result<Option<PendingFrame>> {
        let video = self
            .source_video
            .context("video track header not found before video data")?;
        let block = VideoBlock::new(tag, cluster_timestamp, video.codec)?;
        if block.track != video.track {
            return Ok(None);
        }

        let data = block.get_frame()?;
        let key_frame = is_vpx_key_frame(&data, video.codec);
        let timestamp = scale_timestamp(block.absolute_timestamp()?, self.timestamp_scale_ns)?;
        Ok(Some(PendingFrame {
            data,
            timestamp,
            codec: video.codec,
            key_frame,
        }))
    }

    /// Decodes a frame without showing it, to advance the decoder to a later picture.
    fn decode_frame(&mut self, frame: PendingFrame) -> anyhow::Result<()> {
        let input_decoder = self
            .input_decoder
            .get_or_insert_with(|| InputDecoder::new(frame.codec, self.config.encoder_threads));
        input_decoder.decode(&frame.data)?;
        Ok(())
    }

    fn process_frame(&mut self, frame: PendingFrame) -> anyhow::Result<()> {
        self.process_frame_from(frame, FrameOrigin::Recorded)
    }

    fn show_live_edge_picture(&mut self, frame: PendingFrame) -> anyhow::Result<()> {
        self.process_frame_from(frame, FrameOrigin::LiveEdgePicture)
    }

    fn process_frame_from(&mut self, frame: PendingFrame, origin: FrameOrigin) -> anyhow::Result<()> {
        let should_skip_encode = self.should_skip_encode(frame.timestamp);
        let processing_started = Instant::now();
        let result = self.process_frame_with_skip(frame, should_skip_encode, origin);
        self.processing_time += processing_started.elapsed();
        result
    }

    fn process_frame_with_skip(
        &mut self,
        frame: PendingFrame,
        should_skip_encode: bool,
        origin: FrameOrigin,
    ) -> anyhow::Result<()> {
        let input_decoder = self
            .input_decoder
            .get_or_insert_with(|| InputDecoder::new(frame.codec, self.config.encoder_threads));
        let dimensions = input_decoder.decode(&frame.data)?;
        self.source_frames_processed = self.source_frames_processed.saturating_add(1);
        let new_segment = next_segment_info(
            self.output_segment.as_ref().map(|segment| segment.dimensions),
            dimensions,
            self.next_segment_sequence,
        );

        if new_segment.is_none() && should_skip_encode {
            self.frames_since_last_encode += 1;
            return Ok(());
        }
        self.frames_since_last_encode = 0;

        if self.output_segment.is_some() && new_segment.is_some() {
            self.output_segment
                .take()
                .context("missing active output segment")?
                .finish()?;
        }

        if let Some(info) = new_segment {
            let timeline = OutputTimeline::opening_with(frame.timestamp, origin, &self.phase, Instant::now());
            self.output_segment = Some(OutputSegment::new(self.sender.clone(), info, self.config, timeline)?);
            self.next_segment_sequence = self
                .next_segment_sequence
                .checked_add(1)
                .context("segment sequence overflow")?;
        }
        let picture = self
            .input_decoder
            .as_ref()
            .and_then(InputDecoder::picture)
            .context("decoded picture is missing")?;
        self.output_segment
            .as_mut()
            .context("output segment is missing")?
            .encode(picture, frame.timestamp)?;
        Ok(())
    }

    fn should_skip_encode(&mut self, timestamp: AbsoluteTime) -> bool {
        let first_timestamp = *self.first_frame_timestamp.get_or_insert(timestamp);
        let media_advanced_ms = timestamp.since(first_timestamp).as_millis();
        let processing_ms = u64::try_from(self.processing_time.as_millis()).unwrap_or(u64::MAX);

        self.config.adaptive_frame_skip
            && media_advanced_ms < processing_ms
            && self.frames_since_last_encode < MAX_CONSECUTIVE_FRAME_SKIPS
    }

    fn replay_latest_gop_with<F>(&mut self, replay_point: ReplayPoint, process_frame: &mut F) -> anyhow::Result<()>
    where
        F: FnMut(&mut Self, PendingFrame) -> anyhow::Result<()>,
    {
        if self.sender.is_closed() {
            return Ok(());
        }

        let replay_end = self.complete_boundary;
        anyhow::ensure!(
            replay_point.block_offset <= replay_end,
            "replay point is after the complete scan boundary"
        );
        if replay_point.block_offset == replay_end {
            return Ok(());
        }

        let original_decoder = std::mem::replace(&mut self.decoder, new_decoder());
        let original_input = std::mem::take(&mut self.input);
        let original_reader_head = self.reader_head;
        let replay_result = (|| {
            self.seek_reader(replay_point.block_offset)?;
            self.replay_window(replay_point, replay_end, process_frame)
        })();

        self.decoder = original_decoder;
        self.input = original_input;
        let restore_result = self.seek_reader(original_reader_head);
        if let Err(restore_error) = restore_result {
            return Err(match replay_result {
                Ok(()) => restore_error.context("failed to restore recording reader"),
                Err(replay_error) => {
                    replay_error.context(format!("failed to restore recording reader: {restore_error:#}"))
                }
            });
        }
        replay_result
    }

    fn replay_window<F>(
        &mut self,
        replay_point: ReplayPoint,
        replay_end: u64,
        process_frame: &mut F,
    ) -> anyhow::Result<()>
    where
        F: FnMut(&mut Self, PendingFrame) -> anyhow::Result<()>,
    {
        let mut cluster_timestamp = Some(replay_point.cluster_timestamp);
        let mut block_group: Option<PendingBlockGroup> = None;

        loop {
            if self.sender.is_closed() {
                return Ok(());
            }

            while let Some(positioned) = self.decoder.decode(&mut self.input)? {
                if self.sender.is_closed() {
                    return Ok(());
                }
                self.handle_replay_tag(
                    positioned,
                    replay_point.block_offset,
                    &mut cluster_timestamp,
                    &mut block_group,
                    process_frame,
                )?;
            }

            if self.reader_head >= replay_end {
                anyhow::ensure!(self.input.is_empty(), "replay endpoint is inside an incomplete element");
                if let Some(group) = block_group.take() {
                    anyhow::ensure!(
                        group.offset < replay_end,
                        "replay endpoint is inside an incomplete block group"
                    );
                    self.process_replay_block_group(group, cluster_timestamp, process_frame)?;
                }
                return Ok(());
            }

            if self.input.len() >= MAX_INPUT_BUFFER_BYTES {
                anyhow::bail!("replay input exceeds the resource limit");
            }
            let read_limit = usize::try_from(replay_end - self.reader_head)
                .context("replay window is too large")?
                .min(INPUT_CHUNK_SIZE)
                .min(MAX_INPUT_BUFFER_BYTES - self.input.len());
            anyhow::ensure!(read_limit > 0, "replay input cannot make progress");
            let mut buffer = vec![0; read_limit];
            let read = self.clip.read(&mut buffer)?;
            anyhow::ensure!(read > 0, "recording ended before replay boundary");
            self.reader_head = self
                .reader_head
                .checked_add(u64::try_from(read).context("replay reader position overflow")?)
                .context("replay reader position overflow")?;
            self.input.extend_from_slice(&buffer[..read]);
        }
    }

    fn process_replay_block_group<F>(
        &mut self,
        group: PendingBlockGroup,
        cluster_timestamp: Option<u64>,
        process_frame: &mut F,
    ) -> anyhow::Result<()>
    where
        F: FnMut(&mut Self, PendingFrame) -> anyhow::Result<()>,
    {
        let data = group.block.context("replay block group does not contain a block")?;
        if let Some(frame) = self.frame_from_block(
            MatroskaSpec::BlockGroup(Master::Full(vec![MatroskaSpec::Block(data)])),
            cluster_timestamp,
        )? {
            process_frame(self, frame)?;
        }
        Ok(())
    }

    fn handle_replay_tag<F>(
        &mut self,
        positioned: PositionedTag<MatroskaSpec>,
        replay_offset: u64,
        cluster_timestamp: &mut Option<u64>,
        block_group: &mut Option<PendingBlockGroup>,
        process_frame: &mut F,
    ) -> anyhow::Result<()>
    where
        F: FnMut(&mut Self, PendingFrame) -> anyhow::Result<()>,
    {
        let offset = u64::try_from(positioned.offset)
            .context("replay tag offset overflow")?
            .checked_add(replay_offset)
            .context("replay tag offset overflow")?;
        match positioned.tag {
            MatroskaSpec::Cluster(Master::Start) => *cluster_timestamp = None,
            MatroskaSpec::Timestamp(value) => *cluster_timestamp = Some(value),
            MatroskaSpec::BlockGroup(Master::Start) => {
                anyhow::ensure!(block_group.is_none(), "nested replay block group");
                *block_group = Some(PendingBlockGroup { offset, block: None });
            }
            MatroskaSpec::Block(data) => {
                let group = block_group
                    .as_mut()
                    .context("replay block arrived outside a block group")?;
                anyhow::ensure!(
                    group.block.replace(data).is_none(),
                    "replay block group contains multiple blocks"
                );
            }
            MatroskaSpec::BlockGroup(Master::End) => {
                let group = block_group.take().context("replay block group end without a start")?;
                self.process_replay_block_group(group, *cluster_timestamp, process_frame)?;
            }
            MatroskaSpec::SimpleBlock(data) => {
                if let Some(frame) = self.frame_from_block(MatroskaSpec::SimpleBlock(data), *cluster_timestamp)? {
                    process_frame(self, frame)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn seek_reader(&mut self, position: u64) -> anyhow::Result<()> {
        self.clip.seek(SeekFrom::Start(position))?;
        self.reader_head = position;
        Ok(())
    }
}

fn new_decoder() -> TagDecoder<MatroskaSpec> {
    let mut decoder = TagDecoder::new(&[]);
    decoder.set_max_allowable_tag_size(Some(MAX_TAG_PAYLOAD_BYTES));
    decoder
}

fn decoder_position(decoder: &TagDecoder<MatroskaSpec>) -> anyhow::Result<u64> {
    u64::try_from(decoder.position()).context("decoder position overflow")
}

fn next_segment_info(
    current_dimensions: Option<Dimensions>,
    frame_dimensions: Dimensions,
    next_sequence: u64,
) -> Option<SegmentInfo> {
    (current_dimensions != Some(frame_dimensions)).then_some(SegmentInfo {
        sequence: next_sequence,
        width: frame_dimensions.width,
        height: frame_dimensions.height,
    })
}

fn scale_timestamp(value: u64, timestamp_scale_ns: u64) -> anyhow::Result<AbsoluteTime> {
    let nanoseconds = u128::from(value)
        .checked_mul(u128::from(timestamp_scale_ns))
        .context("video timestamp overflow")?;
    let ms =
        u64::try_from(nanoseconds / u128::from(WEBM_TIMESTAMP_SCALE_NS)).context("video timestamp is too large")?;
    Ok(AbsoluteTime(ms))
}

struct OutputSegment {
    info: SegmentInfo,
    dimensions: Dimensions,
    timeline: OutputTimeline,
    cluster_timestamp: Option<RelativeTime>,
    encoder: VpxEncoder,
    writer: WebmWriter<EventWriter>,
}

impl OutputSegment {
    fn new(
        sender: mpsc::Sender<anyhow::Result<SegmentEvent>>,
        info: SegmentInfo,
        config: SessionConfig,
        timeline: OutputTimeline,
    ) -> anyhow::Result<Self> {
        send_event(&sender, SegmentEvent::Begin(info))?;

        let encoder = VpxEncoder::builder()
            .timebase_num(1)
            .timebase_den(1000)
            .codec(VpxCodec::VP8)
            .width(info.width)
            .height(info.height)
            .threads(config.encoder_threads)
            .bitrate(OUTPUT_BITRATE)
            .preset(VpxEncoderPreset::BestPerformance)
            .build()?;
        let mut writer = WebmWriter::new(EventWriter { sender });
        write_header(&mut writer, info.width, info.height)?;

        Ok(Self {
            info,
            dimensions: Dimensions {
                width: info.width,
                height: info.height,
            },
            timeline,
            cluster_timestamp: None,
            encoder,
            writer,
        })
    }

    fn encode(&mut self, image: &VpxImage<'_>, timestamp: AbsoluteTime) -> anyhow::Result<()> {
        let previous_output = self.timeline.last_output;
        let relative_timestamp = self.timeline.place(timestamp, Instant::now());
        self.encode_at(image, relative_timestamp, previous_output, false)?;
        Ok(())
    }

    /// Encodes a key frame of the picture already on screen.
    ///
    /// Returns where it went on the output timeline and how many frame bytes it wrote.
    fn encode_current_picture(&mut self, image: &VpxImage<'_>) -> anyhow::Result<(RelativeTime, u64)> {
        let previous_output = self.timeline.last_output;
        let relative_timestamp = self.timeline.place_current_picture(Instant::now())?;
        let bytes = self.encode_at(image, relative_timestamp, previous_output, true)?;
        Ok((relative_timestamp, bytes))
    }

    fn encode_at(
        &mut self,
        image: &VpxImage<'_>,
        relative_timestamp: RelativeTime,
        previous_output: Option<RelativeTime>,
        force_key_frame: bool,
    ) -> anyhow::Result<u64> {
        // The encoder budgets bits by duration, so the idle time before a frame must not count as that frame's length.
        let duration = previous_output.map_or(FIRST_FRAME_DURATION_MS, |previous| {
            relative_timestamp.ms_since(previous).clamp(1, MAX_FRAME_DURATION_MS)
        });

        let cluster_timestamp_expired = self
            .cluster_timestamp
            .is_some_and(|cluster_timestamp| MAX_WEBM_BLOCK_TIMESTAMP < relative_timestamp.ms_since(cluster_timestamp));

        let flags = if force_key_frame || self.cluster_timestamp.is_none() || cluster_timestamp_expired {
            VPX_EFLAG_FORCE_KF
        } else {
            0
        };
        self.encoder.encode_frame(
            image,
            i64::try_from(relative_timestamp.as_u64()).context("relative timestamp is too large")?,
            usize::try_from(duration).unwrap_or(usize::MAX),
            flags,
        )?;
        self.write_encoded_frames()
    }

    fn write_encoded_frames(&mut self) -> anyhow::Result<u64> {
        let frames = self
            .encoder
            .packet_iterator()
            .filter_map(|packet| packet.frame())
            .map(|frame| {
                let timestamp =
                    RelativeTime(u64::try_from(frame.pts()).context("encoder returned a negative timestamp")?);
                let data = frame.buffer().context("encoder returned a frame without data")?;
                Ok((timestamp, data))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;

        let mut bytes = 0u64;
        for (timestamp, data) in frames {
            bytes = bytes.saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
            let is_key_frame = is_vpx_key_frame(&data, VpxCodec::VP8);
            anyhow::ensure!(
                self.cluster_timestamp.is_some() || is_key_frame,
                "output segment does not begin with a key frame"
            );
            if self.cluster_timestamp.is_none() || is_key_frame {
                if self.cluster_timestamp.is_some() {
                    self.writer.write(&MatroskaSpec::Cluster(Master::End))?;
                }
                self.writer.write_advanced(
                    &MatroskaSpec::Cluster(Master::Start),
                    WriteOptions::is_unknown_sized_element(),
                )?;
                self.writer.write(&MatroskaSpec::Timestamp(timestamp.as_u64()))?;
                self.cluster_timestamp = Some(timestamp);
            }

            let cluster_timestamp = self.cluster_timestamp.context("output cluster timestamp is missing")?;
            let block_timestamp = timestamp
                .checked_ms_since(cluster_timestamp)
                .context("output frame timestamp precedes its cluster")?;
            let block_timestamp =
                i16::try_from(block_timestamp).context("output cluster exceeds block timestamp range")?;
            let block = SimpleBlock::new_uncheked(&data, 1, block_timestamp, false, None, false, is_key_frame);
            self.writer.write(&MatroskaSpec::from(block))?;
        }

        Ok(bytes)
    }

    fn finish(mut self) -> anyhow::Result<()> {
        self.encoder.flush()?;
        self.write_encoded_frames()?;
        if self.cluster_timestamp.is_some() {
            self.writer.write(&MatroskaSpec::Cluster(Master::End))?;
        }
        let event_writer = self.writer.into_inner()?;
        send_event(&event_writer.sender, SegmentEvent::End)
            .with_context(|| format!("failed to finish segment {}", self.info.sequence))
    }
}

fn write_header(writer: &mut WebmWriter<EventWriter>, width: u32, height: u32) -> anyhow::Result<()> {
    writer.write(&MatroskaSpec::Ebml(Master::Full(vec![
        MatroskaSpec::EbmlVersion(1),
        MatroskaSpec::EbmlReadVersion(1),
        MatroskaSpec::EbmlMaxIdLength(4),
        MatroskaSpec::EbmlMaxSizeLength(8),
        MatroskaSpec::DocType("webm".to_owned()),
        MatroskaSpec::DocTypeVersion(4),
        MatroskaSpec::DocTypeReadVersion(2),
    ])))?;
    writer.write_advanced(
        &MatroskaSpec::Segment(Master::Start),
        WriteOptions::is_unknown_sized_element(),
    )?;
    writer.write(&MatroskaSpec::Info(Master::Full(vec![
        MatroskaSpec::TimestampScale(WEBM_TIMESTAMP_SCALE_NS),
        MatroskaSpec::MuxingApp("Devolutions Gateway".to_owned()),
        MatroskaSpec::WritingApp("Devolutions Gateway".to_owned()),
    ])))?;
    writer.write(&MatroskaSpec::Tracks(Master::Full(vec![MatroskaSpec::TrackEntry(
        Master::Full(vec![
            MatroskaSpec::TrackNumber(1),
            MatroskaSpec::TrackUID(1),
            MatroskaSpec::TrackType(1),
            MatroskaSpec::FlagEnabled(1),
            MatroskaSpec::FlagDefault(1),
            MatroskaSpec::FlagLacing(0),
            MatroskaSpec::CodecID("V_VP8".to_owned()),
            MatroskaSpec::Video(Master::Full(vec![
                MatroskaSpec::PixelWidth(u64::from(width)),
                MatroskaSpec::PixelHeight(u64::from(height)),
            ])),
        ]),
    )])))?;
    Ok(())
}

fn send_event(sender: &mpsc::Sender<anyhow::Result<SegmentEvent>>, event: SegmentEvent) -> anyhow::Result<()> {
    sender
        .blocking_send(Ok(event))
        .map_err(|_| anyhow::anyhow!("segment event receiver closed"))
}

struct EventWriter {
    sender: mpsc::Sender<anyhow::Result<SegmentEvent>>,
}

impl Write for EventWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        for chunk in buffer.chunks(OUTPUT_CHUNK_SIZE) {
            self.sender
                .blocking_send(Ok(SegmentEvent::Data(Bytes::copy_from_slice(chunk))))
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "segment event receiver closed"))?;
        }
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
