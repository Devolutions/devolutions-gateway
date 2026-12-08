use std::io::{Cursor, Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc as std_mpsc};
use std::thread;
use std::time::Duration;

use super::*;

#[derive(Default)]
struct ReaderStats {
    max_requested: usize,
    read_count: usize,
    seek_count: usize,
    seek_positions: Vec<u64>,
}

struct GrowingReader {
    data: Vec<u8>,
    position: usize,
    visible: Arc<AtomicUsize>,
    stats: Arc<Mutex<ReaderStats>>,
}

impl Read for GrowingReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let visible = self.visible.load(Ordering::Acquire).min(self.data.len());
        let available = visible.saturating_sub(self.position);
        let read = available.min(buffer.len());
        if read > 0 {
            buffer[..read].copy_from_slice(&self.data[self.position..self.position + read]);
            self.position += read;
        }
        let mut stats = self.stats.lock().expect("reader stats lock");
        stats.max_requested = stats.max_requested.max(buffer.len());
        stats.read_count += 1;
        Ok(read)
    }
}

impl Seek for GrowingReader {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        let next = match position {
            SeekFrom::Start(offset) => i64::try_from(offset).map_err(io::Error::other)?,
            SeekFrom::Current(offset) => i64::try_from(self.position)
                .map_err(io::Error::other)?
                .checked_add(offset)
                .ok_or_else(|| io::Error::other("seek overflow"))?,
            SeekFrom::End(offset) => i64::try_from(self.data.len())
                .map_err(io::Error::other)?
                .checked_add(offset)
                .ok_or_else(|| io::Error::other("seek overflow"))?,
        };
        if next < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "negative seek"));
        }
        self.position = usize::try_from(next).map_err(io::Error::other)?;
        let mut stats = self.stats.lock().expect("reader stats lock");
        stats.seek_count += 1;
        stats
            .seek_positions
            .push(u64::try_from(self.position).map_err(io::Error::other)?);
        u64::try_from(self.position).map_err(io::Error::other)
    }
}

fn video_clip_bytes(key_frames: &[bool], block_group: bool) -> Vec<u8> {
    video_clip_bytes_with_group_sizing(key_frames, block_group, false)
}

fn video_clip_bytes_with_group_sizing(key_frames: &[bool], block_group: bool, unknown_block_group: bool) -> Vec<u8> {
    use webm_iterable::matroska_spec::Block;

    let mut writer = WebmWriter::new(Vec::new());
    writer
        .write(&MatroskaSpec::Ebml(Master::Full(vec![
            MatroskaSpec::EbmlVersion(1),
            MatroskaSpec::EbmlReadVersion(1),
            MatroskaSpec::EbmlMaxIdLength(4),
            MatroskaSpec::EbmlMaxSizeLength(8),
            MatroskaSpec::DocType("webm".to_owned()),
            MatroskaSpec::DocTypeVersion(4),
            MatroskaSpec::DocTypeReadVersion(2),
        ])))
        .expect("write EBML header");
    writer
        .write_advanced(
            &MatroskaSpec::Segment(Master::Start),
            WriteOptions::is_unknown_sized_element(),
        )
        .expect("write segment start");
    writer
        .write(&MatroskaSpec::Info(Master::Full(vec![MatroskaSpec::TimestampScale(
            WEBM_TIMESTAMP_SCALE_NS,
        )])))
        .expect("write info");
    writer
        .write(&MatroskaSpec::Tracks(Master::Full(vec![MatroskaSpec::TrackEntry(
            Master::Full(vec![
                MatroskaSpec::TrackNumber(1),
                MatroskaSpec::TrackType(1),
                MatroskaSpec::CodecID("V_VP8".to_owned()),
            ]),
        )])))
        .expect("write video track");
    writer
        .write_advanced(
            &MatroskaSpec::Cluster(Master::Start),
            WriteOptions::is_unknown_sized_element(),
        )
        .expect("write cluster start");
    writer
        .write(&MatroskaSpec::Timestamp(0))
        .expect("write cluster timestamp");

    for (index, &key_frame) in key_frames.iter().enumerate() {
        let frame = if key_frame { [0] } else { [1] };
        let timestamp = i16::try_from(index * 30).expect("test timestamp fits");
        if block_group {
            if unknown_block_group {
                writer
                    .write_advanced(
                        &MatroskaSpec::BlockGroup(Master::Start),
                        WriteOptions::is_unknown_sized_element(),
                    )
                    .expect("write unknown-sized block group start");
            } else {
                writer
                    .write(&MatroskaSpec::BlockGroup(Master::Start))
                    .expect("write block group start");
            }
            writer
                .write(&MatroskaSpec::from(Block::new_uncheked(
                    1, timestamp, false, None, &frame,
                )))
                .expect("write block");
            writer
                .write(&MatroskaSpec::BlockGroup(Master::End))
                .expect("write block group end");
        } else {
            writer
                .write(&MatroskaSpec::from(SimpleBlock::new_uncheked(
                    &frame, 1, timestamp, false, None, false, key_frame,
                )))
                .expect("write simple block");
        }
    }

    if block_group {
        writer
            .write(&MatroskaSpec::Timestamp(1))
            .expect("write block group terminator");
    }

    writer.into_inner().expect("finish video clip bytes")
}

fn truncate_inside_block_payload(data: &[u8], block_index: usize) -> Vec<u8> {
    let mut decoder = TagDecoder::new(&[]);
    let mut input = BytesMut::from(data);
    let mut current_index = 0;
    while let Some(positioned) = decoder.decode(&mut input).expect("decode complete fixture") {
        if matches!(positioned.tag, MatroskaSpec::Block(_)) {
            if current_index == block_index {
                let block_end = decoder.position();
                let mut truncated = data.to_vec();
                truncated.truncate(block_end.checked_sub(1).expect("block payload is nonempty"));
                return truncated;
            }
            current_index += 1;
        }
    }
    panic!("fixture does not contain requested block");
}

fn truncate_before_last_timestamp(data: &[u8]) -> Vec<u8> {
    let mut decoder = TagDecoder::new(&[]);
    let mut input = BytesMut::from(data);
    let mut last_timestamp_start = None;
    while let Some(positioned) = decoder.decode(&mut input).expect("decode complete fixture") {
        if matches!(positioned.tag, MatroskaSpec::Timestamp(_)) {
            last_timestamp_start = Some(positioned.offset);
        }
    }
    let timestamp_start = last_timestamp_start.expect("fixture has a timestamp terminator");
    data[..timestamp_start].to_vec()
}

fn live_edge_normalizer<R>(reader: R) -> (ClipNormalizer, mpsc::Receiver<anyhow::Result<SegmentEvent>>)
where
    R: Read + Seek + Send + 'static,
{
    let (sender, receiver) = mpsc::channel(8);
    let normalizer = ClipNormalizer::new(
        0,
        StartAt::LiveEdge,
        RecordingClip::new(reader),
        sender,
        SessionConfig {
            encoder_threads: 1,
            adaptive_frame_skip: false,
        },
        0,
    )
    .expect("create live-edge normalizer");
    (normalizer, receiver)
}

struct Wall(Instant);

impl Wall {
    fn start() -> Self {
        Self(Instant::now())
    }

    fn at(&self, ms: u64) -> Instant {
        self.0 + Duration::from_millis(ms)
    }
}

#[test]
fn adaptive_frame_skip_is_bounded() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::anchored_at(AbsoluteTime(0));
    timeline.place(AbsoluteTime(0), wall.at(0));
    let processing = Duration::from_millis(100);

    assert!(timeline.should_skip_encode(AbsoluteTime(50), wall.at(50), processing, 0));
    assert!(!timeline.should_skip_encode(AbsoluteTime(50), wall.at(50), processing, 1));
}

// oracle: mutant adaptive frame skip dropping the first live frame or a recut click frame after a held frame
#[test]
fn adaptive_frame_skip_never_drops_first_live_or_recut_click_and_ignores_pre_join_stillness() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::previewing(AbsoluteTime(1_000));
    timeline.place(AbsoluteTime(1_000), wall.at(0));

    // The first live frame must not be skipped even if processing time is higher than its output timestamp.
    assert!(!timeline.should_skip_encode(AbsoluteTime(1_150), wall.at(18_000), Duration::from_millis(60), 0));
    assert_eq!(
        timeline.place(AbsoluteTime(1_150), wall.at(18_000)).timestamp,
        RelativeTime(30)
    );

    // The fresh click frame after a held pending frame triggers a recut (projected output 34 ms < 64 ms processing),
    // and must never be skipped because it carries the new live edge.
    assert!(!timeline.should_skip_encode(AbsoluteTime(19_250), wall.at(18_004), Duration::from_millis(64), 0));
    assert_eq!(
        timeline.place(AbsoluteTime(19_250), wall.at(18_004)).timestamp,
        RelativeTime(34)
    );

    // Subsequent ordinary frames still use output-timeline progress (not 18 s of pre-join stillness).
    assert!(timeline.should_skip_encode(AbsoluteTime(19_283), wall.at(18_037), Duration::from_millis(100), 0));
    assert!(!timeline.should_skip_encode(AbsoluteTime(19_283), wall.at(18_037), Duration::from_millis(100), 1));
}

// oracle: mutant cutting a live-edge segment on the stale preview timestamp instead of the first live frame
#[test]
fn a_live_edge_viewer_gets_the_first_new_frame_right_after_the_picture_it_joined_on() {
    let wall = Wall::start();
    // The screen was still for 27.3 s before the viewer joined.
    let mut timeline = OutputTimeline::previewing(AbsoluteTime(31_300));

    assert_eq!(
        timeline.place(AbsoluteTime(31_300), wall.at(0)).timestamp,
        RelativeTime(0)
    );
    assert_eq!(
        timeline.place(AbsoluteTime(58_600), wall.at(27_300)).timestamp,
        RelativeTime(30)
    );
    assert_eq!(
        timeline.place(AbsoluteTime(59_400), wall.at(28_100)).timestamp,
        RelativeTime(830)
    );
}

// oracle: mutant clamping a moving screen's short first live gap up to 30 ms
#[test]
fn a_live_edge_viewer_on_a_moving_screen_keeps_the_source_spacing() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::previewing(AbsoluteTime(57_790));

    assert_eq!(
        timeline.place(AbsoluteTime(57_790), wall.at(0)).timestamp,
        RelativeTime(0)
    );
    assert_eq!(
        timeline.place(AbsoluteTime(57_800), wall.at(10)).timestamp,
        RelativeTime(10)
    );
    assert_eq!(
        timeline.place(AbsoluteTime(57_833), wall.at(43)).timestamp,
        RelativeTime(43)
    );
}

// oracle: mutant the first live frame landing on the output time of the picture before it
#[test]
fn the_first_live_frame_is_always_later_than_the_joined_picture() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::previewing(AbsoluteTime(500));

    assert_eq!(timeline.place(AbsoluteTime(500), wall.at(0)).timestamp, RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(500), wall.at(0)).timestamp, RelativeTime(1));
}

// oracle: mutant a recorder's held pending frame locking the cut before a still screen
#[test]
fn a_held_frame_after_a_still_screen_does_not_replay_the_wait() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::previewing(AbsoluteTime(110_875));

    assert_eq!(
        timeline.place(AbsoluteTime(110_875), wall.at(0)).timestamp,
        RelativeTime(0)
    );
    // The recorder held 111_016 across an 18 s still screen, then flushed 129_250 190 ms later.
    assert_eq!(
        timeline.place(AbsoluteTime(111_016), wall.at(18_000)).timestamp,
        RelativeTime(30)
    );
    assert_eq!(
        timeline.place(AbsoluteTime(129_250), wall.at(18_190)).timestamp,
        RelativeTime(220)
    );
    assert_eq!(
        timeline.place(AbsoluteTime(129_350), wall.at(18_290)).timestamp,
        RelativeTime(320)
    );

    // Same-millisecond flush of held + fresh frame stays strictly monotonic and keeps the next gap.
    let mut same_ms = OutputTimeline::previewing(AbsoluteTime(110_875));
    assert_eq!(
        same_ms.place(AbsoluteTime(110_875), wall.at(0)).timestamp,
        RelativeTime(0)
    );
    assert_eq!(
        same_ms.place(AbsoluteTime(111_016), wall.at(18_000)).timestamp,
        RelativeTime(30)
    );
    assert_eq!(
        same_ms.place(AbsoluteTime(129_250), wall.at(18_000)).timestamp,
        RelativeTime(31)
    );
    assert_eq!(
        same_ms.place(AbsoluteTime(129_350), wall.at(18_100)).timestamp,
        RelativeTime(130)
    );
}

// oracle: mutant repeated burst recuts advancing the ceiling by 100 ms per pair of frames
#[test]
fn burst_recuts_never_push_output_far_ahead_of_the_ceiling() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::previewing(AbsoluteTime(0));
    assert_eq!(timeline.place(AbsoluteTime(0), wall.at(0)).timestamp, RelativeTime(0));
    assert_eq!(
        timeline.place(AbsoluteTime(100), wall.at(0)).timestamp,
        RelativeTime(30)
    );

    let mut last_output = RelativeTime(30);
    for step in 1..=100u64 {
        last_output = timeline.place(AbsoluteTime(100 + step * 100), wall.at(step)).timestamp;
    }
    // Ceiling at t=100 is 130 ms; with 100 ms lead, output stays bounded at <= 230 ms (not ~5,050 ms).
    assert!(
        last_output <= RelativeTime(230),
        "burst recuts ran ahead of ceiling: {last_output:?}"
    );
}

// oracle: mutant cutting a genuine still-screen gap after the segment is already live
#[test]
fn a_real_still_screen_after_going_live_keeps_its_gap() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::previewing(AbsoluteTime(110_875));

    assert_eq!(
        timeline.place(AbsoluteTime(110_875), wall.at(0)).timestamp,
        RelativeTime(0)
    );
    assert_eq!(
        timeline.place(AbsoluteTime(111_016), wall.at(141)).timestamp,
        RelativeTime(30)
    );
    assert_eq!(
        timeline.place(AbsoluteTime(129_250), wall.at(18_375)).timestamp,
        RelativeTime(18_264)
    );
}

// oracle: mutant arrival jitter ratcheting the live stream slower than the recording
#[test]
fn frames_that_arrive_unevenly_do_not_slow_down_the_live_stream() {
    let wall = Wall::start();

    // Alternating 134/116 ms 8 fps timestamps read every 125 ms keep exact recorded places.
    let mut alternating = OutputTimeline::previewing(AbsoluteTime(0));
    assert_eq!(
        alternating.place(AbsoluteTime(0), wall.at(0)).timestamp,
        RelativeTime(0)
    );
    assert_eq!(
        alternating.place(AbsoluteTime(30), wall.at(30)).timestamp,
        RelativeTime(30)
    );
    let mut recorded = 30;
    for frame in 1..=96u64 {
        recorded += if frame % 2 == 1 { 134 } else { 116 };
        assert_eq!(
            alternating
                .place(AbsoluteTime(recorded), wall.at(30 + frame * 125))
                .timestamp,
            RelativeTime(recorded)
        );
    }

    // 10 fps over 60 s with 0..400 ms uniform arrival jitter loses zero ongoing time.
    let mut jittered = OutputTimeline::previewing(AbsoluteTime(0));
    assert_eq!(jittered.place(AbsoluteTime(0), wall.at(0)).timestamp, RelativeTime(0));
    assert_eq!(
        jittered.place(AbsoluteTime(30), wall.at(30)).timestamp,
        RelativeTime(30)
    );
    let mut seed: u64 = 0x2545_F491_4F6C_DD1D;
    let mut prev_arrival = 30u64;
    let mut last_output = RelativeTime(30);
    for frame in 1..=600u64 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let delay = seed % 401;
        let ts = 30 + frame * 100;
        let arrival = prev_arrival.max(ts + delay);
        prev_arrival = arrival;
        last_output = jittered.place(AbsoluteTime(ts), wall.at(arrival)).timestamp;
    }
    assert_eq!(last_output, RelativeTime(60_030));

    // When the first live frame itself arrives 400 ms late, the anchor aligns once and loses nothing afterward.
    let mut late_anchor = OutputTimeline::previewing(AbsoluteTime(0));
    assert_eq!(
        late_anchor.place(AbsoluteTime(0), wall.at(0)).timestamp,
        RelativeTime(0)
    );
    assert_eq!(
        late_anchor.place(AbsoluteTime(200), wall.at(600)).timestamp,
        RelativeTime(30)
    );
    let mut out_after_align = RelativeTime(30);
    for frame in 2..=300u64 {
        let ts = frame * 200;
        out_after_align = late_anchor.place(AbsoluteTime(ts), wall.at(ts.max(600))).timestamp;
    }
    assert_eq!(out_after_align, RelativeTime(59_430));
}

// oracle: mutant a StartAt::Beginning clip compressing batched arrivals after CaughtUp
#[test]
fn anchored_second_clip_keeps_recorded_gaps_on_batched_arrivals() {
    let wall = Wall::start();
    let mut timeline =
        OutputTimeline::opening_with(AbsoluteTime(0), FrameOrigin::Recorded, StartAt::Beginning, wall.at(0));

    assert_eq!(timeline.place(AbsoluteTime(0), wall.at(0)).timestamp, RelativeTime(0));
    assert_eq!(
        timeline.place(AbsoluteTime(1_000), wall.at(10)).timestamp,
        RelativeTime(1_000)
    );
    assert_eq!(
        timeline.place(AbsoluteTime(2_000), wall.at(10)).timestamp,
        RelativeTime(2_000)
    );
    assert_eq!(
        timeline.place(AbsoluteTime(3_000), wall.at(10)).timestamp,
        RelativeTime(3_000)
    );
}

// oracle: mutant a live-edge mid-clip resize or empty-before-CaughtUp segment bypassing the live ceiling
#[test]
fn live_edge_segment_opened_by_recorded_frame_keeps_live_ceiling() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::opening_with(
        AbsoluteTime(1_150),
        FrameOrigin::Recorded,
        StartAt::LiveEdge,
        wall.at(18_000),
    );

    assert_eq!(
        timeline.place(AbsoluteTime(1_150), wall.at(18_000)).timestamp,
        RelativeTime(0)
    );
    // A held frame followed immediately by a fresh click after 18.1 s stillness must not replay 18.1 s.
    assert_eq!(
        timeline.place(AbsoluteTime(19_250), wall.at(18_000)).timestamp,
        RelativeTime(1)
    );
    assert_eq!(
        timeline.place(AbsoluteTime(19_350), wall.at(18_100)).timestamp,
        RelativeTime(100)
    );
}

// oracle: mutant a replayed segment being cut anywhere but at its first frame
#[test]
fn a_segment_that_starts_with_a_recorded_frame_keeps_every_gap() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::anchored_at(AbsoluteTime(1_000));

    assert_eq!(
        timeline.place(AbsoluteTime(1_000), wall.at(0)).timestamp,
        RelativeTime(0)
    );
    assert_eq!(
        timeline.place(AbsoluteTime(28_300), wall.at(0)).timestamp,
        RelativeTime(27_300)
    );
}

// oracle: mutant duplicate or backwards recorded timestamps emitting non-monotonic output PTS
#[test]
fn duplicate_and_backwards_timestamps_stay_strictly_monotonic() {
    let wall = Wall::start();

    let mut live = OutputTimeline::previewing(AbsoluteTime(1_000));
    assert_eq!(live.place(AbsoluteTime(1_000), wall.at(0)).timestamp, RelativeTime(0));
    assert_eq!(live.place(AbsoluteTime(1_010), wall.at(10)).timestamp, RelativeTime(10));
    assert_eq!(live.place(AbsoluteTime(1_010), wall.at(20)).timestamp, RelativeTime(11));
    assert_eq!(live.place(AbsoluteTime(1_005), wall.at(30)).timestamp, RelativeTime(12));
    assert_eq!(live.place(AbsoluteTime(1_055), wall.at(80)).timestamp, RelativeTime(62));

    // Backwards step after a >32.7 s cluster boundary must advance past the cluster rather than wrap behind it.
    let mut replay = OutputTimeline::anchored_at(AbsoluteTime(1_000));
    assert_eq!(replay.place(AbsoluteTime(1_000), wall.at(0)).timestamp, RelativeTime(0));
    assert_eq!(
        replay.place(AbsoluteTime(41_000), wall.at(0)).timestamp,
        RelativeTime(40_000)
    );
    assert_eq!(
        replay.place(AbsoluteTime(999), wall.at(0)).timestamp,
        RelativeTime(40_001)
    );
    assert_eq!(
        replay.place(AbsoluteTime(1_099), wall.at(0)).timestamp,
        RelativeTime(40_101)
    );
}

// oracle: mutant passing raw idle time or zero duration to the VP8 encoder
#[test]
fn frame_duration_is_bounded_for_first_frame_and_long_gaps() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::anchored_at(AbsoluteTime(1_000));

    let first = timeline.place(AbsoluteTime(1_000), wall.at(0));
    assert_eq!(
        first,
        PlacedFrame {
            timestamp: RelativeTime(0),
            duration: FIRST_FRAME_DURATION
        }
    );

    let duplicate = timeline.place(AbsoluteTime(1_000), wall.at(0));
    assert_eq!(
        duplicate,
        PlacedFrame {
            timestamp: RelativeTime(1),
            duration: MIN_FRAME_DURATION
        }
    );

    let normal = timeline.place(AbsoluteTime(1_250), wall.at(0));
    assert_eq!(
        normal,
        PlacedFrame {
            timestamp: RelativeTime(250),
            duration: FrameDuration(249)
        }
    );

    let after_idle = timeline.place(AbsoluteTime(28_300), wall.at(0));
    assert_eq!(
        after_idle,
        PlacedFrame {
            timestamp: RelativeTime(27_300),
            duration: MAX_FRAME_DURATION
        }
    );
}

// oracle: property monotonic
#[test]
fn output_timestamps_are_strictly_monotonic_for_any_input_sequence() {
    let wall = Wall::start();
    let max_lead_ms = u64::try_from(MAX_LIVE_LEAD.as_millis()).expect("small");
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_rand = |below: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % below
    };

    for trial in 0..100 {
        let is_live_edge = trial % 2 == 0;
        let mut timeline = if is_live_edge {
            OutputTimeline::previewing(AbsoluteTime(50_000))
        } else {
            OutputTimeline::anchored_at(AbsoluteTime(50_000))
        };
        let mut now = 0u64;
        let mut recorded = 50_000u64;
        let mut previous = timeline.place(AbsoluteTime(recorded), wall.at(now)).timestamp;
        let mut ceiling_origin: Option<(u64, u64)> = None;

        for _ in 0..200 {
            now += [0, 0, 1, 33, 100, 1_000, 30_000][usize::try_from(next_rand(7)).expect("small")];
            let advance = [0, 1, 33, 90, 500, 60_000][usize::try_from(next_rand(6)).expect("small")];
            let backtrack = [0, 0, 0, 20, 50_000][usize::try_from(next_rand(5)).expect("small")];
            recorded = recorded.saturating_add(advance).saturating_sub(backtrack);

            let placed = timeline.place(AbsoluteTime(recorded), wall.at(now));
            assert!(
                previous < placed.timestamp,
                "{placed:?} did not advance past {previous:?}"
            );
            assert!(MIN_FRAME_DURATION <= placed.duration && placed.duration <= MAX_FRAME_DURATION);
            if is_live_edge {
                if let Some((start_now, start_out)) = ceiling_origin {
                    let ceiling = start_out + (now - start_now);
                    assert!(
                        placed.timestamp.as_u64() <= ceiling + max_lead_ms || placed.timestamp == previous.next(),
                        "{placed:?} exceeded live ceiling {ceiling} + {max_lead_ms}"
                    );
                } else {
                    ceiling_origin = Some((now, placed.timestamp.as_u64()));
                }
            }
            previous = placed.timestamp;
        }
    }
}

fn empty_clip_bytes() -> Vec<u8> {
    let mut writer = WebmWriter::new(Vec::new());
    writer
        .write(&MatroskaSpec::Ebml(Master::Full(vec![
            MatroskaSpec::EbmlVersion(1),
            MatroskaSpec::EbmlReadVersion(1),
            MatroskaSpec::EbmlMaxIdLength(4),
            MatroskaSpec::EbmlMaxSizeLength(8),
            MatroskaSpec::DocType("webm".to_owned()),
            MatroskaSpec::DocTypeVersion(4),
            MatroskaSpec::DocTypeReadVersion(2),
        ])))
        .expect("write EBML header");
    writer
        .write_advanced(
            &MatroskaSpec::Segment(Master::Start),
            WriteOptions::is_unknown_sized_element(),
        )
        .expect("write segment start");
    writer
        .write_advanced(
            &MatroskaSpec::Cluster(Master::Start),
            WriteOptions::is_unknown_sized_element(),
        )
        .expect("write cluster start");
    writer
        .write(&MatroskaSpec::Timestamp(0))
        .expect("write cluster timestamp");
    writer.into_inner().expect("finish clip bytes")
}

mod replay;

#[test]
fn resolution_change_starts_the_next_output_segment() {
    let first_dimensions = Dimensions {
        width: 640,
        height: 480,
    };
    let second_dimensions = Dimensions {
        width: 1280,
        height: 720,
    };

    assert_eq!(
        next_segment_info(None, first_dimensions, 0),
        Some(SegmentInfo {
            sequence: 0,
            width: 640,
            height: 480,
        })
    );
    assert_eq!(next_segment_info(Some(first_dimensions), first_dimensions, 1), None);
    assert_eq!(
        next_segment_info(Some(first_dimensions), second_dimensions, 1),
        Some(SegmentInfo {
            sequence: 1,
            width: 1280,
            height: 720,
        })
    );
}

#[test]
fn scanner_uses_bounded_reads_and_constant_replay_metadata() {
    let data = video_clip_bytes(&[true, false, false, true, false], false);
    let visible = Arc::new(AtomicUsize::new(data.len()));
    let stats = Arc::new(Mutex::new(ReaderStats::default()));
    let reader = GrowingReader {
        data,
        position: 0,
        visible,
        stats: Arc::clone(&stats),
    };
    let (mut normalizer, _receiver) = live_edge_normalizer(reader);

    normalizer.scan_available().expect("scan available history");

    let stats = stats.lock().expect("reader stats lock");
    assert!(stats.max_requested <= INPUT_CHUNK_SIZE);
    assert_eq!(stats.seek_count, 1);
    assert!(normalizer.input.is_empty());
    assert!(normalizer.replay_point.is_some());
    assert!(normalizer.complete_boundary > normalizer.replay_point.expect("replay point").block_offset);
}

#[test]
fn incomplete_simple_block_continues_once_when_reader_grows() {
    let data = video_clip_bytes(&[true], false);
    let visible = Arc::new(AtomicUsize::new(data.len() - 1));
    let reader = GrowingReader {
        data: data.clone(),
        position: 0,
        visible: Arc::clone(&visible),
        stats: Arc::new(Mutex::new(ReaderStats::default())),
    };
    let (mut normalizer, _receiver) = live_edge_normalizer(reader);

    normalizer.scan_available().expect("scan partial simple block");
    assert!(normalizer.replay_point.is_none());

    visible.store(data.len(), Ordering::Release);
    normalizer.scan_available().expect("continue simple block");
    assert!(normalizer.replay_point.is_some());
    assert_eq!(
        normalizer.complete_boundary,
        u64::try_from(data.len()).expect("fixture length fits")
    );
}

#[test]
fn incomplete_block_group_does_not_become_a_replay_boundary() {
    let data = video_clip_bytes(&[true], true);
    let partial = truncate_inside_block_payload(&data, 0);
    let visible = Arc::new(AtomicUsize::new(partial.len()));
    let reader = GrowingReader {
        data: data.clone(),
        position: 0,
        visible: Arc::clone(&visible),
        stats: Arc::new(Mutex::new(ReaderStats::default())),
    };
    let (mut normalizer, _receiver) = live_edge_normalizer(reader);

    normalizer.scan_available().expect("scan partial block group");
    assert!(normalizer.replay_point.is_none());
    assert_eq!(normalizer.complete_boundary, 0);

    visible.store(data.len(), Ordering::Release);
    normalizer.scan_available().expect("continue block group");
    assert!(normalizer.replay_point.is_some());
    assert!(normalizer.complete_boundary > 0);
}

#[test]
fn oversized_element_is_rejected_before_unbounded_capture() {
    let oversized = vec![0xa3, 0x14, 0x00, 0x00, 0x01];
    let (mut normalizer, _receiver) = live_edge_normalizer(Cursor::new(oversized));

    assert!(normalizer.scan_available().is_err());
}

#[test]
fn output_data_events_are_bounded() {
    let (sender, mut receiver) = mpsc::channel(4);
    let mut writer = EventWriter { sender };
    let data = vec![0; OUTPUT_CHUNK_SIZE * 2 + 1];

    assert_eq!(writer.write(&data).expect("write output data"), data.len());
    for expected_len in [OUTPUT_CHUNK_SIZE, OUTPUT_CHUNK_SIZE, 1] {
        let event = receiver
            .blocking_recv()
            .expect("receive output data")
            .expect("output event");
        let SegmentEvent::Data(data) = event else {
            panic!("unexpected output event");
        };
        assert_eq!(data.len(), expected_len);
    }
}

#[test]
fn output_prefetch_is_bounded_and_refills_in_order() {
    let (sender, mut receiver) = mpsc::channel(OUTPUT_CHANNEL_CAPACITY);
    let mut writer = EventWriter { sender };
    let (partial_ready_sender, partial_ready_receiver) = std_mpsc::channel();
    let (prefetch_release_sender, prefetch_release_receiver) = std_mpsc::channel();
    let (prefetch_ready_sender, prefetch_ready_receiver) = std_mpsc::channel();
    let (refill_started_sender, refill_started_receiver) = std_mpsc::channel();
    let (finished_sender, finished_receiver) = std_mpsc::channel();
    let producer = thread::spawn(move || {
        writer.write_all(b"partial").expect("write partial output");
        partial_ready_sender.send(()).expect("signal partial output");
        prefetch_release_receiver.recv().expect("release prefetch");

        let mut prefetched = Vec::with_capacity(OUTPUT_CHANNEL_CAPACITY * OUTPUT_CHUNK_SIZE);
        for marker in 1..=OUTPUT_CHANNEL_CAPACITY {
            prefetched.extend(std::iter::repeat_n(
                u8::try_from(marker).expect("marker fits in u8"),
                OUTPUT_CHUNK_SIZE,
            ));
        }
        writer.write_all(&prefetched).expect("write prefetched output");
        prefetch_ready_sender.send(()).expect("signal full prefetch");

        refill_started_sender.send(()).expect("signal refill attempt");
        let mut refill = Vec::with_capacity(2 * OUTPUT_CHUNK_SIZE);
        for marker in OUTPUT_CHANNEL_CAPACITY + 1..=OUTPUT_CHANNEL_CAPACITY + 2 {
            refill.extend(std::iter::repeat_n(
                u8::try_from(marker).expect("marker fits in u8"),
                OUTPUT_CHUNK_SIZE,
            ));
        }
        writer.write_all(&refill).expect("write refill output");
        finished_sender.send(()).expect("signal producer completion");
    });

    partial_ready_receiver
        .recv_timeout(Duration::from_secs(1))
        .expect("partial output was not ready");
    assert_eq!(receiver.len(), 1);
    let partial = receiver
        .try_recv()
        .expect("receive partial output")
        .expect("partial output event");
    assert_eq!(partial, SegmentEvent::Data(Bytes::from_static(b"partial")));

    prefetch_release_sender.send(()).expect("release prefetch");
    prefetch_ready_receiver
        .recv_timeout(Duration::from_secs(1))
        .expect("prefetch did not fill");
    assert_eq!(receiver.len(), OUTPUT_CHANNEL_CAPACITY);
    assert_eq!(receiver.len() * OUTPUT_CHUNK_SIZE, 256 * 1024);
    refill_started_receiver
        .recv_timeout(Duration::from_secs(1))
        .expect("refill did not start");
    assert!(matches!(
        finished_receiver.recv_timeout(Duration::from_millis(25)),
        Err(std_mpsc::RecvTimeoutError::Timeout)
    ));

    for expected_marker in 1..=OUTPUT_CHANNEL_CAPACITY {
        let event = receiver
            .try_recv()
            .expect("receive prefetched output")
            .expect("prefetched output event");
        let SegmentEvent::Data(data) = event else {
            panic!("unexpected output event");
        };
        assert_eq!(data.len(), OUTPUT_CHUNK_SIZE);
        let expected_marker = u8::try_from(expected_marker).expect("marker fits in u8");
        assert!(data.iter().all(|&byte| byte == expected_marker));
    }
    finished_receiver
        .recv_timeout(Duration::from_secs(1))
        .expect("producer did not finish after consumption");
    for expected_marker in OUTPUT_CHANNEL_CAPACITY + 1..=OUTPUT_CHANNEL_CAPACITY + 2 {
        let event = receiver
            .try_recv()
            .expect("receive refilled output")
            .expect("refilled output event");
        let SegmentEvent::Data(data) = event else {
            panic!("unexpected output event");
        };
        assert_eq!(data.len(), OUTPUT_CHUNK_SIZE);
        let expected_marker = u8::try_from(expected_marker).expect("marker fits in u8");
        assert!(data.iter().all(|&byte| byte == expected_marker));
    }
    producer.join().expect("producer thread panicked");
}

#[test]
fn truncated_clip_tail_does_not_abort_the_following_clip() {
    let mut truncated = empty_clip_bytes();
    truncated.extend_from_slice(&[0xa3, 0x84, 0x81, 0x00]);
    let complete = empty_clip_bytes();
    let events = vec![
        RecordingEvent::ClipStarted {
            sequence: 0,
            start_at: StartAt::Beginning,
            clip: RecordingClip::new(Cursor::new(truncated)),
        },
        RecordingEvent::CaughtUp,
        RecordingEvent::ClipEnded,
        RecordingEvent::ClipStarted {
            sequence: 1,
            start_at: StartAt::Beginning,
            clip: RecordingClip::new(Cursor::new(complete)),
        },
        RecordingEvent::CaughtUp,
        RecordingEvent::ClipEnded,
        RecordingEvent::SessionEnded,
    ];
    let (input_sender, input_receiver) = mpsc::channel(events.len());
    for event in events {
        input_sender.blocking_send(Ok(event)).expect("queue recording event");
    }
    drop(input_sender);
    let (output_sender, mut output_receiver) = mpsc::channel(1);

    normalize_events(
        input_receiver,
        output_sender,
        SessionConfig {
            encoder_threads: 1,
            adaptive_frame_skip: false,
        },
    )
    .expect("normalize reconnecting clips");
    assert!(output_receiver.blocking_recv().is_none());
}

#[test]
fn corruption_before_an_incomplete_tail_still_fails() {
    let mut corrupted = empty_clip_bytes();
    corrupted.extend_from_slice(&[0xff, 0x80]);
    corrupted.extend_from_slice(&[0xa3, 0x84, 0x81, 0x00]);
    let events = vec![
        RecordingEvent::ClipStarted {
            sequence: 0,
            start_at: StartAt::Beginning,
            clip: RecordingClip::new(Cursor::new(corrupted)),
        },
        RecordingEvent::CaughtUp,
        RecordingEvent::ClipEnded,
        RecordingEvent::SessionEnded,
    ];
    let (input_sender, input_receiver) = mpsc::channel(events.len());
    for event in events {
        input_sender.blocking_send(Ok(event)).expect("queue recording event");
    }
    drop(input_sender);
    let (output_sender, _output_receiver) = mpsc::channel(1);

    let error = normalize_events(
        input_receiver,
        output_sender,
        SessionConfig {
            encoder_threads: 1,
            adaptive_frame_skip: false,
        },
    )
    .expect_err("corruption before the incomplete tail must fail");

    assert!(format!("{error:#}").contains("corrupted"), "{error:#}");
}
