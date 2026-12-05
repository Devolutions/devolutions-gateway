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

#[test]
fn adaptive_frame_skip_is_bounded() {
    let (mut normalizer, _receiver) = live_edge_normalizer(Cursor::new(Vec::new()));
    normalizer.config.adaptive_frame_skip = true;
    normalizer.first_frame_timestamp = Some(AbsoluteTime(0));
    normalizer.processing_time = Duration::from_millis(100);

    assert!(normalizer.should_skip_encode(AbsoluteTime(50)));
    normalizer.frames_since_last_encode = 1;
    assert!(!normalizer.should_skip_encode(AbsoluteTime(50)));

    normalizer.frames_since_last_encode = 0;
    normalizer.config.adaptive_frame_skip = false;
    assert!(!normalizer.should_skip_encode(AbsoluteTime(50)));
}

/// Real time for the timeline tests: `at(ms)` is that long after the test began.
struct Wall(Instant);

impl Wall {
    fn start() -> Self {
        Self(Instant::now())
    }

    fn at(&self, ms: u64) -> Instant {
        self.0 + Duration::from_millis(ms)
    }
}

fn key_frame(timeline: &mut OutputTimeline, now: Instant) -> RelativeTime {
    timeline.place_current_picture(now).expect("the segment is live")
}

// oracle: intent devolutions-gateway/src/streaming.intent.md §The normalizer
#[test]
fn a_live_edge_viewer_gets_the_first_new_frame_right_after_the_picture_it_joined_on() {
    let wall = Wall::start();
    // The screen was still for 27.3 s before the viewer joined.
    let mut timeline = OutputTimeline::previewing(AbsoluteTime(31_300), wall.at(0));

    assert_eq!(timeline.place(AbsoluteTime(31_300), wall.at(0)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(58_600), wall.at(27_300)), RelativeTime(30));
    assert_eq!(timeline.place(AbsoluteTime(59_400), wall.at(28_100)), RelativeTime(830));
}

// oracle: intent devolutions-gateway/src/streaming.intent.md §The normalizer
#[test]
fn a_live_edge_viewer_on_a_moving_screen_keeps_the_source_spacing() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::previewing(AbsoluteTime(57_790), wall.at(0));

    assert_eq!(timeline.place(AbsoluteTime(57_790), wall.at(0)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(57_800), wall.at(10)), RelativeTime(10));
    assert_eq!(timeline.place(AbsoluteTime(57_833), wall.at(43)), RelativeTime(43));
}

// oracle: mutant the first live frame landing on the output time of the picture before it
#[test]
fn the_first_live_frame_is_always_later_than_the_joined_picture() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::previewing(AbsoluteTime(500), wall.at(0));

    assert_eq!(timeline.place(AbsoluteTime(500), wall.at(0)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(500), wall.at(0)), RelativeTime(1));
}

// oracle: intent devolutions-gateway/src/streaming.intent.md §synthetic-key-frames
#[test]
fn key_frames_of_a_still_screen_follow_real_time() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::previewing(AbsoluteTime(31_300), wall.at(0));

    assert_eq!(timeline.place(AbsoluteTime(31_300), wall.at(0)), RelativeTime(0));
    assert_eq!(key_frame(&mut timeline, wall.at(340)), RelativeTime(340));
    assert_eq!(key_frame(&mut timeline, wall.at(3_300)), RelativeTime(3_300));
    assert_eq!(
        timeline.place(AbsoluteTime(58_600), wall.at(3_300)),
        RelativeTime(3_330)
    );
    assert_eq!(key_frame(&mut timeline, wall.at(3_400)), RelativeTime(3_400));
    assert_eq!(key_frame(&mut timeline, wall.at(63_400)), RelativeTime(63_400));
    assert_eq!(
        timeline.place(AbsoluteTime(118_700), wall.at(63_400)),
        RelativeTime(63_430)
    );
}

// oracle: mutant two key frames made in the same millisecond sharing an output time
#[test]
fn key_frames_made_at_the_same_moment_stay_in_order() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::live_from(AbsoluteTime(1_000), wall.at(0));

    assert_eq!(timeline.place(AbsoluteTime(1_000), wall.at(0)), RelativeTime(0));
    assert_eq!(key_frame(&mut timeline, wall.at(100)), RelativeTime(100));
    assert_eq!(key_frame(&mut timeline, wall.at(100)), RelativeTime(101));
    assert_eq!(key_frame(&mut timeline, wall.at(100)), RelativeTime(102));
    assert_eq!(key_frame(&mut timeline, wall.at(200)), RelativeTime(200));
}

// oracle: mutant frames that reach us a little early being held back each time, so the stream runs slow
#[test]
fn frames_that_arrive_unevenly_keep_their_recorded_places() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::live_from(AbsoluteTime(0), wall.at(0));

    assert_eq!(timeline.place(AbsoluteTime(0), wall.at(0)), RelativeTime(0));
    // Recorded 134 and 116 ms apart in turn, as an 8 fps source does, but read every 125 ms.
    let mut recorded = 0;
    for frame in 1..=96u64 {
        recorded += if frame % 2 == 1 { 134 } else { 116 };
        assert_eq!(
            timeline.place(AbsoluteTime(recorded), wall.at(frame * 125)),
            RelativeTime(recorded)
        );
    }
    assert_eq!(recorded, 12_000);
}

// oracle: mutant a frame further ahead of the viewer than the allowed lead keeping its recorded place
#[test]
fn a_frame_keeps_its_recorded_place_only_up_to_the_allowed_lead() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::live_from(AbsoluteTime(0), wall.at(0));
    assert_eq!(timeline.place(AbsoluteTime(0), wall.at(0)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(100), wall.at(0)), RelativeTime(100));

    let mut timeline = OutputTimeline::live_from(AbsoluteTime(0), wall.at(0));
    assert_eq!(timeline.place(AbsoluteTime(0), wall.at(0)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(101), wall.at(0)), RelativeTime(1));
}

// oracle: mutant a frame placed ahead of the viewer moving the clock, so a burst runs ahead without limit
#[test]
fn a_frame_ahead_of_the_viewer_does_not_move_the_clock() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::live_from(AbsoluteTime(0), wall.at(0));

    assert_eq!(timeline.place(AbsoluteTime(0), wall.at(0)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(100), wall.at(0)), RelativeTime(100));
    assert_eq!(timeline.place(AbsoluteTime(200), wall.at(0)), RelativeTime(101));
    assert_eq!(key_frame(&mut timeline, wall.at(50)), RelativeTime(102));
    assert_eq!(key_frame(&mut timeline, wall.at(150)), RelativeTime(150));
}

// oracle: mutant a segment that is still replaying handing out key frames on a clock it does not have
#[test]
fn a_replaying_segment_makes_no_key_frame() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::replaying_from(AbsoluteTime(1_000));

    assert_eq!(timeline.place(AbsoluteTime(1_000), wall.at(0)), RelativeTime(0));
    assert!(timeline.place_current_picture(wall.at(100)).is_err());
}

// oracle: mutant a segment that opens while the viewer is live, as after a resolution change, having no clock
#[test]
fn a_segment_that_opens_while_the_viewer_is_live_follows_real_time() {
    let wall = Wall::start();
    let mut timeline =
        OutputTimeline::opening_with(AbsoluteTime(1_000), FrameOrigin::Recorded, &ClipPhase::Live, wall.at(0));

    assert_eq!(timeline.place(AbsoluteTime(1_000), wall.at(0)), RelativeTime(0));
    assert_eq!(key_frame(&mut timeline, wall.at(250)), RelativeTime(250));
    assert_eq!(timeline.place(AbsoluteTime(9_000), wall.at(300)), RelativeTime(300));
}

// oracle: mutant a segment that opens during the replay being tied to the clock and squeezed to real time
#[test]
fn a_segment_that_opens_during_the_replay_keeps_recorded_times() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::opening_with(
        AbsoluteTime(1_000),
        FrameOrigin::Recorded,
        &ClipPhase::History(HistoryPolicy::EmitAll),
        wall.at(0),
    );

    assert_eq!(timeline.place(AbsoluteTime(1_000), wall.at(0)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(9_000), wall.at(1)), RelativeTime(8_000));
}

// oracle: mutant the picture a live-edge viewer joins on being treated as a frame recorded while it watched
#[test]
fn a_segment_that_opens_with_the_joined_picture_waits_for_the_first_live_frame() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::opening_with(
        AbsoluteTime(1_000),
        FrameOrigin::LiveEdgePicture,
        &ClipPhase::Live,
        wall.at(0),
    );

    assert_eq!(timeline.place(AbsoluteTime(1_000), wall.at(0)), RelativeTime(0));
    assert_eq!(key_frame(&mut timeline, wall.at(5_000)), RelativeTime(5_000));
    assert_eq!(timeline.place(AbsoluteTime(9_000), wall.at(5_000)), RelativeTime(5_030));
}

// oracle: mutant a replayed segment being cut anywhere but at its first frame, or held back by the clock
#[test]
fn a_replaying_segment_keeps_every_gap_however_fast_it_is_read() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::replaying_from(AbsoluteTime(1_000));

    assert_eq!(timeline.place(AbsoluteTime(1_000), wall.at(0)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(28_300), wall.at(0)), RelativeTime(27_300));
    assert_eq!(timeline.place(AbsoluteTime(28_333), wall.at(1)), RelativeTime(27_333));
}

// oracle: mutant a late recorded frame being moved to the time it arrived
#[test]
fn a_late_recorded_frame_keeps_its_place() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::live_from(AbsoluteTime(1_000), wall.at(0));

    assert_eq!(timeline.place(AbsoluteTime(1_000), wall.at(0)), RelativeTime(0));
    // Recorded 100 ms after the first frame, it reaches us 800 ms late.
    assert_eq!(timeline.place(AbsoluteTime(1_100), wall.at(900)), RelativeTime(100));
    assert_eq!(timeline.place(AbsoluteTime(1_150), wall.at(950)), RelativeTime(150));
}

// oracle: mutant the clock running on while late frames hold the stream back, so the next key frame jumps
#[test]
fn a_key_frame_after_late_frames_does_not_jump_to_real_time() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::live_from(AbsoluteTime(0), wall.at(0));

    assert_eq!(timeline.place(AbsoluteTime(0), wall.at(0)), RelativeTime(0));
    assert_eq!(key_frame(&mut timeline, wall.at(10_000)), RelativeTime(10_000));
    // The frames recorded during those ten seconds only come now, one every 100 ms.
    for index in 1..=50 {
        assert_eq!(
            timeline.place(AbsoluteTime(index * 100), wall.at(10_000 + index * 100)),
            RelativeTime(10_000 + index)
        );
    }
    assert_eq!(key_frame(&mut timeline, wall.at(15_100)), RelativeTime(10_150));
    // The recorder has caught up: this frame was recorded just now.
    assert_eq!(
        timeline.place(AbsoluteTime(15_200), wall.at(15_200)),
        RelativeTime(10_250)
    );
    assert_eq!(
        timeline.place(AbsoluteTime(15_233), wall.at(15_233)),
        RelativeTime(10_283)
    );
}

// oracle: mutant frames recorded before the cut piling up 1 ms apart until the recording reaches the cut again
#[test]
fn frames_recorded_before_the_cut_keep_their_gaps() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::live_from(AbsoluteTime(1_000), wall.at(0));

    assert_eq!(timeline.place(AbsoluteTime(1_000), wall.at(0)), RelativeTime(0));
    // One frame carries a time a minute ahead of the recording, and the timeline is cut on it.
    assert_eq!(timeline.place(AbsoluteTime(61_000), wall.at(100)), RelativeTime(100));
    assert_eq!(timeline.place(AbsoluteTime(1_200), wall.at(200)), RelativeTime(101));
    assert_eq!(timeline.place(AbsoluteTime(1_300), wall.at(300)), RelativeTime(201));
    assert_eq!(key_frame(&mut timeline, wall.at(1_300)), RelativeTime(1_201));
    assert_eq!(timeline.place(AbsoluteTime(2_400), wall.at(1_400)), RelativeTime(1_301));
}

// oracle: mutant recorded times that start over inside the span already played, piling up 1 ms apart
#[test]
fn recorded_times_that_start_over_keep_their_gaps() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::live_from(AbsoluteTime(0), wall.at(0));

    assert_eq!(timeline.place(AbsoluteTime(0), wall.at(0)), RelativeTime(0));
    assert_eq!(
        timeline.place(AbsoluteTime(60_000), wall.at(60_000)),
        RelativeTime(60_000)
    );
    assert_eq!(timeline.place(AbsoluteTime(100), wall.at(60_100)), RelativeTime(60_001));
    assert_eq!(timeline.place(AbsoluteTime(200), wall.at(60_200)), RelativeTime(60_101));
    assert_eq!(timeline.place(AbsoluteTime(300), wall.at(60_300)), RelativeTime(60_201));
}

// oracle: mutant recorded times that went back while replaying, piling up 1 ms apart once the viewer is live
#[test]
fn recorded_times_that_went_back_before_the_viewer_caught_up_keep_their_gaps() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::replaying_from(AbsoluteTime(1_000));

    assert_eq!(timeline.place(AbsoluteTime(1_000), wall.at(0)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(61_000), wall.at(0)), RelativeTime(60_000));
    timeline.go_live(wall.at(0));
    assert_eq!(timeline.place(AbsoluteTime(1_200), wall.at(100)), RelativeTime(60_001));
    assert_eq!(timeline.place(AbsoluteTime(1_300), wall.at(200)), RelativeTime(60_101));
}

// oracle: mutant recorded times that went back during the replay piling up 1 ms apart, then and once live
#[test]
fn recorded_times_that_go_back_during_the_replay_keep_their_gaps() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::replaying_from(AbsoluteTime(1_000));

    assert_eq!(timeline.place(AbsoluteTime(1_000), wall.at(0)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(61_000), wall.at(0)), RelativeTime(60_000));
    assert_eq!(timeline.place(AbsoluteTime(1_200), wall.at(0)), RelativeTime(60_001));
    assert_eq!(timeline.place(AbsoluteTime(1_300), wall.at(0)), RelativeTime(60_101));
    timeline.go_live(wall.at(0));
    assert_eq!(timeline.place(AbsoluteTime(1_400), wall.at(100)), RelativeTime(60_201));
}

// oracle: mutant only a large step back, or only one that does not reach zero, cutting the timeline again
#[test]
fn any_step_back_in_recorded_time_cuts_the_timeline_again() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::live_from(AbsoluteTime(0), wall.at(0));
    assert_eq!(timeline.place(AbsoluteTime(0), wall.at(0)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(100), wall.at(100)), RelativeTime(100));
    assert_eq!(timeline.place(AbsoluteTime(99), wall.at(101)), RelativeTime(101));
    assert_eq!(timeline.place(AbsoluteTime(149), wall.at(151)), RelativeTime(151));

    let mut timeline = OutputTimeline::live_from(AbsoluteTime(0), wall.at(0));
    assert_eq!(timeline.place(AbsoluteTime(0), wall.at(0)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(100), wall.at(100)), RelativeTime(100));
    assert_eq!(timeline.place(AbsoluteTime(0), wall.at(200)), RelativeTime(101));
    assert_eq!(timeline.place(AbsoluteTime(100), wall.at(300)), RelativeTime(201));
}

// oracle: mutant a step back to zero during the replay not cutting the timeline again
#[test]
fn recorded_times_that_start_over_during_the_replay_keep_their_gaps() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::replaying_from(AbsoluteTime(1_000));

    assert_eq!(timeline.place(AbsoluteTime(1_000), wall.at(0)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(1_100), wall.at(100)), RelativeTime(100));
    assert_eq!(timeline.place(AbsoluteTime(0), wall.at(101)), RelativeTime(101));
    timeline.go_live(wall.at(101));
    assert_eq!(timeline.place(AbsoluteTime(100), wall.at(201)), RelativeTime(201));
}

// oracle: mutant the first live frame anchored on the joined picture's place when it had to go out 1 ms after it
#[test]
fn a_first_live_frame_recorded_before_the_joined_picture_does_not_shorten_the_next_gap() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::previewing(AbsoluteTime(1_000), wall.at(0));

    assert_eq!(timeline.place(AbsoluteTime(1_000), wall.at(0)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(900), wall.at(100)), RelativeTime(1));
    assert_eq!(timeline.place(AbsoluteTime(1_000), wall.at(200)), RelativeTime(101));
}

// oracle: mutant the first live frame anchored 1 ms after the start instead of 1 ms after the last output
#[test]
fn a_first_live_frame_recorded_before_the_joined_picture_follows_the_last_key_frame() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::previewing(AbsoluteTime(1_000), wall.at(0));

    assert_eq!(timeline.place(AbsoluteTime(1_000), wall.at(0)), RelativeTime(0));
    assert_eq!(key_frame(&mut timeline, wall.at(500)), RelativeTime(500));
    assert_eq!(timeline.place(AbsoluteTime(900), wall.at(600)), RelativeTime(501));
    assert_eq!(timeline.place(AbsoluteTime(1_000), wall.at(700)), RelativeTime(601));
}

// oracle: mutant a step back during the replay not cutting the timeline when only the first frame went out
#[test]
fn a_step_back_right_after_the_first_replayed_frame_keeps_the_gaps() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::replaying_from(AbsoluteTime(1_000));

    assert_eq!(timeline.place(AbsoluteTime(1_000), wall.at(0)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(900), wall.at(0)), RelativeTime(1));
    assert_eq!(timeline.place(AbsoluteTime(1_000), wall.at(0)), RelativeTime(101));
}

// oracle: mutant the clock restarting when a frame is held to real time, losing the part of a millisecond
#[test]
fn a_frame_held_to_real_time_does_not_lose_parts_of_a_millisecond() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::live_from(AbsoluteTime(0), wall.at(0));

    assert_eq!(timeline.place(AbsoluteTime(0), wall.at(0)), RelativeTime(0));
    let held_at = wall.at(0) + Duration::from_micros(200_900);
    assert_eq!(timeline.place(AbsoluteTime(500), held_at), RelativeTime(200));
    let asked_at = wall.at(0) + Duration::from_micros(300_200);
    assert_eq!(key_frame(&mut timeline, asked_at), RelativeTime(300));
}

// oracle: mutant the first live frame moving the viewer's clock ahead by its own 30 ms
#[test]
fn the_first_live_frame_does_not_move_the_viewer_ahead() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::previewing(AbsoluteTime(0), wall.at(0));

    assert_eq!(timeline.place(AbsoluteTime(0), wall.at(0)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(30), wall.at(0)), RelativeTime(30));
    // 130 ms ahead of a viewer that is still at 0: over the allowed lead, so it is held to the viewer.
    assert_eq!(timeline.place(AbsoluteTime(130), wall.at(0)), RelativeTime(31));
    assert_eq!(key_frame(&mut timeline, wall.at(200)), RelativeTime(200));
}

// oracle: mutant the joined picture not telling the clock where the viewer is when it goes out late
#[test]
fn key_frames_follow_the_moment_the_joined_picture_went_out() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::previewing(AbsoluteTime(31_300), wall.at(0));

    assert_eq!(timeline.place(AbsoluteTime(31_300), wall.at(300)), RelativeTime(0));
    assert_eq!(key_frame(&mut timeline, wall.at(400)), RelativeTime(100));
}

// oracle: mutant a frame with the same recorded time as the one before it cutting the timeline again
#[test]
fn a_frame_with_the_recorded_time_of_the_one_before_it_does_not_move_later_frames() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::live_from(AbsoluteTime(1_000), wall.at(0));

    assert_eq!(timeline.place(AbsoluteTime(1_000), wall.at(0)), RelativeTime(0));
    assert_eq!(key_frame(&mut timeline, wall.at(500)), RelativeTime(500));
    assert_eq!(timeline.place(AbsoluteTime(1_000), wall.at(600)), RelativeTime(501));
    assert_eq!(timeline.place(AbsoluteTime(1_100), wall.at(800)), RelativeTime(502));
}

// oracle: mutant the clock restarting on every output and losing the part of a millisecond each time
#[test]
fn key_frames_do_not_lose_parts_of_a_millisecond() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::live_from(AbsoluteTime(0), wall.at(0));

    assert_eq!(timeline.place(AbsoluteTime(0), wall.at(0)), RelativeTime(0));
    for step in 1..=10u64 {
        let now = wall.at(0) + Duration::from_micros(step * 1_900);
        assert_eq!(key_frame(&mut timeline, now), RelativeTime(step * 1_900 / 1_000));
    }
}

// oracle: mutant a viewer that catches up before any frame went out starting its clock somewhere else than zero
#[test]
fn a_viewer_that_caught_up_before_the_first_frame_starts_at_zero() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::replaying_from(AbsoluteTime(1_000));

    timeline.go_live(wall.at(0));
    assert_eq!(key_frame(&mut timeline, wall.at(250)), RelativeTime(250));
}

// oracle: mutant a frame held to real time without the anchor being cut on it, so the next frame loses its gap
#[test]
fn the_frame_after_one_held_to_real_time_keeps_its_recorded_gap() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::live_from(AbsoluteTime(0), wall.at(0));

    assert_eq!(timeline.place(AbsoluteTime(0), wall.at(0)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(5_000), wall.at(100)), RelativeTime(100));
    assert_eq!(timeline.place(AbsoluteTime(5_033), wall.at(1_000)), RelativeTime(133));
}

// oracle: mutant a recorded frame sharing an output time with the synthetic key frame that took its place
#[test]
fn a_recorded_frame_whose_place_was_taken_moves_alone() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::live_from(AbsoluteTime(1_000), wall.at(0));

    assert_eq!(timeline.place(AbsoluteTime(1_000), wall.at(0)), RelativeTime(0));
    assert_eq!(key_frame(&mut timeline, wall.at(100)), RelativeTime(100));
    assert_eq!(key_frame(&mut timeline, wall.at(101)), RelativeTime(101));
    assert_eq!(key_frame(&mut timeline, wall.at(102)), RelativeTime(102));
    assert_eq!(timeline.place(AbsoluteTime(1_102), wall.at(110)), RelativeTime(103));
    assert_eq!(timeline.place(AbsoluteTime(1_200), wall.at(210)), RelativeTime(200));
}

// oracle: mutant the second of two recorded frames whose places were taken going back in time
#[test]
fn recorded_frames_whose_places_were_taken_stay_in_order() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::live_from(AbsoluteTime(1_000), wall.at(0));

    assert_eq!(timeline.place(AbsoluteTime(1_000), wall.at(0)), RelativeTime(0));
    assert_eq!(key_frame(&mut timeline, wall.at(80)), RelativeTime(80));
    assert_eq!(timeline.place(AbsoluteTime(1_033), wall.at(80)), RelativeTime(81));
    assert_eq!(timeline.place(AbsoluteTime(1_066), wall.at(80)), RelativeTime(82));
    assert_eq!(timeline.place(AbsoluteTime(1_100), wall.at(100)), RelativeTime(100));
}

// oracle: mutant a recorded frame placed ahead of real time, which makes the viewer wait and stay behind
#[test]
fn a_frame_recorded_long_after_the_one_before_it_is_not_placed_ahead_of_real_time() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::live_from(AbsoluteTime(1_000), wall.at(0));

    // The first frame sat in the recorder for five seconds before it reached us.
    assert_eq!(timeline.place(AbsoluteTime(1_000), wall.at(0)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(6_000), wall.at(100)), RelativeTime(100));
    assert_eq!(timeline.place(AbsoluteTime(6_033), wall.at(133)), RelativeTime(133));
    assert_eq!(timeline.place(AbsoluteTime(6_100), wall.at(200)), RelativeTime(200));
}

// oracle: mutant the first live frame anchoring the segment although it was recorded long before it arrived
#[test]
fn a_late_batch_after_a_still_screen_does_not_replay_the_wait() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::previewing(AbsoluteTime(16_304), wall.at(0));

    assert_eq!(timeline.place(AbsoluteTime(16_304), wall.at(0)), RelativeTime(0));
    for elapsed in (100..=22_900).step_by(100) {
        assert_eq!(key_frame(&mut timeline, wall.at(elapsed)), RelativeTime(elapsed));
    }
    // The screen moves again. The recorder hands over the frame it held through the wait, then the new one.
    assert_eq!(
        timeline.place(AbsoluteTime(16_445), wall.at(22_900)),
        RelativeTime(22_930)
    );
    assert_eq!(
        timeline.place(AbsoluteTime(39_342), wall.at(22_900)),
        RelativeTime(22_931)
    );
    assert_eq!(
        timeline.place(AbsoluteTime(39_375), wall.at(22_933)),
        RelativeTime(22_933)
    );
    assert_eq!(key_frame(&mut timeline, wall.at(23_933)), RelativeTime(23_933));
}

// oracle: mutant catching up cutting the timeline again, so frames lose the places the replay gave them
#[test]
fn a_viewer_that_caught_up_keeps_the_places_of_the_replay() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::replaying_from(AbsoluteTime(10_000));

    assert_eq!(timeline.place(AbsoluteTime(10_000), wall.at(0)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(11_000), wall.at(0)), RelativeTime(1_000));
    timeline.go_live(wall.at(0));
    // Recorded 50 ms after the last replayed frame, it reaches us 50 ms late.
    assert_eq!(timeline.place(AbsoluteTime(11_050), wall.at(100)), RelativeTime(1_050));
}

// oracle: mutant a viewer that replayed the recording keeping the recording's clock once it is live
#[test]
fn a_viewer_that_caught_up_does_not_wait_through_a_still_screen_again() {
    let wall = Wall::start();
    let mut timeline = OutputTimeline::replaying_from(AbsoluteTime(0));

    assert_eq!(timeline.place(AbsoluteTime(0), wall.at(0)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(1_000), wall.at(0)), RelativeTime(1_000));
    // The screen had been still for 20 s when the viewer caught up.
    timeline.go_live(wall.at(0));
    assert_eq!(key_frame(&mut timeline, wall.at(500)), RelativeTime(1_500));
    assert_eq!(timeline.place(AbsoluteTime(21_600), wall.at(600)), RelativeTime(1_600));
    assert_eq!(timeline.place(AbsoluteTime(21_633), wall.at(633)), RelativeTime(1_633));
}

// oracle: mutant any placement rule that lets output times repeat, go back, or run ahead of the viewer
#[test]
fn a_live_segment_never_goes_back_and_never_runs_ahead_of_the_viewer() {
    let max_lead = u64::try_from(MAX_LIVE_LEAD.as_millis()).expect("small");
    let wall = Wall::start();
    let mut seed: u64 = 0x2545_F491_4F6C_DD1D;
    let mut random = |below: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % below
    };

    for _ in 0..200 {
        let mut timeline = OutputTimeline::previewing(AbsoluteTime(50_000), wall.at(0));
        let mut now = 0;
        let mut recorded = 50_000;
        let mut previous = timeline.place(AbsoluteTime(recorded), wall.at(now));
        // The viewer plays `played` at `played_at`, and on from there in real time until a late frame shows.
        let (mut played_at, mut played) = (now, previous.as_u64());

        for _ in 0..300 {
            now += [0, 0, 1, 33, 100, 1_000, 30_000][usize::try_from(random(7)).expect("small")];
            let output = if random(2) == 0 {
                key_frame(&mut timeline, wall.at(now))
            } else {
                // Recorded times jump ahead, repeat and even go back, as a held or reordered frame would.
                recorded = recorded + [0, 1, 33, 90, 500, 60_000][usize::try_from(random(6)).expect("small")]
                    - [0, 0, 0, 20][usize::try_from(random(4)).expect("small")];
                timeline.place(AbsoluteTime(recorded), wall.at(now))
            };

            assert!(previous < output, "{output:?} does not come after {previous:?}");
            let viewer = played + (now - played_at);
            // One millisecond is what a frame takes to step past another.
            assert!(
                output.as_u64() <= viewer + max_lead || output == previous.next(),
                "{output:?} is ahead of the viewer at {viewer}"
            );
            if output.as_u64() < viewer {
                (played_at, played) = (now, output.as_u64());
            }
            previous = output;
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
        input_sender
            .blocking_send(InputEvent::Recording(Ok(event)))
            .expect("queue recording event");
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
        &SharedKeyFrameRequest::default(),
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
        input_sender
            .blocking_send(InputEvent::Recording(Ok(event)))
            .expect("queue recording event");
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
        &SharedKeyFrameRequest::default(),
    )
    .expect_err("corruption before the incomplete tail must fail");

    assert!(format!("{error:#}").contains("corrupted"), "{error:#}");
}

// oracle: intent devolutions-gateway/src/streaming.intent.md §synthetic-key-frames
#[test]
fn a_synthetic_key_frame_holds_the_next_one_back_by_its_size() {
    let sent_at = Instant::now();
    let key_frame = SyntheticKeyFrame {
        sent_at,
        bytes: 150_000,
    };

    assert_eq!(key_frame.next_allowed_at(), sent_at + Duration::from_millis(500));
}

// oracle: intent devolutions-gateway/src/streaming.intent.md §synthetic-key-frames
#[test]
fn a_small_synthetic_key_frame_still_holds_the_next_one_back() {
    let sent_at = Instant::now();
    let spacing_ms = |bytes| {
        let key_frame = SyntheticKeyFrame { sent_at, bytes };
        key_frame.next_allowed_at().duration_since(sent_at).as_millis()
    };

    assert_eq!(spacing_ms(1), 1);
    assert_eq!(spacing_ms(300), 1);
    assert_eq!(spacing_ms(301), 2);
    assert_eq!(spacing_ms(599), 2);
}
