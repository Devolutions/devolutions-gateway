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

// oracle: intent devolutions-gateway/src/streaming.intent.md §The normalizer
#[test]
fn a_live_edge_viewer_gets_the_first_new_frame_right_after_the_picture_it_joined_on() {
    // The screen was still for 27.3 s before the viewer joined.
    let mut timeline = OutputTimeline::previewing(AbsoluteTime(31_300));

    assert_eq!(timeline.place(AbsoluteTime(31_300)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(58_600)), RelativeTime(30));
    assert_eq!(timeline.place(AbsoluteTime(59_400)), RelativeTime(830));
}

// oracle: intent devolutions-gateway/src/streaming.intent.md §The normalizer
#[test]
fn a_live_edge_viewer_on_a_moving_screen_keeps_the_source_spacing() {
    let mut timeline = OutputTimeline::previewing(AbsoluteTime(57_790));

    assert_eq!(timeline.place(AbsoluteTime(57_790)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(57_800)), RelativeTime(10));
    assert_eq!(timeline.place(AbsoluteTime(57_833)), RelativeTime(43));
}

// oracle: mutant the first live frame landing on the output time of the picture before it
#[test]
fn the_first_live_frame_is_always_later_than_the_joined_picture() {
    let mut timeline = OutputTimeline::previewing(AbsoluteTime(500));

    assert_eq!(timeline.place(AbsoluteTime(500)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(500)), RelativeTime(1));
}

// oracle: intent devolutions-gateway/src/streaming.intent.md §synthetic-key-frames
#[test]
fn the_first_live_frame_follows_the_key_frames_sent_while_the_screen_was_still() {
    let mut timeline = OutputTimeline::previewing(AbsoluteTime(31_300));

    assert_eq!(timeline.place(AbsoluteTime(31_300)), RelativeTime(0));
    assert_eq!(
        timeline.place_current_picture(Duration::from_millis(340)),
        RelativeTime(340)
    );
    assert_eq!(
        timeline.place_current_picture(Duration::from_millis(3_300)),
        RelativeTime(3_300)
    );
    assert_eq!(timeline.place(AbsoluteTime(58_600)), RelativeTime(3_330));
    assert_eq!(
        timeline.place_current_picture(Duration::from_millis(100)),
        RelativeTime(3_430)
    );
    assert_eq!(timeline.place(AbsoluteTime(59_400)), RelativeTime(4_130));
}

// oracle: mutant a late recorded frame shifting the next frame off its recorded time
#[test]
fn a_late_recorded_frame_does_not_shift_the_next_frame() {
    let mut timeline = OutputTimeline::starting_at(AbsoluteTime(10_000));

    assert_eq!(timeline.place(AbsoluteTime(10_000)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(24_746)), RelativeTime(14_746));
    assert_eq!(
        timeline.place_current_picture(Duration::from_millis(5_000)),
        RelativeTime(19_746)
    );
    assert_eq!(
        timeline.place_current_picture(Duration::from_millis(10_000)),
        RelativeTime(24_746)
    );
    assert_eq!(timeline.place(AbsoluteTime(30_246)), RelativeTime(24_747));
    assert_eq!(timeline.place(AbsoluteTime(34_856)), RelativeTime(24_856));
}

// oracle: mutant a recorded frame sharing an output time with the synthetic key frame that took its place
#[test]
fn a_recorded_frame_whose_place_was_taken_moves_alone() {
    let mut timeline = OutputTimeline::starting_at(AbsoluteTime(1_000));

    assert_eq!(timeline.place(AbsoluteTime(1_000)), RelativeTime(0));
    for expected in [100, 101, 102] {
        assert_eq!(
            timeline.place_current_picture(Duration::from_millis(100)),
            RelativeTime(expected)
        );
    }
    assert_eq!(timeline.place(AbsoluteTime(1_102)), RelativeTime(103));
    assert_eq!(timeline.place(AbsoluteTime(1_200)), RelativeTime(200));
}

// oracle: mutant the second of two recorded frames whose places were taken going back in time
#[test]
fn recorded_frames_whose_places_were_taken_stay_in_order() {
    let mut timeline = OutputTimeline::starting_at(AbsoluteTime(1_000));

    assert_eq!(timeline.place(AbsoluteTime(1_000)), RelativeTime(0));
    assert_eq!(
        timeline.place_current_picture(Duration::from_millis(80)),
        RelativeTime(80)
    );
    assert_eq!(timeline.place(AbsoluteTime(1_033)), RelativeTime(81));
    assert_eq!(timeline.place(AbsoluteTime(1_066)), RelativeTime(82));
    assert_eq!(timeline.place(AbsoluteTime(1_100)), RelativeTime(100));
}

// oracle: mutant synthetic key frames advancing only one millisecond after the first live frame
#[test]
fn key_frames_follow_elapsed_time_after_the_first_live_frame() {
    let mut timeline = OutputTimeline::previewing(AbsoluteTime(31_300));

    assert_eq!(timeline.place(AbsoluteTime(31_300)), RelativeTime(0));
    assert_eq!(
        timeline.place_current_picture(Duration::from_millis(340)),
        RelativeTime(340)
    );
    assert_eq!(timeline.place(AbsoluteTime(58_600)), RelativeTime(370));
    assert_eq!(
        timeline.place_current_picture(Duration::from_millis(4_000)),
        RelativeTime(4_370)
    );
    assert_eq!(timeline.place(AbsoluteTime(59_400)), RelativeTime(4_371));
}

// oracle: mutant synthetic key frames advancing only one millisecond and leaving the still-screen gap to replay
#[test]
fn a_late_batch_after_a_still_screen_does_not_replay_the_wait() {
    let mut timeline = OutputTimeline::starting_at(AbsoluteTime(0));
    let mut samples = vec![
        (0, timeline.place(AbsoluteTime(0))),
        (16_304, timeline.place(AbsoluteTime(16_304))),
    ];
    for elapsed in (100..=22_900).step_by(100) {
        samples.push((
            16_304 + elapsed,
            timeline.place_current_picture(Duration::from_millis(elapsed)),
        ));
    }

    let batch_arrival = 16_304 + 22_900;
    let late = timeline.place(AbsoluteTime(16_304 + 141));
    let caught_up = timeline.place(AbsoluteTime(16_304 + 141 + 22_897));
    samples.extend([(batch_arrival, late), (batch_arrival, caught_up)]);
    for pair in samples.windows(2) {
        let (before, previous) = pair[0];
        let (now, current) = pair[1];
        assert!(
            previous < current && current.ms_since(previous) <= now - before + 1_000,
            "{pair:?}"
        );
    }
    assert_eq!(caught_up, RelativeTime(39_342));
}

// oracle: mutant a replayed segment being cut anywhere but at its first frame
#[test]
fn a_segment_that_starts_with_a_recorded_frame_keeps_every_gap() {
    let mut timeline = OutputTimeline::starting_at(AbsoluteTime(1_000));

    assert_eq!(timeline.place(AbsoluteTime(1_000)), RelativeTime(0));
    assert_eq!(timeline.place(AbsoluteTime(28_300)), RelativeTime(27_300));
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
