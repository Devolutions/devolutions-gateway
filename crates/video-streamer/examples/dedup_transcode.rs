//! Experiment: post-recording "drop unchanged frames + re-encode" for Gateway WebM recordings.
//!
//! Decodes every frame of a VP8/VP9 WebM recording with XMF, keeps only frames whose picture changed
//! (block-diff against the last kept frame), re-encodes the kept frames with their original timestamps,
//! writes a WebM, then runs `webm_remux` like Gateway's `RemuxJob`. Several variants share one decode pass.
//! Finally it decodes the outputs in lockstep with the input and computes luma PSNR sampled every second.
//!
//! Usage:
//!   dedup_transcode <xmf-lib> <input.webm> <out-dir> <name> [--only <v1,v2>] [--explore] [--no-psnr] [--kf-ms <ms>]
//!
//! Variant names are parsed into settings, e.g. `t12-r0-q10-good` (see `parse_variant`).
//!
//! Writes `<out-dir>/<name>__<variant>.webm` and `<out-dir>/<name>.json`.

use std::fmt::Write as _;
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use cadeau::xmf::vpx::{
    VpxCodec, VpxDecoder, VpxEncoder, VpxEncoderDeadline, VpxImage, VpxRateControl, VpxRateControlMode, is_key_frame,
};
use webm_iterable::errors::TagIteratorError;
use webm_iterable::matroska_spec::{Block, Master, MatroskaSpec, SimpleBlock};
use webm_iterable::{WebmIterator, WebmWriter, WriteOptions};

const VPX_EFLAG_FORCE_KF: u32 = 0x0000_0001;
// Full resolution: a 320-wide box downscale averaged terminal/web text away, so t12 missed whole-screen
// text changes (rdp-active-r1 @250s showed stale content). Kept as a knob for a cheaper detector.
const GRAY_WIDTH: usize = 8192;
const BLOCK: usize = 8;
/// 0 = a single 8x8 block over the threshold counts as a change. The KB's 0.1% rule (13 blocks at 1024x768,
/// 24 at 1590x946) misses a clock's seconds digit (~4 blocks) once detection runs at full resolution.
const MIN_CHANGED_FRACTION: f64 = 0.0;
const PSNR_SAMPLE_MS: u64 = 1000;
const PSNR_CAP: f64 = 99.0;
/// Picked after the `--explore` pass on web-idle-r1 and rdp-active-r1.
const DEFAULT_VARIANTS: &str = "all-br1,t12-r0-br1,t12-r5-br4x,t4-r0-br1,t4-r5-br4x";
/// A previous run looped on `next_frame()` and wrote 106 GB. Abort any variant whose output grows past this.
const MAX_OUTPUT_BYTES: u64 = 200 * 1024 * 1024;

struct Frame {
    abs_ms: u64,
    data: Vec<u8>,
}

struct Input {
    width: u32,
    height: u32,
    codec: VpxCodec,
    frames: Vec<Frame>,
}

fn read_webm(path: &Path) -> anyhow::Result<Input> {
    let file = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut itr = WebmIterator::new(BufReader::new(file), &[]);
    itr.emit_master_end_when_eof(false);

    let mut width = None;
    let mut height = None;
    let mut codec = None;
    let mut in_cluster = false;
    let mut cluster_ts: Option<u64> = None;
    let mut frames = Vec::new();

    for tag in &mut itr {
        let tag = match tag {
            Ok(tag) => tag,
            Err(TagIteratorError::UnexpectedEOF { .. }) => break,
            Err(e) => return Err(e.into()),
        };
        match tag {
            MatroskaSpec::Cluster(Master::Start) => {
                in_cluster = true;
                cluster_ts = None;
            }
            MatroskaSpec::Cluster(Master::End) => in_cluster = false,
            MatroskaSpec::Timestamp(ts) if in_cluster => cluster_ts = Some(ts),
            MatroskaSpec::CodecID(id) => {
                codec = Some(match id.as_str() {
                    "V_VP8" => VpxCodec::VP8,
                    "V_VP9" => VpxCodec::VP9,
                    other => anyhow::bail!("unsupported codec {other}"),
                })
            }
            MatroskaSpec::PixelWidth(w) => width = Some(u32::try_from(w)?),
            MatroskaSpec::PixelHeight(h) => height = Some(u32::try_from(h)?),
            MatroskaSpec::SimpleBlock(ref data) if in_cluster => {
                let sb = SimpleBlock::try_from(data)?;
                let block_ts = sb.timestamp;
                let mut f = sb.read_frame_data()?;
                anyhow::ensure!(f.len() == 1, "laced block");
                let data = f.pop().expect("len checked").data.to_vec();
                push_frame(&mut frames, cluster_ts, block_ts, data)?;
            }
            MatroskaSpec::BlockGroup(Master::Full(ref children)) if in_cluster => {
                let raw = children
                    .iter()
                    .find_map(|t| if let MatroskaSpec::Block(b) = t { Some(b) } else { None })
                    .context("BlockGroup without Block")?;
                let block = Block::try_from(raw)?;
                let block_ts = block.timestamp;
                let mut f = block.read_frame_data()?;
                anyhow::ensure!(f.len() == 1, "laced block");
                let data = f.pop().expect("len checked").data.to_vec();
                push_frame(&mut frames, cluster_ts, block_ts, data)?;
            }
            _ => {}
        }
    }

    Ok(Input {
        width: width.context("missing PixelWidth")?,
        height: height.context("missing PixelHeight")?,
        codec: codec.context("missing CodecID")?,
        frames,
    })
}

fn push_frame(frames: &mut Vec<Frame>, cluster_ts: Option<u64>, block_ts: i16, data: Vec<u8>) -> anyhow::Result<()> {
    let cluster_ts = cluster_ts.context("block before cluster timestamp")?;
    let abs = i64::try_from(cluster_ts)? + i64::from(block_ts);
    frames.push(Frame {
        abs_ms: u64::try_from(abs)?,
        data,
    });
    Ok(())
}

fn copy_luma(image: &VpxImage<'_>, out: &mut Vec<u8>) -> anyhow::Result<()> {
    let planes = image.i420_planes().context("decoded image is not I420")?;
    out.clear();
    for row in planes.y.rows() {
        out.extend_from_slice(&row[..planes.y.width()]);
    }
    Ok(())
}

/// Box-downscale the luma plane to GRAY_WIDTH wide (aspect preserved).
fn downscale(luma: &[u8], w: usize, h: usize) -> (Vec<u8>, usize, usize) {
    let tw = GRAY_WIDTH.min(w);
    let th = ((h * tw) / w).max(1);
    let mut out = vec![0u8; tw * th];
    for ty in 0..th {
        let y0 = ty * h / th;
        let y1 = ((ty + 1) * h / th).max(y0 + 1);
        for tx in 0..tw {
            let x0 = tx * w / tw;
            let x1 = ((tx + 1) * w / tw).max(x0 + 1);
            let mut sum = 0u32;
            for y in y0..y1 {
                let row = &luma[y * w..];
                for x in x0..x1 {
                    sum += u32::from(row[x]);
                }
            }
            out[ty * tw + tx] = (sum / u32::try_from((y1 - y0) * (x1 - x0)).unwrap_or(1)) as u8;
        }
    }
    (out, tw, th)
}

/// Returns (changed_blocks, total_blocks): 8x8 blocks whose mean abs diff exceeds `threshold`.
fn changed_blocks(a: &[u8], b: &[u8], w: usize, h: usize, threshold: u32) -> (usize, usize) {
    let mut changed = 0;
    let mut total = 0;
    for by in (0..h).step_by(BLOCK) {
        for bx in (0..w).step_by(BLOCK) {
            let mut sum = 0u32;
            let mut n = 0u32;
            for y in by..(by + BLOCK).min(h) {
                for x in bx..(bx + BLOCK).min(w) {
                    sum += u32::from(a[y * w + x].abs_diff(b[y * w + x]));
                    n += 1;
                }
            }
            total += 1;
            if sum > threshold * n {
                changed += 1;
            }
        }
    }
    (changed, total)
}

#[derive(Clone)]
struct VariantSpec {
    name: String,
    /// None = keep every frame (control).
    threshold: Option<u32>,
    refine: u32,
    bitrate_kbps: u32,
    /// None = `XmfVpxEncoder_Create` (today's CBR + realtime). Some = `XmfVpxEncoder_CreateEx`.
    rate_control: Option<VpxRateControl>,
}

/// Parses a variant name made of `-`-separated tokens:
/// `all` (keep all) | `t<N>` (threshold) | `r<N>` (refine) | `br<N>` / `br<N>x` (bitrate multiple of the input)
/// | `cbr` / `vbr` / `cq<N>` / `q<N>` (rate control + cq_level) | `qmin<N>` / `qmax<N>` | `good` (good-quality
/// deadline) | `cpu<N>` | `kf<N>` (kf_max_dist frames).
fn rc_of(spec: &mut VariantSpec) -> &mut VpxRateControl {
    spec.rate_control.get_or_insert_with(Default::default)
}

fn parse_variant(name: &str, in_kbps: u32) -> anyhow::Result<VariantSpec> {
    let mut spec = VariantSpec {
        name: name.to_owned(),
        threshold: None,
        refine: 0,
        bitrate_kbps: in_kbps,
        rate_control: None,
    };
    let mut threshold_set = false;
    for token in name.split('-') {
        let num = |prefix: &str| -> anyhow::Result<u32> { Ok(token[prefix.len()..].trim_end_matches('x').parse()?) };
        if token == "all" {
            threshold_set = true;
        } else if token == "cbr" {
            rc_of(&mut spec).mode = VpxRateControlMode::Cbr;
        } else if token == "vbr" {
            rc_of(&mut spec).mode = VpxRateControlMode::Vbr;
        } else if token == "good" {
            rc_of(&mut spec).deadline = VpxEncoderDeadline::GoodQuality;
        } else if token.starts_with("qmin") {
            rc_of(&mut spec).min_quantizer = Some(u8::try_from(num("qmin")?)?);
        } else if token.starts_with("qmax") {
            rc_of(&mut spec).max_quantizer = Some(u8::try_from(num("qmax")?)?);
        } else if token.starts_with("cq") {
            let level = u8::try_from(num("cq")?)?;
            let r = rc_of(&mut spec);
            r.mode = VpxRateControlMode::Cq;
            r.cq_level = Some(level);
        } else if token.starts_with("cpu") {
            rc_of(&mut spec).cpu_used = Some(i8::try_from(num("cpu")?)?);
        } else if token.starts_with("kf") {
            rc_of(&mut spec).kf_max_dist = Some(num("kf")?);
        } else if token.starts_with("br") {
            spec.bitrate_kbps = in_kbps * num("br")?;
        } else if token.starts_with('q') {
            let level = u8::try_from(num("q")?)?;
            let r = rc_of(&mut spec);
            r.mode = VpxRateControlMode::Q;
            r.cq_level = Some(level);
        } else if token.starts_with('t') {
            spec.threshold = Some(num("t")?);
            threshold_set = true;
        } else if token.starts_with('r') {
            spec.refine = num("r")?;
        } else {
            anyhow::bail!("unknown variant token {token} in {name}");
        }
    }
    anyhow::ensure!(threshold_set, "variant {name} needs `all` or `t<N>`");
    Ok(spec)
}

struct Variant {
    spec: VariantSpec,
    encoder: VpxEncoder,
    writer: Option<WebmWriter<BufWriter<std::fs::File>>>,
    raw_path: PathBuf,
    final_path: PathBuf,
    last_kept_gray: Option<Vec<u8>>,
    refine_left: u32,
    last_encoded_ms: Option<u64>,
    last_kf_ms: Option<u64>,
    cluster_start_ms: Option<u64>,
    kept: u64,
    out_frames: u64,
    keyframes: u64,
    encoder_no_output: u64,
    encode_time: Duration,
    detect_time: Duration,
    remux_time: Duration,
    out_bytes_raw: u64,
    out_bytes: u64,
    psnr: Vec<f64>,
    mse_sum: f64,
}

fn write_headers<W: std::io::Write>(w: &mut WebmWriter<W>, input: &Input) -> anyhow::Result<()> {
    w.write(&MatroskaSpec::Ebml(Master::Full(vec![
        MatroskaSpec::EbmlVersion(1),
        MatroskaSpec::EbmlReadVersion(1),
        MatroskaSpec::EbmlMaxIdLength(4),
        MatroskaSpec::EbmlMaxSizeLength(8),
        MatroskaSpec::DocType("webm".to_owned()),
        MatroskaSpec::DocTypeVersion(4),
        MatroskaSpec::DocTypeReadVersion(2),
    ])))?;
    w.write_advanced(
        &MatroskaSpec::Segment(Master::Start),
        WriteOptions::is_unknown_sized_element(),
    )?;
    w.write(&MatroskaSpec::Info(Master::Full(vec![
        MatroskaSpec::TimestampScale(1_000_000),
        MatroskaSpec::MuxingApp("dedup_transcode".to_owned()),
        MatroskaSpec::WritingApp("dedup_transcode".to_owned()),
    ])))?;
    let codec_id = match input.codec {
        VpxCodec::VP8 => "V_VP8",
        VpxCodec::VP9 => "V_VP9",
    };
    w.write(&MatroskaSpec::Tracks(Master::Full(vec![MatroskaSpec::TrackEntry(
        Master::Full(vec![
            MatroskaSpec::TrackNumber(1),
            MatroskaSpec::TrackUID(1),
            MatroskaSpec::TrackType(1),
            MatroskaSpec::CodecID(codec_id.to_owned()),
            MatroskaSpec::Video(Master::Full(vec![
                MatroskaSpec::PixelWidth(u64::from(input.width)),
                MatroskaSpec::PixelHeight(u64::from(input.height)),
            ])),
        ]),
    )])))?;
    Ok(())
}

impl Variant {
    fn new(spec: VariantSpec, input: &Input, out_dir: &Path, name: &str) -> anyhow::Result<Self> {
        let mut builder = VpxEncoder::builder()
            .timebase_num(1)
            .timebase_den(1000)
            .codec(input.codec)
            .width(input.width)
            .height(input.height)
            .threads(1)
            .bitrate(spec.bitrate_kbps);
        if let Some(rc) = spec.rate_control {
            builder = builder.rate_control(rc);
        }
        let encoder = builder.build().context("build encoder")?;
        let raw_path = out_dir.join(format!("{name}__{}.raw.webm", spec.name));
        let final_path = out_dir.join(format!("{name}__{}.webm", spec.name));
        let mut writer = WebmWriter::new(BufWriter::new(std::fs::File::create(&raw_path)?));
        write_headers(&mut writer, input)?;
        Ok(Self {
            spec,
            encoder,
            writer: Some(writer),
            raw_path,
            final_path,
            last_kept_gray: None,
            refine_left: 0,
            last_encoded_ms: None,
            last_kf_ms: None,
            cluster_start_ms: None,
            kept: 0,
            out_frames: 0,
            keyframes: 0,
            encoder_no_output: 0,
            encode_time: Duration::ZERO,
            detect_time: Duration::ZERO,
            remux_time: Duration::ZERO,
            out_bytes_raw: 0,
            out_bytes: 0,
            psnr: Vec::new(),
            mse_sum: 0.0,
        })
    }

    fn decide(&mut self, gray: &[u8], gw: usize, gh: usize, first: bool, last: bool) -> bool {
        let started = Instant::now();
        let keep = match self.spec.threshold {
            None => true,
            Some(threshold) => {
                if first || last {
                    true
                } else if let Some(prev) = &self.last_kept_gray {
                    let (changed, total) = changed_blocks(prev, gray, gw, gh, threshold);
                    let is_change = changed > 0 && (changed as f64) >= MIN_CHANGED_FRACTION * total as f64;
                    if is_change {
                        self.refine_left = self.spec.refine;
                        true
                    } else if self.refine_left > 0 {
                        self.refine_left -= 1;
                        true
                    } else {
                        false
                    }
                } else {
                    true
                }
            }
        };
        if keep && self.spec.threshold.is_some() {
            self.last_kept_gray = Some(gray.to_vec());
        }
        self.detect_time += started.elapsed();
        keep
    }

    fn encode(&mut self, image: &VpxImage<'_>, abs_ms: u64, kf_interval_ms: u64) -> anyhow::Result<()> {
        let started = Instant::now();
        let force_kf = self
            .last_kf_ms
            .is_none_or(|t| abs_ms.saturating_sub(t) >= kf_interval_ms);
        let duration = match self.last_encoded_ms {
            Some(t) => abs_ms.saturating_sub(t).max(1),
            None => 30,
        };
        self.encoder.encode_frame(
            image,
            i64::try_from(abs_ms)?,
            usize::try_from(duration)?,
            if force_kf { VPX_EFLAG_FORCE_KF } else { 0 },
        )?;
        // XMF's GetEncodedFrame does not drain: calling it in a loop returns the same frame forever.
        // Call it once per encode_frame, like video-streamer's reencode path does.
        if let Some(frame) = self.encoder.next_frame()? {
            self.out_bytes_raw += frame.len() as u64;
            anyhow::ensure!(
                self.out_bytes_raw <= MAX_OUTPUT_BYTES,
                "variant {} output exceeds {MAX_OUTPUT_BYTES} bytes; aborting",
                self.spec.name
            );
            let kf = is_key_frame(&frame);
            self.write_block(&frame, abs_ms, kf)?;
            self.out_frames += 1;
            if kf {
                self.keyframes += 1;
                self.last_kf_ms = Some(abs_ms);
            }
        } else {
            self.encoder_no_output += 1;
        }
        self.kept += 1;
        self.last_encoded_ms = Some(abs_ms);
        self.encode_time += started.elapsed();
        Ok(())
    }

    fn write_block(&mut self, frame: &[u8], abs_ms: u64, kf: bool) -> anyhow::Result<()> {
        let needs_cluster = match self.cluster_start_ms {
            None => true,
            Some(start) => kf || abs_ms - start > 30_000,
        };
        let writer = self.writer.as_mut().context("writer closed")?;
        if needs_cluster {
            if self.cluster_start_ms.is_some() {
                writer.write(&MatroskaSpec::Cluster(Master::End))?;
            }
            writer.write(&MatroskaSpec::Cluster(Master::Start))?;
            writer.write(&MatroskaSpec::Timestamp(abs_ms))?;
            self.cluster_start_ms = Some(abs_ms);
        }
        let rel = i16::try_from(abs_ms - self.cluster_start_ms.expect("set above"))?;
        let block = SimpleBlock::new_uncheked(frame, 1, rel, false, None, false, kf);
        writer.write(&MatroskaSpec::from(block))?;
        Ok(())
    }

    fn finish(mut self) -> anyhow::Result<Self> {
        let mut writer = self.writer.take().context("writer closed")?;
        if self.cluster_start_ms.is_some() {
            writer.write(&MatroskaSpec::Cluster(Master::End))?;
        }
        writer.flush()?;
        let mut file = writer.into_inner()?;
        std::io::Write::flush(&mut file)?;
        drop(file);
        self.out_bytes_raw = std::fs::metadata(&self.raw_path)?.len();
        let started = Instant::now();
        cadeau::xmf::muxer::webm_remux(&self.raw_path, &self.final_path)
            .with_context(|| format!("remux {}", self.raw_path.display()))?;
        self.remux_time = started.elapsed();
        self.out_bytes = std::fs::metadata(&self.final_path)?.len();
        let _ = std::fs::remove_file(&self.raw_path);
        Ok(self)
    }
}

fn psnr_of(a: &[u8], b: &[u8]) -> (f64, f64) {
    let mut se = 0u64;
    for (x, y) in a.iter().zip(b) {
        let d = u64::from(x.abs_diff(*y));
        se += d * d;
    }
    let mse = se as f64 / a.len() as f64;
    let psnr = if mse == 0.0 {
        PSNR_CAP
    } else {
        (10.0 * (255.0f64 * 255.0 / mse).log10()).min(PSNR_CAP)
    };
    (psnr, mse)
}

fn build_decoder(input: &Input) -> anyhow::Result<VpxDecoder> {
    Ok(VpxDecoder::builder()
        .threads(1)
        .width(input.width)
        .height(input.height)
        .codec(input.codec)
        .build()?)
}

/// Lockstep decode of the input and every output; compare displayed luma every PSNR_SAMPLE_MS.
fn measure_psnr(input: &Input, variants: &mut [Variant]) -> anyhow::Result<()> {
    let outputs: Vec<Input> = variants
        .iter()
        .map(|v| read_webm(&v.final_path))
        .collect::<Result<_, _>>()?;
    let first = input.frames.first().context("empty input")?.abs_ms;
    let last = input.frames.last().context("empty input")?.abs_ms;

    let mut in_dec = build_decoder(input)?;
    let mut in_idx = 0usize;
    let mut in_luma = Vec::new();
    let mut out_decs: Vec<VpxDecoder> = outputs.iter().map(build_decoder).collect::<Result<_, _>>()?;
    let mut out_idx = vec![0usize; outputs.len()];
    let mut out_luma = vec![Vec::new(); outputs.len()];

    let mut t = first;
    loop {
        while in_idx < input.frames.len() && input.frames[in_idx].abs_ms <= t {
            in_dec.decode(&input.frames[in_idx].data)?;
            if let Ok(img) = in_dec.next_frame() {
                copy_luma(&img, &mut in_luma)?;
            }
            in_idx += 1;
        }
        for (k, out) in outputs.iter().enumerate() {
            while out_idx[k] < out.frames.len() && out.frames[out_idx[k]].abs_ms <= t {
                out_decs[k].decode(&out.frames[out_idx[k]].data)?;
                if let Ok(img) = out_decs[k].next_frame() {
                    copy_luma(&img, &mut out_luma[k])?;
                }
                out_idx[k] += 1;
            }
            if !in_luma.is_empty() && out_luma[k].len() == in_luma.len() {
                let (p, mse) = psnr_of(&in_luma, &out_luma[k]);
                variants[k].psnr.push(p);
                variants[k].mse_sum += mse;
            }
        }
        if t >= last {
            break;
        }
        t = (t + PSNR_SAMPLE_MS).min(last);
    }
    Ok(())
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx]
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    anyhow::ensure!(
        args.len() >= 5,
        "usage: dedup_transcode <xmf-lib> <input.webm> <out-dir> <name> [--only v1,v2] [--explore] [--no-psnr] [--kf-ms ms]"
    );
    let xmf_path = &args[1];
    let input_path = PathBuf::from(&args[2]);
    let out_dir = PathBuf::from(&args[3]);
    let name = &args[4];
    let mut only: Option<String> = None;
    let mut explore = false;
    let mut do_psnr = true;
    let mut kf_interval_ms = 30_000u64;
    let mut i = 5;
    while i < args.len() {
        match args[i].as_str() {
            "--only" => {
                only = Some(args[i + 1].clone());
                i += 1;
            }
            "--explore" => explore = true,
            "--no-psnr" => do_psnr = false,
            "--kf-ms" => {
                kf_interval_ms = args[i + 1].parse()?;
                i += 1;
            }
            other => anyhow::bail!("unknown arg {other}"),
        }
        i += 1;
    }
    std::fs::create_dir_all(&out_dir)?;

    // SAFETY: XMF has no init/termination routine with preconditions (same as Gateway's service.rs).
    unsafe { cadeau::xmf::init(xmf_path) }.context("load XMF")?;

    let total_started = Instant::now();
    let parse_started = Instant::now();
    let input = read_webm(&input_path)?;
    let parse_time = parse_started.elapsed();
    anyhow::ensure!(!input.frames.is_empty(), "no frames");
    let in_bytes = std::fs::metadata(&input_path)?.len();
    let first_ms = input.frames[0].abs_ms;
    let last_ms = input.frames[input.frames.len() - 1].abs_ms;
    let span_s = (last_ms.saturating_sub(first_ms)).max(1) as f64 / 1000.0;
    let in_kbps = (in_bytes as f64 * 8.0 / span_s / 1000.0).ceil().max(1.0) as u32;
    let in_keyframes = input.frames.iter().filter(|f| is_key_frame(&f.data)).count();

    if only.is_none() && !explore {
        only = Some(DEFAULT_VARIANTS.to_owned());
    }
    let specs: Vec<VariantSpec> = if let Some(only) = &only {
        only.split(',')
            .map(|name| parse_variant(name, in_kbps))
            .collect::<Result<_, _>>()?
    } else {
        let mut specs = vec![parse_variant("all-br1", in_kbps)?];
        for threshold in [12u32, 4] {
            for label in ["br1", "br4x", "br16x"] {
                for refine in [0u32, 5] {
                    specs.push(parse_variant(&format!("t{threshold}-r{refine}-{label}"), in_kbps)?);
                }
            }
        }
        specs
    };

    let mut variants: Vec<Variant> = specs
        .into_iter()
        .map(|s| Variant::new(s, &input, &out_dir, name))
        .collect::<Result<_, _>>()?;

    let mut decoder = build_decoder(&input)?;
    let w = input.width as usize;
    let h = input.height as usize;
    let mut luma = Vec::with_capacity(w * h);
    let mut decode_time = Duration::ZERO;
    let mut gray_time = Duration::ZERO;
    let mut decode_no_output = 0u64;
    let n = input.frames.len();

    for (idx, frame) in input.frames.iter().enumerate() {
        let started = Instant::now();
        decoder
            .decode(&frame.data)
            .with_context(|| format!("decode frame {idx}"))?;
        let image = match decoder.next_frame() {
            Ok(img) => img,
            Err(_) => {
                decode_no_output += 1;
                decode_time += started.elapsed();
                continue;
            }
        };
        decode_time += started.elapsed();

        let started = Instant::now();
        copy_luma(&image, &mut luma)?;
        let (gray, gw, gh) = downscale(&luma, w, h);
        gray_time += started.elapsed();

        for v in &mut variants {
            if v.decide(&gray, gw, gh, idx == 0, idx + 1 == n) {
                v.encode(&image, frame.abs_ms, kf_interval_ms)?;
            }
        }
    }
    let transcode_wall = total_started.elapsed();

    let mut variants: Vec<Variant> = variants.into_iter().map(Variant::finish).collect::<Result<_, _>>()?;

    let psnr_started = Instant::now();
    if do_psnr {
        measure_psnr(&input, &mut variants)?;
    }
    let psnr_time = psnr_started.elapsed();

    let hours = span_s / 3600.0;
    let mut json = String::new();
    let _ = write!(
        json,
        "{{\"name\":\"{name}\",\"input\":\"{}\",\"width\":{},\"height\":{},\"codec\":\"{:?}\",\"in_bytes\":{in_bytes},\"in_frames\":{n},\"in_keyframes\":{in_keyframes},\"first_ms\":{first_ms},\"last_ms\":{last_ms},\"in_kbps\":{in_kbps},\"in_mb_per_h\":{:.3},\"kf_interval_ms\":{kf_interval_ms},\"decode_no_output\":{decode_no_output},\"parse_s\":{:.4},\"decode_s\":{:.4},\"gray_s\":{:.4},\"transcode_wall_s\":{:.4},\"psnr_s\":{:.3},\"variants\":[",
        input_path.display().to_string().replace('\\', "/"),
        input.width,
        input.height,
        input.codec,
        in_bytes as f64 / 1e6 / hours,
        parse_time.as_secs_f64(),
        decode_time.as_secs_f64(),
        gray_time.as_secs_f64(),
        transcode_wall.as_secs_f64(),
        psnr_time.as_secs_f64(),
    );
    for (k, v) in variants.iter().enumerate() {
        let mut sorted = v.psnr.clone();
        sorted.sort_by(|a, b| a.partial_cmp(b).expect("no NaN"));
        let mean = if sorted.is_empty() {
            f64::NAN
        } else {
            sorted.iter().sum::<f64>() / sorted.len() as f64
        };
        let global_mse = v.mse_sum / sorted.len().max(1) as f64;
        let global = if global_mse == 0.0 {
            PSNR_CAP
        } else {
            10.0 * (65025.0 / global_mse).log10()
        };
        // CPU estimate for a single-variant production job: parse + decode + gray + this variant's detect/encode/remux.
        let cpu_s = parse_time.as_secs_f64()
            + decode_time.as_secs_f64()
            + if v.spec.threshold.is_some() {
                gray_time.as_secs_f64()
            } else {
                0.0
            }
            + v.detect_time.as_secs_f64()
            + v.encode_time.as_secs_f64()
            + v.remux_time.as_secs_f64();
        let _ = write!(
            json,
            "{}{{\"variant\":\"{}\",\"threshold\":{},\"refine\":{},\"bitrate_kbps\":{},\"file\":\"{}\",\"out_bytes_raw\":{},\"out_bytes\":{},\"reduction_pct\":{:.2},\"out_mb_per_h\":{:.3},\"kept\":{},\"kept_pct\":{:.2},\"out_frames\":{},\"out_keyframes\":{},\"encoder_no_output\":{},\"detect_s\":{:.4},\"encode_s\":{:.4},\"remux_s\":{:.4},\"est_cpu_s\":{:.4},\"est_cpu_s_per_rec_h\":{:.2},\"psnr_samples\":{},\"psnr_mean\":{:.3},\"psnr_p5\":{:.3},\"psnr_min\":{:.3},\"psnr_global\":{:.3}}}",
            if k == 0 { "" } else { "," },
            v.spec.name,
            v.spec.threshold.map_or("null".to_owned(), |t| t.to_string()),
            v.spec.refine,
            v.spec.bitrate_kbps,
            v.final_path.display().to_string().replace('\\', "/"),
            v.out_bytes_raw,
            v.out_bytes,
            100.0 * (1.0 - v.out_bytes as f64 / in_bytes as f64),
            v.out_bytes as f64 / 1e6 / hours,
            v.kept,
            100.0 * v.kept as f64 / n as f64,
            v.out_frames,
            v.keyframes,
            v.encoder_no_output,
            v.detect_time.as_secs_f64(),
            v.encode_time.as_secs_f64(),
            v.remux_time.as_secs_f64(),
            cpu_s,
            cpu_s / hours,
            sorted.len(),
            mean,
            percentile(&sorted, 0.05),
            sorted.first().copied().unwrap_or(f64::NAN),
            global,
        );
    }
    json.push_str("]}\n");
    let json_path = out_dir.join(format!("{name}.json"));
    std::fs::write(&json_path, &json)?;
    println!("{json}");
    Ok(())
}
