use core::convert::Infallible;
use core::{fmt, future};
use std::cmp;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::path::Path;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use async_trait::async_trait;
use camino::{Utf8Path, Utf8PathBuf};
use devolutions_gateway_task::{ShutdownSignal, Task};
use futures::future::Either;
use parking_lot::Mutex;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufWriter};
use tokio::sync::{Notify, broadcast, mpsc, oneshot, watch};
use tokio::{fs, io};
use typed_builder::TypedBuilder;
use uuid::Uuid;

use crate::artifacts::{ArtifactKind, JrecArtifact, JrecArtifacts};
use crate::job_queue::JobQueueHandle;
use crate::session::SessionMessageSender;
use crate::streaming::{RecordingStreamState, StreamLifecycle};
use crate::token::{JrecTokenClaims, RecordingFileType};

const DISCONNECTED_TTL_EXTRA_LEEWAY: Duration = Duration::from_secs(10);

const BUFFER_WRITER_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct JrecFile {
    file_name: String,
    start_time: i64,
    duration: i64,
}

impl JrecFile {
    pub(crate) fn file_name(&self) -> &str {
        &self.file_name
    }

    /// Unix seconds.
    pub(crate) fn start_time(&self) -> i64 {
        self.start_time
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct JrecManifest {
    session_id: Uuid,
    start_time: i64,
    duration: i64,
    files: Vec<JrecFile>,
    #[serde(default, skip_serializing_if = "JrecArtifacts::is_empty")]
    artifacts: JrecArtifacts,
}

impl JrecManifest {
    /// Unix seconds.
    pub(crate) fn start_time(&self) -> i64 {
        self.start_time
    }

    /// Seconds.
    pub(crate) fn duration(&self) -> i64 {
        self.duration
    }

    pub(crate) fn files(&self) -> &[JrecFile] {
        &self.files
    }

    fn read_from_file(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let json = std::fs::read(path)?;
        let manifest = serde_json::from_slice(&json)?;
        Ok(manifest)
    }

    /// Writes the manifest to a file of its own first, then renames it over `path`, so that neither a reader nor a crash
    /// ever finds half of it.
    fn save_to_file(&self, path: impl AsRef<Path>) -> anyhow::Result<()> {
        use std::io::Write as _;

        let path = path.as_ref();
        // jrec never serves a name that starts with a dot, so a file a crash left behind is never downloaded.
        let mut partial_name = std::ffi::OsString::from(".");
        partial_name.push(path.file_name().context("manifest path without a file name")?);
        partial_name.push(".partial");
        let partial = path.with_file_name(partial_name);
        let json = serde_json::to_string_pretty(&self)?;

        let mut file = std::fs::File::create(&partial)?;
        file.write_all(json.as_bytes())?;
        // UNTESTED: a crash leaves the old manifest or the new one, never half of it, only while the file is synced
        // before the rename.
        file.sync_all()?;
        drop(file);

        std::fs::rename(&partial, path)?;

        Ok(())
    }
}

/// Outcome of a successful push session.
///
/// `Err` from `ClientPush::run` is reserved for unexpected failures. Conditions that the
/// caller is expected to surface to the client (e.g. disk full) are reported as variants of
/// this enum so the caller can choose an appropriate close frame.
#[derive(Debug)]
pub enum PushOutcome {
    /// The recording stream completed normally or was terminated by a shutdown signal.
    Done,
    /// The underlying file write failed because the recording storage volume is full.
    StorageFull,
}

/// How a producer ended its push stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushEnd {
    /// The recording is over: it ends at once, so live viewers see the end right after the last bytes.
    RecordingEnded,
    /// The producer may come back, for example with a new clip after a resize: the recording waits for its reconnection window.
    MayReconnect,
}

/// WebSocket subprotocol a producer offers to get [`PushProtocolVersion::V2`].
pub const PUSH_PROTOCOL_V2: &str = "jrec-push.v2";

/// What Gateway sends a producer on its push stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushProtocolVersion {
    /// Gateway sends nothing.
    ///
    /// Producers that do not offer [`PUSH_PROTOCOL_V2`] get this version, because they do not read their push stream.
    V1,
    /// Gateway sends [`PushEvent`] messages.
    V2,
}

/// A message Gateway sends a producer with [`PushProtocolVersion::V2`].
///
/// Each event is one WebSocket message holding one JSON object, and its `kind` names the event.
/// A producer ignores a `kind` it does not know, so a new event needs no new protocol version.
#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
enum PushEvent {
    /// How many viewers stream the recording live, sent when the push connects and whenever the count changes.
    Viewers { count: usize },
}

#[derive(TypedBuilder)]
pub struct ClientPush<S, E> {
    recordings: RecordingMessageSender,
    claims: JrecTokenClaims,
    client_stream: S,
    protocol: PushProtocolVersion,
    file_type: RecordingFileType,
    session_id: Uuid,
    shutdown_signal: ShutdownSignal,
    /// Tells how the producer ended the push, once `client_stream` is over.
    push_end: E,
}

impl<S, E> ClientPush<S, E>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    E: FnOnce() -> PushEnd,
{
    pub async fn run(self) -> anyhow::Result<PushOutcome> {
        let Self {
            recordings,
            claims,
            mut client_stream,
            protocol,
            file_type,
            session_id,
            mut shutdown_signal,
            push_end,
        } = self;

        if session_id != claims.jet_aid {
            anyhow::bail!("inconsistent session ID (ID in token: {})", claims.jet_aid);
        }

        let disconnected_ttl = match claims.jet_reuse {
            crate::token::ReconnectionPolicy::Disallowed => Duration::ZERO,
            crate::token::ReconnectionPolicy::Allowed { window_in_seconds } => {
                Duration::from_secs(u64::from(window_in_seconds.get())) + DISCONNECTED_TTL_EXTRA_LEEWAY
            }
        };

        let (recording_file, progress, viewers) =
            match recordings.connect(session_id, file_type, disconnected_ttl).await {
                Ok(connected) => connected,
                Err(e) => {
                    warn!(error = format!("{e:#}"), "Unable to start recording");
                    client_stream.shutdown().await.context("shutdown")?;
                    return Ok(PushOutcome::Done);
                }
            };

        debug!(path = %recording_file, "Opening file");

        let mut open_options = fs::OpenOptions::new();

        open_options.read(false).write(true).truncate(true).create(true);

        #[cfg(windows)]
        {
            const FILE_SHARE_READ: u32 = 1;

            open_options.share_mode(FILE_SHARE_READ);
        }

        debug!(path = %recording_file, "File opened");

        let res = match open_options.open(&recording_file).await {
            Ok(file) => {
                progress.mark_recording();
                // Wrap WriteProgressWriter inside a BufWriter to reduce the number of flushes.
                let (file, flush_signal) = WriteProgressWriter::new(file);
                // larger buffer size to reduce the number of flushes
                let mut file = BufWriter::with_capacity(BUFFER_WRITER_SIZE, file);
                let mut shutdown_signal_clone = shutdown_signal.clone();
                let (mut client_reader, mut client_writer) = io::split(client_stream);
                let copy_fut = io::copy(&mut client_reader, &mut file);
                let events_fut = send_push_events(&mut client_writer, protocol, viewers);
                let signal_loop = tokio::spawn({
                    let progress = progress.clone();
                    async move {
                        loop {
                            tokio::select! {
                                _ = flush_signal.notified() => {
                                    progress.notify_data();
                                },
                                _ = shutdown_signal_clone.wait() => {
                                    break;
                                },
                            }
                        }
                    }
                });

                let res = tokio::select! {
                    res = copy_fut => {
                        match res {
                            Ok(_) => Ok(PushOutcome::Done),
                            Err(e) if is_storage_full(&e) => {
                                warn!(%session_id, "Recording storage is full; closing push stream");
                                Ok(PushOutcome::StorageFull)
                            }
                            Err(e) => Err(anyhow::Error::new(e).context("JREC streaming to file")),
                        }
                    },
                    never = events_fut => match never {},
                    _ = shutdown_signal.wait() => {
                        trace!("Received shutdown signal");
                        // A producer that stopped reading its push events must not keep its recording from being saved.
                        match tokio::time::timeout(PUSH_SHUTDOWN_TIMEOUT, client_writer.shutdown()).await {
                            Ok(result) => result.context("shutdown").map(|_| PushOutcome::Done),
                            Err(_) => {
                                debug!("Push stream did not shut down in time");
                                Ok(PushOutcome::Done)
                            }
                        }
                    },
                };

                signal_loop.abort();
                let _ = signal_loop.await;

                let flush_result = file.flush().await;
                if flush_result.is_ok() {
                    progress.notify_data();
                }

                match (res, flush_result) {
                    (Err(error), _) => Err(error),
                    (Ok(_), Err(error)) if is_storage_full(&error) => {
                        warn!(%session_id, "Recording storage is full; closing push stream");
                        Ok(PushOutcome::StorageFull)
                    }
                    (Ok(_), Err(error)) => Err(anyhow::Error::new(error).context("flush JREC recording file")),
                    (Ok(outcome), Ok(())) => Ok(outcome),
                }
            }
            Err(e) => Err(anyhow::Error::new(e).context(format!("failed to open file at {recording_file}"))),
        };

        // UNTESTED: a recording its producer ended ends at once, even when writing its last bytes failed.
        // The producer is not coming back, and no test makes writing the recording file fail.
        // When changing this, keep calling `push_end` whatever `res` holds.
        let end = push_end();

        info!(?res, ?end, "Recording finished");

        recordings.disconnect(session_id, end).await.context("disconnect")?;

        res
    }
}

/// Sends the producer the events of its protocol version for as long as the push lasts.
async fn send_push_events(
    client_writer: &mut (dyn AsyncWrite + Unpin + Send),
    protocol: PushProtocolVersion,
    mut viewers: ViewerCounts,
) -> Infallible {
    match protocol {
        PushProtocolVersion::V1 => {}
        PushProtocolVersion::V2 => {
            let mut count = viewers.current;
            'events: loop {
                if let Err(error) = send_push_event(client_writer, &PushEvent::Viewers { count }).await {
                    debug!(error = format!("{error:#}"), "Stopped sending push events");
                    break;
                }
                count = loop {
                    match viewers.changes.recv().await {
                        Ok(count) => break count,
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            debug!(
                                skipped,
                                "Producer reads its push events too slowly; skipped the oldest counts"
                            );
                        }
                        Err(broadcast::error::RecvError::Closed) => break 'events,
                    }
                };
            }
        }
    }

    future::pending().await
}

async fn send_push_event(client_writer: &mut (dyn AsyncWrite + Unpin + Send), event: &PushEvent) -> anyhow::Result<()> {
    let json = serde_json::to_vec(event).context("serialize push event")?;
    // The WebSocket writer sends each write as one message, and an event is one message.
    client_writer.write_all(&json).await.context("write push event")?;
    client_writer.flush().await.context("flush push event")?;
    Ok(())
}

/// Returns `true` if the I/O error indicates the storage volume is full.
///
/// Uses `io::ErrorKind::StorageFull` (stable since Rust 1.83) which the standard library maps
/// from the platform-specific code: `ENOSPC` on Unix, `ERROR_DISK_FULL` / `ERROR_HANDLE_DISK_FULL`
/// on Windows.
fn is_storage_full(error: &io::Error) -> bool {
    matches!(error.kind(), io::ErrorKind::StorageFull)
}

/// What a producer may change in its recording's stream state.
///
/// Every other lifecycle change belongs to the recording manager.
#[derive(Clone)]
struct ClipProgress(watch::Sender<RecordingStreamState>);

impl ClipProgress {
    /// Marks the clip file as open; does nothing unless the clip is still opening.
    fn mark_recording(&self) {
        self.0.send_if_modified(|state| {
            let is_opening = state.lifecycle == StreamLifecycle::Opening;
            if is_opening {
                state.lifecycle = StreamLifecycle::Recording;
            }
            is_opening
        });
    }

    /// Wakes the viewers of the clip: new bytes reached its file.
    fn notify_data(&self) {
        // Viewers re-read the clip on any change, so an unchanged state still wakes them.
        self.0.send_modify(|_| {});
    }
}

/// How long Gateway waits for a push stream to shut down before it saves the recording anyway.
const PUSH_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// How many viewer counts a producer may fall behind before it misses the oldest ones.
const VIEWER_COUNTS_KEPT: usize = 64;

/// Counts the announced viewers that stream a recording session live.
#[derive(Clone, Debug)]
pub(crate) struct ShadowViewers(Arc<Mutex<ViewerCount>>);

#[derive(Debug)]
struct ViewerCount {
    count: usize,
    /// Every count in order, so that a producer learns of a viewer that came and left between two of its reads.
    changes: broadcast::Sender<usize>,
}

/// The number of announced live viewers when a producer connected, and every number after that.
struct ViewerCounts {
    current: usize,
    changes: broadcast::Receiver<usize>,
}

impl ShadowViewers {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(ViewerCount {
            count: 0,
            changes: broadcast::channel(VIEWER_COUNTS_KEPT).0,
        })))
    }

    /// Counts one more announced viewer until the returned [`ShadowViewer`] is dropped.
    ///
    /// A silent viewer is never counted.
    pub(crate) fn join(&self, presence: ViewerPresence) -> Option<ShadowViewer> {
        match presence {
            ViewerPresence::Announced => {}
            ViewerPresence::Silent => return None,
        }

        let mut viewers = self.0.lock();
        viewers.count += 1;
        // No producer is connected when nobody listens.
        let _ = viewers.changes.send(viewers.count);
        Some(ShadowViewer(self.clone()))
    }

    fn subscribe(&self) -> ViewerCounts {
        // The lock keeps a change from landing between reading the number and listening for the next one.
        let viewers = self.0.lock();
        ViewerCounts {
            current: viewers.count,
            changes: viewers.changes.subscribe(),
        }
    }
}

/// Whether a shadow viewer asked to be counted in the `viewers` push events of the recording it streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ViewerPresence {
    Announced,
    Silent,
}

/// One announced viewer that streams a recording session live.
pub(crate) struct ShadowViewer(ShadowViewers);

impl Drop for ShadowViewer {
    fn drop(&mut self) {
        let mut viewers = self.0.0.lock();
        viewers.count -= 1;
        let _ = viewers.changes.send(viewers.count);
    }
}

/// Writes a recording clip and wakes one waiter whenever bytes reach the file.
///
/// It sits below a `BufWriter`, so its writes are the moments viewers can read new data.
struct WriteProgressWriter<W> {
    writer: W,
    progress: Arc<Notify>,
}

impl<W> WriteProgressWriter<W> {
    fn new(writer: W) -> (Self, Arc<Notify>) {
        let progress = Arc::new(Notify::new());
        (
            Self {
                writer,
                progress: Arc::clone(&progress),
            },
            progress,
        )
    }
}

impl<W> AsyncWrite for WriteProgressWriter<W>
where
    W: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let result = std::pin::Pin::new(&mut self.writer).poll_write(cx, buf);
        if matches!(&result, std::task::Poll::Ready(Ok(written)) if 0 < *written) {
            // `notify_one` keeps a permit, so progress made while nobody waits is still seen.
            self.progress.notify_one();
        }
        result
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let result = std::pin::Pin::new(&mut self.writer).poll_flush(cx);
        if result.is_ready() {
            self.progress.notify_one();
        }
        result
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

/// A set containing IDs of currently active recordings.
///
/// The ID is inserted at the initial recording
///
/// The purpose of this set is to provide a quick way of checking if a recording
/// is on-going for a given session ID in non-async context.
/// If you are looking for the the detailled recording state, you can use the
/// the `get_state` method provided by `RecordingMessageSender`.
#[derive(Debug)]
pub struct ActiveRecordings(Mutex<HashSet<Uuid>>);

impl ActiveRecordings {
    pub fn contains(&self, id: Uuid) -> bool {
        self.0.lock().contains(&id)
    }

    /// Returns a copy of the internal HashSet
    pub fn cloned(&self) -> HashSet<Uuid> {
        self.0.lock().clone()
    }

    pub(crate) fn insert(&self, id: Uuid) -> usize {
        let mut guard = self.0.lock();
        guard.insert(id);
        guard.len()
    }

    fn remove(&self, id: Uuid) {
        self.0.lock().remove(&id);
    }
}

#[derive(Debug, Clone)]
pub enum OnGoingRecordingState {
    Connected,
    /// The producer disconnected; a reconnection before `reconnect_deadline` continues the recording.
    LastSeen {
        reconnect_deadline: tokio::time::Instant,
    },
}

#[derive(Debug, Clone)]
struct OnGoingRecording {
    state: OnGoingRecordingState,
    manifest_path: Utf8PathBuf,
    session_must_be_recorded: bool,
    disconnected_ttl: Duration,
    stream_state: watch::Sender<RecordingStreamState>,
    viewers: ShadowViewers,
}

enum RecordingManagerMessage {
    Connect {
        id: Uuid,
        file_type: RecordingFileType,
        disconnected_ttl: Duration,
        channel: oneshot::Sender<(Utf8PathBuf, ClipProgress, ViewerCounts)>,
    },
    AddArtifact {
        id: Uuid,
        kind: ArtifactKind,
        channel: oneshot::Sender<anyhow::Result<Utf8PathBuf>>,
    },
    ReplaceArtifacts {
        id: Uuid,
        kind: ArtifactKind,
        file: Utf8PathBuf,
        channel: oneshot::Sender<anyhow::Result<()>>,
    },
    GetFinished {
        id: Uuid,
        channel: oneshot::Sender<Result<Utf8PathBuf, FinishedRecordingError>>,
    },
    Disconnect {
        id: Uuid,
        end: PushEnd,
    },
    GetState {
        id: Uuid,
        channel: oneshot::Sender<Option<OnGoingRecordingState>>,
    },
    GetCount {
        channel: oneshot::Sender<usize>,
    },
    UpdateRecordingPolicy {
        id: Uuid,
        session_must_be_recorded: bool,
    },
    SubscribeToStream {
        id: Uuid,
        channel: oneshot::Sender<Option<(watch::Receiver<RecordingStreamState>, ShadowViewers)>>,
    },
}

/// A session that is not recording anymore and has at least one Recording.
#[derive(Debug)]
pub(crate) struct FinishedRecording {
    pub(crate) dir: Utf8PathBuf,
    pub(crate) manifest: JrecManifest,
}

impl FinishedRecording {
    pub(crate) fn manifest_path(&self) -> Utf8PathBuf {
        self.dir.join("recording.json")
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum FinishedRecordingError {
    #[error("session has no recording")]
    NotFound,
    #[error("session is still recording")]
    Recording,
    #[error(transparent)]
    Other(anyhow::Error),
}

impl fmt::Debug for RecordingManagerMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecordingManagerMessage::Connect {
                id,
                file_type,
                disconnected_ttl,
                channel: _,
            } => f
                .debug_struct("Connect")
                .field("id", id)
                .field("file_type", file_type)
                .field("disconnected_ttl", disconnected_ttl)
                .finish_non_exhaustive(),
            RecordingManagerMessage::AddArtifact { id, kind, channel: _ } => f
                .debug_struct("AddArtifact")
                .field("id", id)
                .field("kind", kind)
                .finish_non_exhaustive(),
            RecordingManagerMessage::ReplaceArtifacts {
                id,
                kind,
                file,
                channel: _,
            } => f
                .debug_struct("ReplaceArtifacts")
                .field("id", id)
                .field("kind", kind)
                .field("file", file)
                .finish_non_exhaustive(),
            RecordingManagerMessage::GetFinished { id, channel: _ } => {
                f.debug_struct("GetFinished").field("id", id).finish_non_exhaustive()
            }
            RecordingManagerMessage::Disconnect { id, end } => {
                f.debug_struct("Disconnect").field("id", id).field("end", end).finish()
            }
            RecordingManagerMessage::GetState { id, channel: _ } => {
                f.debug_struct("GetState").field("id", id).finish_non_exhaustive()
            }
            RecordingManagerMessage::GetCount { channel: _ } => f.debug_struct("GetCount").finish_non_exhaustive(),
            RecordingManagerMessage::UpdateRecordingPolicy {
                id,
                session_must_be_recorded,
            } => f
                .debug_struct("UpdateRecordingPolicy")
                .field("id", id)
                .field("session_must_be_recorded", session_must_be_recorded)
                .finish(),
            RecordingManagerMessage::SubscribeToStream { id, channel: _ } => f
                .debug_struct("SubscribeToStream")
                .field("id", id)
                .finish_non_exhaustive(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct RecordingMessageSender {
    channel: mpsc::Sender<RecordingManagerMessage>,
    pub active_recordings: Arc<ActiveRecordings>,
}

impl RecordingMessageSender {
    /// Returns the clip file to write, what its producer may update while writing, and the count of its live viewers.
    async fn connect(
        &self,
        id: Uuid,
        file_type: RecordingFileType,
        disconnected_ttl: Duration,
    ) -> anyhow::Result<(Utf8PathBuf, ClipProgress, ViewerCounts)> {
        let (tx, rx) = oneshot::channel();
        self.channel
            .send(RecordingManagerMessage::Connect {
                id,
                file_type,
                disconnected_ttl,
                channel: tx,
            })
            .await
            .ok()
            .context("couldn't send New message")?;
        rx.await
            .context("couldn't receive recording file path for this recording")
    }

    /// Adds an empty artifact of `kind` to the session and returns its path, for the caller to write into.
    ///
    /// Fails when the session has no recording.
    pub async fn add_artifact(&self, id: Uuid, kind: ArtifactKind) -> anyhow::Result<Utf8PathBuf> {
        let (tx, rx) = oneshot::channel();
        self.channel
            .send(RecordingManagerMessage::AddArtifact { id, kind, channel: tx })
            .await
            .ok()
            .context("couldn't send AddArtifact message")?;
        rx.await.context("couldn't receive AddArtifact result")?
    }

    /// Moves `file` into the session as its only artifact of `kind`, named `kind.file_name(0)`, in place of the earlier
    /// ones.
    ///
    /// `file` must be in the session folder, so that a reader finds the earlier artifact or the new one, never none or a
    /// partial one.
    /// A `file` that is gone is an error, since only its maker moves it, and so is a session whose recording was deleted
    /// meanwhile, which only loses `file`.
    pub(crate) async fn replace_artifacts(&self, id: Uuid, kind: ArtifactKind, file: &Utf8Path) -> anyhow::Result<()> {
        let (tx, rx) = oneshot::channel();
        self.channel
            .send(RecordingManagerMessage::ReplaceArtifacts {
                id,
                kind,
                file: file.to_owned(),
                channel: tx,
            })
            .await
            .ok()
            .context("couldn't send ReplaceArtifacts message")?;
        rx.await.context("couldn't receive ReplaceArtifacts result")?
    }

    pub(crate) async fn get_finished(&self, id: Uuid) -> Result<FinishedRecording, FinishedRecordingError> {
        let (tx, rx) = oneshot::channel();
        self.channel
            .send(RecordingManagerMessage::GetFinished { id, channel: tx })
            .await
            .ok()
            .context("couldn't send GetFinished message")
            .map_err(FinishedRecordingError::Other)?;
        let dir = rx
            .await
            .context("couldn't receive GetFinished result")
            .map_err(FinishedRecordingError::Other)??;

        // The manifest is read here, so the recording manager task never waits on the disk for it.
        let manifest = match fs::read(dir.join("recording.json")).await {
            Ok(manifest) => manifest,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(FinishedRecordingError::NotFound),
            Err(error) => {
                return Err(FinishedRecordingError::Other(
                    anyhow::Error::new(error).context("read manifest from disk"),
                ));
            }
        };
        let manifest = serde_json::from_slice(&manifest)
            .context("parse manifest")
            .map_err(FinishedRecordingError::Other)?;

        Ok(FinishedRecording { dir, manifest })
    }

    async fn disconnect(&self, id: Uuid, end: PushEnd) -> anyhow::Result<()> {
        self.channel
            .send(RecordingManagerMessage::Disconnect { id, end })
            .await
            .ok()
            .context("couldn't send Remove message")
    }

    pub async fn get_state(&self, id: Uuid) -> anyhow::Result<Option<OnGoingRecordingState>> {
        let (tx, rx) = oneshot::channel();
        self.channel
            .send(RecordingManagerMessage::GetState { id, channel: tx })
            .await
            .ok()
            .context("couldn't send GetState message")?;
        rx.await.context("couldn't receive recording state")
    }

    pub async fn get_count(&self) -> anyhow::Result<usize> {
        let (tx, rx) = oneshot::channel();
        self.channel
            .send(RecordingManagerMessage::GetCount { channel: tx })
            .await
            .ok()
            .context("couldn't send GetCount message")?;
        rx.await.context("couldn't receive ongoing recording count")
    }

    pub async fn update_recording_policy(&self, id: Uuid, session_must_be_recorded: bool) -> anyhow::Result<()> {
        self.channel
            .send(RecordingManagerMessage::UpdateRecordingPolicy {
                id,
                session_must_be_recorded,
            })
            .await
            .ok()
            .context("couldn't send UpdateRecordingPolicy message")
    }

    /// Subscribes to what viewers know about a recording session, and returns where its live viewers are counted.
    ///
    /// Returns `None` when Gateway has no such recording session (it never started, or it ended and was removed).
    pub(crate) async fn subscribe_to_stream(
        &self,
        recording_id: Uuid,
    ) -> anyhow::Result<Option<(watch::Receiver<RecordingStreamState>, ShadowViewers)>> {
        let (tx, rx) = oneshot::channel();
        self.channel
            .send(RecordingManagerMessage::SubscribeToStream {
                id: recording_id,
                channel: tx,
            })
            .await
            .ok()
            .context("couldn't send SubscribeToStream message")?;
        rx.await.context("couldn't receive recording stream subscription")
    }
}

pub struct RecordingMessageReceiver {
    channel: mpsc::Receiver<RecordingManagerMessage>,
    active_recordings: Arc<ActiveRecordings>,
}

pub fn recording_message_channel() -> (RecordingMessageSender, RecordingMessageReceiver) {
    let ongoing_recordings = Arc::new(ActiveRecordings(Mutex::new(HashSet::new())));

    let (tx, rx) = mpsc::channel(64);

    let handle = RecordingMessageSender {
        channel: tx,
        active_recordings: Arc::clone(&ongoing_recordings),
    };

    let receiver = RecordingMessageReceiver {
        channel: rx,
        active_recordings: ongoing_recordings,
    };

    (handle, receiver)
}

struct DisconnectedTtl {
    deadline: tokio::time::Instant,
    id: Uuid,
}

impl PartialEq for DisconnectedTtl {
    fn eq(&self, other: &Self) -> bool {
        self.deadline.eq(&other.deadline) && self.id.eq(&other.id)
    }
}

impl Eq for DisconnectedTtl {}

impl PartialOrd for DisconnectedTtl {
    fn partial_cmp(&self, other: &Self) -> Option<cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for DisconnectedTtl {
    fn cmp(&self, other: &Self) -> cmp::Ordering {
        match self.deadline.cmp(&other.deadline) {
            cmp::Ordering::Less => cmp::Ordering::Greater,
            cmp::Ordering::Equal => self.id.cmp(&other.id),
            cmp::Ordering::Greater => cmp::Ordering::Less,
        }
    }
}

pub struct RecordingManagerTask {
    rx: RecordingMessageReceiver,
    ongoing_recordings: HashMap<Uuid, OnGoingRecording>,
    recordings_path: Utf8PathBuf,
    session_manager_handle: SessionMessageSender,
    job_queue_handle: JobQueueHandle,
}

impl RecordingManagerTask {
    pub fn new(
        rx: RecordingMessageReceiver,
        recordings_path: Utf8PathBuf,
        session_manager_handle: SessionMessageSender,
        job_queue_handle: JobQueueHandle,
    ) -> Self {
        Self {
            rx,
            ongoing_recordings: HashMap::new(),
            recordings_path,
            session_manager_handle,
            job_queue_handle,
        }
    }

    async fn handle_connect(
        &mut self,
        id: Uuid,
        file_type: RecordingFileType,
        disconnected_ttl: Duration,
    ) -> anyhow::Result<(Utf8PathBuf, ClipProgress, ViewerCounts)> {
        const LENGTH_WARNING_THRESHOLD: usize = 1000;

        if let Some(ongoing) = self.ongoing_recordings.get(&id)
            && matches!(ongoing.state, OnGoingRecordingState::Connected)
        {
            anyhow::bail!("concurrent recording for the same session is not supported");
        }

        let recording_path = self.recordings_path.join(id.to_string());
        let manifest_path = recording_path.join("recording.json");

        let (manifest, recording_file) = if recording_path.exists() {
            debug!(path = %recording_path, "Recording directory already exists");

            let mut existing_manifest =
                JrecManifest::read_from_file(&manifest_path).context("read manifest from disk")?;
            let next_file_idx = existing_manifest.files.len();

            let start_time = time::OffsetDateTime::now_utc().unix_timestamp();

            let file_name = format!("recording-{next_file_idx}.{}", file_type.extension());
            let recording_file = recording_path.join(&file_name);

            existing_manifest.files.push(JrecFile {
                start_time,
                duration: 0,
                file_name,
            });

            existing_manifest
                .save_to_file(&manifest_path)
                .context("override existing manifest")?;

            (existing_manifest, recording_file)
        } else {
            debug!(path = %recording_path, "Create recording directory");

            fs::create_dir_all(&recording_path)
                .await
                .with_context(|| format!("failed to create recording path: {recording_path}"))?;

            let start_time = time::OffsetDateTime::now_utc().unix_timestamp();
            let file_name = format!("recording-0.{}", file_type.extension());
            let recording_file = recording_path.join(&file_name);

            let first_file = JrecFile {
                start_time,
                duration: 0,
                file_name,
            };

            let initial_manifest = JrecManifest {
                session_id: id,
                start_time,
                duration: 0,
                files: vec![first_file],
                artifacts: JrecArtifacts::default(),
            };

            initial_manifest
                .save_to_file(&manifest_path)
                .context("write initial manifest to disk")?;

            (initial_manifest, recording_file)
        };

        let active_recording_count = self.rx.active_recordings.insert(id);

        // NOTE: the session associated to this recording is not always running through the Devolutions Gateway.
        // It is a normal situation when the Devolutions is used solely as a recording server.
        // In such cases, we can only assume there is no recording policy.
        let session_must_be_recorded = self
            .session_manager_handle
            .get_session_info(id)
            .await
            .inspect_err(|error| error!(%error, session.id = %id, "Failed to retrieve session info"))
            .ok()
            .flatten()
            .map(|info| info.recording_policy)
            .unwrap_or(false);

        // The saved manifest is the ordered clip list, whether this is the first connection or a reconnection.
        let clips = manifest
            .files
            .iter()
            .map(|file| recording_path.join(&file.file_name))
            .collect::<Vec<_>>();
        let (stream_state, viewers) = match self.ongoing_recordings.get(&id) {
            // Within the reconnect window, viewers follow the new clip on the same stream, so they stay counted.
            Some(ongoing) if !ongoing.stream_state.borrow().has_ended(tokio::time::Instant::now()) => {
                ongoing
                    .stream_state
                    .send_modify(|state| *state = RecordingStreamState::new(clips));
                (ongoing.stream_state.clone(), ongoing.viewers.clone())
            }
            previous => {
                // An ended stream stays ended for its viewers; this connection starts a new one, which nobody views yet.
                if let Some(previous) = previous {
                    previous.stream_state.send_modify(RecordingStreamState::mark_ended);
                }
                (watch::channel(RecordingStreamState::new(clips)).0, ShadowViewers::new())
            }
        };
        let viewer_counts = viewers.subscribe();

        self.ongoing_recordings.insert(
            id,
            OnGoingRecording {
                state: OnGoingRecordingState::Connected,
                manifest_path,
                session_must_be_recorded,
                disconnected_ttl,
                stream_state: stream_state.clone(),
                viewers,
            },
        );
        let ongoing_recording_count = self.ongoing_recordings.len();

        // Sanity check
        if active_recording_count > LENGTH_WARNING_THRESHOLD || ongoing_recording_count > LENGTH_WARNING_THRESHOLD {
            warn!(
                active_recording_count,
                ongoing_recording_count,
                "length threshold exceeded (either the load is very high or the list is growing uncontrollably)"
            );
        }

        Ok((recording_file, ClipProgress(stream_state), viewer_counts))
    }

    async fn handle_disconnect(&mut self, id: Uuid, end: PushEnd) -> anyhow::Result<()> {
        let Some(ongoing) = self.ongoing_recordings.get_mut(&id) else {
            return Err(anyhow::anyhow!("unknown recording for ID {id}"));
        };

        if !matches!(ongoing.state, OnGoingRecordingState::Connected) {
            anyhow::bail!("a recording not connected can’t be disconnected (there is probably a bug)");
        }

        let end_time = time::OffsetDateTime::now_utc().unix_timestamp();

        // Viewers and the recording share this deadline, so a stream never ends while its recording continues.
        // An ended recording waits for no reconnection, as if its token disallowed reuse.
        let disconnected_ttl = match end {
            PushEnd::RecordingEnded => Duration::ZERO,
            PushEnd::MayReconnect => ongoing.disconnected_ttl,
        };
        let reconnect_deadline = tokio::time::Instant::now() + disconnected_ttl;
        ongoing.state = OnGoingRecordingState::LastSeen { reconnect_deadline };

        // Re-read from disk: an artifact may have been added since this recording connected.
        let mut manifest = JrecManifest::read_from_file(&ongoing.manifest_path)
            .with_context(|| format!("read manifest at {}", ongoing.manifest_path))?;

        let current_file = manifest.files.last_mut().context("no recording file (this is a bug)")?;
        current_file.duration = end_time - current_file.start_time;

        manifest.duration = end_time - manifest.start_time;

        let recording_file_path = ongoing
            .manifest_path
            .parent()
            .expect("a parent")
            .join(&current_file.file_name);

        debug!(path = %ongoing.manifest_path, "Write updated manifest to disk");

        manifest
            .save_to_file(&ongoing.manifest_path)
            .with_context(|| format!("write manifest at {}", ongoing.manifest_path))?;

        ongoing
            .stream_state
            .send_modify(|state| state.mark_disconnected(reconnect_deadline));

        info!(%id, "Start video remuxing operation");
        if recording_file_path.extension() == Some(RecordingFileType::WebM.extension()) {
            if cadeau::xmf::is_init() {
                debug!(%recording_file_path, "Enqueue video remuxing operation");

                // Schedule 60 seconds to wait for the streamers to release the file.
                let _ = self
                    .job_queue_handle
                    .schedule(
                        RemuxJob {
                            input_path: recording_file_path,
                        },
                        time::OffsetDateTime::now_utc() + time::Duration::seconds(60),
                    )
                    .await;
            } else {
                debug!("Video remuxing was skipped because XMF native library is not loaded");
            }
        }

        Ok(())
    }

    async fn handle_add_artifact(&self, id: Uuid, kind: ArtifactKind) -> anyhow::Result<Utf8PathBuf> {
        let recording_path = self.recordings_path.join(id.to_string());
        let manifest_path = recording_path.join("recording.json");

        // A recording deleted while its artifact was being generated must stay deleted.
        if !manifest_path.exists() {
            anyhow::bail!("session {id} has no recording");
        }

        let mut manifest = JrecManifest::read_from_file(&manifest_path).context("read manifest from disk")?;

        let artifacts = manifest.artifacts.of_kind_mut(kind);
        let file_name = kind.file_name(artifacts.len());
        let artifact_path = recording_path.join(&file_name);

        fs::File::create(&artifact_path)
            .await
            .with_context(|| format!("create {artifact_path}"))?;

        artifacts.push(JrecArtifact { file_name });

        manifest
            .save_to_file(&manifest_path)
            .context("write manifest to disk")?;

        Ok(artifact_path)
    }

    async fn handle_replace_artifacts(&self, id: Uuid, kind: ArtifactKind, file: &Utf8Path) -> anyhow::Result<()> {
        let recording_path = self.recordings_path.join(id.to_string());
        let manifest_path = recording_path.join("recording.json");

        // A recording deleted while its artifact was being generated must stay deleted.
        if !manifest_path.exists() {
            match fs::remove_file(file).await {
                Err(error) if error.kind() != io::ErrorKind::NotFound => {
                    return Err(anyhow::Error::new(error).context(format!("remove {file}")));
                }
                _ => anyhow::bail!("recording {id} was deleted"),
            }
        }

        let mut manifest = JrecManifest::read_from_file(&manifest_path).context("read manifest from disk")?;

        let file_name = kind.file_name(0);
        let artifact_path = recording_path.join(&file_name);

        // The rename swaps the file in at once and the manifest follows, so it never lists a missing or partial file.
        fs::rename(file, &artifact_path)
            .await
            .with_context(|| format!("move {file} to {artifact_path}"))?;

        let earlier = core::mem::replace(
            manifest.artifacts.of_kind_mut(kind),
            vec![JrecArtifact {
                file_name: file_name.clone(),
            }],
        );

        manifest
            .save_to_file(&manifest_path)
            .context("write manifest to disk")?;

        for artifact in earlier.into_iter().filter(|artifact| artifact.file_name != file_name) {
            let artifact_path = recording_path.join(&artifact.file_name);
            match fs::remove_file(&artifact_path).await {
                Err(error) if error.kind() != io::ErrorKind::NotFound => {
                    warn!(%error, %artifact_path, "Failed to remove an earlier artifact");
                }
                _ => {}
            }
        }

        Ok(())
    }

    fn handle_get_finished(&self, id: Uuid) -> Result<Utf8PathBuf, FinishedRecordingError> {
        // The transcript is built from the whole recording, so one still being pushed is not ready.
        if self.ongoing_recordings.contains_key(&id) {
            return Err(FinishedRecordingError::Recording);
        }

        Ok(self.recordings_path.join(id.to_string()))
    }

    fn handle_remove(&mut self, id: Uuid) {
        if let Some(ongoing) = self.ongoing_recordings.get(&id) {
            match ongoing.state {
                OnGoingRecordingState::LastSeen { reconnect_deadline }
                    if reconnect_deadline <= tokio::time::Instant::now() =>
                {
                    debug!(%id, "Mark recording as terminated");
                    self.rx.active_recordings.remove(id);
                    ongoing.stream_state.send_modify(RecordingStreamState::mark_ended);

                    // Check the recording policy of the associated session and kill it if necessary.
                    if ongoing.session_must_be_recorded {
                        tokio::spawn({
                            let session_manager_handle = self.session_manager_handle.clone();

                            async move {
                                let result = session_manager_handle.kill_session(id).await;

                                match result {
                                    Ok(crate::session::KillResult::Success) => {
                                        warn!(
                                            session.id = %id,
                                            reason = "recording policy violated",
                                            "Session killed",
                                        );
                                    }
                                    Ok(crate::session::KillResult::NotFound) => {
                                        trace!(
                                            session.id = %id,
                                            "Associated session is not running, as expected",
                                        );
                                    }
                                    Err(error) => {
                                        error!(
                                            session.id = %id,
                                            %error,
                                            "Couldn’t kill session",
                                        )
                                    }
                                }
                            }
                        });
                    }

                    self.ongoing_recordings.remove(&id);
                }
                _ => {
                    trace!(%id, "Recording should not be removed yet");
                }
            }
        }
    }

    fn subscribe_stream(&self, id: Uuid) -> Option<(watch::Receiver<RecordingStreamState>, ShadowViewers)> {
        self.ongoing_recordings
            .get(&id)
            .map(|ongoing| (ongoing.stream_state.subscribe(), ongoing.viewers.clone()))
    }
}

#[async_trait]
impl Task for RecordingManagerTask {
    type Output = anyhow::Result<()>;

    const NAME: &'static str = "recording manager";

    async fn run(self, shutdown_signal: ShutdownSignal) -> Self::Output {
        recording_manager_task(self, shutdown_signal).await
    }
}

#[instrument(skip_all)]
async fn recording_manager_task(
    mut manager: RecordingManagerTask,
    mut shutdown_signal: ShutdownSignal,
) -> anyhow::Result<()> {
    debug!("Task started");

    let mut disconnected = BinaryHeap::<DisconnectedTtl>::new();

    let next_remove_sleep = tokio::time::sleep_until(tokio::time::Instant::now());
    tokio::pin!(next_remove_sleep);

    // Consume initial sleep
    (&mut next_remove_sleep).await;

    loop {
        tokio::select! {
            () = &mut next_remove_sleep, if !disconnected.is_empty() => {
                let to_remove = disconnected.pop().expect("we check for non-emptiness before entering this block");

                manager.handle_remove(to_remove.id);

                // Re-arm the Sleep instance with the next deadline if required
                if let Some(next) = disconnected.peek() {
                    next_remove_sleep.as_mut().reset(next.deadline)
                }
            }
            msg = manager.rx.channel.recv() => {
                let Some(msg) = msg else {
                    warn!("All senders are dead");
                    break;
                };

                debug!(?msg, "Received message");

                match msg {
                    RecordingManagerMessage::Connect { id, file_type, disconnected_ttl, channel  } => {
                        match manager.handle_connect(id, file_type, disconnected_ttl).await {
                            Ok(recording_file) => {
                                let _ = channel.send(recording_file);
                            }
                            Err(e) => error!(error = format!("{e:#}"), "handle_connect"),
                        }
                    },
                    RecordingManagerMessage::AddArtifact { id, kind, channel } => {
                        let _ = channel.send(manager.handle_add_artifact(id, kind).await);
                    },
                    RecordingManagerMessage::ReplaceArtifacts { id, kind, file, channel } => {
                        let _ = channel.send(manager.handle_replace_artifacts(id, kind, &file).await);
                    },
                    RecordingManagerMessage::GetFinished { id, channel } => {
                        let _ = channel.send(manager.handle_get_finished(id));
                    }
                    RecordingManagerMessage::Disconnect { id, end } => {
                        if let Err(e) = manager.handle_disconnect(id, end).await {
                            error!(error = format!("{e:#}"), "handle_disconnect");
                        }

                        if let Some(OnGoingRecording {
                            state: OnGoingRecordingState::LastSeen { reconnect_deadline: deadline },
                            ..
                        }) = manager.ongoing_recordings.get(&id)
                        {
                            let deadline = *deadline;

                            disconnected.push(DisconnectedTtl {
                                deadline,
                                id,
                            });

                            // Reset the Sleep instance if the new deadline is sooner or it is already elapsed.
                            if next_remove_sleep.is_elapsed() || deadline < next_remove_sleep.deadline() {
                                next_remove_sleep.as_mut().reset(deadline);
                            }
                        }
                    }
                    RecordingManagerMessage::GetState { id, channel } => {
                        let response = manager.ongoing_recordings.get(&id).map(|ongoing| ongoing.state.clone());
                        let _ = channel.send(response);
                    }
                    RecordingManagerMessage::GetCount { channel } => {
                        let _ = channel.send(manager.ongoing_recordings.len());
                    }
                    RecordingManagerMessage::UpdateRecordingPolicy { id, session_must_be_recorded } => {
                        if let Some(ongoing) = manager.ongoing_recordings.get_mut(&id) {
                            ongoing.session_must_be_recorded = session_must_be_recorded;
                            trace!(
                                session.id = %id,
                                session_must_be_recorded,
                                "Updated recording policy for session",
                            );
                        }
                    },
                    RecordingManagerMessage::SubscribeToStream { id, channel } => {
                        let _ = channel.send(manager.subscribe_stream(id));
                    }
                }
            }
            _ = shutdown_signal.wait() => {
                break;
            }
        }
    }

    debug!("Task is stopping; wait for disconnect messages");

    loop {
        // Here, we await with a timeout because this task holds a handle to the
        // session manager, but the session manager itself also holds a handle to
        // the recording manager. As long as the other end doesn’t drop the handle, the
        // recv future will never resolve. We simply assume there are no leftover messages
        // to process after one second of inactivity.
        let msg = match futures::future::select(
            pin!(manager.rx.channel.recv()),
            pin!(tokio::time::sleep(Duration::from_secs(1))),
        )
        .await
        {
            Either::Left((Some(msg), _)) => msg,
            Either::Left((None, _)) => break,
            Either::Right(_) => break,
        };

        debug!(?msg, "Received message");
        if let RecordingManagerMessage::Disconnect { id, end } = msg {
            if let Err(e) = manager.handle_disconnect(id, end).await {
                error!(error = format!("{e:#}"), "handle_disconnect");
            }
            manager.ongoing_recordings.remove(&id);
        }
    }

    debug!("Task terminated");

    Ok(())
}

#[derive(Deserialize, Serialize)]
pub struct RemuxJob {
    input_path: Utf8PathBuf,
}

impl RemuxJob {
    pub const NAME: &'static str = "remux";
}

#[async_trait]
impl job_queue::Job for RemuxJob {
    fn name(&self) -> &str {
        Self::NAME
    }

    fn write_json(&self) -> anyhow::Result<String> {
        serde_json::to_string(self).context("failed to serialize RemuxAction")
    }

    async fn run(&mut self) -> anyhow::Result<()> {
        remux(core::mem::take(&mut self.input_path)).await;
        Ok(())
    }
}

async fn remux(input_path: Utf8PathBuf) {
    // CPU-intensive operation potentially lasting much more than 100ms.
    match tokio::task::spawn_blocking(move || remux_impl(input_path)).await {
        Err(error) => error!(%error, "Couldn't join the CPU-intensive muxer task"),
        Ok(Err(error)) => error!(error = format!("{error:#}"), "Remux operation failed"),
        Ok(Ok(())) => {}
    }

    return;

    fn remux_impl(input_path: Utf8PathBuf) -> anyhow::Result<()> {
        let input_file_name = input_path
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("invalid path (not a file): {input_path}"))?;

        let remuxed_file_name = format!("remuxed_{input_file_name}");

        let output_path = input_path
            .parent()
            .context("failed to retrieve parent folder")?
            .join(remuxed_file_name);

        cadeau::xmf::muxer::webm_remux(&input_path, &output_path)
            .with_context(|| format!("failed to remux file {input_path} to {output_path}"))?;

        std::fs::rename(&output_path, &input_path).context("failed to override remuxed file")?;

        debug!(%input_path, "Successfully remuxed video recording");

        if let Err(error) = compact(&input_path) {
            warn!(error = format!("{error:#}"), %input_path, "Recording compaction failed");
        }

        Ok(())
    }
}

/// Replaces a recording with a re-encoded copy that keeps only the frames whose picture changed, when it is smaller.
fn compact(input_path: &Utf8Path) -> anyhow::Result<()> {
    let file_name = input_path
        .file_name()
        .with_context(|| format!("invalid path (not a file): {input_path}"))?;
    let parent = input_path.parent().context("failed to retrieve parent folder")?;
    let raw_path = parent.join(format!("compacting_{file_name}"));
    let compacted_path = parent.join(format!("compacted_{file_name}"));

    let result = compact_impl(input_path, &raw_path, &compacted_path);

    for path in [&raw_path, &compacted_path] {
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
    }

    return result;

    fn compact_impl(input_path: &Utf8Path, raw_path: &Utf8Path, compacted_path: &Utf8Path) -> anyhow::Result<()> {
        let stats = match video_streamer::compact_webm(input_path.as_std_path(), raw_path.as_std_path())
            .context("failed to compact recording")?
        {
            video_streamer::CompactOutcome::Written(stats) => stats,
            video_streamer::CompactOutcome::Skipped(reason) => {
                debug!(%input_path, ?reason, "Recording compaction skipped");
                return Ok(());
            }
        };

        // The compacted file has no cues and no duration until remuxed.
        cadeau::xmf::muxer::webm_remux(raw_path, compacted_path)
            .with_context(|| format!("failed to remux file {raw_path} to {compacted_path}"))?;

        let original_size = std::fs::metadata(input_path)
            .context("failed to read recording metadata")?
            .len();
        let compacted_size = std::fs::metadata(compacted_path)
            .context("failed to read compacted recording metadata")?
            .len();

        if original_size <= compacted_size {
            debug!(%input_path, original_size, compacted_size, "Compacted recording is not smaller; keep the original");
            return Ok(());
        }

        std::fs::rename(compacted_path, input_path)
            .context("failed to replace the recording with the compacted file")?;

        debug!(
            %input_path,
            original_size,
            compacted_size,
            stats.input_frames,
            stats.kept_frames,
            "Compacted video recording"
        );

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use devolutions_gateway_task::ShutdownHandle;
    use serde_json::json;

    use super::*;
    const MASTER_MANIFEST: &str = r#"{
  "sessionId": "22fcd533-5e72-4db7-aa0f-29952dbbca9f",
  "startTime": 1,
  "duration": 5,
  "files": [
    {
      "fileName": "recording-0.webm",
      "startTime": 1,
      "duration": 5
    }
  ]
}"#;

    const WEBM: RecordingFileType = RecordingFileType::WebM;
    const SLOG: RecordingFileType = RecordingFileType::SessionRecordingLog;
    const AI_ANALYSIS: ArtifactKind = ArtifactKind::AiAnalysis;

    struct Harness {
        _dir: tempfile::TempDir,
        recordings_path: Utf8PathBuf,
        sender: RecordingMessageSender,
        _shutdown_handle: ShutdownHandle,
    }

    impl Harness {
        fn start() -> Self {
            let dir = tempfile::tempdir().expect("temp dir");
            let recordings_path = Utf8PathBuf::from_path_buf(dir.path().join("recordings")).expect("utf8 path");
            let (sender, receiver) = recording_message_channel();
            // No session runs through this Gateway, as when it is used solely as a recording server.
            let (session_manager_handle, _) = crate::session::session_manager_channel();
            let (job_queue_handle, _) = JobQueueHandle::new();
            let task = RecordingManagerTask::new(
                receiver,
                recordings_path.clone(),
                session_manager_handle,
                job_queue_handle,
            );
            let (shutdown_handle, shutdown_signal) = ShutdownHandle::new();
            tokio::spawn(recording_manager_task(task, shutdown_signal));

            Self {
                _dir: dir,
                recordings_path,
                sender,
                _shutdown_handle: shutdown_handle,
            }
        }

        fn manifest_path(&self, id: Uuid) -> Utf8PathBuf {
            self.recordings_path.join(id.to_string()).join("recording.json")
        }

        fn write_manifest(&self, id: Uuid, json: &str) {
            std::fs::create_dir_all(self.recordings_path.join(id.to_string())).expect("create recording dir");
            std::fs::write(self.manifest_path(id), json).expect("write manifest");
        }

        fn read_manifest(&self, id: Uuid) -> serde_json::Value {
            serde_json::from_slice(&std::fs::read(self.manifest_path(id)).expect("read manifest"))
                .expect("parse manifest")
        }

        async fn try_connect(&self, id: Uuid, file_type: RecordingFileType) -> anyhow::Result<Utf8PathBuf> {
            let (path, _, _) = self.sender.connect(id, file_type, Duration::from_secs(60)).await?;
            Ok(path)
        }

        async fn connect(&self, id: Uuid, file_type: RecordingFileType) -> String {
            let path = self.try_connect(id, file_type).await.expect("connect");
            path.file_name().expect("file name").to_owned()
        }

        async fn disconnect(&self, id: Uuid) {
            self.sender
                .disconnect(id, PushEnd::MayReconnect)
                .await
                .expect("disconnect");
            // Messages are processed in order, so this waits for the disconnect to be handled.
            self.sender.get_count().await.expect("sync with manager");
        }

        async fn push(&self, id: Uuid, file_type: RecordingFileType) -> String {
            let file_name = self.connect(id, file_type).await;
            self.disconnect(id).await;
            file_name
        }

        async fn add_artifact(&self, id: Uuid, content: &str) -> String {
            let path = self.sender.add_artifact(id, AI_ANALYSIS).await.expect("add artifact");
            std::fs::write(&path, content).expect("write artifact");
            path.file_name().expect("file name").to_owned()
        }

        fn read_file(&self, id: Uuid, file_name: &str) -> String {
            std::fs::read_to_string(self.recordings_path.join(id.to_string()).join(file_name)).expect("read file")
        }
    }

    #[tokio::test]
    async fn slog_recording_stays_in_files() {
        let harness = Harness::start();
        let id = Uuid::new_v4();

        let first = harness.push(id, SLOG).await;
        harness.push(id, WEBM).await;
        let third = harness.push(id, SLOG).await;

        assert_eq!(first, "recording-0.slog");
        assert_eq!(third, "recording-2.slog");
        let manifest = harness.read_manifest(id);
        assert_eq!(manifest["files"][2]["fileName"], "recording-2.slog");
        assert!(manifest.get("artifacts").is_none());
    }

    #[tokio::test]
    async fn ai_analysis_goes_to_artifacts() {
        let harness = Harness::start();
        let id = Uuid::new_v4();

        harness.push(id, WEBM).await;
        let first_artifact = harness.add_artifact(id, "first").await;
        let second_artifact = harness.add_artifact(id, "second").await;

        assert_eq!(first_artifact, "ai-analysis-0.slog");
        assert_eq!(second_artifact, "ai-analysis-1.slog");
        assert_eq!(harness.read_file(id, &first_artifact), "first");
        assert_eq!(harness.read_file(id, &second_artifact), "second");
        let manifest = harness.read_manifest(id);
        let files = manifest["files"].as_array().expect("files");
        assert_eq!(files.len(), 1);
        assert_eq!(files[0]["fileName"], "recording-0.webm");
        assert_eq!(
            manifest["artifacts"],
            json!({ "ai-analysis": [{ "fileName": "ai-analysis-0.slog" }, { "fileName": "ai-analysis-1.slog" }] })
        );
    }

    #[tokio::test]
    async fn artifact_needs_a_recording() {
        let harness = Harness::start();

        assert!(harness.sender.add_artifact(Uuid::new_v4(), AI_ANALYSIS).await.is_err());
        assert!(!harness.recordings_path.exists());
    }

    #[tokio::test]
    async fn artifact_keeps_recording_timing() {
        let harness = Harness::start();
        let id = Uuid::new_v4();
        harness.write_manifest(id, MASTER_MANIFEST);

        harness.add_artifact(id, "analysis").await;

        let manifest = harness.read_manifest(id);
        assert_eq!(manifest["startTime"], 1);
        assert_eq!(manifest["duration"], 5);
        assert_eq!(manifest["files"][0]["duration"], 5);

        harness.connect(id, WEBM).await;
        assert_eq!(harness.read_manifest(id)["startTime"], 1);
    }

    #[tokio::test]
    async fn artifact_added_during_a_recording_survives_its_disconnect() {
        let harness = Harness::start();
        let id = Uuid::new_v4();
        let expected_artifacts =
            json!({ "ai-analysis": [{ "fileName": "ai-analysis-0.slog" }, { "fileName": "ai-analysis-1.slog" }] });

        harness.connect(id, WEBM).await;
        harness.add_artifact(id, "first").await;
        harness.add_artifact(id, "second").await;
        assert!(harness.try_connect(id, WEBM).await.is_err());

        harness.disconnect(id).await;
        assert_eq!(harness.read_manifest(id)["artifacts"], expected_artifacts);

        assert_eq!(harness.connect(id, WEBM).await, "recording-1.webm");
        harness.disconnect(id).await;

        let manifest = harness.read_manifest(id);
        let file_names: Vec<_> = manifest["files"]
            .as_array()
            .expect("files")
            .iter()
            .map(|file| file["fileName"].clone())
            .collect();
        assert_eq!(file_names, [json!("recording-0.webm"), json!("recording-1.webm")]);
        assert_eq!(manifest["artifacts"], expected_artifacts);
    }

    #[tokio::test]
    async fn shadow_lists_the_ongoing_recording_files() {
        let harness = Harness::start();
        let id = Uuid::new_v4();
        harness.connect(id, WEBM).await;
        harness.add_artifact(id, "analysis").await;

        let state = harness
            .sender
            .subscribe_to_stream(id)
            .await
            .expect("subscribe")
            .expect("ongoing recording")
            .0;

        let file_names: Vec<_> = state
            .borrow()
            .clips
            .iter()
            .filter_map(|path| path.file_name())
            .map(str::to_owned)
            .collect();
        assert_eq!(file_names, ["recording-0.webm"]);
        assert_eq!(state.borrow().lifecycle, StreamLifecycle::Opening);
    }

    #[tokio::test]
    async fn subscribing_to_an_unknown_recording_finds_nothing() {
        let harness = Harness::start();

        let state = harness
            .sender
            .subscribe_to_stream(Uuid::new_v4())
            .await
            .expect("subscribe");

        assert!(state.is_none());
    }

    #[tokio::test]
    async fn reconnecting_rebuilds_the_clip_list_from_the_manifest() {
        let harness = Harness::start();
        let id = Uuid::new_v4();
        harness.push(id, WEBM).await;
        let state = harness
            .sender
            .subscribe_to_stream(id)
            .await
            .expect("subscribe")
            .expect("ongoing recording")
            .0;
        assert!(matches!(state.borrow().lifecycle, StreamLifecycle::Disconnected { .. }));

        harness.connect(id, WEBM).await;

        let state = state.borrow();
        let file_names: Vec<_> = state.clips.iter().filter_map(|path| path.file_name()).collect();
        assert_eq!(file_names, ["recording-0.webm", "recording-1.webm"]);
        assert!(state.is_opening(1));
    }

    #[test]
    fn a_producer_only_moves_its_clip_from_opening_to_recording() {
        let (sender, state) = watch::channel(RecordingStreamState::new(vec!["recording-0.webm".into()]));
        let progress = ClipProgress(sender.clone());

        progress.mark_recording();
        assert_eq!(state.borrow().lifecycle, StreamLifecycle::Recording);

        sender.send_modify(RecordingStreamState::mark_ended);
        progress.mark_recording();
        assert_eq!(state.borrow().lifecycle, StreamLifecycle::Ended);
    }

    // oracle: intent devolutions-gateway/src/recording.intent.md §Ending a recording
    #[tokio::test]
    async fn a_recording_its_producer_ended_ends_without_waiting_for_a_reconnection() {
        let harness = Harness::start();
        let id = Uuid::new_v4();
        harness
            .sender
            .connect(id, WEBM, Duration::from_secs(3600))
            .await
            .expect("connect");
        let mut stream = harness
            .sender
            .subscribe_to_stream(id)
            .await
            .expect("subscribe")
            .expect("ongoing recording")
            .0;

        harness
            .sender
            .disconnect(id, PushEnd::RecordingEnded)
            .await
            .expect("disconnect");

        // Far less than the one-hour reconnection window the token allows.
        tokio::time::timeout(
            Duration::from_secs(5),
            stream.wait_for(|state| state.lifecycle == StreamLifecycle::Ended),
        )
        .await
        .expect("stream ended without waiting for a reconnection")
        .expect("stream state alive");
        // oracle: mutant the manager holding an ended recording for the token's reconnection window
        assert!(harness.sender.get_state(id).await.expect("get state").is_none());
        assert!(!harness.sender.active_recordings.cloned().contains(&id));
    }

    #[tokio::test]
    async fn viewers_and_the_recording_share_the_reconnect_deadline() {
        let harness = Harness::start();
        let id = Uuid::new_v4();
        let disconnected_ttl = Duration::from_millis(200);
        harness
            .sender
            .connect(id, WEBM, disconnected_ttl)
            .await
            .expect("connect");
        let mut ended = harness
            .sender
            .subscribe_to_stream(id)
            .await
            .expect("subscribe")
            .expect("ongoing recording")
            .0;
        harness.disconnect(id).await;

        let Some(OnGoingRecordingState::LastSeen { reconnect_deadline }) =
            harness.sender.get_state(id).await.expect("get state")
        else {
            panic!("the recording should wait for a reconnection");
        };
        assert_eq!(
            ended.borrow().lifecycle,
            StreamLifecycle::Disconnected { reconnect_deadline }
        );

        // The stream ends when Gateway forgets the recording, not before.
        tokio::time::timeout(
            disconnected_ttl * 10,
            ended.wait_for(|state| state.lifecycle == StreamLifecycle::Ended),
        )
        .await
        .expect("stream ended in time")
        .expect("stream state alive");
        assert!(harness.sender.get_state(id).await.expect("get state").is_none());

        harness
            .sender
            .connect(id, WEBM, disconnected_ttl)
            .await
            .expect("reconnect");

        let fresh = harness
            .sender
            .subscribe_to_stream(id)
            .await
            .expect("subscribe")
            .expect("ongoing recording")
            .0;
        assert!(fresh.borrow().is_opening(1));
    }

    #[tokio::test]
    async fn artifact_stays_out_of_the_recording_lifecycle() {
        let harness = Harness::start();
        let finished = Uuid::new_v4();
        let recorded = Uuid::new_v4();
        harness.write_manifest(finished, MASTER_MANIFEST);

        harness.add_artifact(finished, "analysis").await;
        assert!(harness.sender.get_state(finished).await.expect("get state").is_none());
        assert!(!harness.sender.active_recordings.contains(finished));
        assert_eq!(harness.sender.get_count().await.expect("count"), 0);

        harness.push(recorded, WEBM).await;
        harness.add_artifact(recorded, "analysis").await;
        assert!(matches!(
            harness.sender.get_state(recorded).await.expect("get state"),
            Some(OnGoingRecordingState::LastSeen { .. })
        ));
        assert!(harness.sender.active_recordings.contains(recorded));
        assert_eq!(harness.sender.get_count().await.expect("count"), 1);
    }

    // oracle: intent devolutions-gateway/src/provisioner_tasks/INTENT.md §AI analysis
    #[tokio::test]
    async fn finished_recordings_are_read_through_the_manager() {
        let harness = Harness::start();
        let id = Uuid::new_v4();
        harness.write_manifest(id, MASTER_MANIFEST);

        let finished = harness.sender.get_finished(id).await.expect("finished");
        assert_eq!(finished.dir, harness.recordings_path.join(id.to_string()));
        assert_eq!(finished.manifest.files()[0].file_name(), "recording-0.webm");

        let ongoing = Uuid::new_v4();
        harness.connect(ongoing, WEBM).await;
        let result = harness.sender.get_finished(ongoing).await;
        assert!(matches!(result, Err(FinishedRecordingError::Recording)), "{result:?}");

        let missing = harness.sender.get_finished(Uuid::new_v4()).await;
        assert!(matches!(missing, Err(FinishedRecordingError::NotFound)), "{missing:?}");
    }

    #[test]
    fn manifest_without_artifacts_round_trips_byte_for_byte() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("recording.json");
        std::fs::write(&path, MASTER_MANIFEST).expect("write manifest");

        let manifest = JrecManifest::read_from_file(&path).expect("read manifest");
        manifest.save_to_file(&path).expect("save manifest");

        assert_eq!(std::fs::read_to_string(&path).expect("read back"), MASTER_MANIFEST);
    }

    /// A push running against the harness, seen from its producer.
    struct Push {
        /// The producer's end of the push stream.
        producer: io::DuplexStream,
        task: tokio::task::JoinHandle<anyhow::Result<PushOutcome>>,
        shutdown_handle: ShutdownHandle,
    }

    impl Push {
        fn start(harness: &Harness, id: Uuid, protocol: PushProtocolVersion) -> Self {
            let (producer, client_stream) = io::duplex(1024);

            Self::start_on(harness, id, protocol, producer, client_stream)
        }

        /// Starts a push over `client_stream`, whose bytes come from `producer`.
        fn start_on(
            harness: &Harness,
            id: Uuid,
            protocol: PushProtocolVersion,
            producer: io::DuplexStream,
            client_stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        ) -> Self {
            let (shutdown_handle, shutdown_signal) = ShutdownHandle::new();
            let claims = serde_json::from_value(json!({
                "jet_aid": id,
                "jet_rop": "push",
                "jet_reuse": 30,
                "exp": 3_331_553_599i64,
                "jti": Uuid::new_v4(),
            }))
            .expect("push claims");
            let push = ClientPush::builder()
                .recordings(harness.sender.clone())
                .claims(claims)
                .client_stream(client_stream)
                .protocol(protocol)
                .file_type(WEBM)
                .session_id(id)
                .shutdown_signal(shutdown_signal)
                .push_end(|| PushEnd::MayReconnect)
                .build();

            Self {
                producer,
                task: tokio::spawn(push.run()),
                shutdown_handle,
            }
        }

        /// Reads the next event Gateway sent the producer, which must be `expected`.
        async fn expect_event(&mut self, expected: &str) {
            use tokio::io::AsyncReadExt as _;

            let mut event = vec![0; expected.len()];
            tokio::time::timeout(Duration::from_secs(10), self.producer.read_exact(&mut event))
                .await
                .expect("Gateway sent an event")
                .expect("read event");
            assert_eq!(String::from_utf8(event).expect("UTF-8 event"), expected);
        }

        /// Closes the producer's end, and waits for Gateway to record the disconnection.
        async fn disconnect(self) {
            drop(self.producer);
            self.task.await.expect("join push").expect("push");
        }
    }

    /// What a producer does with the push events Gateway writes to it.
    #[derive(Clone, Copy)]
    enum DeafProducer {
        /// Every write fails.
        Gone,
        /// No write or shutdown ever completes.
        Stuck,
    }

    /// The write side of a push stream whose producer does not take push events.
    struct DeafProducerWriter {
        producer: DeafProducer,
        /// Notified each time Gateway writes.
        written: Arc<Notify>,
    }

    impl AsyncWrite for DeafProducerWriter {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            self.written.notify_one();
            match self.producer {
                DeafProducer::Gone => std::task::Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                DeafProducer::Stuck => std::task::Poll::Pending,
            }
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            match self.producer {
                DeafProducer::Gone => std::task::Poll::Ready(Ok(())),
                DeafProducer::Stuck => std::task::Poll::Pending,
            }
        }
    }

    /// Starts a V2 push whose producer sends recording bytes and does not take push events.
    ///
    /// Returns once Gateway tried to write the first push event.
    async fn start_push_to_deaf_producer(harness: &Harness, id: Uuid, producer: DeafProducer) -> Push {
        let (to_gateway, from_producer) = io::duplex(1024);
        let written = Arc::new(Notify::new());
        let writer = DeafProducerWriter {
            producer,
            written: Arc::clone(&written),
        };
        let push = Push::start_on(
            harness,
            id,
            PushProtocolVersion::V2,
            to_gateway,
            io::join(from_producer, writer),
        );
        tokio::time::timeout(Duration::from_secs(10), written.notified())
            .await
            .expect("Gateway wrote a push event");
        push
    }

    async fn viewers(harness: &Harness, id: Uuid) -> ShadowViewers {
        harness
            .sender
            .subscribe_to_stream(id)
            .await
            .expect("subscribe")
            .expect("ongoing recording")
            .1
    }

    // oracle: intent devolutions-gateway/src/recording.intent.md §push-events
    #[tokio::test]
    async fn a_v2_producer_learns_how_many_viewers_stream_its_recording() {
        let harness = Harness::start();
        let id = Uuid::new_v4();
        let mut push = Push::start(&harness, id, PushProtocolVersion::V2);

        push.expect_event(r#"{"kind":"viewers","count":0}"#).await;

        let viewers = viewers(&harness, id).await;
        let first = viewers.join(ViewerPresence::Announced);
        push.expect_event(r#"{"kind":"viewers","count":1}"#).await;
        let second = viewers.join(ViewerPresence::Announced);
        push.expect_event(r#"{"kind":"viewers","count":2}"#).await;
        drop(first);
        push.expect_event(r#"{"kind":"viewers","count":1}"#).await;
        drop(second);
        push.expect_event(r#"{"kind":"viewers","count":0}"#).await;
    }

    // oracle: intent devolutions-gateway/src/recording.intent.md §push-events
    #[tokio::test]
    async fn a_viewer_that_does_not_ask_to_be_announced_is_not_counted() {
        use tokio::io::AsyncReadExt as _;

        let harness = Harness::start();
        let id = Uuid::new_v4();
        let mut push = Push::start(&harness, id, PushProtocolVersion::V2);

        push.expect_event(r#"{"kind":"viewers","count":0}"#).await;

        let viewers = viewers(&harness, id).await;
        let _silent = viewers.join(ViewerPresence::Silent);
        let read = tokio::time::timeout(Duration::from_millis(200), push.producer.read_u8()).await;
        assert!(read.is_err(), "Gateway told the producer of a silent viewer: {read:?}");

        let announced = viewers.join(ViewerPresence::Announced);
        push.expect_event(r#"{"kind":"viewers","count":1}"#).await;
        drop(announced);
        push.expect_event(r#"{"kind":"viewers","count":0}"#).await;
    }

    // oracle: intent devolutions-gateway/src/recording.intent.md §push-events
    #[tokio::test]
    async fn a_v2_producer_learns_of_a_viewer_that_left_before_it_read_anything() {
        let harness = Harness::start();
        let id = Uuid::new_v4();
        let mut push = Push::start(&harness, id, PushProtocolVersion::V2);
        push.expect_event(r#"{"kind":"viewers","count":0}"#).await;

        drop(viewers(&harness, id).await.join(ViewerPresence::Announced));

        push.expect_event(r#"{"kind":"viewers","count":1}"#).await;
        push.expect_event(r#"{"kind":"viewers","count":0}"#).await;
    }

    // oracle: intent devolutions-gateway/src/recording.intent.md §push-events
    #[tokio::test]
    async fn a_producer_that_connects_after_the_reconnection_window_starts_with_no_viewer() {
        let harness = Harness::start();
        let id = Uuid::new_v4();
        harness
            .sender
            .connect(id, WEBM, Duration::ZERO)
            .await
            .expect("first connection");
        let viewer_of_the_ended_stream = viewers(&harness, id).await.join(ViewerPresence::Announced);
        harness.disconnect(id).await;

        let mut push = Push::start(&harness, id, PushProtocolVersion::V2);

        push.expect_event(r#"{"kind":"viewers","count":0}"#).await;
        let new_viewers = viewers(&harness, id).await;
        drop(viewer_of_the_ended_stream);
        let _viewer = new_viewers.join(ViewerPresence::Announced);
        push.expect_event(r#"{"kind":"viewers","count":1}"#).await;
    }

    // oracle: intent devolutions-gateway/src/recording.intent.md §push-events
    #[tokio::test]
    async fn a_v1_producer_is_sent_nothing() {
        use tokio::io::AsyncReadExt as _;

        let harness = Harness::start();
        let id = Uuid::new_v4();
        let mut push = Push::start(&harness, id, PushProtocolVersion::V1);
        // The recording exists once its manager answered the producer, and a later message is handled after that.
        let viewers = loop {
            match harness.sender.subscribe_to_stream(id).await.expect("subscribe") {
                Some((_, viewers)) => break viewers,
                None => tokio::task::yield_now().await,
            }
        };

        let _viewer = viewers.join(ViewerPresence::Announced);

        let read = tokio::time::timeout(Duration::from_millis(200), push.producer.read_u8()).await;
        assert!(read.is_err(), "Gateway sent a V1 producer {read:?}");
    }

    // oracle: intent devolutions-gateway/src/recording.intent.md §push-events
    #[tokio::test]
    async fn a_reconnecting_v2_producer_learns_the_viewers_that_stayed() {
        let harness = Harness::start();
        let id = Uuid::new_v4();
        let mut push = Push::start(&harness, id, PushProtocolVersion::V2);
        push.expect_event(r#"{"kind":"viewers","count":0}"#).await;
        let _viewer = viewers(&harness, id).await.join(ViewerPresence::Announced);
        push.expect_event(r#"{"kind":"viewers","count":1}"#).await;

        push.disconnect().await;
        let mut push = Push::start(&harness, id, PushProtocolVersion::V2);

        push.expect_event(r#"{"kind":"viewers","count":1}"#).await;
    }

    // oracle: intent devolutions-gateway/src/recording.intent.md §push-events
    #[tokio::test]
    async fn a_recording_continues_when_gateway_cannot_send_a_push_event() {
        let harness = Harness::start();
        let id = Uuid::new_v4();
        let mut push = start_push_to_deaf_producer(&harness, id, DeafProducer::Gone).await;

        push.producer.write_all(b"recording bytes").await.expect("push bytes");
        drop(push.producer);

        assert!(matches!(push.task.await.expect("join push"), Ok(PushOutcome::Done)));
        let recording = harness.recordings_path.join(id.to_string()).join("recording-0.webm");
        assert_eq!(std::fs::read(recording).expect("read recording"), b"recording bytes");
    }

    // oracle: intent devolutions-gateway/src/recording.intent.md §push-events
    #[tokio::test]
    async fn gateway_shutdown_saves_the_recording_of_a_producer_that_stopped_reading_push_events() {
        let harness = Harness::start();
        let id = Uuid::new_v4();
        let mut push = start_push_to_deaf_producer(&harness, id, DeafProducer::Stuck).await;
        push.producer.write_all(b"recording bytes").await.expect("push bytes");
        let recording = harness.recordings_path.join(id.to_string()).join("recording-0.webm");
        // Gateway has the bytes once it read them all from the producer, which a full pipe would keep from writing more.
        push.producer.write_all(&[0; 1024]).await.expect("push more bytes");

        tokio::time::pause();
        push.shutdown_handle.signal();

        assert!(matches!(push.task.await.expect("join push"), Ok(PushOutcome::Done)));
        let saved = std::fs::read(recording).expect("read recording");
        assert!(saved.starts_with(b"recording bytes"));
    }
}
