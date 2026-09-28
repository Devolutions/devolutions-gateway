use core::fmt;
use std::cmp;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::path::Path;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Context as _;
use async_trait::async_trait;
use camino::Utf8PathBuf;
use devolutions_gateway_task::{ShutdownSignal, Task};
use futures::future::Either;
use parking_lot::Mutex;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufWriter};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::{fs, io};
use typed_builder::TypedBuilder;
use uuid::Uuid;
use video_streamer::SignalWriter;

use crate::artifacts::{ArtifactKind, JrecArtifact, JrecArtifacts};
use crate::job_queue::JobQueueHandle;
use crate::session::SessionMessageSender;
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

    fn save_to_file(&self, path: impl AsRef<Path>) -> anyhow::Result<()> {
        let json = serde_json::to_string_pretty(&self)?;
        std::fs::write(path, json)?;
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

#[derive(TypedBuilder)]
pub struct ClientPush<S> {
    recordings: RecordingMessageSender,
    claims: JrecTokenClaims,
    client_stream: S,
    file_type: RecordingFileType,
    session_id: Uuid,
    shutdown_signal: ShutdownSignal,
}

impl<S> ClientPush<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    pub async fn run(self) -> anyhow::Result<PushOutcome> {
        let Self {
            recordings,
            claims,
            mut client_stream,
            file_type,
            session_id,
            mut shutdown_signal,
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

        let recording_file = match recordings.connect(session_id, file_type, disconnected_ttl).await {
            Ok(recording_file) => recording_file,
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
                // Wrap SignalWriter inside a BufWriter to reduce the number of flushes.
                let (file, flush_signal) = SignalWriter::new(file);
                // larger buffer size to reduce the number of flushes
                let mut file = BufWriter::with_capacity(BUFFER_WRITER_SIZE, file);
                let mut shutdown_signal_clone = shutdown_signal.clone();
                let copy_fut = io::copy(&mut client_stream, &mut file);
                let signal_loop = tokio::spawn({
                    let recordings = recordings.clone();
                    async move {
                        loop {
                            tokio::select! {
                                _ = flush_signal.notified() => {
                                    recordings.new_chunk_appended(session_id)?;
                                },
                                _ = shutdown_signal_clone.wait() => {
                                    break;
                                },
                            }
                        }
                        Ok::<_, anyhow::Error>(())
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
                    _ = shutdown_signal.wait() => {
                        trace!("Received shutdown signal");
                        client_stream.shutdown().await.context("shutdown").map(|_| PushOutcome::Done)
                    },
                };

                signal_loop.abort();

                res
            }
            Err(e) => Err(anyhow::Error::new(e).context(format!("failed to open file at {recording_file}"))),
        };

        info!(?res, "Recording finished");

        recordings.disconnect(session_id).await.context("disconnect")?;

        res
    }
}

/// Returns `true` if the I/O error indicates the storage volume is full.
///
/// Uses `io::ErrorKind::StorageFull` (stable since Rust 1.83) which the standard library maps
/// from the platform-specific code: `ENOSPC` on Unix, `ERROR_DISK_FULL` / `ERROR_HANDLE_DISK_FULL`
/// on Windows.
fn is_storage_full(error: &io::Error) -> bool {
    matches!(error.kind(), io::ErrorKind::StorageFull)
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
    LastSeen { timestamp: i64 },
}

#[derive(Debug, Clone)]
struct OnGoingRecording {
    state: OnGoingRecordingState,
    manifest_path: Utf8PathBuf,
    session_must_be_recorded: bool,
    disconnected_ttl: Duration,
}

enum RecordingManagerMessage {
    Connect {
        id: Uuid,
        file_type: RecordingFileType,
        disconnected_ttl: Duration,
        channel: oneshot::Sender<Utf8PathBuf>,
    },
    NewArtifactPath {
        channel: oneshot::Sender<Utf8PathBuf>,
    },
    AddArtifact {
        id: Uuid,
        kind: ArtifactKind,
        source: Utf8PathBuf,
        channel: oneshot::Sender<anyhow::Result<String>>,
    },
    GetFinished {
        id: Uuid,
        channel: oneshot::Sender<Result<FinishedRecording, FinishedRecordingError>>,
    },
    Disconnect {
        id: Uuid,
    },
    GetState {
        id: Uuid,
        channel: oneshot::Sender<Option<OnGoingRecordingState>>,
    },
    ListFiles {
        id: Uuid,
        channel: oneshot::Sender<Vec<Utf8PathBuf>>,
    },
    GetCount {
        channel: oneshot::Sender<usize>,
    },
    UpdateRecordingPolicy {
        id: Uuid,
        session_must_be_recorded: bool,
    },
    SubscribeToSessionEndNotification {
        id: Uuid,
        channel: oneshot::Sender<Arc<Notify>>,
    },
}

/// A session that is not recording anymore and has at least one Recording.
#[derive(Debug)]
pub(crate) struct FinishedRecording {
    pub(crate) dir: Utf8PathBuf,
    pub(crate) manifest: JrecManifest,
}

#[cfg(test)]
impl FinishedRecording {
    pub(crate) fn read_for_test(dir: &camino::Utf8Path) -> Self {
        Self {
            dir: dir.to_owned(),
            manifest: JrecManifest::read_from_file(dir.join("recording.json")).expect("valid manifest"),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum FinishedRecordingError {
    #[error("session has no recording")]
    NotFound,
    #[error("session is still recording")]
    Recording,
    #[error(transparent)]
    Io(anyhow::Error),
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
            RecordingManagerMessage::NewArtifactPath { channel: _ } => {
                f.debug_struct("NewArtifactPath").finish_non_exhaustive()
            }
            RecordingManagerMessage::AddArtifact {
                id,
                kind,
                source,
                channel: _,
            } => f
                .debug_struct("AddArtifact")
                .field("id", id)
                .field("kind", kind)
                .field("source", source)
                .finish_non_exhaustive(),
            RecordingManagerMessage::GetFinished { id, channel: _ } => {
                f.debug_struct("GetFinished").field("id", id).finish_non_exhaustive()
            }
            RecordingManagerMessage::Disconnect { id } => f.debug_struct("Disconnect").field("id", id).finish(),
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
            RecordingManagerMessage::SubscribeToSessionEndNotification { id, channel: _ } => {
                f.debug_struct("SubscribeToOngoingRecording").field("id", id).finish()
            }
            RecordingManagerMessage::ListFiles { id, channel: _ } => {
                f.debug_struct("ListFiles").field("id", id).finish()
            }
        }
    }
}

/// Streams an artifact into the recordings folder, returned by [`RecordingMessageSender::create_artifact`].
///
/// Dropping it without [`ArtifactWriter::finish`] discards what was written.
#[derive(Debug)]
pub struct ArtifactWriter {
    file: Option<fs::File>,
    temp_path: Utf8PathBuf,
    id: Uuid,
    kind: ArtifactKind,
    sender: RecordingMessageSender,
}

impl ArtifactWriter {
    /// Adds the written artifact to the session manifest and returns its file name.
    pub async fn finish(mut self) -> anyhow::Result<String> {
        let mut file = self.file.take().expect("only taken here");
        file.flush().await.context("flush the artifact")?;
        // Closed first: Windows may refuse to move a file that is still open.
        drop(file.into_std().await);

        self.sender
            .add_artifact(self.id, self.kind, self.temp_path.clone())
            .await
    }

    fn file(&mut self) -> Pin<&mut fs::File> {
        Pin::new(self.file.as_mut().expect("only taken by finish"))
    }
}

impl AsyncWrite for ArtifactWriter {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.get_mut().file().poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().file().poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().file().poll_shutdown(cx)
    }
}

impl Drop for ArtifactWriter {
    fn drop(&mut self) {
        // After a successful finish the file was moved away, so there is nothing left to remove.
        let _ = std::fs::remove_file(&self.temp_path);
    }
}

#[derive(Clone, Debug)]
pub struct RecordingMessageSender {
    channel: mpsc::Sender<RecordingManagerMessage>,
    flush_map: Arc<Mutex<HashMap<Uuid, Vec<oneshot::Sender<()>>>>>,
    pub active_recordings: Arc<ActiveRecordings>,
}

impl RecordingMessageSender {
    async fn connect(
        &self,
        id: Uuid,
        file_type: RecordingFileType,
        disconnected_ttl: Duration,
    ) -> anyhow::Result<Utf8PathBuf> {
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

    /// Starts a new artifact of `kind` for the session; it is listed in the manifest only once
    /// [`ArtifactWriter::finish`] succeeds.
    pub async fn create_artifact(&self, id: Uuid, kind: ArtifactKind) -> anyhow::Result<ArtifactWriter> {
        let (tx, rx) = oneshot::channel();
        self.channel
            .send(RecordingManagerMessage::NewArtifactPath { channel: tx })
            .await
            .ok()
            .context("couldn't send NewArtifactPath message")?;
        let temp_path = rx.await.context("couldn't receive the artifact path")?;

        let recordings_path = temp_path.parent().expect("a parent");
        fs::create_dir_all(recordings_path)
            .await
            .with_context(|| format!("create {recordings_path}"))?;

        let file = fs::File::create(&temp_path)
            .await
            .with_context(|| format!("create {temp_path}"))?;

        Ok(ArtifactWriter {
            file: Some(file),
            temp_path,
            id,
            kind,
            sender: self.clone(),
        })
    }

    async fn add_artifact(&self, id: Uuid, kind: ArtifactKind, source: Utf8PathBuf) -> anyhow::Result<String> {
        let (tx, rx) = oneshot::channel();
        self.channel
            .send(RecordingManagerMessage::AddArtifact {
                id,
                kind,
                source,
                channel: tx,
            })
            .await
            .ok()
            .context("couldn't send AddArtifact message")?;
        rx.await.context("couldn't receive AddArtifact result")?
    }

    pub(crate) async fn get_finished(
        &self,
        id: Uuid,
    ) -> anyhow::Result<Result<FinishedRecording, FinishedRecordingError>> {
        let (tx, rx) = oneshot::channel();
        self.channel
            .send(RecordingManagerMessage::GetFinished { id, channel: tx })
            .await
            .ok()
            .context("couldn't send GetFinished message")?;
        rx.await.context("couldn't receive the finished recording")
    }

    async fn disconnect(&self, id: Uuid) -> anyhow::Result<()> {
        self.channel
            .send(RecordingManagerMessage::Disconnect { id })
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

    pub(crate) fn add_new_chunk_listener(&self, recording_id: Uuid, tx: oneshot::Sender<()>) {
        let mut lock = self.flush_map.lock();
        let senders = lock.entry(recording_id);
        let senders = senders.or_default();
        senders.push(tx);
    }

    pub(crate) fn new_chunk_appended(&self, recording_id: Uuid) -> anyhow::Result<()> {
        let senders = { self.flush_map.lock().remove(&recording_id) };

        let Some(senders) = senders else {
            return Ok(());
        };

        for tx in senders {
            let _ = tx.send(());
        }

        Ok(())
    }

    pub(crate) async fn subscribe_to_recording_finish(&self, recording_id: Uuid) -> anyhow::Result<Arc<Notify>> {
        let (tx, rx) = oneshot::channel();
        self.channel
            .send(RecordingManagerMessage::SubscribeToSessionEndNotification {
                id: recording_id,
                channel: tx,
            })
            .await?;
        Ok(rx.await?)
    }

    pub(crate) async fn list_files(&self, recording_id: Uuid) -> anyhow::Result<Vec<Utf8PathBuf>> {
        let (tx, rx) = oneshot::channel();
        self.channel
            .send(RecordingManagerMessage::ListFiles {
                id: recording_id,
                channel: tx,
            })
            .await?;
        Ok(rx.await?)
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
        flush_map: Arc::new(Mutex::new(HashMap::new())),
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
    recording_end_notifier: HashMap<Uuid, Arc<Notify>>,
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
            recording_end_notifier: HashMap::new(),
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
    ) -> anyhow::Result<Utf8PathBuf> {
        const LENGTH_WARNING_THRESHOLD: usize = 1000;

        if let Some(ongoing) = self.ongoing_recordings.get(&id)
            && matches!(ongoing.state, OnGoingRecordingState::Connected)
        {
            anyhow::bail!("concurrent recording for the same session is not supported");
        }

        let recording_path = self.recordings_path.join(id.to_string());
        let manifest_path = recording_path.join("recording.json");

        let recording_file = if recording_path.exists() {
            debug!(path = %recording_path, "Recording directory already exists");

            let mut existing_manifest =
                JrecManifest::read_from_file(&manifest_path).context("read manifest from disk")?;
            let next_file_idx = existing_manifest.files.len();

            let start_time = time::OffsetDateTime::now_utc().unix_timestamp();

            // An artifact may have created the manifest before any recording.
            if existing_manifest.files.is_empty() {
                existing_manifest.start_time = start_time;
            }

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

            recording_file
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

            recording_file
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

        self.ongoing_recordings.insert(
            id,
            OnGoingRecording {
                state: OnGoingRecordingState::Connected,
                manifest_path,
                session_must_be_recorded,
                disconnected_ttl,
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

        Ok(recording_file)
    }

    async fn handle_disconnect(&mut self, id: Uuid) -> anyhow::Result<()> {
        let Some(ongoing) = self.ongoing_recordings.get_mut(&id) else {
            return Err(anyhow::anyhow!("unknown recording for ID {id}"));
        };

        if !matches!(ongoing.state, OnGoingRecordingState::Connected) {
            anyhow::bail!("a recording not connected can’t be disconnected (there is probably a bug)");
        }

        let end_time = time::OffsetDateTime::now_utc().unix_timestamp();

        ongoing.state = OnGoingRecordingState::LastSeen { timestamp: end_time };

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

        // Notify all the streamers that recording has ended.
        if let Some(notify) = self.recording_end_notifier.get(&id) {
            notify.notify_waiters();
        }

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

    async fn handle_add_artifact(&self, id: Uuid, kind: ArtifactKind, source: Utf8PathBuf) -> anyhow::Result<String> {
        let recording_path = self.recordings_path.join(id.to_string());
        let manifest_path = recording_path.join("recording.json");

        let mut manifest = if recording_path.exists() {
            JrecManifest::read_from_file(&manifest_path).context("read manifest from disk")?
        } else {
            fs::create_dir_all(&recording_path)
                .await
                .with_context(|| format!("failed to create recording path: {recording_path}"))?;

            // The session timing belongs to the recordings, so the first recording push sets it.
            JrecManifest {
                session_id: id,
                start_time: 0,
                duration: 0,
                files: Vec::new(),
                artifacts: JrecArtifacts::default(),
            }
        };

        let artifacts = manifest.artifacts.of_kind_mut(kind);
        let file_name = format!("{}-{}.{}", kind.as_str(), artifacts.len(), kind.file_type().extension());

        // The file is in place before the manifest lists it, so readers never see a dangling entry.
        let artifact_path = recording_path.join(&file_name);
        fs::rename(&source, &artifact_path)
            .await
            .with_context(|| format!("move {source} to {artifact_path}"))?;

        artifacts.push(JrecArtifact {
            file_name: file_name.clone(),
        });

        manifest
            .save_to_file(&manifest_path)
            .context("write manifest to disk")?;

        Ok(file_name)
    }

    fn get_finished(&self, id: Uuid) -> Result<FinishedRecording, FinishedRecordingError> {
        // The transcript is built from the whole recording, so one still being pushed is not ready.
        if self.ongoing_recordings.contains_key(&id) {
            return Err(FinishedRecordingError::Recording);
        }

        let dir = self.recordings_path.join(id.to_string());
        let manifest_path = dir.join("recording.json");

        if !manifest_path.exists() {
            return Err(FinishedRecordingError::NotFound);
        }

        let manifest = JrecManifest::read_from_file(&manifest_path)
            .context("read manifest from disk")
            .map_err(FinishedRecordingError::Io)?;

        Ok(FinishedRecording { dir, manifest })
    }

    fn handle_remove(&mut self, id: Uuid) {
        if let Some(ongoing) = self.ongoing_recordings.get(&id) {
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            let disconnected_ttl_secs = i64::try_from(ongoing.disconnected_ttl.as_secs()).expect("TTL can’t be so big");

            match ongoing.state {
                // NOTE: Comparing with disconnected_ttl_secs - 1 just in case the sleep returns faster than expected.
                // (I don’t know if this can actually happen in practice, but it’s better to be safe than sorry.)
                OnGoingRecordingState::LastSeen { timestamp } if now >= timestamp + disconnected_ttl_secs - 1 => {
                    debug!(%id, "Mark recording as terminated");
                    self.rx.active_recordings.remove(id);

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
                    self.recording_end_notifier.remove(&id);
                }
                _ => {
                    trace!(%id, "Recording should not be removed yet");
                }
            }
        }
    }

    fn subscribe(&mut self, id: Uuid) -> anyhow::Result<Arc<Notify>> {
        debug!(%id, "Subscribing to ongoing recording");
        if !self.ongoing_recordings.contains_key(&id) {
            anyhow::bail!("unknown recording for ID {id}");
        }

        if let Some(notify) = self.recording_end_notifier.get(&id) {
            Ok(Arc::clone(notify))
        } else {
            let notify = Arc::new(Notify::new());
            self.recording_end_notifier.insert(id, Arc::clone(&notify));
            Ok(notify)
        }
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
                    RecordingManagerMessage::NewArtifactPath { channel } => {
                        // Outside every session folder (not a session ID, so never listed), on the same volume so
                        // `finish` can move it in atomically.
                        let path = manager.recordings_path.join(format!(".artifact-{}.part", Uuid::new_v4()));
                        let _ = channel.send(path);
                    },
                    RecordingManagerMessage::AddArtifact { id, kind, source, channel } => {
                        let _ = channel.send(manager.handle_add_artifact(id, kind, source).await);
                    },
                    RecordingManagerMessage::GetFinished { id, channel } => {
                        let _ = channel.send(manager.get_finished(id));
                    }
                    RecordingManagerMessage::Disconnect { id } => {
                        if let Err(e) = manager.handle_disconnect(id).await {
                            error!(error = format!("{e:#}"), "handle_disconnect");
                        }

                        if let Some(ongoing) = manager.ongoing_recordings.get(&id) {
                            let now = tokio::time::Instant::now();
                            let deadline = now + ongoing.disconnected_ttl;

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
                    RecordingManagerMessage::SubscribeToSessionEndNotification {id, channel } => {
                        match manager.subscribe(id) {
                            Ok(notifier) => {
                                let _ = channel.send(notifier);
                            },
                            Err(e) => error!(error = format!("{e:#}"), "subscribe to session end notification"),
                        }
                    },
                    RecordingManagerMessage::ListFiles { id, channel } => {
                        match manager.ongoing_recordings.get(&id) {
                            Some(recording) => {
                                let recordings_folder = recording.manifest_path.parent().expect("a parent");

                                match JrecManifest::read_from_file(&recording.manifest_path) {
                                    Ok(manifest) => {
                                        let files = manifest
                                            .files
                                            .iter()
                                            .map(|file| recordings_folder.join(&file.file_name))
                                            .collect();

                                        let _ = channel.send(files);
                                    }
                                    Err(e) => error!(error = format!("{e:#}"), %id, "Failed to read recording manifest"),
                                }
                            }
                            None => {
                                warn!(%id, "No recording found for provided ID");
                            }
                        }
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
        if let RecordingManagerMessage::Disconnect { id } = msg {
            if let Err(e) = manager.handle_disconnect(id).await {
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
            self.sender.connect(id, file_type, Duration::from_secs(60)).await
        }

        async fn connect(&self, id: Uuid, file_type: RecordingFileType) -> String {
            let path = self.try_connect(id, file_type).await.expect("connect");
            path.file_name().expect("file name").to_owned()
        }

        async fn disconnect(&self, id: Uuid) {
            self.sender.disconnect(id).await.expect("disconnect");
            // Messages are processed in order, so this waits for the disconnect to be handled.
            self.sender.get_count().await.expect("sync with manager");
        }

        async fn push(&self, id: Uuid, file_type: RecordingFileType) -> String {
            let file_name = self.connect(id, file_type).await;
            self.disconnect(id).await;
            file_name
        }

        async fn add_artifact(&self, id: Uuid, content: &str) -> String {
            let mut writer = self
                .sender
                .create_artifact(id, AI_ANALYSIS)
                .await
                .expect("create artifact");
            writer.write_all(content.as_bytes()).await.expect("write artifact");
            writer.finish().await.expect("finish artifact")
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
    async fn artifact_first_leaves_session_timing_to_the_recording() {
        let harness = Harness::start();
        let id = Uuid::new_v4();

        let artifact = harness.add_artifact(id, "analysis").await;

        assert_eq!(artifact, "ai-analysis-0.slog");
        let manifest = harness.read_manifest(id);
        assert_eq!(manifest["files"], json!([]));
        assert_eq!(manifest["startTime"], 0);
        assert_eq!(manifest["duration"], 0);
        assert_eq!(
            manifest["artifacts"],
            json!({ "ai-analysis": [{ "fileName": "ai-analysis-0.slog" }] })
        );

        assert_eq!(harness.connect(id, WEBM).await, "recording-0.webm");
        let manifest = harness.read_manifest(id);
        assert_ne!(manifest["startTime"], 0);
        assert_eq!(manifest["startTime"], manifest["files"][0]["startTime"]);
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

        let files = harness.sender.list_files(id).await.expect("list files");

        let file_names: Vec<_> = files.iter().filter_map(|path| path.file_name()).collect();
        assert_eq!(file_names, ["recording-0.webm"]);
    }

    #[tokio::test]
    async fn artifact_stays_out_of_the_recording_lifecycle() {
        let harness = Harness::start();
        let artifact_only = Uuid::new_v4();
        let recorded = Uuid::new_v4();

        harness.add_artifact(artifact_only, "analysis").await;
        assert!(
            harness
                .sender
                .get_state(artifact_only)
                .await
                .expect("get state")
                .is_none()
        );
        assert!(!harness.sender.active_recordings.contains(artifact_only));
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

    #[tokio::test]
    async fn unfinished_artifact_leaves_nothing_behind() {
        let harness = Harness::start();
        let id = Uuid::new_v4();
        harness.push(id, WEBM).await;

        let mut writer = harness
            .sender
            .create_artifact(id, AI_ANALYSIS)
            .await
            .expect("create artifact");
        writer.write_all(b"partial").await.expect("write artifact");
        drop(writer);

        assert!(harness.read_manifest(id).get("artifacts").is_none());
        let leftovers: Vec<_> = std::fs::read_dir(&harness.recordings_path)
            .expect("read recordings")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(leftovers, [std::ffi::OsString::from(id.to_string())]);
    }

    #[tokio::test]
    async fn finished_recordings_are_read_through_the_manager() {
        let harness = Harness::start();
        let id = Uuid::new_v4();
        harness.write_manifest(id, MASTER_MANIFEST);

        let finished = harness.sender.get_finished(id).await.expect("sent").expect("finished");
        assert_eq!(finished.dir, harness.recordings_path.join(id.to_string()));
        assert_eq!(finished.manifest.files()[0].file_name(), "recording-0.webm");

        let ongoing = Uuid::new_v4();
        harness.connect(ongoing, WEBM).await;
        let result = harness.sender.get_finished(ongoing).await.expect("sent");
        assert!(matches!(result, Err(FinishedRecordingError::Recording)), "{result:?}");

        let missing = harness.sender.get_finished(Uuid::new_v4()).await.expect("sent");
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
}
