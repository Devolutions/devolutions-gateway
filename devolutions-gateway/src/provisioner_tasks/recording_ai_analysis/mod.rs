//! AI analysis (`recording.ai-analysis`): describes what the user did in one recorded session, and adds the result to
//! the session as a new log.
//!
//! [`start`] records the Task and queues its job; the job then works in steps, keeping its files in the Task
//! workspace:
//! 1. stream the terminal recordings into transcript chunk files (`chunk-NNNN.txt`);
//! 2. ask the AI about each chunk and save its actions, the reported model and the token usage as a checkpoint
//!    (`chunk-NNNN.json`); a retry skips the chunks that already have one;
//! 3. merge the checkpoints into a `.slog` file and add it to the session.

mod checkpoint;
mod slog;
mod transcript;

#[cfg(test)]
mod tests;

use std::collections::VecDeque;
use std::fs::File;
use std::io::BufWriter;

use anyhow::Context as _;
use async_trait::async_trait;
use camino::{Utf8Path, Utf8PathBuf};
use devolutions_gateway_ai::session_actions::PROMPT_VERSION;
use devolutions_gateway_ai::{AiClient, Usage};
use provisioner_task::{CreateOutcome, NewProvisionerTask, ProvisionerTask};
use secrecy::SecretString;
use serde_json::json;
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use self::checkpoint::{DescribedChunk, TokenUsage};
use super::ai::{AiProvider, AiSettings, AiSettingsError, ClientError};
use super::ai_key_store::AiAccess;
use super::{AttemptError, remove_workspace, workspace};
use crate::DgwState;
use crate::artifacts::ArtifactKind;
use crate::recording::{FinishedRecording, FinishedRecordingError, RecordingMessageSender};

pub const KIND: &str = "recording.ai-analysis";

/// Time an AI analysis gets from its creation to its end, waiting and retries included.
pub const TASK_DEADLINE: time::Duration = time::Duration::hours(2);

/// Time one attempt of an AI analysis gets.
pub const ATTEMPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30 * 60);

const KEY_LOST: &str = "the API key is no longer available, such as after a Gateway restart";

/// Input tokens sent in one AI request, estimated at 4 characters per token.
const MAX_INPUT_TOKENS_PER_REQUEST: usize = 100_000;

const CHARS_PER_TOKEN: usize = 4;

/// Longest transcript chunk, in bytes; it bounds the memory used by an attempt.
const MAX_CHUNK_LEN: usize = MAX_INPUT_TOKENS_PER_REQUEST * CHARS_PER_TOKEN;

/// A truncated AI answer for a transcript part shorter than this fails the Task instead of splitting the part again.
const MIN_SPLIT_LEN: usize = 2_000;

const TRUNCATED_ERROR: &str = "AI answer was cut at the output token limit, even for a short part of the transcript";

/// Written once every chunk file is complete; holds the number of chunks.
const CHUNKS_DONE_FILE: &str = "chunks.done";

const LOG_FILE: &str = "log.slog";

/// What a caller asks for when it starts an AI analysis.
#[derive(Debug)]
pub struct StartRequest {
    /// Chosen by the caller, so it can ask again safely.
    pub task_id: Uuid,
    pub session_id: Uuid,
    pub settings: AiSettings,
    pub api_key: SecretString,
}

#[derive(Debug, Clone, PartialEq)]
pub enum StartOutcome {
    /// A new Task is recorded and its job is queued.
    Created(ProvisionerTask),
    /// The same request came in before; nothing new runs.
    Existing(ProvisionerTask),
    /// The Task ID is already used for something else.
    IdConflict(ProvisionerTask),
    /// Another AI analysis of this session is not finished yet.
    TargetBusy { active_task_id: Uuid },
}

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error(transparent)]
    InvalidSettings(AiSettingsError),
    /// The session is still recording, so there is nothing complete to analyse yet.
    #[error("session is still recording")]
    RecordingActive,
    /// The session has no recording to analyse.
    #[error("session has no recording")]
    RecordingNotFound,
    #[error(transparent)]
    Internal(anyhow::Error),
}

/// What an AI analysis Task records as its parameters: the AI settings without the API key and the base URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Params {
    provider: AiProvider,
    model: String,
    max_output_tokens: Option<u32>,
}

/// Result payload of a successful AI analysis.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Analysis {
    /// Name of the new log in the session manifest, such as `ai-analysis-0.slog`.
    file_name: String,
    /// Model that wrote the log, as reported by the AI provider; the requested model when it reports none.
    model: String,
    /// Tokens the AI provider counted for the log, answers cut and asked again included.
    ///
    /// Absent when the provider did not report them for every request.
    #[serde(skip_serializing_if = "Option::is_none")]
    usage: Option<TokenUsage>,
    prompt_version: &'static str,
}

/// Records an AI analysis Task and queues the job that runs it.
///
/// Only a new Task keeps the API key and queues a job; asking again for a known Task changes nothing, even while its
/// session is recording again.
pub async fn start(state: &DgwState, request: StartRequest) -> Result<StartOutcome, StartError> {
    let StartRequest {
        task_id,
        session_id,
        settings,
        api_key,
    } = request;

    let conf = state.conf_handle.get_conf();

    match settings.client(&conf, &api_key) {
        Ok(_) => {}
        Err(ClientError::Build(error)) => {
            debug!(%error, "Invalid AI settings");
            return Err(StartError::InvalidSettings(AiSettingsError::from(&error)));
        }
        Err(ClientError::HttpClient(error)) => {
            return Err(StartError::Internal(
                anyhow::Error::new(error).context("build the HTTP client for the AI provider"),
            ));
        }
    }

    let params = Params {
        provider: settings.provider,
        model: settings.model,
        max_output_tokens: settings.max_output_tokens,
    };
    let params = serde_json::to_value(params)
        .context("serialize the AI analysis parameters")
        .map_err(StartError::Internal)?;

    let now = OffsetDateTime::now_utc();
    let target = session_id.to_string();

    // A repeated request gets its Task back whatever its session does now, so the ID is looked up first.
    let known = state
        .provisioner_tasks
        .get(task_id, now)
        .await
        .map_err(StartError::Internal)?;

    if let Some(task) = known {
        let same_request = task.kind == KIND && task.target == target && task.params == params;
        return Ok(if same_request {
            StartOutcome::Existing(task)
        } else {
            StartOutcome::IdConflict(task)
        });
    }

    if state.recordings.active_recordings.contains(session_id) {
        return Err(StartError::RecordingActive);
    }

    match state.recordings.get_finished(session_id).await {
        Ok(_) => {}
        Err(FinishedRecordingError::Recording) => return Err(StartError::RecordingActive),
        Err(FinishedRecordingError::NotFound) => return Err(StartError::RecordingNotFound),
        Err(FinishedRecordingError::Other(error)) => {
            return Err(StartError::Internal(error.context("read the recording")));
        }
    }

    let outcome = state
        .provisioner_tasks
        .create(
            NewProvisionerTask {
                id: task_id,
                kind: KIND.to_owned(),
                target,
                params,
                deadline_at: now + TASK_DEADLINE,
            },
            now,
        )
        .await
        .map_err(StartError::Internal)?;

    let task = match outcome {
        CreateOutcome::Created(task) => task,
        CreateOutcome::Existing(task) => return Ok(StartOutcome::Existing(task)),
        CreateOutcome::IdConflict(task) => return Ok(StartOutcome::IdConflict(task)),
        CreateOutcome::TargetBusy(active) => {
            return Ok(StartOutcome::TargetBusy {
                active_task_id: active.id,
            });
        }
    };

    // The job may run as soon as it is queued, so the key must be in place first.
    state.ai_keys.insert(
        task_id,
        AiAccess {
            api_key,
            base_url: settings.base_url,
        },
        task.deadline_at,
    );

    if let Err(error) = state
        .job_queue_handle
        .enqueue(RecordingAiAnalysisJob::new(task_id, state.clone()))
        .await
    {
        error!(task.id = %task_id, error = format!("{error:#}"), "Failed to queue the AI analysis");
        fail(state, task_id, failure("not queued", &format!("{error:#}"), 0)).await;
        return Err(StartError::Internal(error));
    }

    info!(task.id = %task_id, session.id = %session_id, "AI analysis queued");

    Ok(StartOutcome::Created(task))
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JobDef {
    task_id: Uuid,
}

/// Runs one attempt of an AI analysis Task; the job queue runs it again while it asks for a retry.
pub struct RecordingAiAnalysisJob {
    task_id: Uuid,
    state: DgwState,
    attempt_timeout: std::time::Duration,
}

impl RecordingAiAnalysisJob {
    pub const NAME: &'static str = "recording-ai-analysis";

    pub fn new(task_id: Uuid, state: DgwState) -> Self {
        Self {
            task_id,
            state,
            attempt_timeout: ATTEMPT_TIMEOUT,
        }
    }

    pub fn read_json(json: &str, state: DgwState) -> anyhow::Result<Self> {
        let def: JobDef = serde_json::from_str(json).context("failed to deserialize RecordingAiAnalysisJob")?;
        Ok(Self::new(def.task_id, state))
    }
}

#[async_trait]
impl job_queue::Job for RecordingAiAnalysisJob {
    fn name(&self) -> &str {
        Self::NAME
    }

    fn write_json(&self) -> anyhow::Result<String> {
        serde_json::to_string(&JobDef { task_id: self.task_id }).context("failed to serialize RecordingAiAnalysisJob")
    }

    async fn run(&mut self) -> anyhow::Result<()> {
        run_attempt(&self.state, self.task_id, self.attempt_timeout).await
    }
}

/// Returns an error only to ask the job queue for another attempt.
async fn run_attempt(state: &DgwState, task_id: Uuid, attempt_timeout: std::time::Duration) -> anyhow::Result<()> {
    let tasks = &state.provisioner_tasks;
    let now = OffsetDateTime::now_utc();

    let task = if tasks
        .start_attempt(task_id, json!({ "step": "preparing" }), now)
        .await?
    {
        tasks.get(task_id, now).await?
    } else {
        None
    };

    let Some(task) = task else {
        debug!(task.id = %task_id, "AI analysis is over, so this attempt does not run");
        end(state, task_id).await;
        return Ok(());
    };

    let attempts = task.attempts;

    let Some(access) = state.ai_keys.get(task_id, now) else {
        warn!(task.id = %task_id, attempts, "AI analysis lost its API key");
        fail(state, task_id, failure("key lost", KEY_LOST, attempts)).await;
        return Ok(());
    };

    let (session_id, params) = match parse_task(&task) {
        Ok(parsed) => parsed,
        Err(error) => {
            error!(task.id = %task_id, error = format!("{error:#}"), "Invalid AI analysis Task");
            fail(state, task_id, failure("invalid task", &format!("{error:#}"), attempts)).await;
            return Ok(());
        }
    };

    let settings = AiSettings {
        provider: params.provider,
        model: params.model,
        base_url: access.base_url,
        max_output_tokens: params.max_output_tokens,
    };

    info!(task.id = %task_id, session.id = %session_id, attempts, "AI analysis attempt started");

    let cancel = CancellationToken::new();

    // The attempt has its own Tokio task, so a panic fails the Task instead of leaving it running.
    let mut handle = tokio::spawn(analyze(
        state.clone(),
        task_id,
        session_id,
        settings,
        access.api_key,
        cancel.clone(),
    ));

    let joined = match tokio::time::timeout(attempt_timeout, &mut handle).await {
        Ok(joined) => joined,
        Err(_) => {
            // Aborting cannot stop its blocking steps, so the attempt is cancelled and awaited instead: the next
            // attempt never shares the workspace with it.
            cancel.cancel();
            handle.await
        }
    };

    let outcome = match joined {
        Ok(Err(AttemptError::Cancelled)) => Err(AttemptError::Transient(format!(
            "the attempt took longer than {attempt_timeout:?}"
        ))),
        Ok(outcome) => outcome,
        Err(_) => Err(AttemptError::Permanent("the attempt panicked".to_owned())),
    };

    match outcome {
        Ok(analysis) => {
            // An error here must not ask for a retry: the log is already added to the session.
            match tasks.succeed(task_id, json!(analysis), OffsetDateTime::now_utc()).await {
                Ok(true) => info!(
                    task.id = %task_id,
                    session.id = %session_id,
                    attempts,
                    file = %analysis.file_name,
                    model = %analysis.model,
                    usage = ?analysis.usage,
                    "AI analysis succeeded"
                ),
                Ok(false) => warn!(
                    task.id = %task_id,
                    session.id = %session_id,
                    file = %analysis.file_name,
                    "AI analysis added its log after its Task had ended, such as past its deadline; the Task keeps its earlier end"
                ),
                Err(error) => error!(
                    task.id = %task_id,
                    file = %analysis.file_name,
                    error = format!("{error:#}"),
                    "Failed to record the AI analysis result"
                ),
            }

            end(state, task_id).await;
        }
        Err(AttemptError::Transient(details)) if attempts < crate::job_queue::MAX_ATTEMPTS => {
            warn!(task.id = %task_id, attempts, %details, "AI analysis attempt failed; it will be retried");
            anyhow::bail!("AI analysis attempt failed: {details}");
        }
        Err(AttemptError::Transient(details)) => {
            warn!(task.id = %task_id, attempts, %details, "AI analysis failed after its last attempt");
            fail(state, task_id, failure("attempts exhausted", &details, attempts)).await;
        }
        Err(AttemptError::Permanent(details)) => {
            warn!(task.id = %task_id, attempts, %details, "AI analysis failed");
            fail(state, task_id, failure("permanent error", &details, attempts)).await;
        }
        Err(AttemptError::Cancelled) => unreachable!("a cancelled attempt is reported as a timeout above"),
    }

    Ok(())
}

fn parse_task(task: &ProvisionerTask) -> anyhow::Result<(Uuid, Params)> {
    let session_id = Uuid::parse_str(&task.target).context("invalid session ID")?;
    let params = serde_json::from_value(task.params.clone()).context("invalid parameters")?;
    Ok((session_id, params))
}

fn failure(reason: &str, details: &str, attempts: u32) -> serde_json::Value {
    json!({ "reason": reason, "details": details, "attempts": attempts })
}

async fn fail(state: &DgwState, task_id: Uuid, payload: serde_json::Value) {
    if let Err(error) = state
        .provisioner_tasks
        .fail(task_id, payload, OffsetDateTime::now_utc())
        .await
    {
        error!(task.id = %task_id, error = format!("{error:#}"), "Failed to record the AI analysis failure");
    }

    end(state, task_id).await;
}

/// Drops what an AI analysis keeps only while it runs: its API key and its workspace.
async fn end(state: &DgwState, task_id: Uuid) {
    state.ai_keys.remove(task_id);
    remove_workspace(&state.conf_handle.get_conf().recording_path, task_id).await;
}

async fn report_progress(state: &DgwState, task_id: Uuid, done: usize, total: usize) {
    let payload = json!({ "step": "describing", "done": done, "total": total });

    if let Err(error) = state.provisioner_tasks.update_running(task_id, payload).await {
        warn!(task.id = %task_id, error = format!("{error:#}"), "Failed to record the AI analysis progress");
    }
}

async fn analyze(
    state: DgwState,
    task_id: Uuid,
    session_id: Uuid,
    settings: AiSettings,
    api_key: SecretString,
    cancel: CancellationToken,
) -> Result<Analysis, AttemptError> {
    let conf = state.conf_handle.get_conf();

    let client = settings
        .client(&conf, &api_key)
        .map_err(|error| AttemptError::Permanent(error.to_string()))?;

    let recording = state
        .recordings
        .get_finished(session_id)
        .await
        .map_err(|error| AttemptError::Permanent(format!("{error:#}")))?;

    let start_time = recording.manifest.start_time();
    let duration = recording.manifest.duration();
    let workspace = workspace(&conf.recording_path, task_id);

    let total = blocking(write_chunks(recording, workspace.clone(), cancel.clone())).await?;

    info!(task.id = %task_id, session.id = %session_id, chunks = total, "Describe the session actions");

    for index in 0..total {
        if cancel.is_cancelled() {
            return Err(AttemptError::Cancelled);
        }

        let checkpoint = checkpoint::path(&workspace, index);

        if checkpoint.exists() {
            debug!(task.id = %task_id, index, "Chunk already described");
            continue;
        }

        report_progress(&state, task_id, index, total).await;

        let chunk = tokio::fs::read_to_string(transcript::chunk_path(&workspace, index))
            .await
            .map_err(|error| workspace_error(&error))?;

        let described = tokio::select! {
            () = cancel.cancelled() => return Err(AttemptError::Cancelled),
            described = describe_chunk(&client, settings.max_output_tokens, &chunk) => described?,
        };

        debug!(
            task.id = %task_id,
            index,
            actions = described.actions.len(),
            model = ?described.model,
            usage = ?described.usage,
            "Chunk described"
        );

        blocking(move || checkpoint::write(&checkpoint, &described).map_err(|error| workspace_error(&error))).await?;
    }

    report_progress(&state, task_id, total, total).await;

    let log_path = workspace.join(LOG_FILE);
    let requested_model = settings.model.clone();
    let merged = blocking({
        let log_path = log_path.clone();
        let cancel = cancel.clone();
        move || {
            merge_checkpoints(
                &workspace,
                total,
                start_time,
                duration,
                &requested_model,
                &log_path,
                &cancel,
            )
        }
    })
    .await?;

    // Once the log goes into the session, the attempt runs to its end even if cancelled, so this is the last check.
    if cancel.is_cancelled() {
        return Err(AttemptError::Cancelled);
    }

    let file_name = add_log(&state.recordings, session_id, &log_path)
        .await
        .map_err(|error| AttemptError::Permanent(format!("failed to add the log: {error:#}")))?;

    debug!(task.id = %task_id, file = %file_name, actions = merged.actions, "Session log added");

    Ok(Analysis {
        file_name,
        model: merged.model,
        usage: merged.usage.map(TokenUsage::from),
        prompt_version: PROMPT_VERSION,
    })
}

/// Adds the complete log written in the workspace to the session.
async fn add_log(recordings: &RecordingMessageSender, session_id: Uuid, log_path: &Utf8Path) -> anyhow::Result<String> {
    let artifact_path = recordings.add_artifact(session_id, ArtifactKind::AiAnalysis).await?;

    // The workspace is in the recording folder, so a rename moves the whole log in at once and the session never
    // holds a partial one.
    tokio::fs::rename(log_path, &artifact_path)
        .await
        .with_context(|| format!("move the log to {artifact_path}"))?;

    Ok(artifact_path
        .file_name()
        .context("artifact path has no file name")?
        .to_owned())
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, AttemptError> + Send + 'static,
) -> Result<T, AttemptError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| AttemptError::Permanent("an AI analysis step panicked".to_owned()))?
}

fn workspace_error(error: &dyn std::fmt::Display) -> AttemptError {
    AttemptError::Permanent(format!("task workspace error: {error:#}"))
}

/// Splits the transcript into chunk files once; a retry reuses them.
fn write_chunks(
    recording: FinishedRecording,
    workspace: Utf8PathBuf,
    cancel: CancellationToken,
) -> impl FnOnce() -> Result<usize, AttemptError> {
    move || {
        let done = workspace.join(CHUNKS_DONE_FILE);

        if let Some(total) = std::fs::read_to_string(&done).ok().and_then(|total| total.parse().ok()) {
            return Ok(total);
        }

        std::fs::create_dir_all(&workspace).map_err(|error| workspace_error(&error))?;

        let total =
            transcript::write_chunks(&recording, &workspace, MAX_CHUNK_LEN, &cancel).map_err(|error| match error {
                transcript::TranscriptError::Write(error) => workspace_error(&error),
                transcript::TranscriptError::Cancelled => AttemptError::Cancelled,
                error => AttemptError::Permanent(error.to_string()),
            })?;

        std::fs::write(&done, total.to_string()).map_err(|error| workspace_error(&error))?;

        Ok(total)
    }
}

/// Asks the AI about one chunk; a truncated answer is asked again as two halves.
async fn describe_chunk(
    client: &AiClient,
    max_output_tokens: Option<u32>,
    chunk: &str,
) -> Result<DescribedChunk, AttemptError> {
    let mut parts = VecDeque::from([chunk]);
    let mut described = DescribedChunk {
        actions: Vec::new(),
        model: None,
        usage: Some(Usage::default()),
    };

    while let Some(part) = parts.pop_front() {
        let mut request = client.describe_session_actions(part);

        if let Some(max_output_tokens) = max_output_tokens {
            request = request.max_output_tokens(max_output_tokens);
        }

        match request.send().await {
            Ok(response) => {
                described.actions.extend(response.output);
                described.model = described.model.or(response.model);
                described.usage = add_usage(described.usage, response.usage);
            }
            Err(devolutions_gateway_ai::Error::Truncated { usage }) => {
                described.usage = add_usage(described.usage, usage);

                let Some((first, second)) = split_in_half(part) else {
                    return Err(AttemptError::Permanent(TRUNCATED_ERROR.to_owned()));
                };

                debug!(part_len = part.len(), "AI answer truncated; asking again in two halves");
                parts.push_front(second);
                parts.push_front(first);
            }
            Err(error) => return Err(error.into()),
        }
    }

    Ok(described)
}

/// Sums token counts; the total is unknown as soon as one count is.
fn add_usage(total: Option<Usage>, more: Option<Usage>) -> Option<Usage> {
    Some(total? + more?)
}

/// Cuts `part` on the line boundary closest to its middle, unless it is too short to split.
fn split_in_half(part: &str) -> Option<(&str, &str)> {
    if part.len() < MIN_SPLIT_LEN {
        return None;
    }

    let bytes = part.as_bytes();
    let middle = part.len() / 2;

    let before = bytes[..middle]
        .iter()
        .rposition(|&byte| byte == b'\n')
        .map(|end| end + 1);
    let after = bytes[middle..]
        .iter()
        .position(|&byte| byte == b'\n')
        .map(|end| middle + end + 1);

    let cut = match (before, after) {
        (Some(before), Some(after)) if middle - before <= after - middle => before,
        (_, Some(after)) if after < part.len() => after,
        (Some(before), _) => before,
        _ => return None,
    };

    Some(part.split_at(cut))
}

/// What [`merge_checkpoints`] wrote.
struct MergedLog {
    actions: usize,
    model: String,
    usage: Option<Usage>,
}

/// Writes the `.slog` from the checkpoints.
///
/// The log names the first model reported for a chunk, or `requested_model` when the provider reported none.
fn merge_checkpoints(
    workspace: &Utf8Path,
    total: usize,
    start_time: i64,
    duration: i64,
    requested_model: &str,
    log_path: &Utf8Path,
    cancel: &CancellationToken,
) -> Result<MergedLog, AttemptError> {
    let log_error = |error: anyhow::Error| AttemptError::Permanent(format!("failed to write the log: {error:#}"));
    let read = |index| checkpoint::read(&checkpoint::path(workspace, index)).map_err(|error| workspace_error(&error));

    // `session.start` names the model, so it is read before the log is written.
    let mut model = None;
    for index in 0..total {
        model = read(index)?.model;
        if model.is_some() {
            break;
        }
    }
    let model = model.unwrap_or_else(|| requested_model.to_owned());

    let out = File::create(log_path).map_err(|error| workspace_error(&error))?;
    let mut log = slog::SlogWriter::start(BufWriter::new(out), start_time, &model).map_err(log_error)?;
    let mut actions = 0;
    let mut usage = Some(Usage::default());

    // Chunks follow each other in time, so only the actions of one chunk need sorting.
    for index in 0..total {
        if cancel.is_cancelled() {
            return Err(AttemptError::Cancelled);
        }

        let mut described = read(index)?;
        described.actions.sort_by_key(|action| action.offset);

        for action in &described.actions {
            log.action(action).map_err(log_error)?;
        }

        actions += described.actions.len();
        usage = add_usage(usage, described.usage);
    }

    log.finish(duration)
        .map_err(log_error)?
        .into_inner()
        .map_err(|error| workspace_error(&error.into_error()))?
        .sync_all()
        .map_err(|error| workspace_error(&error))?;

    Ok(MergedLog { actions, model, usage })
}
