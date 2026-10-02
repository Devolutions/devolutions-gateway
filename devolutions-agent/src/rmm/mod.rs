mod collector;
mod model;
mod process;
mod store;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use agent_tunnel_proto::{ControlMessage, ManagementCommandKind, ManagementEventKind, current_time_millis};
use anyhow::{Context as _, bail};
use camino::Utf8Path;
use serde::Deserialize;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use self::model::{RunScriptCommand, SCHEMA_VERSION, ScriptLanguage, TaskAck, TaskOutcome, TaskResult};
use self::store::{BeginAttempt, EnqueueOutcome, Store};

const MAX_COMMAND_TIMEOUT_MS: u64 = 15 * 60 * 1000;
const MAX_COMMAND_OUTPUT_BYTES: u32 = 1024 * 1024 - 4096;
const MAX_SCRIPT_BYTES: usize = 256 * 1024;
const MAX_EVENT_PAYLOAD_BYTES: usize = 1024 * 1024 - 128;

#[derive(Clone)]
pub(crate) struct RmmRuntime {
    inner: Arc<RmmRuntimeInner>,
}

struct RmmRuntimeInner {
    store: Store,
    running: Mutex<HashMap<Uuid, CancellationToken>>,
}

pub(crate) struct IncomingCommand {
    pub(crate) attempt_id: Uuid,
    pub(crate) kind: ManagementCommandKind,
    pub(crate) issued_at_ms: u64,
    pub(crate) expires_at_ms: u64,
    pub(crate) timeout_ms: u64,
    pub(crate) max_output_bytes: u32,
    pub(crate) payload_sha256: [u8; 32],
    pub(crate) payload: Vec<u8>,
}

enum Action {
    CollectInventory,
    CollectHealth,
    RunScript(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectCommand {
    schema_version: u16,
}

struct Execution {
    outcome: TaskOutcome,
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
    output_truncated: bool,
    error: Option<String>,
}

impl RmmRuntime {
    pub(crate) async fn open(path: &Utf8Path, binding: [u8; 32], encryption_key: [u8; 32]) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent().filter(|parent| !parent.as_str().is_empty()) {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("create RMM data directory {parent}"))?;
        }
        let runtime = Self {
            inner: Arc::new(RmmRuntimeInner {
                store: Store::open(path.as_str(), binding, encryption_key).await?,
                running: Mutex::new(HashMap::new()),
            }),
        };
        runtime.recover_interrupted_tasks().await?;
        Ok(runtime)
    }

    pub(crate) async fn queue_connection_snapshot(&self) -> anyhow::Result<()> {
        let now_ms = current_time_millis();
        self.queue_json(ManagementEventKind::AgentHello, &collector::agent_hello(now_ms), now_ms)
            .await?;
        self.queue_json(
            ManagementEventKind::InventorySnapshot,
            &collector::inventory(now_ms).await?,
            now_ms,
        )
        .await?;
        self.queue_json(
            ManagementEventKind::ProtocolReadiness,
            &collector::protocol_readiness(current_time_millis()).await,
            current_time_millis(),
        )
        .await
    }

    pub(crate) async fn queue_health(&self) -> anyhow::Result<()> {
        let now_ms = current_time_millis();
        self.queue_json(
            ManagementEventKind::MetricBatch,
            &collector::health(now_ms).await?,
            now_ms,
        )
        .await
    }

    pub(crate) async fn next_message(&self) -> anyhow::Result<Option<ControlMessage>> {
        Ok(self
            .inner
            .store
            .next_event(current_time_millis())
            .await?
            .map(|event| ControlMessage::management_event(event.message_id, event.kind, event.payload)))
    }

    pub(crate) async fn acknowledge(&self, message_id: Uuid) -> anyhow::Result<()> {
        if !self.inner.store.acknowledge(message_id).await? {
            debug!(%message_id, "Received acknowledgement for an unknown RMM event");
        }
        Ok(())
    }

    pub(crate) async fn handle_command(&self, command: IncomingCommand) -> anyhow::Result<()> {
        let now_ms = current_time_millis();
        match self
            .inner
            .store
            .begin_attempt(command.attempt_id, command.kind, command.payload_sha256, now_ms)
            .await?
        {
            BeginAttempt::Running => {
                self.queue_task_ack(command.attempt_id, true, true, None).await?;
                return Ok(());
            }
            BeginAttempt::Completed(result) => {
                self.queue_task_ack(command.attempt_id, true, true, None).await?;
                self.inner
                    .store
                    .requeue_completed_result(command.attempt_id, &result, now_ms)
                    .await?;
                return Ok(());
            }
            BeginAttempt::Conflict => {
                self.queue_task_ack(
                    command.attempt_id,
                    false,
                    true,
                    Some("attempt ID was already used for different work".to_owned()),
                )
                .await?;
                return Ok(());
            }
            BeginAttempt::New => {}
        }

        let action = match validate_command(&command, now_ms) {
            Ok(action) => action,
            Err(error) => {
                let reason = format!("{error:#}");
                self.queue_task_ack(command.attempt_id, false, false, Some(reason.clone()))
                    .await?;
                self.finish_attempt(TaskResult {
                    schema_version: SCHEMA_VERSION,
                    attempt_id: command.attempt_id,
                    finished_at_ms: current_time_millis(),
                    outcome: TaskOutcome::Rejected,
                    exit_code: None,
                    stdout: String::new(),
                    stderr: String::new(),
                    output_truncated: false,
                    error: Some(reason),
                })
                .await?;
                return Ok(());
            }
        };

        self.queue_task_ack(command.attempt_id, true, false, None).await?;
        let cancellation = CancellationToken::new();
        self.inner
            .running
            .lock()
            .await
            .insert(command.attempt_id, cancellation.clone());
        let runtime = self.clone();
        tokio::spawn(async move {
            runtime.run_attempt(command, action, cancellation).await;
        });
        Ok(())
    }

    pub(crate) async fn cancel(&self, attempt_id: Uuid) {
        if let Some(cancellation) = self.inner.running.lock().await.get(&attempt_id) {
            cancellation.cancel();
        }
    }

    async fn run_attempt(&self, command: IncomingCommand, action: Action, cancellation: CancellationToken) {
        let execution = match action {
            Action::RunScript(script) => {
                match process::run_platform_script(
                    &script,
                    Duration::from_millis(command.timeout_ms),
                    command.max_output_bytes,
                    &cancellation,
                )
                .await
                {
                    Ok(output) => Execution {
                        outcome: output.outcome,
                        exit_code: output.exit_code,
                        stdout: output.stdout,
                        stderr: output.stderr,
                        output_truncated: output.truncated,
                        error: None,
                    },
                    Err(error) => failed_execution(error),
                }
            }
            Action::CollectInventory => {
                let result = tokio::select! {
                    _ = cancellation.cancelled() => None,
                    result = collector::inventory(current_time_millis()) => Some(result),
                };
                match result {
                    None => cancelled_execution(),
                    Some(Ok(snapshot)) => match self
                        .queue_json(ManagementEventKind::InventorySnapshot, &snapshot, current_time_millis())
                        .await
                    {
                        Ok(()) => succeeded_execution(),
                        Err(error) => failed_execution(error),
                    },
                    Some(Err(error)) => failed_execution(error),
                }
            }
            Action::CollectHealth => {
                let result = tokio::select! {
                    _ = cancellation.cancelled() => None,
                    result = collector::health(current_time_millis()) => Some(result),
                };
                match result {
                    None => cancelled_execution(),
                    Some(Ok(snapshot)) => match self
                        .queue_json(ManagementEventKind::MetricBatch, &snapshot, current_time_millis())
                        .await
                    {
                        Ok(()) => succeeded_execution(),
                        Err(error) => failed_execution(error),
                    },
                    Some(Err(error)) => failed_execution(error),
                }
            }
        };

        let result = TaskResult {
            schema_version: SCHEMA_VERSION,
            attempt_id: command.attempt_id,
            finished_at_ms: current_time_millis(),
            outcome: execution.outcome,
            exit_code: execution.exit_code,
            stdout: execution.stdout,
            stderr: execution.stderr,
            output_truncated: execution.output_truncated,
            error: execution.error,
        };
        if let Err(error) = self.finish_attempt(result).await {
            error!(%command.attempt_id, error = %format!("{error:#}"), "Failed to persist RMM task result");
        }
        self.inner.running.lock().await.remove(&command.attempt_id);
    }

    async fn queue_task_ack(
        &self,
        attempt_id: Uuid,
        accepted: bool,
        duplicate: bool,
        reason: Option<String>,
    ) -> anyhow::Result<()> {
        let now_ms = current_time_millis();
        self.queue_json(
            ManagementEventKind::TaskAck,
            &TaskAck {
                schema_version: SCHEMA_VERSION,
                attempt_id,
                accepted_at_ms: now_ms,
                accepted,
                duplicate,
                reason,
            },
            now_ms,
        )
        .await
    }

    async fn finish_attempt(&self, result: TaskResult) -> anyhow::Result<()> {
        let payload = serde_json::to_vec(&result).context("serialize RMM task result")?;
        anyhow::ensure!(
            payload.len() <= MAX_EVENT_PAYLOAD_BYTES,
            "RMM task result exceeds protocol limit"
        );
        self.inner
            .store
            .complete_attempt(result.attempt_id, &payload, result.finished_at_ms)
            .await
    }

    async fn recover_interrupted_tasks(&self) -> anyhow::Result<()> {
        for attempt_id in self.inner.store.running_attempts().await? {
            self.finish_attempt(TaskResult {
                schema_version: SCHEMA_VERSION,
                attempt_id,
                finished_at_ms: current_time_millis(),
                outcome: TaskOutcome::Interrupted,
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
                output_truncated: false,
                error: Some("Agent restarted before the task completed".to_owned()),
            })
            .await?;
        }
        Ok(())
    }

    async fn queue_json<T: Serialize>(&self, kind: ManagementEventKind, value: &T, now_ms: u64) -> anyhow::Result<()> {
        let payload = serde_json::to_vec(value).context("serialize RMM event")?;
        anyhow::ensure!(
            payload.len() <= MAX_EVENT_PAYLOAD_BYTES,
            "RMM event exceeds protocol limit"
        );
        match self
            .inner
            .store
            .enqueue_event(Uuid::new_v4(), kind, &payload, now_ms)
            .await?
        {
            EnqueueOutcome::Accepted | EnqueueOutcome::Duplicate => Ok(()),
            EnqueueOutcome::Conflict => bail!("RMM event ID collision"),
            EnqueueOutcome::Full => bail!("RMM offline spool is full"),
        }
    }
}

fn validate_command(command: &IncomingCommand, now_ms: u64) -> anyhow::Result<Action> {
    anyhow::ensure!(
        command.issued_at_ms <= command.expires_at_ms,
        "command expiry precedes issue time"
    );
    anyhow::ensure!(now_ms <= command.expires_at_ms, "command expired");
    anyhow::ensure!(command.timeout_ms > 0, "command timeout must be greater than zero");
    anyhow::ensure!(
        command.timeout_ms <= MAX_COMMAND_TIMEOUT_MS,
        "command timeout exceeds agent limit"
    );
    anyhow::ensure!(
        command.max_output_bytes > 0,
        "command output limit must be greater than zero"
    );
    anyhow::ensure!(
        command.max_output_bytes <= MAX_COMMAND_OUTPUT_BYTES,
        "command output limit exceeds agent limit"
    );
    let actual_hash: [u8; 32] = Sha256::digest(&command.payload).into();
    anyhow::ensure!(actual_hash == command.payload_sha256, "command payload hash mismatch");

    match command.kind {
        ManagementCommandKind::CollectInventory => {
            validate_collect_payload(&command.payload)?;
            Ok(Action::CollectInventory)
        }
        ManagementCommandKind::CollectHealth => {
            validate_collect_payload(&command.payload)?;
            Ok(Action::CollectHealth)
        }
        ManagementCommandKind::RunScript => {
            let request = serde_json::from_slice::<RunScriptCommand>(&command.payload)
                .context("decode platform-native script command")?;
            anyhow::ensure!(
                request.schema_version == SCHEMA_VERSION,
                "unsupported script command schema version"
            );
            anyhow::ensure!(
                request.language == ScriptLanguage::PlatformNative,
                "unsupported script language"
            );
            anyhow::ensure!(!request.script.trim().is_empty(), "script is empty");
            anyhow::ensure!(request.script.len() <= MAX_SCRIPT_BYTES, "script exceeds agent limit");
            Ok(Action::RunScript(request.script))
        }
    }
}

fn validate_collect_payload(payload: &[u8]) -> anyhow::Result<()> {
    let request = serde_json::from_slice::<CollectCommand>(payload).context("decode collection command")?;
    anyhow::ensure!(
        request.schema_version == SCHEMA_VERSION,
        "unsupported collection command schema version"
    );
    Ok(())
}

fn succeeded_execution() -> Execution {
    Execution {
        outcome: TaskOutcome::Succeeded,
        exit_code: None,
        stdout: String::new(),
        stderr: String::new(),
        output_truncated: false,
        error: None,
    }
}

fn cancelled_execution() -> Execution {
    Execution {
        outcome: TaskOutcome::Cancelled,
        exit_code: None,
        stdout: String::new(),
        stderr: String::new(),
        output_truncated: false,
        error: None,
    }
}

fn failed_execution(error: anyhow::Error) -> Execution {
    Execution {
        outcome: TaskOutcome::Failed,
        exit_code: None,
        stdout: String::new(),
        stderr: String::new(),
        output_truncated: false,
        error: Some(format!("{error:#}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command(kind: ManagementCommandKind, payload: Vec<u8>) -> IncomingCommand {
        let payload_sha256 = Sha256::digest(&payload).into();
        let now = current_time_millis();
        IncomingCommand {
            attempt_id: Uuid::new_v4(),
            kind,
            issued_at_ms: now,
            expires_at_ms: now + 60_000,
            timeout_ms: 30_000,
            max_output_bytes: 1024,
            payload_sha256,
            payload,
        }
    }

    #[test]
    fn collection_command_requires_current_schema() {
        let valid = command(
            ManagementCommandKind::CollectHealth,
            br#"{"schema_version":1}"#.to_vec(),
        );
        assert!(validate_command(&valid, valid.issued_at_ms).is_ok());

        let invalid = command(
            ManagementCommandKind::CollectHealth,
            br#"{"schema_version":2}"#.to_vec(),
        );
        assert!(validate_command(&invalid, invalid.issued_at_ms).is_err());
    }

    #[test]
    fn command_rejects_tampered_payload() {
        let mut command = command(
            ManagementCommandKind::CollectInventory,
            br#"{"schema_version":1}"#.to_vec(),
        );
        command.payload.push(b' ');

        assert!(validate_command(&command, command.issued_at_ms).is_err());
    }

    #[test]
    fn script_command_accepts_only_platform_native_language() {
        let valid = command(
            ManagementCommandKind::RunScript,
            br#"{"schema_version":1,"language":"platform_native","script":"echo ok"}"#.to_vec(),
        );
        assert!(validate_command(&valid, valid.issued_at_ms).is_ok());

        let invalid = command(
            ManagementCommandKind::RunScript,
            br#"{"schema_version":1,"language":"python","script":"print(1)"}"#.to_vec(),
        );
        assert!(validate_command(&invalid, invalid.issued_at_ms).is_err());
    }
}
