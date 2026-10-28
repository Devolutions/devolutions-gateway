//! Runs provisioner tasks: the one place that keeps a task's record and the job running it in step.
//!
//! Each kind of work implements [`ProvisionerTask`]: what one attempt does, what its payloads hold, and what cleanup
//! runs once the task finishes.
//! Its job is a [`TaskJob<T>`], an ordinary [`job_queue::Job`] wrapper that runs each attempt in three steps:
//! [`TaskJob::prelude`] records the start of the attempt, [`TaskJob::body`] runs [`ProvisionerTask::run`], and
//! [`TaskJob::completion`] records a terminal outcome or returns a recoverable error for the job queue to retry.
//! [`ProvisionerTaskRunner`] creates the records, reads them, and recovers unfinished records at startup.
//!
//! The record is the source of truth and the job only wakes it up.
//! Each record names the one job allowed to run it, by its token, so a stale job stops without running anything.
//! At startup, before any job runs, [`ProvisionerTaskRunner::resume`] hands every unfinished record to a new job, which
//! also covers a record created just before a crash, before its job was queued.

use std::any::Any;
use std::collections::HashMap;
use std::sync::Arc;

use anyhow::Context as _;
use async_trait::async_trait;
use job_queue::{DynJob, Job};
use parking_lot::Mutex;
use provisioner_task::{
    AttemptStart, CreateOutcome, DynProvisionerTaskStore, NewProvisionerTaskRecord, ProvisionerTaskRecord,
    ProvisionerTaskState,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{AttemptError, Permanent};

/// Time before a record whose cleanup failed is retried.
const END_RETRY_DELAY: time::Duration = time::Duration::minutes(5);

/// Attempts a record gets: a recoverable failure of the last one fails the record.
pub const MAX_ATTEMPTS: u32 = 5;

/// Where the runner queues the jobs of its records.
#[async_trait]
pub trait ProvisionerTaskJobQueue: Send + Sync {
    /// Queues `job` to run at `schedule_for`, or at once without it, and returns once it is stored, so a record never
    /// waits for a job that was lost.
    async fn push(&self, job: DynJob, schedule_for: Option<OffsetDateTime>) -> anyhow::Result<()>;
}

pub type DynProvisionerTaskJobQueue = Arc<dyn ProvisionerTaskJobQueue>;

/// A provisioner task: the work Gateway does for one kind of request, such as `recording-ai-analysis`.
///
/// One value serves every record of its kind, so it keeps only what they share; what belongs to one record comes in
/// through [`Attempt`] and the parameters.
#[async_trait]
pub trait ProvisionerTask: Send + Sync + 'static {
    /// The kind written in the records of this task, and the name of its jobs.
    const KIND: &'static str;

    /// What the record keeps as asked; never secrets, since records are kept and returned to callers.
    type Params: Serialize + DeserializeOwned + Send + 'static;

    /// The payload of a `succeeded` record.
    type Output: Serialize + Send + 'static;

    /// Why an attempt of this task fails for good, next to the failures any task may have.
    type Failure: Serialize + Send + Sync + 'static;

    /// Why an attempt of this task fails for now, so a later attempt may succeed.
    type Recoverable: Serialize + Send + Sync + 'static;

    /// Time from the creation of a record until its first attempt must start.
    fn start_window(&self) -> time::Duration;

    /// Time a running record may go without progress: each attempt start and each progress report moves its deadline
    /// this far ahead.
    fn progress_timeout(&self) -> time::Duration;

    /// The payload of the running record as an attempt starts, from `last`, its payload until then: `null` before its
    /// first attempt.
    fn starting_payload(&self, last: &serde_json::Value) -> serde_json::Value;

    /// The payload of a record that failed with `error`, from `last`, its payload until then: `null` if it never ran.
    fn failed_payload(
        &self,
        error: &Permanent<Self::Failure, Self::Recoverable>,
        last: &serde_json::Value,
    ) -> serde_json::Value;

    /// Why an unfinished record fails when Gateway starts again, for a task that cannot outlive a restart, such as one
    /// whose secrets are kept in memory only; `None` for a task that goes on.
    ///
    /// A record that cannot be failed at startup is still handed to a new job, so [`ProvisionerTask::run`] must fail
    /// the same way after a restart.
    fn restart_failure(&self) -> Option<Self::Failure>;

    /// Runs one attempt.
    ///
    /// The attempt should stop soon after [`Attempt::cancel`] is cancelled, which happens once the record is past its
    /// deadline.
    async fn run(
        &self,
        attempt: &Attempt,
        params: Self::Params,
    ) -> Result<Self::Output, AttemptError<Self::Failure, Self::Recoverable>>;

    /// Finishes what the record leaves to do once it has ended, however it ended, such as dropping what was kept only
    /// while it ran.
    ///
    /// It may be called again for a record that already ended, so it must be idempotent; an error has it called again
    /// later, until it succeeds.
    async fn on_end(&self, _record: &ProvisionerTaskRecord) -> anyhow::Result<()> {
        Ok(())
    }
}

/// One attempt of a record, as its task sees it.
pub struct Attempt {
    pub task_id: Uuid,
    pub target: String,
    /// Attempts started so far, this one included.
    pub attempts: u32,
    /// Payload of the record as this attempt started, from [`ProvisionerTask::starting_payload`].
    pub payload: serde_json::Value,
    /// Cancelled once the record is past its deadline or no longer running.
    pub cancel: CancellationToken,
    progress_timeout: time::Duration,
    store: DynProvisionerTaskStore,
    latest: Arc<Mutex<Latest>>,
}

/// What the runner knows of the running record: the last payload of the attempt, and the deadline it stored.
struct Latest {
    payload: serde_json::Value,
    deadline_at: OffsetDateTime,
}

impl Attempt {
    /// Deadline of the record, after which the attempt is cancelled.
    pub fn deadline(&self) -> OffsetDateTime {
        self.latest.lock().deadline_at
    }

    /// State of another record of the same target, such as an earlier Task; `None` for an unknown one or one of another
    /// target. One past its deadline is failed first.
    pub async fn state_of(&self, task_id: Uuid) -> anyhow::Result<Option<ProvisionerTaskState>> {
        let record = self.store.get(task_id, OffsetDateTime::now_utc()).await?;
        Ok(record
            .filter(|record| record.target == self.target)
            .map(|record| record.state))
    }

    /// Replaces the payload of the running record and moves its deadline ahead, so whoever asks about it sees how the
    /// attempt goes.
    ///
    /// A record that is no longer running, such as one past its deadline, cancels the attempt.
    pub async fn report_progress(&self, payload: serde_json::Value) {
        let now = OffsetDateTime::now_utc();
        let deadline_at = deadline(now, self.progress_timeout);
        self.latest.lock().payload = payload.clone();

        match self.store.update_running(self.task_id, payload, deadline_at, now).await {
            Ok(true) => self.latest.lock().deadline_at = deadline_at,
            Ok(false) => {
                debug!(task.id = %self.task_id, "Task is no longer running, so its attempt stops");
                self.cancel.cancel();
            }
            Err(error) => {
                warn!(task.id = %self.task_id, error = format!("{error:#}"), "Failed to record the Task progress");
            }
        }
    }
}

/// `value` as JSON for the logs, empty if it cannot be written.
fn log_json(value: &impl Serialize) -> serde_json::Value {
    serde_json::to_value(value).unwrap_or_default()
}

/// The deadline `timeout` after `now`, in whole seconds as the store keeps it, so the runner and the store agree on when
/// it passes.
fn deadline(now: OffsetDateTime, timeout: time::Duration) -> OffsetDateTime {
    (now + timeout).truncate_to_second()
}

struct TaskEntry<T> {
    task: Arc<T>,
    store: DynProvisionerTaskStore,
    job_queue: DynProvisionerTaskJobQueue,
}

impl<T> Clone for TaskEntry<T> {
    fn clone(&self) -> Self {
        Self {
            task: Arc::clone(&self.task),
            store: Arc::clone(&self.store),
            job_queue: Arc::clone(&self.job_queue),
        }
    }
}

impl<T: ProvisionerTask> TaskEntry<T> {
    fn job(&self, task_id: Uuid, job_token: Uuid) -> TaskJob<T> {
        TaskJob {
            task_id,
            job_token,
            entry: self.clone(),
        }
    }
}

/// Operations [`ProvisionerTaskRunner`] needs on each registered task kind without knowing its associated types.
#[async_trait]
trait RegisteredTask: Any + Send + Sync {
    fn start_window(&self) -> time::Duration;

    fn read_job(&self, json: &str) -> anyhow::Result<DynJob>;

    async fn enqueue(&self, task_id: Uuid, job_token: Uuid, schedule_for: Option<OffsetDateTime>)
    -> anyhow::Result<()>;

    async fn fail_not_queued(&self, task_id: Uuid, job_token: Uuid, last: &serde_json::Value);

    fn restart_failure_payload(&self, last: &serde_json::Value) -> Option<serde_json::Value>;
}

#[async_trait]
impl<T: ProvisionerTask> RegisteredTask for TaskEntry<T> {
    fn start_window(&self) -> time::Duration {
        self.task.start_window()
    }

    fn read_job(&self, json: &str) -> anyhow::Result<DynJob> {
        let def: JobDef = serde_json::from_str(json).context("failed to deserialize TaskJob")?;
        Ok(Box::new(self.job(def.task_id, def.job_token)))
    }

    async fn enqueue(
        &self,
        task_id: Uuid,
        job_token: Uuid,
        schedule_for: Option<OffsetDateTime>,
    ) -> anyhow::Result<()> {
        let job: DynJob = Box::new(self.job(task_id, job_token));
        self.job_queue.push(job, schedule_for).await
    }

    async fn fail_not_queued(&self, task_id: Uuid, job_token: Uuid, last: &serde_json::Value) {
        self.job(task_id, job_token).fail_not_queued(last).await;
    }

    fn restart_failure_payload(&self, last: &serde_json::Value) -> Option<serde_json::Value> {
        let failure = Permanent::Kind(self.task.restart_failure()?);
        Some(self.task.failed_payload(&failure, last))
    }
}

/// Creates, reads, and recovers provisioner task records across all registered [`ProvisionerTask`] kinds.
#[derive(Clone)]
pub struct ProvisionerTaskRunner {
    inner: Arc<Inner>,
}

struct Inner {
    store: DynProvisionerTaskStore,
    tasks: HashMap<&'static str, Arc<dyn RegisteredTask>>,
}

pub struct ProvisionerTaskRunnerBuilder {
    store: DynProvisionerTaskStore,
    job_queue: DynProvisionerTaskJobQueue,
    tasks: HashMap<&'static str, Arc<dyn RegisteredTask>>,
}

impl ProvisionerTaskRunnerBuilder {
    /// Registers `task`, so records of its kind can be created and run as [`TaskJob<T>`].
    #[must_use]
    pub fn register<T: ProvisionerTask>(mut self, task: T) -> Self {
        let entry = Arc::new(TaskEntry {
            task: Arc::new(task),
            store: Arc::clone(&self.store),
            job_queue: Arc::clone(&self.job_queue),
        });
        self.tasks.insert(T::KIND, entry);
        self
    }

    pub fn build(self) -> ProvisionerTaskRunner {
        ProvisionerTaskRunner {
            inner: Arc::new(Inner {
                store: self.store,
                tasks: self.tasks,
            }),
        }
    }
}

impl ProvisionerTaskRunner {
    pub fn builder(
        store: DynProvisionerTaskStore,
        job_queue: DynProvisionerTaskJobQueue,
    ) -> ProvisionerTaskRunnerBuilder {
        ProvisionerTaskRunnerBuilder {
            store,
            job_queue,
            tasks: HashMap::new(),
        }
    }

    /// Returns the record with this ID; one past its deadline is failed first.
    pub async fn get(&self, id: Uuid, now: OffsetDateTime) -> anyhow::Result<Option<ProvisionerTaskRecord>> {
        self.inner.store.get(id, now).await
    }

    /// Deserializes a queued [`TaskJob<T>`] for the registered task kind named `name`.
    pub fn read_job(&self, name: &str, json: &str) -> Option<anyhow::Result<DynJob>> {
        let task = self.task(name)?;
        Some(task.read_job(json))
    }

    /// Creates a record for the task `T` and queues the [`TaskJob<T>`] that runs it.
    ///
    /// `on_created` runs only for a new record, before its job is queued, so what the job needs is in place before it
    /// can run; if it fails, the record fails and no job is queued. A known ID or a busy target creates nothing and
    /// queues nothing.
    pub async fn create<T: ProvisionerTask>(
        &self,
        id: Uuid,
        target: String,
        params: &T::Params,
        on_created: impl FnOnce(&ProvisionerTaskRecord) -> anyhow::Result<()> + Send,
    ) -> anyhow::Result<CreateOutcome> {
        let task = self.task(T::KIND).context("unregistered provisioner task")?;
        let params = serde_json::to_value(params).context("serialize the task parameters")?;
        let now = OffsetDateTime::now_utc();
        let job_token = Uuid::new_v4();

        let outcome = self
            .inner
            .store
            .create(
                NewProvisionerTaskRecord {
                    id,
                    kind: T::KIND.to_owned(),
                    target,
                    params,
                    deadline_at: deadline(now, task.start_window()),
                    job_token,
                },
                now,
            )
            .await?;

        let CreateOutcome::Created(record) = &outcome else {
            return Ok(outcome);
        };

        let queued = match on_created(record) {
            Ok(()) => task.enqueue(id, job_token, None).await,
            Err(error) => Err(error.context("prepare the Task")),
        };

        if let Err(error) = queued {
            error!(task.id = %id, task.kind = T::KIND, error = format!("{error:#}"), "Failed to queue the Task");
            task.fail_not_queued(id, job_token, &serde_json::Value::Null).await;
            return Err(error);
        }

        info!(task.id = %id, task.kind = T::KIND, "Task queued");

        Ok(outcome)
    }

    /// Hands every unfinished record to a new [`TaskJob<T>`], since a record created just before Gateway stopped may
    /// have none.
    ///
    /// Each record gets a new `job_token`, so a job left from before finds itself superseded and stops, and the job
    /// queue is never read.
    /// The replacement job is queued before a task that cannot outlive a restart is marked failed, so a crash in
    /// between never leaves a finished record without a job to run [`ProvisionerTask::on_end`].
    /// Call it at startup, before the job runner claims any job, so no job runs an attempt meanwhile.
    pub async fn resume(&self) -> anyhow::Result<()> {
        let now = OffsetDateTime::now_utc();
        let records = self.inner.store.list_unfinished(now).await?;

        for record in records {
            let Some(task) = self.task(&record.kind) else {
                error!(task.id = %record.id, task.kind = %record.kind, "Task of an unknown kind");
                if let Err(error) = self
                    .inner
                    .store
                    .fail(record.id, json!({ "error": Permanent::<(), ()>::InvalidTask }), now)
                    .await
                {
                    error!(
                        task.id = %record.id,
                        task.kind = %record.kind,
                        error = format!("{error:#}"),
                        "Failed to fail the Task of an unknown kind"
                    );
                }
                continue;
            };

            let job_token = Uuid::new_v4();

            match self.inner.store.replace_job_token(record.id, job_token, now).await {
                Ok(true) => {}
                Ok(false) => continue,
                Err(error) => {
                    error!(
                        task.id = %record.id,
                        task.kind = %record.kind,
                        error = format!("{error:#}"),
                        "Failed to hand the Task to a new job"
                    );
                    continue;
                }
            }

            if let Err(error) = task.enqueue(record.id, job_token, None).await {
                error!(
                    task.id = %record.id,
                    task.kind = %record.kind,
                    error = format!("{error:#}"),
                    "Failed to queue the Task again"
                );
                task.fail_not_queued(record.id, job_token, &record.payload).await;
                continue;
            }

            info!(task.id = %record.id, task.kind = %record.kind, "Task queued again");

            if let Some(payload) = task.restart_failure_payload(&record.payload) {
                match self.inner.store.fail(record.id, payload, now).await {
                    Ok(_) => info!(
                        task.id = %record.id,
                        task.kind = %record.kind,
                        "Task failed, since it cannot outlive a restart"
                    ),
                    // Its new job is already queued and fails the same way when it runs.
                    Err(error) => error!(
                        task.id = %record.id,
                        task.kind = %record.kind,
                        error = format!("{error:#}"),
                        "Failed to fail the Task that cannot outlive a restart"
                    ),
                }
            }
        }

        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn store(&self) -> &DynProvisionerTaskStore {
        &self.inner.store
    }

    fn task(&self, kind: &str) -> Option<Arc<dyn RegisteredTask>> {
        self.inner.tasks.get(kind).cloned()
    }

    fn entry<T: ProvisionerTask>(&self) -> Option<Arc<TaskEntry<T>>> {
        let task: Arc<dyn Any + Send + Sync> = self.task(T::KIND)?;
        Arc::downcast::<TaskEntry<T>>(task).ok()
    }
}

#[derive(Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct JobDef {
    task_id: Uuid,
    job_token: Uuid,
}

/// The job wrapper around a [`ProvisionerTask`] `T`.
///
/// It implements [`job_queue::Job`] and executes one attempt in three steps: [`TaskJob::prelude`], [`TaskJob::body`],
/// and [`TaskJob::completion`].
pub struct TaskJob<T> {
    task_id: Uuid,
    job_token: Uuid,
    entry: TaskEntry<T>,
}

impl<T: ProvisionerTask> TaskJob<T> {
    pub fn read_json(json: &str, runner: &ProvisionerTaskRunner) -> anyhow::Result<Self> {
        let def: JobDef = serde_json::from_str(json).context("failed to deserialize TaskJob")?;
        let entry = runner.entry::<T>().context("unregistered provisioner task")?;

        Ok(entry.job(def.task_id, def.job_token))
    }

    /// The prelude: loads the record, verifies ownership and retry budget, and marks the attempt `running`.
    ///
    /// A finished record skips the body and runs [`ProvisionerTask::on_end`] instead.
    async fn prelude(&self) -> anyhow::Result<Option<ProvisionerTaskRecord>> {
        let TaskEntry { task, store, .. } = &self.entry;
        let now = OffsetDateTime::now_utc();

        // The starting payload carries over what earlier attempts reported, so the record is read first.
        let Some(record) = store.get(self.task_id, now).await? else {
            debug!(task.id = %self.task_id, "Task is unknown, so this attempt does not run");
            return Ok(None);
        };

        if record.job_token != self.job_token {
            debug!(task.id = %self.task_id, "Another job runs this Task, so this one stops");
            return Ok(None);
        }

        if record.state.is_finished() {
            debug!(task.id = %self.task_id, "Task is over, so this attempt does not run");
            self.end_record(&record).await?;
            return Ok(None);
        }

        if record.kind != T::KIND {
            error!(task.id = %self.task_id, task.kind = %record.kind, "Task of an unknown kind");
            store
                .fail(
                    self.task_id,
                    json!({ "error": Permanent::<T::Failure, T::Recoverable>::InvalidTask }),
                    now,
                )
                .await
                .context("record the Task failure")?;
            return Ok(None);
        }

        if MAX_ATTEMPTS <= record.attempts {
            warn!(
                task.id = %self.task_id,
                task.kind = %record.kind,
                attempts = record.attempts,
                "Task has no attempts left, so it fails without running another"
            );
            self.fail_terminal(&Permanent::Internal, &record.payload, record.deadline_at)
                .await?;
            return Ok(None);
        }

        let starting_payload = task.starting_payload(&record.payload);
        let deadline_at = deadline(now, task.progress_timeout());

        match store
            .start_attempt(self.task_id, self.job_token, starting_payload, deadline_at, now)
            .await?
        {
            AttemptStart::Started(record) => Ok(Some(record)),
            AttemptStart::Finished(record) => {
                debug!(task.id = %self.task_id, "Task is over, so this attempt does not run");
                self.end_record(&record).await?;
                Ok(None)
            }
            AttemptStart::Superseded => {
                debug!(task.id = %self.task_id, "Another job runs this Task, so this one stops");
                Ok(None)
            }
            AttemptStart::Unknown => {
                debug!(task.id = %self.task_id, "Task is unknown, so this attempt does not run");
                Ok(None)
            }
        }
    }

    /// The body: runs [`ProvisionerTask::run`] and cancels it once the record is past its deadline.
    async fn body(
        &self,
        record: &ProvisionerTaskRecord,
    ) -> (Result<T::Output, AttemptError<T::Failure, T::Recoverable>>, Latest) {
        let latest = Arc::new(Mutex::new(Latest {
            payload: record.payload.clone(),
            deadline_at: record.deadline_at,
        }));
        let take_latest = |latest: &Mutex<Latest>| {
            let latest = latest.lock();
            Latest {
                payload: latest.payload.clone(),
                deadline_at: latest.deadline_at,
            }
        };

        let params = match serde_json::from_value::<T::Params>(record.params.clone()) {
            Ok(params) => params,
            Err(error) => {
                warn!(task.id = %record.id, %error, "Invalid Task parameters");
                return (
                    Err(AttemptError::Permanent(Permanent::InvalidTask)),
                    take_latest(&latest),
                );
            }
        };

        let cancel = CancellationToken::new();
        let attempt = Attempt {
            task_id: record.id,
            target: record.target.clone(),
            attempts: record.attempts,
            payload: record.payload.clone(),
            cancel: cancel.clone(),
            progress_timeout: self.entry.task.progress_timeout(),
            store: Arc::clone(&self.entry.store),
            latest: Arc::clone(&latest),
        };

        info!(task.id = %record.id, task.kind = %record.kind, attempts = record.attempts, "Task attempt started");

        // The attempt has its own Tokio task, so a panic fails the record instead of leaving it running.
        let mut handle = tokio::spawn({
            let task = Arc::clone(&self.entry.task);
            async move { task.run(&attempt, params).await }
        });

        let mut past_deadline = false;
        let joined = loop {
            let deadline_at = latest.lock().deadline_at;
            let wait = std::time::Duration::try_from(deadline_at - OffsetDateTime::now_utc()).unwrap_or_default();

            tokio::select! {
                joined = &mut handle => break joined,
                () = tokio::time::sleep(wait) => {
                    // Progress may have moved the deadline while the timer ran.
                    if OffsetDateTime::now_utc() < latest.lock().deadline_at {
                        continue;
                    }

                    warn!(
                        task.id = %record.id,
                        task.kind = %record.kind,
                        attempts = record.attempts,
                        "Task went past its deadline; its attempt is cancelled"
                    );
                    past_deadline = true;
                    // Aborting cannot stop blocking steps, so the attempt is cancelled and awaited instead: what runs
                    // once the Task ends never runs alongside it.
                    cancel.cancel();
                    break handle.await;
                }
            }
        };

        let outcome = match joined {
            // The attempt stopped because it was cancelled, whatever error it reports for it.
            Ok(Err(_)) if past_deadline => Err(AttemptError::Permanent(Permanent::DeadlinePassed)),
            Ok(outcome) => outcome,
            Err(_) => Err(AttemptError::Permanent(Permanent::Panicked)),
        };

        (outcome, take_latest(&latest))
    }

    /// The completion: records how the attempt ended and runs [`ProvisionerTask::on_end`], or returns a recoverable
    /// error so the job queue retries the job.
    async fn completion(
        &self,
        record: &ProvisionerTaskRecord,
        outcome: Result<T::Output, AttemptError<T::Failure, T::Recoverable>>,
        latest: Latest,
    ) -> anyhow::Result<()> {
        let store = &self.entry.store;
        let (task_id, attempts) = (record.id, record.attempts);
        let last = &latest.payload;

        match outcome {
            Ok(output) => {
                let output = match serde_json::to_value(output) {
                    Ok(output) => output,
                    Err(error) => {
                        error!(task.id = %task_id, %error, "Failed to serialize the Task result");
                        return self.fail_terminal(&Permanent::Internal, last, latest.deadline_at).await;
                    }
                };

                match store.succeed(task_id, output, OffsetDateTime::now_utc()).await {
                    Ok(ended) => {
                        if ended {
                            info!(task.id = %task_id, task.kind = %record.kind, attempts, "Task succeeded");
                        } else {
                            warn!(
                                task.id = %task_id,
                                task.kind = %record.kind,
                                "Task attempt succeeded after the Task had ended, such as past its deadline; the Task keeps its earlier end"
                            );
                        }

                        self.end().await
                    }
                    // A success that cannot be recorded fails the Task instead of being retried, since a retry would do
                    // the work again, such as paying for a second analysis.
                    Err(error) => {
                        error!(
                            task.id = %task_id,
                            error = format!("{error:#}"),
                            "Failed to record the Task success; the Task fails instead"
                        );
                        self.fail_terminal(&Permanent::Internal, last, latest.deadline_at).await
                    }
                }
            }
            Err(AttemptError::Recoverable(error)) if attempts < MAX_ATTEMPTS => {
                let error = log_json(&error);
                warn!(
                    task.id = %task_id,
                    task.kind = %record.kind,
                    attempts,
                    %error,
                    "Task attempt failed; the job queue retries it later"
                );
                anyhow::bail!("task attempt {attempts} failed with {error}")
            }
            Err(AttemptError::Recoverable(error)) => {
                warn!(
                    task.id = %task_id,
                    task.kind = %record.kind,
                    attempts,
                    error = %log_json(&error),
                    "Task failed after its last attempt"
                );
                self.fail_terminal(&Permanent::AttemptsExhausted { last: error }, last, latest.deadline_at)
                    .await
            }
            Err(AttemptError::Permanent(error)) => {
                warn!(
                    task.id = %task_id,
                    task.kind = %record.kind,
                    attempts,
                    error = %log_json(&error),
                    "Task failed"
                );
                self.fail_terminal(&error, last, latest.deadline_at).await
            }
        }
    }

    /// Records a terminal failure and runs [`ProvisionerTask::on_end`].
    ///
    /// If the failure cannot be recorded, the job does not return an error to the queue, because that would run the
    /// body again before the deadline; instead, a wake-up job is scheduled for after `deadline_at`, when the store
    /// fails the overdue record and only [`ProvisionerTask::on_end`] runs.
    async fn fail_terminal(
        &self,
        error: &Permanent<T::Failure, T::Recoverable>,
        last: &serde_json::Value,
        deadline_at: OffsetDateTime,
    ) -> anyhow::Result<()> {
        let payload = self.entry.task.failed_payload(error, last);

        match self
            .entry
            .store
            .fail(self.task_id, payload, OffsetDateTime::now_utc())
            .await
        {
            Ok(_) => self.end().await,
            Err(error) => {
                error!(
                    task.id = %self.task_id,
                    error = format!("{error:#}"),
                    "Failed to fail the Task; it fails at its deadline"
                );

                let after_deadline = deadline_at + time::Duration::SECOND;

                if let Err(error) = self
                    .entry
                    .enqueue(self.task_id, self.job_token, Some(after_deadline))
                    .await
                {
                    error!(task.id = %self.task_id, error = format!("{error:#}"), "Failed to queue the end of the Task");
                }

                Ok(())
            }
        }
    }

    /// Fails a record no job will run.
    async fn fail_not_queued(&self, last: &serde_json::Value) {
        let payload = self.entry.task.failed_payload(&Permanent::NotQueued, last);

        match self
            .entry
            .store
            .fail(self.task_id, payload, OffsetDateTime::now_utc())
            .await
        {
            Ok(_) => {
                if let Err(error) = self.end().await {
                    error!(task.id = %self.task_id, error = format!("{error:#}"), "Failed to end the Task that has no job");
                }
            }
            Err(error) => {
                error!(task.id = %self.task_id, error = format!("{error:#}"), "Failed to end the Task that has no job");
            }
        }
    }

    /// Ends the record, read again so its task sees how it ended.
    async fn end(&self) -> anyhow::Result<()> {
        match self.entry.store.get(self.task_id, OffsetDateTime::now_utc()).await {
            Ok(Some(record)) => self.end_record(&record).await,
            Ok(None) => Ok(()),
            Err(error) => self.end_later(error).await,
        }
    }

    async fn end_record(&self, record: &ProvisionerTaskRecord) -> anyhow::Result<()> {
        match self.entry.task.on_end(record).await {
            Ok(()) => Ok(()),
            Err(error) => self.end_later(error).await,
        }
    }

    /// Schedules a job that runs [`ProvisionerTask::on_end`] again later.
    async fn end_later(&self, error: anyhow::Error) -> anyhow::Result<()> {
        warn!(task.id = %self.task_id, error = format!("{error:#}"), "Failed to end the Task; it is ended again later");

        self.entry
            .enqueue(
                self.task_id,
                self.job_token,
                Some(OffsetDateTime::now_utc() + END_RETRY_DELAY),
            )
            .await
            .context("queue the end of the Task again")
    }
}

#[async_trait]
impl<T: ProvisionerTask> Job for TaskJob<T> {
    fn name(&self) -> &str {
        T::KIND
    }

    fn write_json(&self) -> anyhow::Result<String> {
        serde_json::to_string(&JobDef {
            task_id: self.task_id,
            job_token: self.job_token,
        })
        .context("failed to serialize TaskJob")
    }

    async fn run(&mut self) -> anyhow::Result<()> {
        let Some(record) = self.prelude().await? else {
            return Ok(());
        };

        let (outcome, latest) = self.body(&record).await;

        self.completion(&record, outcome, latest).await
    }
}

#[cfg(test)]
mod tests;
