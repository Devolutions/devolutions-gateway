//! Structured audit events for policy management writes and external policy changes.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(all(not(test), not(debug_assertions)))]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use agent_sysevent_codes as policy_events;
use now_policy_api::{PolicyManagementState, PolicyReplacementOperation};
use sysevent::Entry;
#[cfg(not(test))]
use sysevent::Severity;
#[cfg(all(not(test), not(debug_assertions)))]
use sysevent::SystemEventSink;
use tokio_util::sync::CancellationToken;
use win_api_wrappers::identity::sid::Sid;

const INTENT: &str = "PUT /v1/policy";
const MAX_SID_BYTES: usize = 256;
const MAX_PATH_BYTES: usize = 1024;
const MAX_POLICY_ID_BYTES: usize = 256;

/// How long the denials of one caller are counted after its first logged denial.
const DENIAL_SUMMARY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// How often the counted denials whose interval elapsed are summarized.
///
/// A new denial already summarizes the elapsed windows, so this only bounds how late the summary
/// of a caller that stopped sending requests is logged: at most twice the interval.
const DENIAL_SUMMARY_TICK: std::time::Duration = DENIAL_SUMMARY_INTERVAL;

/// Caller and reason pairs whose denials are counted separately.
///
/// The denials of further pairs share one window per reason, so requests from many accounts cannot
/// grow the tracking map.
const MAX_DENIAL_WINDOWS: usize = 64;

/// The caller recorded in the summary of the shared overflow windows.
const OVERFLOW_ACTOR_SID: &str = "<other>";

/// Slots of the Event Log queue kept for terminal outcomes and external changes.
///
/// Only the outcome of an authorized policy write, which the policy store serializes, and the
/// policy store's own observation of an external change take these slots. Attempts and denials
/// are refused before reaching them.
#[cfg(any(test, not(debug_assertions)))]
const EVENT_LOG_OUTCOME_RESERVE: usize = 64;

/// Slots of the Event Log queue that write attempts and denials may occupy.
///
/// Denials are throttled per caller and attempts are only recorded for authorized callers, but this
/// is still the class that yields when the sink saturates.
#[cfg(any(test, not(debug_assertions)))]
const EVENT_LOG_ADMISSION_BUDGET: usize = 256;

/// Capacity of the queue holding every policy audit entry waiting for the Event Log worker.
#[cfg(any(test, not(debug_assertions)))]
const EVENT_LOG_QUEUE_CAPACITY: usize = EVENT_LOG_ADMISSION_BUDGET + EVENT_LOG_OUTCOME_RESERVE;

/// How long the shutdown waits for the accepted entries to reach the Event Log sink, and for the
/// worker to stop after the queue is closed.
///
/// The worker is a plain thread, so a sink that stopped making progress would otherwise hold the
/// shutdown until the agent stops the process. Entries still queued when this expires stay in the
/// queue, and the worker keeps emitting them for as long as the process lives.
#[cfg(any(test, not(debug_assertions)))]
const EVENT_LOG_SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// How often a bounded shutdown wait re-checks what it is waiting for.
#[cfg(any(test, not(debug_assertions)))]
const EVENT_LOG_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(10);

static RECORDER: std::sync::OnceLock<Arc<dyn AuditRecorder>> = std::sync::OnceLock::new();

/// Connections that may still record a policy audit event.
static AUDIT_PRODUCERS: AtomicUsize = AtomicUsize::new(0);

/// The process-wide recorder, started on the first policy audit event.
fn recorder() -> &'static Arc<dyn AuditRecorder> {
    RECORDER.get_or_init(default_recorder)
}

/// Held by a connection for as long as it may record a terminal policy audit event.
///
/// Serving a connection can commit a policy and record its outcome, and that work is synchronous,
/// so the shutdown can give up on a connection that is still inside it. Holding a lease for the
/// lifetime of the connection keeps [`drain`] from closing the queue under it.
pub(crate) struct AuditLease(&'static AtomicUsize);

impl AuditLease {
    /// Marks the caller as able to record until the returned lease is dropped.
    #[must_use]
    pub(crate) fn acquire() -> Self {
        Self::acquire_on(&AUDIT_PRODUCERS)
    }

    fn acquire_on(counter: &'static AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter)
    }
}

impl Drop for AuditLease {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Stops accepting policy audit events and waits for the ones already accepted to reach the sink.
///
/// The recorder lives in a process-lifetime static, so its worker is otherwise killed with whatever
/// it is still holding when the process exits.
///
/// A connection that can still record an event keeps the queue open: closing it would reject the
/// terminal event of a policy write that is still finishing, so the queue is flushed and left
/// accepting for as long as the process lives instead.
pub(crate) fn drain() {
    // The denials counted since their caller's last logged denial would otherwise be lost.
    summarize_pending_denials();
    if let Some(recorder) = RECORDER.get() {
        shutdown(recorder.as_ref(), AUDIT_PRODUCERS.load(Ordering::Acquire));
    }
}

/// Closes the queue, unless a connection that can still record into it is alive.
fn shutdown(recorder: &dyn AuditRecorder, producers: usize) {
    if producers == 0 {
        recorder.drain();
    } else {
        tracing::warn!(
            producers,
            "Named pipe connections are still running blocking work; flushing the policy audit queue without closing it"
        );
        recorder.flush();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum DenialReason {
    AuthenticationFailed,
    AdministratorRequired,
    RequestRejected,
}

impl DenialReason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::AuthenticationFailed => "authentication_failed",
            Self::AdministratorRequired => "administrator_required",
            Self::RequestRejected => "request_rejected",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FailureReason {
    MonitoringUnavailable,
    StaleStoreToken,
    PathNotWritable,
    InvalidPolicy,
    InvalidReceipt,
    RevisionConflict,
    DraftCommitFailed,
    SerializationFailed,
    PersistenceFailed,
    ConditionalPublicationFailed,
    ActivationFailed,
}

impl FailureReason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::MonitoringUnavailable => "monitoring_unavailable",
            Self::StaleStoreToken => "stale_store_token",
            Self::PathNotWritable => "path_not_writable",
            Self::InvalidPolicy => "invalid_policy",
            Self::InvalidReceipt => "invalid_receipt",
            Self::RevisionConflict => "revision_conflict",
            Self::DraftCommitFailed => "draft_commit_failed",
            Self::SerializationFailed => "serialization_failed",
            Self::PersistenceFailed => "persistence_failed",
            Self::ConditionalPublicationFailed => "conditional_publication_failed",
            Self::ActivationFailed => "activation_failed",
        }
    }
}

/// The request a policy replacement of the 2.0 encoding arrives as.
const DOCUMENT_INTENT: &str = "POST /v2/policy";

/// The operation recorded for a policy replacement of the 2.0 encoding, which has no operation of its own.
const DOCUMENT_OPERATION: &str = "replace";

/// Whether a policy replacement of the 2.0 encoding writes a policy file where none exists or changes one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DocumentWrite {
    Create,
    Change,
}

/// Which class an audit entry belongs to.
///
/// Both classes share one queue, so entries reach the sink in the order they were recorded. The
/// class only decides whether an entry may be refused to keep capacity for the other class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntryClass {
    /// A write attempt, a denial or a denial summary. It may be dropped when the sink saturates.
    Admission,
    /// The terminal outcome of a policy write, or the observation of an external change. It does
    /// not consume the admission budget, so only a full queue or a gone worker can refuse it.
    Outcome,
}

impl EntryClass {
    #[cfg(all(not(test), not(debug_assertions)))]
    const fn as_str(self) -> &'static str {
        match self {
            Self::Admission => "admission",
            Self::Outcome => "outcome",
        }
    }
}

/// Why the Event Log queue refused an entry.
#[cfg(any(test, not(debug_assertions)))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QueueRefusal {
    /// The queue, or the slots this class may occupy, is full.
    Full,
    /// The worker is gone, so nothing can reach the sink anymore.
    Disconnected,
}

#[cfg(all(not(test), not(debug_assertions)))]
impl QueueRefusal {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "queue_full",
            Self::Disconnected => "worker_disconnected",
        }
    }
}

trait AuditRecorder: Send + Sync {
    /// Records one entry of `class`. Admission is best-effort for both classes: an
    /// [`EntryClass::Admission`] entry is refused once admissions fill their budget, and either
    /// class is refused while the shared queue is full or its worker is gone.
    fn record(&self, entry: Entry, class: EntryClass);

    /// Stops accepting entries and waits for the accepted ones to be emitted.
    fn drain(&self) {}

    /// Waits for the accepted entries to be emitted, without closing the queue.
    ///
    /// Used instead of [`Self::drain`] while a connection that can still record is alive, so its
    /// terminal event is emitted rather than rejected.
    fn flush(&self) {}
}

fn default_recorder() -> Arc<dyn AuditRecorder> {
    #[cfg(test)]
    {
        Arc::new(tests::TestRecorder)
    }
    #[cfg(all(not(test), debug_assertions))]
    {
        Arc::new(TracingRecorder)
    }
    #[cfg(all(not(test), not(debug_assertions)))]
    {
        match SystemRecorder::new() {
            Ok(recorder) => Arc::new(recorder),
            Err(error) => {
                tracing::error!(%error, "Failed to start the Windows Event Log policy audit worker");
                Arc::new(TracingRecorder)
            }
        }
    }
}

#[cfg(not(test))]
struct TracingRecorder;

#[cfg(not(test))]
impl AuditRecorder for TracingRecorder {
    fn record(&self, entry: Entry, _: EntryClass) {
        trace_entry(&entry);
    }
}

#[cfg(all(not(test), not(debug_assertions)))]
struct SystemRecorder {
    queue: parking_lot::Mutex<EventLogQueue>,
    dropped: AtomicU64,
}

/// The queue and the worker thread that move accepted entries to the Windows Event Log.
///
/// Every entry shares one bounded queue, so entries reach the sink in the order they were recorded
/// and an accepted write's attempt precedes its terminal outcome. Write attempts and denials are
/// refused once they occupy [`EVENT_LOG_ADMISSION_BUDGET`] slots, so they cannot fill the queue and
/// starve outcomes and external changes.
#[cfg(any(test, not(debug_assertions)))]
struct EventLogQueue {
    /// `None` once [`Self::drain`] closed the queue, so no later entry can be accepted.
    sender: Option<std::sync::mpsc::SyncSender<(Entry, EntryClass)>>,
    /// Write attempts and denials still queued, shared with the worker that dequeues them.
    admission_pending: Arc<AtomicUsize>,
    /// Entries accepted but not yet emitted, shared with the worker that emits them.
    pending: Arc<AtomicUsize>,
    worker: Option<std::thread::JoinHandle<()>>,
}

#[cfg(any(test, not(debug_assertions)))]
impl EventLogQueue {
    fn start(emit: impl FnMut(Entry) + Send + 'static) -> std::io::Result<Self> {
        let (sender, receiver) = std::sync::mpsc::sync_channel(EVENT_LOG_QUEUE_CAPACITY);
        let admission_pending = Arc::new(AtomicUsize::new(0));
        let pending = Arc::new(AtomicUsize::new(0));
        let queued = Arc::clone(&admission_pending);
        let outstanding = Arc::clone(&pending);
        let worker = std::thread::Builder::new()
            .name("policy-audit-event-log".to_owned())
            .spawn(move || event_log_worker(&receiver, &queued, &outstanding, emit))?;

        Ok(Self {
            sender: Some(sender),
            admission_pending,
            pending,
            worker: Some(worker),
        })
    }

    /// Queues one entry, unless its class is over budget or the queue is full or closed.
    fn record(&mut self, entry: Entry, class: EntryClass) -> Result<(), QueueRefusal> {
        // The queue is closed after the broker drained it, so nothing can be emitted anymore.
        let Some(sender) = self.sender.as_ref() else {
            return Err(QueueRefusal::Disconnected);
        };
        if class == EntryClass::Admission {
            // Claim the slot before sending, so concurrent attempts cannot overdraw the budget.
            if self.admission_pending.fetch_add(1, Ordering::Relaxed) >= EVENT_LOG_ADMISSION_BUDGET {
                self.admission_pending.fetch_sub(1, Ordering::Relaxed);
                return Err(QueueRefusal::Full);
            }
        }
        // Claim the entry before sending, so the worker cannot emit it before a flush counts it.
        self.pending.fetch_add(1, Ordering::AcqRel);
        match sender.try_send((entry, class)) {
            Ok(()) => Ok(()),
            Err(error) => {
                self.pending.fetch_sub(1, Ordering::AcqRel);
                if class == EntryClass::Admission {
                    // The entry never entered the queue, so its claimed slot is free again.
                    self.admission_pending.fetch_sub(1, Ordering::Relaxed);
                }
                Err(match error {
                    std::sync::mpsc::TrySendError::Full(_) => QueueRefusal::Full,
                    std::sync::mpsc::TrySendError::Disconnected(_) => QueueRefusal::Disconnected,
                })
            }
        }
    }

    fn drain(&mut self) {
        self.drain_with_grace(EVENT_LOG_SHUTDOWN_GRACE);
    }

    /// Closes the queue and waits, at most for `grace`, for the worker to emit what is left.
    ///
    /// Dropping the sender ends the worker's iteration as soon as the queue is empty, so waiting for
    /// it is normally bounded by the sink. A sink that stopped making progress would hold the
    /// shutdown until the agent stops the process instead, so the worker is detached once the grace
    /// expires: it owns nothing the process needs to release.
    fn drain_with_grace(&mut self, grace: std::time::Duration) {
        // Dropping the sender ends the worker's iteration as soon as the queue is empty.
        self.sender = None;
        let Some(worker) = self.worker.take() else {
            return;
        };
        if !wait_until(|| worker.is_finished(), grace) {
            tracing::warn!(
                "The Windows Event Log policy audit worker is still emitting after the queue was closed; the agent is stopping without waiting for it"
            );
            return;
        }
        if worker.join().is_err() {
            tracing::warn!("The Windows Event Log policy audit worker panicked");
        }
    }
}

#[cfg(all(not(test), not(debug_assertions)))]
impl SystemRecorder {
    fn new() -> std::io::Result<Self> {
        Ok(Self {
            queue: parking_lot::Mutex::new(EventLogQueue::start(event_log_emitter())?),
            dropped: AtomicU64::new(0),
        })
    }
}

#[cfg(all(not(test), not(debug_assertions)))]
impl AuditRecorder for SystemRecorder {
    fn record(&self, entry: Entry, class: EntryClass) {
        trace_entry(&entry);
        if let Some(refusal) = self.queue.lock().record(entry, class).err() {
            let dropped = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
            if dropped.is_power_of_two() {
                tracing::warn!(
                    dropped,
                    class = class.as_str(),
                    error = refusal.as_str(),
                    "Dropped policy audit Windows Event Log entries"
                );
            }
        }
    }

    fn drain(&self) {
        // The lock keeps a concurrent `record` from queueing an entry the closed queue would drop.
        self.queue.lock().drain();
    }

    fn flush(&self) {
        // The pending count is read outside the lock, so a connection that is finishing its policy
        // write can still record its terminal event while the worker catches up.
        let pending = Arc::clone(&self.queue.lock().pending);
        wait_for_emission(&pending, EVENT_LOG_SHUTDOWN_GRACE);
    }
}

#[cfg(not(test))]
fn trace_entry(entry: &Entry) {
    let code = entry.event_code;
    let message = &entry.message;
    let fields = &entry.fields;
    match entry.severity {
        Severity::Critical | Severity::Error => tracing::error!(?code, %message, ?fields, "Policy audit event"),
        Severity::Warning => tracing::warn!(?code, %message, ?fields, "Policy audit event"),
        Severity::Notice | Severity::Info | Severity::Debug => {
            tracing::info!(?code, %message, ?fields, "Policy audit event");
        }
    }
}

/// The Windows Event Log sink, wrapped in the closure the worker thread owns.
#[cfg(all(not(test), not(debug_assertions)))]
fn event_log_emitter() -> impl FnMut(Entry) + Send + 'static {
    let sink: Arc<dyn SystemEventSink> = match sysevent_winevent::WinEvent::new("Devolutions Agent") {
        Ok(event_log) => Arc::new(event_log),
        Err(error) => {
            tracing::error!(%error, "Failed to initialize the Windows Event Log policy audit sink");
            Arc::new(sysevent::NoopSink)
        }
    };
    move |entry| {
        if let Err(error) = sink.emit(entry) {
            tracing::warn!(%error, "Failed to emit policy audit event to the Windows Event Log");
        }
    }
}

/// Emits entries in the order they were recorded, until the queue is closed.
#[cfg(any(test, not(debug_assertions)))]
fn event_log_worker(
    receiver: &std::sync::mpsc::Receiver<(Entry, EntryClass)>,
    admission_pending: &AtomicUsize,
    pending: &AtomicUsize,
    mut emit: impl FnMut(Entry),
) {
    while let Ok((entry, class)) = receiver.recv() {
        if class == EntryClass::Admission {
            // The entry left the queue, so its slot in the admission budget is free again.
            admission_pending.fetch_sub(1, Ordering::Relaxed);
        }
        emit(entry);
        // Counted as emitted only after the sink call, so flushing cannot miss an entry being
        // emitted: it is still counted before and after the call.
        pending.fetch_sub(1, Ordering::Release);
    }
}

/// Waits, at most for `grace`, until `settled` reports completion, and returns whether it did.
///
/// The queue worker is a plain thread without a completion signal, so its progress is polled. A
/// sink that stopped making progress would otherwise hold the shutdown indefinitely.
#[cfg(any(test, not(debug_assertions)))]
fn wait_until(settled: impl Fn() -> bool, grace: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + grace;
    while !settled() {
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(EVENT_LOG_POLL_INTERVAL);
    }
    true
}

/// Waits, at most for `grace`, until every accepted entry has been emitted.
///
/// The worker empties the queue without signalling completion, so this checks the count it
/// decrements. A sink that stopped making progress would otherwise hold the shutdown
/// indefinitely, so giving up is logged rather than waited out.
#[cfg(any(test, not(debug_assertions)))]
fn wait_for_emission(pending: &AtomicUsize, grace: std::time::Duration) {
    if !wait_until(|| pending.load(Ordering::Acquire) == 0, grace) {
        tracing::warn!(
            queued = pending.load(Ordering::Acquire),
            "Windows Event Log policy audit entries are still pending; the agent is stopping without waiting for them"
        );
    }
}

struct WriteAuditState {
    actor_sid: String,
    actor_exe: String,
    /// The request the write arrived as.
    intent: &'static str,
    path: PathBuf,
    terminal_recorded: AtomicBool,
    recorder: Arc<dyn AuditRecorder>,
}

impl Drop for WriteAuditState {
    fn drop(&mut self) {
        if !self.terminal_recorded.swap(true, Ordering::AcqRel) {
            self.record(
                policy_events::policy_write_denied(
                    &self.actor_sid,
                    &self.actor_exe,
                    self.intent,
                    &self.path,
                    DenialReason::RequestRejected.as_str(),
                ),
                EntryClass::Admission,
            );
        }
    }
}

#[derive(Clone)]
pub(crate) struct WriteAudit(Arc<WriteAuditState>);

impl WriteAudit {
    /// Records the write attempt of a caller authorized to manage the policy.
    ///
    /// The returned audit records a `request_rejected` denial if it is dropped before its terminal
    /// outcome, so every recorded attempt is paired with a result.
    pub(crate) fn begin(actor_sid: &Sid, actor_exe: &Path, path: &Path) -> Self {
        Self::begin_with_recorder(actor_sid, actor_exe, path, Arc::clone(recorder()))
    }

    /// Records the attempt of a caller authorized to replace the policy through the 2.0 encoding.
    ///
    /// The returned audit pairs the attempt with a result as [`Self::begin`] does.
    pub(crate) fn begin_document(actor_sid: &Sid, actor_exe: &Path, path: &Path) -> Self {
        Self::begin_as(DOCUMENT_INTENT, actor_sid, actor_exe, path, Arc::clone(recorder()))
    }

    fn begin_with_recorder(actor_sid: &Sid, actor_exe: &Path, path: &Path, recorder: Arc<dyn AuditRecorder>) -> Self {
        Self::begin_as(INTENT, actor_sid, actor_exe, path, recorder)
    }

    fn begin_as(
        intent: &'static str,
        actor_sid: &Sid,
        actor_exe: &Path,
        path: &Path,
        recorder: Arc<dyn AuditRecorder>,
    ) -> Self {
        let state = Arc::new(WriteAuditState {
            actor_sid: bounded(actor_sid.to_string(), MAX_SID_BYTES),
            actor_exe: bounded(actor_exe.display().to_string(), MAX_PATH_BYTES),
            intent,
            path: bounded_path(path),
            terminal_recorded: AtomicBool::new(false),
            recorder,
        });
        state.record(
            policy_events::policy_write_attempted(&state.actor_sid, &state.actor_exe, intent, &state.path),
            EntryClass::Admission,
        );
        Self(state)
    }

    pub(crate) fn failed(&self, operation: PolicyReplacementOperation, reason: FailureReason) {
        self.failed_at(operation, &self.0.path, reason);
    }

    pub(crate) fn failed_at(&self, operation: PolicyReplacementOperation, path: &Path, reason: FailureReason) {
        let path = bounded_path(path);
        let operation_name = operation_name(operation);
        let outcome = if reason == FailureReason::StaleStoreToken {
            "stale_conflict"
        } else {
            "failed"
        };
        self.finish(EntryClass::Outcome, |state| {
            if operation == PolicyReplacementOperation::Create {
                policy_events::policy_write_failed(
                    policy_events::POLICY_CREATE_FAILED,
                    "Policy creation failed",
                    &state.actor_sid,
                    &state.actor_exe,
                    INTENT,
                    path,
                    operation_name,
                    outcome,
                    reason.as_str(),
                )
            } else {
                policy_events::policy_write_failed(
                    policy_events::POLICY_CHANGE_FAILED,
                    "Policy change failed",
                    &state.actor_sid,
                    &state.actor_exe,
                    INTENT,
                    path,
                    operation_name,
                    outcome,
                    reason.as_str(),
                )
            }
        });
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the terminal event records operation and both policy identities"
    )]
    pub(crate) fn succeeded_at(
        &self,
        path: &Path,
        old_id: Option<&str>,
        old_revision: Option<u32>,
        new_id: &str,
        new_revision: u32,
        operation: PolicyReplacementOperation,
        confirmed_overwrite: bool,
    ) {
        let path = bounded_path(path);
        let old_id = bounded(old_id.unwrap_or("<none>").to_owned(), MAX_POLICY_ID_BYTES);
        let old_revision = old_revision.map_or_else(|| "none".to_owned(), |revision| revision.to_string());
        let new_id = bounded(new_id.to_owned(), MAX_POLICY_ID_BYTES);
        let operation_name = operation_name(operation);
        let outcome = if confirmed_overwrite {
            "confirmed_overwrite"
        } else {
            "applied"
        };
        self.finish(EntryClass::Outcome, |state| {
            if operation == PolicyReplacementOperation::Create {
                policy_events::policy_write_succeeded(
                    policy_events::POLICY_CREATE_SUCCEEDED,
                    "Policy creation succeeded",
                    &state.actor_sid,
                    &state.actor_exe,
                    path,
                    old_id,
                    old_revision,
                    new_id,
                    new_revision,
                    INTENT,
                    operation_name,
                    outcome,
                )
            } else {
                policy_events::policy_write_succeeded(
                    policy_events::POLICY_CHANGE_SUCCEEDED,
                    "Policy change succeeded",
                    &state.actor_sid,
                    &state.actor_exe,
                    path,
                    old_id,
                    old_revision,
                    new_id,
                    new_revision,
                    INTENT,
                    operation_name,
                    outcome,
                )
            }
        });
    }

    /// Records that a policy replacement of the 2.0 encoding did not replace the policy.
    pub(crate) fn document_failed_at(&self, path: &Path, write: DocumentWrite, reason: FailureReason) {
        let path = bounded_path(path);
        let outcome = if reason == FailureReason::StaleStoreToken {
            "stale_conflict"
        } else {
            "failed"
        };
        let (event_code, message) = match write {
            DocumentWrite::Create => (policy_events::POLICY_CREATE_FAILED, "Policy creation failed"),
            DocumentWrite::Change => (policy_events::POLICY_CHANGE_FAILED, "Policy change failed"),
        };
        self.finish(EntryClass::Outcome, |state| {
            policy_events::policy_write_failed(
                event_code,
                message,
                &state.actor_sid,
                &state.actor_exe,
                DOCUMENT_INTENT,
                path,
                DOCUMENT_OPERATION,
                outcome,
                reason.as_str(),
            )
        });
    }

    /// Records that a policy replacement of the 2.0 encoding replaced the policy.
    ///
    /// `old` is the id and revision of the policy the replacement took the place of: the accepted policy, or the 1.x
    /// policy the 1.x endpoints enforced from a file the 2.0 endpoints held no accepted policy for.
    pub(crate) fn document_succeeded_at(
        &self,
        path: &Path,
        old: Option<(&str, u32)>,
        new_id: &str,
        new_revision: u32,
        write: DocumentWrite,
    ) {
        let path = bounded_path(path);
        let old_id = bounded(old.map_or("<none>", |(id, _)| id).to_owned(), MAX_POLICY_ID_BYTES);
        let old_revision = old.map_or_else(|| "none".to_owned(), |(_, revision)| revision.to_string());
        let new_id = bounded(new_id.to_owned(), MAX_POLICY_ID_BYTES);
        let (event_code, message) = match write {
            DocumentWrite::Create => (policy_events::POLICY_CREATE_SUCCEEDED, "Policy creation succeeded"),
            DocumentWrite::Change => (policy_events::POLICY_CHANGE_SUCCEEDED, "Policy change succeeded"),
        };
        self.finish(EntryClass::Outcome, |state| {
            policy_events::policy_write_succeeded(
                event_code,
                message,
                &state.actor_sid,
                &state.actor_exe,
                path,
                old_id,
                old_revision,
                new_id,
                new_revision,
                DOCUMENT_INTENT,
                DOCUMENT_OPERATION,
                "applied",
            )
        });
    }

    /// Records the terminal event of `class`, which decides whether a saturated sink may drop it.
    fn finish(&self, class: EntryClass, entry: impl FnOnce(&WriteAuditState) -> Entry) {
        if self
            .0
            .terminal_recorded
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.0.record(entry(&self.0), class);
        }
    }
}

impl WriteAuditState {
    fn record(&self, entry: Entry, class: EntryClass) {
        self.recorder.record(entry, class);
    }
}

/// Records that a caller was refused a policy write before its attempt was recorded.
///
/// Such a caller can repeat the request at will, so only its first denial for a given reason is
/// logged. The denials that follow within [`DENIAL_SUMMARY_INTERVAL`] are counted and logged as
/// one summary once the interval elapses or the broker stops.
pub(crate) fn write_denied(actor_sid: &Sid, actor_exe: &Path, path: &Path, reason: DenialReason) {
    write_denied_as(INTENT, actor_sid, actor_exe, path, reason);
}

/// Records that a caller was refused a policy replacement of the 2.0 encoding before its attempt was recorded.
///
/// Its denials are logged and counted as [`write_denied`] does, apart from those of the 1.x route.
pub(crate) fn document_write_denied(actor_sid: &Sid, actor_exe: &Path, path: &Path, reason: DenialReason) {
    write_denied_as(DOCUMENT_INTENT, actor_sid, actor_exe, path, reason);
}

fn write_denied_as(intent: &'static str, actor_sid: &Sid, actor_exe: &Path, path: &Path, reason: DenialReason) {
    let actor_sid = bounded(actor_sid.to_string(), MAX_SID_BYTES);
    let actor_exe = bounded(actor_exe.display().to_string(), MAX_PATH_BYTES);
    let path = bounded_path(path);
    record_denials(with_denials(|denials| {
        denials.deny_as(intent, actor_sid, &actor_exe, &path, reason, std::time::Instant::now())
    }));
}

/// Periodically logs the summaries of the denial intervals that elapsed, until `shutdown`.
///
/// [`drain`] logs the summaries still pending when the broker stops, so the returned task must be
/// awaited before it, or a summary taken by a last tick could be recorded after the queue closed.
pub(crate) fn spawn_denial_summary_task(shutdown: CancellationToken) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                () = tokio::time::sleep(DENIAL_SUMMARY_TICK) => {
                    record_denials(with_denials(|denials| denials.summarize_elapsed(std::time::Instant::now())));
                }
            }
        }
    })
}

fn record_denials(entries: Vec<Entry>) {
    for entry in entries {
        recorder().record(entry, EntryClass::Admission);
    }
}

/// Logs the summary of every denial counted so far, whether or not its interval elapsed.
pub(crate) fn summarize_pending_denials() {
    record_denials(with_denials(|denials| denials.summarize_all(std::time::Instant::now())));
}

/// The process-wide denial throttle.
///
/// Tests get one per thread, like their recorder, so concurrent tests acting as the same user do
/// not count each other's denials.
fn with_denials<R>(f: impl FnOnce(&DenialThrottle) -> R) -> R {
    #[cfg(not(test))]
    {
        static DENIALS: std::sync::LazyLock<DenialThrottle> = std::sync::LazyLock::new(DenialThrottle::default);
        f(&DENIALS)
    }
    #[cfg(test)]
    {
        std::thread_local! {
            static DENIALS: DenialThrottle = DenialThrottle::default();
        }
        DENIALS.with(f)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct DenialKey {
    /// The request the denied write arrived as.
    intent: &'static str,
    actor_sid: String,
    reason: DenialReason,
}

struct DenialWindow {
    opened_at: std::time::Instant,
    /// Denials counted since the window opened, without being logged individually.
    suppressed: u64,
}

/// Collapses the repeated denials of each caller into its first denial and a periodic summary.
///
/// INVARIANT: at most [`MAX_DENIAL_WINDOWS`] windows plus one overflow window per intent and reason are open.
#[derive(Default)]
struct DenialThrottle(parking_lot::Mutex<HashMap<DenialKey, DenialWindow>>);

impl DenialThrottle {
    /// Counts one denial of a write through the 1.x route, as [`Self::deny_as`] does.
    #[cfg(test)]
    fn deny(
        &self,
        actor_sid: String,
        actor_exe: &str,
        path: &Path,
        reason: DenialReason,
        now: std::time::Instant,
    ) -> Vec<Entry> {
        self.deny_as(INTENT, actor_sid, actor_exe, path, reason, now)
    }

    /// Counts one denial of a write that arrived as `intent`, and returns the entries to log for it.
    ///
    /// The denial is logged when it opens a window for its intent, caller and reason.
    /// The summaries of the windows that elapsed are returned first.
    fn deny_as(
        &self,
        intent: &'static str,
        actor_sid: String,
        actor_exe: &str,
        path: &Path,
        reason: DenialReason,
        now: std::time::Instant,
    ) -> Vec<Entry> {
        let mut windows = self.0.lock();
        let mut entries = summarize(&mut windows, now, false);
        let key = DenialKey {
            intent,
            actor_sid,
            reason,
        };
        if let Some(window) = windows.get_mut(&key) {
            window.suppressed = window.suppressed.saturating_add(1);
        } else if windows.len() < MAX_DENIAL_WINDOWS {
            entries.push(policy_events::policy_write_denied(
                &key.actor_sid,
                actor_exe,
                intent,
                path,
                reason.as_str(),
            ));
            windows.insert(
                key,
                DenialWindow {
                    opened_at: now,
                    suppressed: 0,
                },
            );
        } else {
            // The overflow window never logs a denial individually, so it counts this one as well.
            let window = windows
                .entry(DenialKey {
                    intent,
                    actor_sid: OVERFLOW_ACTOR_SID.to_owned(),
                    reason,
                })
                .or_insert(DenialWindow {
                    opened_at: now,
                    suppressed: 0,
                });
            window.suppressed = window.suppressed.saturating_add(1);
        }
        entries
    }

    /// Closes the windows whose interval elapsed, and returns their summaries.
    fn summarize_elapsed(&self, now: std::time::Instant) -> Vec<Entry> {
        summarize(&mut self.0.lock(), now, false)
    }

    /// Closes every window, and returns their summaries.
    fn summarize_all(&self, now: std::time::Instant) -> Vec<Entry> {
        summarize(&mut self.0.lock(), now, true)
    }
}

/// Closes the elapsed windows, or all of them, and returns a summary for each that counted denials.
fn summarize(windows: &mut HashMap<DenialKey, DenialWindow>, now: std::time::Instant, all: bool) -> Vec<Entry> {
    let mut entries = Vec::new();
    windows.retain(|key, window| {
        let elapsed = now.saturating_duration_since(window.opened_at);
        if !all && elapsed < DENIAL_SUMMARY_INTERVAL {
            return true;
        }
        if window.suppressed > 0 {
            entries.push(policy_events::policy_write_denied_summary(
                &key.actor_sid,
                key.intent,
                key.reason.as_str(),
                window.suppressed,
                elapsed.as_secs(),
            ));
        }
        false
    });
    entries
}

pub(crate) fn external_change_applied(path: &Path, new_id: &str, new_revision: u32) {
    recorder().record(
        policy_events::policy_external_change_applied(
            bounded_path(path),
            bounded(new_id.to_owned(), MAX_POLICY_ID_BYTES),
            new_revision,
        ),
        EntryClass::Outcome,
    );
}

pub(crate) fn external_change_rejected(path: &Path, state: PolicyManagementState) {
    let reason = match state {
        PolicyManagementState::Active => "active",
        PolicyManagementState::Missing => "missing",
        PolicyManagementState::Invalid => "invalid",
    };
    recorder().record(
        policy_events::policy_external_change_rejected(bounded_path(path), reason),
        EntryClass::Outcome,
    );
}

fn bounded(mut value: String, max_bytes: usize) -> String {
    value = value
        .chars()
        .map(|character| if is_audit_control(character) { ' ' } else { character })
        .collect();
    if value.len() <= max_bytes {
        return value;
    }
    const SUFFIX: &str = "...";
    let mut end = max_bytes - SUFFIX.len();
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value.truncate(end);
    value.push_str(SUFFIX);
    value
}

fn is_audit_control(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

fn bounded_path(path: &Path) -> PathBuf {
    PathBuf::from(bounded(path.display().to_string(), MAX_PATH_BYTES))
}

const fn operation_name(operation: PolicyReplacementOperation) -> &'static str {
    match operation {
        PolicyReplacementOperation::Create => "create",
        PolicyReplacementOperation::Update => "update",
        PolicyReplacementOperation::Repair => "repair",
        PolicyReplacementOperation::ReplaceIdentity => "replace_identity",
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    std::thread_local! {
        static EVENTS: std::cell::RefCell<Vec<Entry>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    pub(crate) struct TestRecorder;

    impl AuditRecorder for TestRecorder {
        fn record(&self, entry: Entry, _: EntryClass) {
            EVENTS.with(|events| events.borrow_mut().push(entry));
        }
    }

    pub(crate) fn take_events() -> Vec<Entry> {
        EVENTS.with(|events| std::mem::take(&mut *events.borrow_mut()))
    }

    #[derive(Default)]
    pub(crate) struct Recorder(parking_lot::Mutex<Vec<(Entry, EntryClass)>>);

    impl Recorder {
        pub(crate) fn events(&self) -> Vec<Entry> {
            self.0.lock().iter().map(|(entry, _)| entry.clone()).collect()
        }

        fn classes(&self) -> Vec<EntryClass> {
            self.0.lock().iter().map(|(_, class)| *class).collect()
        }
    }

    impl AuditRecorder for Recorder {
        fn record(&self, entry: Entry, class: EntryClass) {
            self.0.lock().push((entry, class));
        }
    }

    pub(crate) fn begin(actor_sid: &Sid, actor_exe: &Path, path: &Path) -> (WriteAudit, Arc<Recorder>) {
        let recorder = Arc::new(Recorder::default());
        let audit = WriteAudit::begin_with_recorder(
            actor_sid,
            actor_exe,
            path,
            Arc::clone(&recorder) as Arc<dyn AuditRecorder>,
        );
        (audit, recorder)
    }

    pub(crate) fn noop() -> WriteAudit {
        let sid = Sid::from_well_known(windows::Win32::Security::WinLocalSystemSid, None).expect("SYSTEM SID");
        WriteAudit::begin_with_recorder(
            &sid,
            Path::new(r"C:\test-client.exe"),
            Path::new(r"C:\policy.json"),
            Arc::new(NoopRecorder),
        )
    }

    struct NoopRecorder;

    impl AuditRecorder for NoopRecorder {
        fn record(&self, _: Entry, _: EntryClass) {}
    }

    /// Records which shutdown the recorder was asked for.
    #[derive(Default)]
    struct ShutdownRecorder(parking_lot::Mutex<Vec<&'static str>>);

    impl AuditRecorder for ShutdownRecorder {
        fn record(&self, _: Entry, _: EntryClass) {}

        fn drain(&self) {
            self.0.lock().push("drain");
        }

        fn flush(&self) {
            self.0.lock().push("flush");
        }
    }

    fn test_audit() -> (WriteAudit, Arc<Recorder>) {
        let sid = Sid::from_well_known(windows::Win32::Security::WinLocalSystemSid, None).expect("SYSTEM SID");
        begin(&sid, Path::new(r"C:\client.exe"), Path::new(r"C:\policy.json"))
    }

    #[test]
    fn attempt_precedes_its_only_terminal_event() {
        let (audit, recorder) = test_audit();
        audit.failed(PolicyReplacementOperation::Update, FailureReason::InvalidPolicy);
        audit.succeeded_at(
            Path::new(r"C:\policy.json"),
            None,
            None,
            "new",
            1,
            PolicyReplacementOperation::Update,
            false,
        );
        drop(audit);
        assert_eq!(
            recorder
                .events()
                .iter()
                .map(|entry| entry.event_code)
                .collect::<Vec<_>>(),
            [
                Some(policy_events::POLICY_WRITE_ATTEMPTED),
                Some(policy_events::POLICY_CHANGE_FAILED)
            ]
        );
    }

    #[test]
    fn a_rejected_request_yields_like_an_attempt_while_an_outcome_keeps_the_reserve() {
        let (abandoned, recorder) = test_audit();
        drop(abandoned);
        assert_eq!(recorder.classes(), [EntryClass::Admission, EntryClass::Admission]);

        let (failed, recorder) = test_audit();
        failed.failed(PolicyReplacementOperation::Update, FailureReason::InvalidPolicy);
        assert_eq!(recorder.classes(), [EntryClass::Admission, EntryClass::Outcome]);
    }

    fn deny(throttle: &DenialThrottle, actor_sid: &str, reason: DenialReason, now: std::time::Instant) -> Vec<Entry> {
        throttle.deny(
            actor_sid.to_owned(),
            r"C:\client.exe",
            Path::new(r"C:\policy.json"),
            reason,
            now,
        )
    }

    fn field<'a>(entry: &'a Entry, name: &str) -> &'a str {
        entry
            .fields
            .iter()
            .find_map(|(field, value)| (field == name).then_some(value.as_str()))
            .unwrap_or_else(|| panic!("missing {name} field"))
    }

    #[test]
    fn repeated_denials_of_one_caller_are_logged_once_then_summarized() {
        let throttle = DenialThrottle::default();
        let start = std::time::Instant::now();

        let first = deny(&throttle, "S-1-5-21-1", DenialReason::AdministratorRequired, start);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].event_code, Some(policy_events::POLICY_WRITE_DENIED));
        assert_eq!(field(&first[0], "reason"), "administrator_required");

        for offset in 1..=1_000 {
            let now = start + std::time::Duration::from_millis(offset);
            assert!(deny(&throttle, "S-1-5-21-1", DenialReason::AdministratorRequired, now).is_empty());
        }
        assert!(
            throttle
                .summarize_elapsed(start + DENIAL_SUMMARY_INTERVAL - std::time::Duration::from_millis(1))
                .is_empty()
        );

        let summaries = throttle.summarize_elapsed(start + DENIAL_SUMMARY_INTERVAL);
        assert_eq!(summaries.len(), 1);
        assert_eq!(
            summaries[0].event_code,
            Some(policy_events::POLICY_WRITE_DENIED_SUMMARY)
        );
        assert_eq!(field(&summaries[0], "actor_sid"), "S-1-5-21-1");
        assert_eq!(field(&summaries[0], "reason"), "administrator_required");
        assert_eq!(field(&summaries[0], "suppressed"), "1000");
        assert_eq!(field(&summaries[0], "interval_s"), "60");

        // The summary closed the window, so the next denial is logged again.
        let reopened = deny(
            &throttle,
            "S-1-5-21-1",
            DenialReason::AdministratorRequired,
            start + DENIAL_SUMMARY_INTERVAL,
        );
        assert_eq!(reopened.len(), 1);
        assert_eq!(reopened[0].event_code, Some(policy_events::POLICY_WRITE_DENIED));
    }

    #[test]
    fn a_denial_logs_the_summaries_of_elapsed_windows_first() {
        let throttle = DenialThrottle::default();
        let start = std::time::Instant::now();
        deny(&throttle, "S-1-5-21-1", DenialReason::AuthenticationFailed, start);
        deny(&throttle, "S-1-5-21-1", DenialReason::AuthenticationFailed, start);

        let entries = deny(
            &throttle,
            "S-1-5-21-1",
            DenialReason::AuthenticationFailed,
            start + DENIAL_SUMMARY_INTERVAL,
        );
        assert_eq!(
            entries.iter().map(|entry| entry.event_code).collect::<Vec<_>>(),
            [
                Some(policy_events::POLICY_WRITE_DENIED_SUMMARY),
                Some(policy_events::POLICY_WRITE_DENIED)
            ]
        );
        assert_eq!(field(&entries[0], "suppressed"), "1");
    }

    #[test]
    fn callers_and_reasons_are_counted_separately_and_quiet_windows_are_not_summarized() {
        let throttle = DenialThrottle::default();
        let now = std::time::Instant::now();
        for (actor_sid, reason) in [
            ("S-1-5-21-1", DenialReason::AuthenticationFailed),
            ("S-1-5-21-1", DenialReason::AdministratorRequired),
            ("S-1-5-21-2", DenialReason::AuthenticationFailed),
        ] {
            assert_eq!(deny(&throttle, actor_sid, reason, now).len(), 1);
        }
        assert!(deny(&throttle, "S-1-5-21-2", DenialReason::AuthenticationFailed, now).is_empty());

        let summaries = throttle.summarize_all(now);
        assert_eq!(
            summaries.len(),
            1,
            "only the window that counted a denial is summarized"
        );
        assert_eq!(field(&summaries[0], "actor_sid"), "S-1-5-21-2");
        assert_eq!(field(&summaries[0], "suppressed"), "1");
        assert!(throttle.0.lock().is_empty(), "summarizing every window closes them all");
    }

    #[test]
    fn denials_of_many_callers_keep_the_tracking_map_and_the_log_bounded() {
        let throttle = DenialThrottle::default();
        let now = std::time::Instant::now();
        let callers = MAX_DENIAL_WINDOWS + 100;

        let mut logged = 0;
        for round in 0..3 {
            for caller in 0..callers {
                let entries = deny(
                    &throttle,
                    &format!("S-1-5-21-{caller}"),
                    DenialReason::AuthenticationFailed,
                    now,
                );
                if round > 0 {
                    assert!(entries.is_empty(), "a caller's repeated denial is only counted");
                }
                logged += entries.len();
            }
        }
        assert_eq!(logged, MAX_DENIAL_WINDOWS);
        assert_eq!(throttle.0.lock().len(), MAX_DENIAL_WINDOWS + 1);

        let summaries = throttle.summarize_all(now);
        assert_eq!(summaries.len(), MAX_DENIAL_WINDOWS + 1);
        let overflow = summaries
            .iter()
            .find(|entry| field(entry, "actor_sid") == OVERFLOW_ACTOR_SID)
            .expect("the callers beyond the tracked ones share the overflow window");
        assert_eq!(field(overflow, "suppressed"), (100 * 3).to_string());
        let counted: u64 = summaries
            .iter()
            .map(|entry| field(entry, "suppressed").parse::<u64>().expect("a count"))
            .sum();
        assert_eq!(
            usize::try_from(counted).expect("a small count") + logged,
            callers * 3,
            "every denial is either logged or counted"
        );
    }

    #[test]
    fn abandoned_clones_record_one_terminal_denial() {
        let (audit, recorder) = test_audit();
        let retained = audit.clone();
        drop(audit);
        assert_eq!(recorder.events().len(), 1);
        drop(retained);
        let events = recorder.events();
        assert_eq!(events.len(), 2);
        assert_eq!(events[1].event_code, Some(policy_events::POLICY_WRITE_DENIED));
        assert!(
            events[1]
                .fields
                .iter()
                .any(|(name, value)| name == "reason" && value == "request_rejected")
        );
    }

    #[test]
    fn terminal_outcomes_are_reserved_against_an_admission_flood() {
        // A worker that cannot make progress leaves the queue in its saturated state.
        let open = Arc::new(AtomicBool::new(false));
        let release = Arc::clone(&open);
        let (emitted, received) = std::sync::mpsc::channel();
        let mut queue = EventLogQueue::start(move |entry| {
            while !release.load(Ordering::Acquire) {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            let _ = emitted.send(entry);
        })
        .expect("the audit worker starts");

        let admission =
            || Entry::new("Policy management write attempted").event_code(policy_events::POLICY_WRITE_ATTEMPTED);
        let outcome =
            Entry::new("Policy management change succeeded").event_code(policy_events::POLICY_CHANGE_SUCCEEDED);

        let mut admitted = 0;
        let mut refused = 0;
        for _ in 0..EVENT_LOG_ADMISSION_BUDGET + 8 {
            if queue.record(admission(), EntryClass::Admission).is_ok() {
                admitted += 1;
            } else {
                refused += 1;
            }
        }
        assert!(admitted >= EVENT_LOG_ADMISSION_BUDGET);
        assert!(refused > 0, "the flood must saturate the admission budget");

        // The outcome is still accepted, because the outcome reserve is out of reach of the flood.
        queue
            .record(outcome, EntryClass::Outcome)
            .expect("a terminal outcome is accepted while admission entries are refused");

        open.store(true, Ordering::Release);
        queue.drain();
        assert_eq!(
            queue.admission_pending.load(Ordering::Relaxed),
            0,
            "every admitted entry released its slot in the admission budget"
        );

        // Every admitted entry reached the sink, plus the outcome that the flood could not displace.
        let codes = received.iter().map(|entry| entry.event_code).collect::<Vec<_>>();
        assert_eq!(codes.len(), admitted + 1);
        assert_eq!(
            codes
                .iter()
                .filter(|code| **code == Some(policy_events::POLICY_CHANGE_SUCCEEDED))
                .count(),
            1
        );
    }

    #[test]
    fn an_accepted_attempt_precedes_its_terminal_outcome() {
        // The worker blocks on the first entry it takes, so the attempt and its outcome are both
        // queued while it cannot make progress, and the emitted order is the recorded order.
        let busy = Arc::new(AtomicBool::new(false));
        let open = Arc::new(AtomicBool::new(false));
        let started = Arc::clone(&busy);
        let release = Arc::clone(&open);
        let (emitted, received) = std::sync::mpsc::channel();
        let mut queue = EventLogQueue::start(move |entry| {
            started.store(true, Ordering::Release);
            while !release.load(Ordering::Acquire) {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            let _ = emitted.send(entry);
        })
        .expect("the audit worker starts");

        queue
            .record(
                // The terminal outcome of a previous write, which the worker takes and emits first.
                Entry::new("Policy management change failed").event_code(policy_events::POLICY_CHANGE_FAILED),
                EntryClass::Outcome,
            )
            .expect("the blocking outcome is accepted");
        while !busy.load(Ordering::Acquire) {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        queue
            .record(
                Entry::new("Policy management write attempted").event_code(policy_events::POLICY_WRITE_ATTEMPTED),
                EntryClass::Admission,
            )
            .expect("the attempt is accepted");
        queue
            .record(
                Entry::new("Policy management change succeeded").event_code(policy_events::POLICY_CHANGE_SUCCEEDED),
                EntryClass::Outcome,
            )
            .expect("the terminal outcome is accepted");

        open.store(true, Ordering::Release);
        queue.drain();

        let codes = received.iter().map(|entry| entry.event_code).collect::<Vec<_>>();
        assert_eq!(
            codes,
            [
                Some(policy_events::POLICY_CHANGE_FAILED),
                Some(policy_events::POLICY_WRITE_ATTEMPTED),
                Some(policy_events::POLICY_CHANGE_SUCCEEDED)
            ]
        );
    }

    #[test]
    fn audit_text_removes_control_characters_before_truncation() {
        let value = format!(
            "injected\r\n\t\0\u{061c}\u{200e}\u{200f}\u{2028}\u{2029}\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}\u{2066}\u{2067}\u{2068}\u{2069}{}",
            "é".repeat(MAX_POLICY_ID_BYTES)
        );
        let bounded = bounded(value, MAX_POLICY_ID_BYTES);
        assert!(bounded.len() <= MAX_POLICY_ID_BYTES);
        assert!(bounded.ends_with("..."));
        assert!(!bounded.chars().any(is_audit_control));
    }

    #[test]
    fn audit_values_are_bounded_and_fields_are_allowlisted() {
        let sid = Sid::from_well_known(windows::Win32::Security::WinLocalSystemSid, None).expect("SYSTEM SID");
        let long = "é".repeat(MAX_PATH_BYTES);
        let (audit, recorder) = begin(&sid, Path::new(&long), Path::new(&long));
        audit.succeeded_at(
            Path::new(&long),
            Some(&long),
            Some(1),
            &long,
            2,
            PolicyReplacementOperation::Update,
            false,
        );

        let events = recorder.events();
        let entry = &events[1];
        assert!(entry.fields.iter().all(|(name, value)| {
            matches!(
                name.as_str(),
                "actor_sid"
                    | "actor_exe"
                    | "intent"
                    | "path"
                    | "old_id"
                    | "old_revision"
                    | "new_id"
                    | "new_revision"
                    | "operation"
                    | "outcome"
            ) && value.len() <= MAX_PATH_BYTES
        }));
        for forbidden in ["body", "draft", "policy", "receipt", "store_token"] {
            assert!(!entry.fields.iter().any(|(name, _)| name == forbidden));
        }
    }

    #[test]
    fn terminal_event_codes_follow_the_replacement_operation() {
        for (operation, failure_code, success_code) in [
            (
                PolicyReplacementOperation::Create,
                policy_events::POLICY_CREATE_FAILED,
                policy_events::POLICY_CREATE_SUCCEEDED,
            ),
            (
                PolicyReplacementOperation::Update,
                policy_events::POLICY_CHANGE_FAILED,
                policy_events::POLICY_CHANGE_SUCCEEDED,
            ),
            (
                PolicyReplacementOperation::Repair,
                policy_events::POLICY_CHANGE_FAILED,
                policy_events::POLICY_CHANGE_SUCCEEDED,
            ),
            (
                PolicyReplacementOperation::ReplaceIdentity,
                policy_events::POLICY_CHANGE_FAILED,
                policy_events::POLICY_CHANGE_SUCCEEDED,
            ),
        ] {
            let (failed, failed_recorder) = test_audit();
            failed.failed(operation, FailureReason::StaleStoreToken);
            assert_eq!(failed_recorder.events()[1].event_code, Some(failure_code));

            let (succeeded, succeeded_recorder) = test_audit();
            succeeded.succeeded_at(Path::new(r"C:\policy.json"), None, None, "new", 1, operation, true);
            assert_eq!(succeeded_recorder.events()[1].event_code, Some(success_code));
        }
    }

    #[test]
    fn a_lease_holds_the_recorder_open_until_the_last_one_is_dropped() {
        static PRODUCERS: AtomicUsize = AtomicUsize::new(0);

        let lease = AuditLease::acquire_on(&PRODUCERS);
        assert_eq!(PRODUCERS.load(Ordering::Acquire), 1);

        let nested = AuditLease::acquire_on(&PRODUCERS);
        drop(lease);
        assert_eq!(
            PRODUCERS.load(Ordering::Acquire),
            1,
            "a connection can only record while it holds a lease"
        );

        drop(nested);
        assert_eq!(PRODUCERS.load(Ordering::Acquire), 0);
    }

    #[test]
    fn a_live_producer_makes_the_shutdown_flush_instead_of_closing_the_queue() {
        let recorder = ShutdownRecorder(parking_lot::Mutex::new(Vec::new()));
        shutdown(&recorder, 1);
        assert_eq!(*recorder.0.lock(), ["flush"]);

        let recorder = ShutdownRecorder(parking_lot::Mutex::new(Vec::new()));
        shutdown(&recorder, 0);
        assert_eq!(*recorder.0.lock(), ["drain"]);
    }

    #[test]
    fn a_flushed_queue_still_accepts_the_terminal_event_of_a_live_producer() {
        let (emitted, received) = std::sync::mpsc::channel();
        let mut queue = EventLogQueue::start(move |entry| {
            let _ = emitted.send(entry);
        })
        .expect("the audit worker starts");

        queue
            .record(
                Entry::new("Policy management write attempted").event_code(policy_events::POLICY_WRITE_ATTEMPTED),
                EntryClass::Admission,
            )
            .expect("the attempt is accepted");
        wait_for_emission(&queue.pending, EVENT_LOG_SHUTDOWN_GRACE);
        assert_eq!(
            queue.pending.load(Ordering::Acquire),
            0,
            "flushing waits for every accepted entry to reach the sink"
        );

        // The connection that is still finishing its policy write records its terminal event here.
        queue
            .record(
                Entry::new("Policy management change succeeded").event_code(policy_events::POLICY_CHANGE_SUCCEEDED),
                EntryClass::Outcome,
            )
            .expect("a flush leaves the queue accepting");
        queue.drain();

        let codes = received.iter().map(|entry| entry.event_code).collect::<Vec<_>>();
        assert_eq!(
            codes,
            [
                Some(policy_events::POLICY_WRITE_ATTEMPTED),
                Some(policy_events::POLICY_CHANGE_SUCCEEDED)
            ]
        );
    }

    #[test]
    fn flushing_gives_up_on_a_sink_that_stopped_making_progress() {
        let pending = AtomicUsize::new(1);
        let started = std::time::Instant::now();

        wait_for_emission(&pending, std::time::Duration::from_millis(50));
        assert!(started.elapsed() >= std::time::Duration::from_millis(50));
        assert_eq!(
            pending.load(Ordering::Acquire),
            1,
            "the entry stays queued for the worker"
        );

        pending.store(0, Ordering::Release);
        let flushed = std::time::Instant::now();
        wait_for_emission(&pending, std::time::Duration::from_secs(5));
        assert!(flushed.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn closing_the_queue_gives_up_on_a_sink_that_stopped_making_progress() {
        let open = Arc::new(AtomicBool::new(false));
        let release = Arc::clone(&open);
        let entered = Arc::new(AtomicBool::new(false));
        let sink_entered = Arc::clone(&entered);
        let mut queue = EventLogQueue::start(move |_| {
            sink_entered.store(true, Ordering::Release);
            while !release.load(Ordering::Acquire) {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        })
        .expect("the audit worker starts");

        queue
            .record(
                Entry::new("Policy management write attempted").event_code(policy_events::POLICY_WRITE_ATTEMPTED),
                EntryClass::Admission,
            )
            .expect("the attempt is accepted");
        while !entered.load(Ordering::Acquire) {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        let closing = std::time::Instant::now();
        queue.drain_with_grace(std::time::Duration::from_millis(50));
        assert!(
            closing.elapsed() < std::time::Duration::from_secs(2),
            "closing the queue does not wait for a sink that stopped making progress"
        );

        // The detached worker holds nothing the process needs, so releasing the sink lets it emit the
        // entry it took and then exit.
        open.store(true, Ordering::Release);
    }
}
