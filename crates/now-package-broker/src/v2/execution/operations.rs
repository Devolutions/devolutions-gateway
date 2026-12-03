//! The operations the broker holds for 2.0 requests.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use now_policy_api::v2;
use now_policy_eval::Request;
use parking_lot::Mutex;
use tokio_util::sync::CancellationToken;
use tracing::{info, trace, warn};
use uuid::Uuid;

use super::owner::Owner;
use super::plan::plan_protecting_agent;
use crate::event_channel::{Audience, ChannelPipe, ChannelVersion, OperationEventSink, open_operation_channel_serving};
use crate::executor::{
    CommandExecutor, ExecutionContext, KillProcessNames, ProcessStartedCallback, TokenElevationCheck, is_canceled_error,
};

/// How long the broker holds an operation after it ended ([§operations]).
///
/// [§operations]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#operations
pub const RETENTION: Duration = Duration::from_secs(300);

/// The status of an operation ([§operations]).
///
/// [§operations]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#operations
pub type Status = v2::OperationStatus;

/// What a status response says about an operation ([§status]).
///
/// [§status]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#status
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationState {
    pub status: Status,
    /// When the manager process was launched.
    pub started_at: Option<DateTime<Utc>>,
    /// When the operation ended.
    pub completed_at: Option<DateTime<Utc>>,
    /// The exit code of the manager process, when it exited on its own.
    pub exit_code: Option<i32>,
    /// Text for a person.
    pub message: Option<v2::Message>,
}

/// The authenticated client process a request came from.
#[derive(Debug, Clone)]
pub struct Caller {
    pub owner: Owner,
    /// The session of the caller's token, in which the operation runs.
    pub session_id: u32,
    /// The account name of the caller, for logs.
    pub display_name: String,
}

/// What an execution response says about the operation of its request ([§execute]).
///
/// [§execute]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#execute
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartedOperation<C> {
    pub operation_id: String,
    /// The status of the operation when this value was made.
    pub status: Status,
    /// The name of the event channel pipe, absent when the broker could not create it.
    pub event_pipe: Option<String>,
    /// What the caller of [`Operations::start`] stored with the operation.
    pub context: C,
}

/// The operation the broker already holds for a request id of an owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Existing<C> {
    /// The request is equal to the one that started the operation.
    Replayed(StartedOperation<C>),
    /// The request is not equal to the one that started the operation.
    Conflict,
}

/// The outcome of [`Operations::start`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Start<C> {
    /// The request started this operation.
    Started(StartedOperation<C>),
    /// The broker already held an operation for the request id, and started nothing.
    Existing(Existing<C>),
}

/// The operations started by 2.0 requests that the broker holds.
///
/// `K` is what decides whether two package requests are equal ([§equal-requests]); the caller supplies it because it
/// reads the request's encoding.
/// `C` is what the caller needs to write the response of the request that started an operation again.
///
/// An operation started on a 1.x route is not held here, so no request served from here names it.
///
/// [§equal-requests]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#equal-requests
pub struct Operations<K, C> {
    inner: Arc<Inner<K, C>>,
}

/// Returns the owner that the client process of a connected pipe is, when the broker authenticates that process
/// ([§authentication]).
///
/// It may block.
///
/// [§authentication]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#authentication
pub type IdentifyPipeClient = Arc<dyn Fn(&ChannelPipe) -> anyhow::Result<Owner> + Send + Sync>;

/// The connections on which the event channels of a registry send their frames ([§event-channel]).
///
/// [§event-channel]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#event-channel
enum EventAudience {
    /// The first connection to the pipe of an operation, whatever process it is from.
    FirstConnection,
    /// The first connection from a process that the function identifies as the owner of the operation.
    Owner(IdentifyPipeClient),
}

impl EventAudience {
    /// Returns the connections on which the channel of the operation `operation_id` of `owner` sends its frames.
    fn of(&self, owner: &Owner, operation_id: &str) -> Audience {
        let Self::Owner(identify) = self else {
            return Audience::FirstConnection;
        };

        let identify = Arc::clone(identify);
        let owner = owner.clone();
        let operation_id = operation_id.to_owned();
        Audience::Admitted(Arc::new(move |pipe| match identify(pipe) {
            Ok(client) => client == owner,
            Err(error) => {
                // This failure may repeat with every connection the channel refuses for it.
                trace!(
                    %operation_id,
                    error = format!("{error:#}"),
                    "Failed to identify the client of an event channel"
                );
                false
            }
        }))
    }
}

struct Inner<K, C> {
    executor: Arc<dyn CommandExecutor>,
    /// Reads the MSI product code of the installed Devolutions Agent.
    agent_product_code: fn() -> anyhow::Result<Option<Uuid>>,
    event_audience: EventAudience,
    state: Mutex<State<K, C>>,
}

struct State<K, C> {
    /// The operations by their id.
    operations: HashMap<String, Record<K, C>>,
    /// The id of the operation each request id of an owner started.
    ///
    /// INVARIANT: Every value is a key of `operations`, and every operation has exactly one entry here.
    request_ids: HashMap<(Owner, String), String>,
}

impl<K: PartialEq, C: Clone> State<K, C> {
    /// Returns the operation held for `request_id` and `owner`, and how a request with `request_key` relates to it.
    fn existing(&self, owner: &Owner, request_id: &str, request_key: &K) -> Option<Existing<C>> {
        let operation_id = self.request_ids.get(&(owner.clone(), request_id.to_owned()))?;
        let record = self.operations.get(operation_id)?;

        Some(if record.request_key == *request_key {
            Existing::Replayed(StartedOperation {
                operation_id: operation_id.clone(),
                status: record.state.status,
                event_pipe: record.event_pipe.clone(),
                context: record.context.clone(),
            })
        } else {
            Existing::Conflict
        })
    }
}

struct Record<K, C> {
    owner: Owner,
    request_key: K,
    context: C,
    event_pipe: Option<String>,
    /// The sender of the event channel, absent when the broker could not create it and once the operation ended.
    events: Option<OperationEventSink>,
    /// Asks the steps of the operation to stop.
    cancel: CancellationToken,
    state: OperationState,
    /// When the operation ended.
    ended: Option<Instant>,
}

impl<K, C> Record<K, C> {
    /// Gives the operation the status `status` and tells the event channel.
    fn set_status(&mut self, status: Status) {
        self.state.status = status;
        if let Some(events) = &self.events {
            events.status_updated();
        }
    }

    /// Ends the operation, unless it has ended: a terminal status never changes.
    fn end(&mut self, status: Status, exit_code: Option<i32>, message: Option<String>) {
        if self.state.status.is_terminal() {
            return;
        }

        self.state.completed_at = Some(Utc::now());
        self.state.exit_code = exit_code;
        self.state.message = message.map(|message| crate::v2::wire::message(&message));
        self.ended = Some(Instant::now());
        self.set_status(status);
        // `FINISH` is the last frame, after the frame for the terminal status and the output read before it.
        // A terminal status never changes, so the sender has nothing left to send and is given up here.
        // The frames it queued then live only as long as the task that writes them to the pipe, where a sender kept
        // until the broker stops holding the operation would keep the output no client came to read for that long.
        if let Some(events) = self.events.take() {
            events.finish();
        }
    }
}

/// Ends its operation `Failed` when dropped while the operation has not ended.
///
/// The task that runs the steps of an operation holds one.
/// An operation whose task ended without recording an end, as when a step panics, would otherwise keep a status that
/// is not terminal: the broker would hold it for ever, its request id would never be unused again, and its event
/// channel would never get `FINISH`.
struct EndOnDrop<K, C> {
    operations: Operations<K, C>,
    operation_id: String,
}

impl<K, C> Drop for EndOnDrop<K, C> {
    fn drop(&mut self) {
        // Nothing here may panic: this runs while a panic of the task unwinds, where a second panic aborts the broker.
        // The registry lock is never poisoned, and the event sink takes a status update and a finish without
        // panicking, even on a queue whose lock a panic poisoned.
        // The message is cut to a length that every text has as a message, so the cut does not panic either.
        let mut state = self.operations.inner.state.lock();
        if let Some(record) = state.operations.get_mut(&self.operation_id)
            && !record.state.status.is_terminal()
        {
            warn!(operation_id = %self.operation_id, "Operation stopped before its steps reported how it ended");
            let message = "the broker stopped running the operation before it ended".to_owned();
            record.end(Status::Failed, None, Some(message));
        }
    }
}

impl<K, C> Clone for Operations<K, C> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<K, C> Operations<K, C>
where
    K: PartialEq + Send + 'static,
    C: Clone + Send + 'static,
{
    /// Returns an empty registry whose operations run on `executor`, on a machine without Devolutions Agent.
    #[cfg(test)]
    pub fn new(executor: Arc<dyn CommandExecutor>) -> Self {
        Self::protecting_agent(executor, || Ok(None))
    }

    /// Returns an empty registry whose operations run on `executor` and never remove the Devolutions Agent.
    ///
    /// `agent_product_code` reads the MSI product code of the installed Agent, `Ok(None)` when none is installed.
    /// An operation that removes a package runs no step and ends `Failed` when its request names the Agent, or when
    /// it removes the package through WinGet and the product code cannot be read.
    ///
    /// The event channel of an operation sends its frames on the first connection to its pipe, whatever process it
    /// is from.
    pub fn protecting_agent(
        executor: Arc<dyn CommandExecutor>,
        agent_product_code: fn() -> anyhow::Result<Option<Uuid>>,
    ) -> Self {
        Self::with_event_audience(executor, agent_product_code, EventAudience::FirstConnection)
    }

    /// Returns a registry like that of [`Self::protecting_agent`], except that the event channel of an operation
    /// sends frames only on a connection from a process that `identify` identifies as the owner of the operation
    /// ([§event-channel]).
    ///
    /// The channel closes any other connection, and one whose client `identify` fails on, without sending a frame.
    ///
    /// [§event-channel]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#event-channel
    pub fn protecting_agent_with_events_for_owner(
        executor: Arc<dyn CommandExecutor>,
        agent_product_code: fn() -> anyhow::Result<Option<Uuid>>,
        identify: IdentifyPipeClient,
    ) -> Self {
        Self::with_event_audience(executor, agent_product_code, EventAudience::Owner(identify))
    }

    fn with_event_audience(
        executor: Arc<dyn CommandExecutor>,
        agent_product_code: fn() -> anyhow::Result<Option<Uuid>>,
        event_audience: EventAudience,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                executor,
                agent_product_code,
                event_audience,
                state: Mutex::new(State {
                    operations: HashMap::new(),
                    request_ids: HashMap::new(),
                }),
            }),
        }
    }

    /// Starts the operation of the allowed package request `request` for `caller`.
    ///
    /// `request_key` decides whether a later request with `request_id` is equal to this one, and `context` comes back
    /// with every replay of it.
    /// Nothing starts when the broker already holds an operation for `request_id` and the caller's owner.
    ///
    /// The caller must answer a request that is `NotRunnable` ([§not-runnable]) without calling this.
    /// A call takes the request id for the operation it starts, so such a request would get an operation, which ends
    /// `Failed` without running a step, where the contract has it start none and leave its id unused.
    ///
    /// Must be called from a Tokio runtime, on which the operation runs.
    ///
    /// [§not-runnable]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#not-runnable
    pub fn start(&self, caller: &Caller, request_id: &str, request_key: K, request: &Request, context: C) -> Start<C> {
        // The plan depends on the request and the installed Agent only, so no other request waits for it.
        let planned = plan_protecting_agent(request, self.inner.agent_product_code);

        // UNTESTED: Requests of one owner with one request id that arrive together start one operation.
        // A second operation would run the same package request twice.
        // The lookup and the insertion happen under one acquisition of the lock, and no test runs two calls at once;
        // when changing this function, keep both under the same acquisition.
        let mut state = self.inner.state.lock();
        if let Some(existing) = state.existing(&caller.owner, request_id, &request_key) {
            return Start::Existing(existing);
        }

        // UNTESTED: No two operations ever get the same id.
        // A status or cancel request names an operation by its id alone, so a repeated id would hand one operation's
        // state to the owner of another.
        // The id is a version 4 UUID, whose 122 random bits make a repeat improbable rather than impossible; when
        // changing how ids are made, keep them unique for the life of the broker process at least.
        let operation_id = format!("op-{}", Uuid::new_v4());
        let user_sid = caller.owner.user_sid();

        // The pipe is created while the registry is locked, once the request is known to start an operation.
        // A channel opened before the lookup, for a request that then has an operation, could only be closed by
        // finishing it, and a finished channel keeps its pipe open for the 60 seconds it gives a late client.
        // Creating the pipe waits for no other process.
        let audience = self.inner.event_audience.of(&caller.owner, &operation_id);
        let (events, event_pipe, channel_error) =
            match open_operation_channel_serving(audience, ChannelVersion::V2_0, &operation_id, user_sid) {
                Ok((sink, channel)) => (Some(sink), Some(channel.path), None),
                // The operation runs without a channel, and its response names no pipe.
                Err(error) => (None, None, Some(error)),
            };

        let cancel = CancellationToken::new();
        let (execution, skipped_kill_processes, failure) = match planned {
            Ok(plan) => {
                let execution = ExecutionContext {
                    kill_processes: plan.kill_processes,
                    kill_process_names: KillProcessNames::Literal,
                    pre_command: plan.pre_command,
                    command: plan.command,
                    post_command: plan.post_command,
                    effective_user: caller.display_name.clone(),
                    user_sid: user_sid.clone(),
                    session_id: caller.session_id,
                    elevation: plan.elevation,
                    scope: plan.scope,
                    // The request states the elevation of its run, which the scope never lowers.
                    token_elevation_check: TokenElevationCheck::Exact,
                    custom_install_location: plan.custom_install_location,
                    capture_output: true,
                    cancel_token: cancel.clone(),
                    event_sink: events.clone(),
                };
                (Some(execution), plan.skipped_kill_processes, None)
            }
            Err(error) => (None, Vec::new(), Some(format!("{error:#}"))),
        };

        let mut record = Record {
            owner: caller.owner.clone(),
            request_key,
            context: context.clone(),
            event_pipe: event_pipe.clone(),
            events,
            cancel,
            state: OperationState {
                status: Status::Starting,
                started_at: None,
                completed_at: None,
                exit_code: None,
                message: None,
            },
            ended: None,
        };
        if let Some(reason) = &failure {
            record.end(Status::Failed, None, Some(reason.clone()));
        }

        let started = StartedOperation {
            operation_id: operation_id.clone(),
            status: record.state.status,
            event_pipe,
            context,
        };
        state
            .request_ids
            .insert((caller.owner.clone(), request_id.to_owned()), operation_id.clone());
        state.operations.insert(operation_id.clone(), record);
        drop(state);

        if let Some(error) = channel_error {
            warn!(%operation_id, error = format!("{error:#}"), "Failed to create the event channel");
        }
        for process in &skipped_kill_processes {
            warn!(
                %operation_id,
                %user_sid,
                // UNTESTED: The log holds the name with its control characters escaped.
                // The name is the request's and may hold line breaks, which would otherwise forge a log record.
                // When changing this field, keep the `?` form or escape the name another way.
                ?process,
                "Left a process to stop out of the operation, because taskkill cannot take its name as one image name"
            );
        }
        match &failure {
            Some(reason) => {
                // The reason may quote a member of the request, so it is logged escaped like the names above.
                warn!(%operation_id, %user_sid, error = ?reason, "Operation failed before its first step");
            }
            None => info!(
                %operation_id,
                %user_sid,
                effective_user = %caller.display_name,
                manager = request.manager.as_str(),
                operation = request.operation.as_str(),
                "Started an operation"
            ),
        }

        // The steps run once the broker holds the operation, so that every report of theirs finds it.
        if let Some(execution) = execution {
            let operations = self.clone();
            let unfinished = EndOnDrop {
                operations: self.clone(),
                operation_id: operation_id.clone(),
            };
            tokio::spawn(async move {
                // Dropped after the steps, however the task ends.
                let _unfinished = unfinished;
                operations.run(operation_id, execution).await;
            });
        }

        Start::Started(started)
    }

    /// Runs the steps of the operation `operation_id` and records how it ends.
    async fn run(self, operation_id: String, execution: ExecutionContext) {
        let manager = execution.command.first().cloned().unwrap_or_default();

        let launched: ProcessStartedCallback = Arc::new({
            let operations = self.clone();
            let operation_id = operation_id.clone();
            move |at| operations.launched(&operation_id, at)
        });

        let (status, exit_code, message) = match self.inner.executor.execute(&execution, Some(launched)).await {
            Ok(output) => {
                // The executor reports the launch of a process that then exited, even when its callback was not called.
                if let Some(at) = output.started_at {
                    self.launched(&operation_id, at);
                }
                info!(%operation_id, exit_code = output.exit_code, "Manager process exited");
                if output.exit_code == 0 {
                    (Status::Completed, Some(0), None)
                } else {
                    let description = crate::executor::describe_exit_code(output.exit_code)
                        .map(|description| format!(": {description}"))
                        .unwrap_or_default();
                    let message = format!("{manager} exited with code {}{description}", output.exit_code);
                    (Status::Failed, Some(output.exit_code), Some(message))
                }
            }
            Err(error) if is_canceled_error(&error) => {
                info!(%operation_id, "Operation canceled");
                (Status::Canceled, None, None)
            }
            Err(error) => {
                let reason = format!("{error:#}");
                warn!(%operation_id, error = ?reason, "Operation failed");
                (Status::Failed, None, Some(reason))
            }
        };

        let mut state = self.inner.state.lock();
        if let Some(record) = state.operations.get_mut(&operation_id) {
            record.end(status, exit_code, message);
        }
    }

    /// Records that the manager process of the operation `operation_id` was launched at `at`.
    fn launched(&self, operation_id: &str, at: DateTime<Utc>) {
        let mut state = self.inner.state.lock();
        let Some(record) = state.operations.get_mut(operation_id) else {
            return;
        };
        if record.state.status.is_terminal() || record.state.started_at.is_some() {
            return;
        }

        record.state.started_at = Some(at);
        // An operation asked to cancel stays `Canceling` until it ends.
        if record.state.status == Status::Starting {
            record.set_status(Status::Running);
        }
    }

    /// Returns the operation the broker holds for `request_id` and `owner`, if any, and how a request with the key
    /// `request_key` relates to it.
    ///
    /// A request for which this returns a value is answered from it, and is neither evaluated nor started.
    /// This reserves nothing: a request that starts no operation leaves its id unused.
    pub fn existing(&self, owner: &Owner, request_id: &str, request_key: &K) -> Option<Existing<C>> {
        self.inner.state.lock().existing(owner, request_id, request_key)
    }

    /// Stops holding every operation that ended at least [`RETENTION`] before `now`.
    ///
    /// The request id of such an operation is unused again.
    pub fn evict_expired(&self, now: Instant) {
        let mut state = self.inner.state.lock();
        let State {
            operations,
            request_ids,
        } = &mut *state;
        operations.retain(|_, record| {
            record
                .ended
                .is_none_or(|ended| now.saturating_duration_since(ended) < RETENTION)
        });
        request_ids.retain(|_, operation_id| operations.contains_key(operation_id));
    }

    /// Spawns the task that stops holding ended operations, until `shutdown` is canceled.
    ///
    /// Must be called from a Tokio runtime.
    pub fn spawn_eviction_task(self, shutdown: CancellationToken) {
        const INTERVAL: Duration = Duration::from_secs(30);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = shutdown.cancelled() => break,
                    () = tokio::time::sleep(INTERVAL) => self.evict_expired(Instant::now()),
                }
            }
        });
    }

    /// Returns what the broker holds for the operation `operation_id` of `owner`.
    ///
    /// The operation of another owner is one the broker does not hold.
    pub fn status(&self, owner: &Owner, operation_id: &str) -> Option<OperationState> {
        let state = self.inner.state.lock();
        state
            .operations
            .get(operation_id)
            .filter(|record| record.owner == *owner)
            .map(|record| record.state.clone())
    }

    /// Asks the operation `operation_id` of `owner` to cancel, and returns its status after that ([§cancel]).
    ///
    /// The operation of another owner is one the broker does not hold.
    ///
    /// [§cancel]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#cancel
    pub fn cancel(&self, owner: &Owner, operation_id: &str) -> Option<Status> {
        let mut state = self.inner.state.lock();
        let record = state
            .operations
            .get_mut(operation_id)
            .filter(|record| record.owner == *owner)?;

        if !record.state.status.is_terminal() {
            if record.state.status != Status::Canceling {
                info!(%operation_id, "Operation asked to cancel");
                record.set_status(Status::Canceling);
            }
            // The executor runs no later step once the token is canceled, and stops the process that is running.
            record.cancel.cancel();
        }

        Some(record.state.status)
    }
}

#[cfg(test)]
mod tests {
    use anyhow::anyhow;
    use async_trait::async_trait;
    use tokio::sync::mpsc;

    use super::super::owner::tests::{everyone_sid, system_sid};
    use super::super::plan::tests::winget_install;
    use super::*;
    use crate::executor::{ExecutionOutput, OperationCanceled};

    /// What the executor of a test does next for the operation it runs.
    enum Step {
        /// Reports that the manager process was launched.
        Launch(DateTime<Utc>),
        /// The manager process exits on its own.
        Exit(i32),
        /// A step fails before the manager process exits on its own.
        Fail(String),
        /// Runs until the operation is canceled.
        RunUntilCanceled,
        /// The task running the steps panics.
        Panic,
    }

    /// An executor that records what it was asked to run and does what the test tells it.
    struct ScriptedExecutor {
        contexts: Mutex<Vec<ExecutionContext>>,
        steps: tokio::sync::Mutex<mpsc::UnboundedReceiver<Step>>,
    }

    #[async_trait]
    impl CommandExecutor for ScriptedExecutor {
        async fn execute(
            &self,
            ctx: &ExecutionContext,
            process_started: Option<ProcessStartedCallback>,
        ) -> anyhow::Result<ExecutionOutput> {
            self.contexts.lock().push(ctx.clone());
            let mut steps = self.steps.lock().await;
            loop {
                match steps.recv().await.expect("the test dropped its steps") {
                    Step::Launch(at) => process_started.as_ref().expect("launch callback")(at),
                    Step::Exit(exit_code) => {
                        return Ok(ExecutionOutput {
                            exit_code,
                            ..ExecutionOutput::default()
                        });
                    }
                    Step::Fail(message) => return Err(anyhow!(message)),
                    Step::RunUntilCanceled => {
                        ctx.cancel_token.cancelled().await;
                        return Err(OperationCanceled.into());
                    }
                    Step::Panic => panic!("a step panicked, as the test asked"),
                }
            }
        }
    }

    struct Fixture {
        operations: Operations<&'static str, &'static str>,
        executor: Arc<ScriptedExecutor>,
        steps: mpsc::UnboundedSender<Step>,
    }

    impl Fixture {
        fn new() -> Self {
            Self::with_registry(Operations::new)
        }

        /// A fixture whose registry sends the frames of an operation to its owner only, and identifies the client of
        /// each connection to an event pipe as `identified` says, in the order of the connections.
        fn identifying(identified: Vec<anyhow::Result<Owner>>) -> Self {
            let identified = Mutex::new(identified.into_iter());
            let identify: IdentifyPipeClient =
                Arc::new(move |_pipe| identified.lock().next().expect("the test opens no other connection"));

            Self::with_registry(|executor| {
                Operations::protecting_agent_with_events_for_owner(executor, || Ok(None), identify)
            })
        }

        fn with_registry(
            registry: impl FnOnce(Arc<dyn CommandExecutor>) -> Operations<&'static str, &'static str>,
        ) -> Self {
            let (steps, receiver) = mpsc::unbounded_channel();
            let executor = Arc::new(ScriptedExecutor {
                contexts: Mutex::new(Vec::new()),
                steps: tokio::sync::Mutex::new(receiver),
            });
            let operations = registry(Arc::clone(&executor) as Arc<dyn CommandExecutor>);
            Self {
                operations,
                executor,
                steps,
            }
        }

        /// Starts an operation for `request`, which the registry must not hold yet.
        fn start(&self, caller: &Caller, request_id: &str, request: &Request) -> StartedOperation<&'static str> {
            match self.operations.start(caller, request_id, "request", request, "context") {
                Start::Started(started) => started,
                Start::Existing(existing) => panic!("the broker already held {existing:?}"),
            }
        }

        fn step(&self, step: Step) {
            self.steps.send(step).expect("the executor is gone");
        }

        /// Waits until the operation `operation_id` of `owner` has the status `status`, and returns its state.
        async fn wait_for(&self, owner: &Owner, operation_id: &str, status: Status) -> OperationState {
            self.wait_until(owner, operation_id, &format!("{status:?}"), |state| {
                state.status == status
            })
            .await
        }

        /// Waits until the state of the operation `operation_id` of `owner` is `expected`, and returns it.
        async fn wait_until(
            &self,
            owner: &Owner,
            operation_id: &str,
            description: &str,
            expected: impl Fn(&OperationState) -> bool,
        ) -> OperationState {
            let reached = async {
                loop {
                    let state = self.operations.status(owner, operation_id).expect("held operation");
                    if expected(&state) {
                        return state;
                    }
                    tokio::task::yield_now().await;
                }
            };
            tokio::time::timeout(Duration::from_secs(10), reached)
                .await
                .unwrap_or_else(|_| panic!("the operation never became {description}"))
        }

        /// The number of plans the executor was asked to run, once every task that can run has run.
        async fn executed_plans(&self) -> usize {
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
            self.executor.contexts.lock().len()
        }
    }

    fn caller(owner: Owner) -> Caller {
        Caller {
            owner,
            session_id: 3,
            display_name: r"CONTOSO\alice".to_owned(),
        }
    }

    fn alice() -> Caller {
        caller(Owner::new(&system_sid(), std::path::Path::new(r"C:\Tools\client.exe")))
    }

    fn at(seconds: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + seconds, 0).expect("timestamp")
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §operations
    #[tokio::test]
    async fn an_operation_starts_then_runs_then_completes_when_its_manager_exits_with_code_0() {
        let fixture = Fixture::new();
        let alice = alice();

        let started = fixture.start(&alice, "request-1", &winget_install());

        assert_eq!(started.status, Status::Starting);
        // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §status
        assert_eq!(
            fixture.operations.status(&alice.owner, &started.operation_id),
            Some(OperationState {
                status: Status::Starting,
                started_at: None,
                completed_at: None,
                exit_code: None,
                message: None,
            })
        );

        fixture.step(Step::Launch(at(5)));
        let running = fixture
            .wait_for(&alice.owner, &started.operation_id, Status::Running)
            .await;
        assert_eq!(running.started_at, Some(at(5)));
        assert_eq!((running.completed_at, running.exit_code), (None, None));

        let before_exit = Utc::now();
        fixture.step(Step::Exit(0));
        let completed = fixture
            .wait_for(&alice.owner, &started.operation_id, Status::Completed)
            .await;
        assert_eq!(completed.started_at, Some(at(5)));
        assert_eq!(completed.exit_code, Some(0));
        let completed_at = completed.completed_at.expect("completion time");
        assert!(
            before_exit <= completed_at && completed_at <= Utc::now(),
            "{completed_at}"
        );
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §operations
    #[tokio::test]
    async fn an_operation_fails_when_its_manager_exits_with_another_code() {
        let fixture = Fixture::new();
        let alice = alice();
        let started = fixture.start(&alice, "request-1", &winget_install());

        fixture.step(Step::Launch(at(5)));
        fixture.step(Step::Exit(-1978335212));

        let failed = fixture
            .wait_for(&alice.owner, &started.operation_id, Status::Failed)
            .await;
        // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §status
        assert_eq!(failed.exit_code, Some(-1978335212));
        assert_eq!(failed.started_at, Some(at(5)));
        assert!(failed.completed_at.is_some());
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §operations
    #[tokio::test]
    async fn an_operation_whose_manager_never_exits_on_its_own_fails_without_an_exit_code() {
        let fixture = Fixture::new();
        let alice = alice();
        let started = fixture.start(&alice, "request-1", &winget_install());

        fixture.step(Step::Fail("pre-operation command exited with code 1".to_owned()));

        let failed = fixture
            .wait_for(&alice.owner, &started.operation_id, Status::Failed)
            .await;
        // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §status
        assert_eq!((failed.started_at, failed.exit_code), (None, None));
        assert!(failed.completed_at.is_some());
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §status
    #[tokio::test]
    async fn a_message_is_at_most_2048_bytes() {
        let fixture = Fixture::new();
        let alice = alice();
        let started = fixture.start(&alice, "request-1", &winget_install());

        // 1500 characters of two bytes each.
        fixture.step(Step::Fail("é".repeat(1500)));

        let failed = fixture
            .wait_for(&alice.owner, &started.operation_id, Status::Failed)
            .await;
        let message = failed.message.expect("message");
        assert!(message.as_str().len() <= 2048, "{} bytes", message.as_str().len());
        // oracle: mutant an operation that ends with a long failure keeps no text, or a text that is not its start
        assert!(
            !message.as_str().is_empty() && "é".repeat(1500).starts_with(message.as_str()),
            "{}",
            message.as_str()
        );
    }

    // oracle: mutant running the plan as another user, in another session, or with a token the request did not ask for
    #[tokio::test]
    async fn the_executor_runs_the_plan_of_the_request_as_the_caller() {
        let fixture = Fixture::new();
        let caller = caller(Owner::new(
            &everyone_sid(),
            std::path::Path::new(r"C:\Tools\client.exe"),
        ));
        let mut request = winget_install();
        request.elevation = now_policy_eval::Elevation::Elevated;
        request.scope = Some(now_policy_eval::Scope::Machine);

        let started = fixture.start(&caller, "request-1", &request);
        fixture.step(Step::Exit(0));
        fixture
            .wait_for(&caller.owner, &started.operation_id, Status::Completed)
            .await;

        let contexts = fixture.executor.contexts.lock();
        let [context] = contexts.as_slice() else {
            panic!("the executor ran {} plans", contexts.len());
        };
        assert_eq!(context.command[..2], ["winget.exe", "install"]);
        assert_eq!(context.user_sid, everyone_sid());
        assert_eq!(context.session_id, 3);
        assert_eq!(context.elevation, now_policy_api::Elevation::Elevated);
        assert_eq!(context.token_elevation_check, TokenElevationCheck::Exact);
        // oracle: mutant giving the executor the rule of the 1.x routes, under which it refuses a name the plan kept
        assert_eq!(context.kill_process_names, KillProcessNames::Literal);
        // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §frame-order
        assert!(context.capture_output && context.event_sink.is_some());
    }

    /// The response to a request the broker already holds an operation for.
    fn replayed(start: Start<&'static str>) -> StartedOperation<&'static str> {
        match start {
            Start::Existing(Existing::Replayed(replayed)) => replayed,
            other => panic!("not a replay: {other:?}"),
        }
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §execute
    #[tokio::test]
    async fn an_equal_request_with_the_same_id_replays_the_first_response_with_the_current_status() {
        let fixture = Fixture::new();
        let alice = alice();
        let first = match fixture
            .operations
            .start(&alice, "request-1", "request", &winget_install(), "first context")
        {
            Start::Started(started) => started,
            Start::Existing(existing) => panic!("the broker already held {existing:?}"),
        };
        fixture.step(Step::Launch(at(5)));
        fixture
            .wait_for(&alice.owner, &first.operation_id, Status::Running)
            .await;

        // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §def-owner
        let same_owner = caller(Owner::new(&system_sid(), std::path::Path::new(r"c:\tools\CLIENT.EXE")));
        let expected = StartedOperation {
            status: Status::Running,
            ..first.clone()
        };
        assert_eq!(
            fixture.operations.existing(&same_owner.owner, "request-1", &"request"),
            Some(Existing::Replayed(expected.clone()))
        );
        assert_eq!(
            replayed(fixture.operations.start(
                &same_owner,
                "request-1",
                "request",
                &winget_install(),
                "second context"
            )),
            expected
        );

        // The broker starts nothing for a replay.
        fixture.step(Step::Exit(0));
        fixture
            .wait_for(&alice.owner, &first.operation_id, Status::Completed)
            .await;
        assert_eq!(fixture.executor.contexts.lock().len(), 1);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §execute
    #[tokio::test]
    async fn an_unequal_request_with_the_same_id_conflicts_and_starts_nothing() {
        let fixture = Fixture::new();
        let alice = alice();
        let first = fixture.start(&alice, "request-1", &winget_install());

        assert_eq!(
            fixture
                .operations
                .existing(&alice.owner, "request-1", &"another request"),
            Some(Existing::Conflict)
        );
        assert_eq!(
            fixture
                .operations
                .start(&alice, "request-1", "another request", &winget_install(), "context"),
            Start::Existing(Existing::Conflict)
        );

        // The conflicting request left the operation and its request as they were.
        assert_eq!(
            replayed(
                fixture
                    .operations
                    .start(&alice, "request-1", "request", &winget_install(), "context")
            )
            .operation_id,
            first.operation_id
        );
        fixture.step(Step::Exit(0));
        fixture
            .wait_for(&alice.owner, &first.operation_id, Status::Completed)
            .await;
        assert_eq!(fixture.executor.contexts.lock().len(), 1);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §execute
    #[tokio::test]
    async fn a_request_that_starts_no_operation_leaves_its_id_unused() {
        let fixture = Fixture::new();
        let alice = alice();

        // A request that ends before an operation starts, as a denied one does, only asks what the broker holds.
        assert_eq!(
            fixture
                .operations
                .existing(&alice.owner, "request-1", &"denied request"),
            None
        );

        let started = fixture
            .operations
            .start(&alice, "request-1", "allowed request", &winget_install(), "context");
        assert!(matches!(started, Start::Started(_)), "{started:?}");
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §execute
    #[tokio::test]
    async fn a_request_id_belongs_to_its_owner() {
        let fixture = Fixture::new();
        let alice = alice();
        let other_user = caller(Owner::new(
            &everyone_sid(),
            std::path::Path::new(r"C:\Tools\client.exe"),
        ));
        let other_program = caller(Owner::new(&system_sid(), std::path::Path::new(r"C:\Tools\other.exe")));

        let first = fixture.start(&alice, "request-1", &winget_install());

        for other in [&other_user, &other_program] {
            assert_eq!(
                fixture
                    .operations
                    .existing(&other.owner, "request-1", &"another request"),
                None
            );
            let second = fixture.start(other, "request-1", &winget_install());
            // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §operations
            assert_ne!(second.operation_id, first.operation_id);
        }
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §operations
    #[tokio::test]
    async fn the_operation_of_another_owner_is_one_the_broker_does_not_hold() {
        let fixture = Fixture::new();
        let alice = alice();
        let started = fixture.start(&alice, "request-1", &winget_install());

        for other in [
            Owner::new(&everyone_sid(), std::path::Path::new(r"C:\Tools\client.exe")),
            Owner::new(&system_sid(), std::path::Path::new(r"C:\Tools\other.exe")),
        ] {
            assert_eq!(fixture.operations.status(&other, &started.operation_id), None);
            assert_eq!(fixture.operations.cancel(&other, &started.operation_id), None);
        }
        assert_eq!(fixture.operations.status(&alice.owner, "op-unknown"), None);
        assert_eq!(fixture.operations.cancel(&alice.owner, "op-unknown"), None);

        // The cancel requests of the other owners did nothing to the operation.
        let state = fixture.operations.status(&alice.owner, &started.operation_id);
        assert_eq!(state.map(|state| state.status), Some(Status::Starting));
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §cancel
    #[tokio::test]
    async fn a_cancel_request_makes_an_operation_canceling_until_the_broker_has_stopped_it() {
        let fixture = Fixture::new();
        let alice = alice();
        let started = fixture.start(&alice, "request-1", &winget_install());
        fixture.step(Step::Launch(at(5)));
        fixture
            .wait_for(&alice.owner, &started.operation_id, Status::Running)
            .await;
        fixture.step(Step::RunUntilCanceled);

        assert_eq!(
            fixture.operations.cancel(&alice.owner, &started.operation_id),
            Some(Status::Canceling)
        );
        let canceling = fixture.operations.status(&alice.owner, &started.operation_id);
        assert_eq!(canceling.map(|state| state.status), Some(Status::Canceling));
        // Sending the cancel request again has no other effect.
        assert_eq!(
            fixture.operations.cancel(&alice.owner, &started.operation_id),
            Some(Status::Canceling)
        );

        let canceled = fixture
            .wait_for(&alice.owner, &started.operation_id, Status::Canceled)
            .await;
        // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §status
        assert_eq!((canceled.started_at, canceled.exit_code), (Some(at(5)), None));
        assert!(canceled.completed_at.is_some());
        assert_eq!(
            fixture.operations.cancel(&alice.owner, &started.operation_id),
            Some(Status::Canceled)
        );
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §operations
    #[tokio::test]
    async fn a_canceling_operation_never_becomes_running_and_ends_as_the_exit_of_its_manager_decides() {
        let fixture = Fixture::new();
        let alice = alice();
        let started = fixture.start(&alice, "request-1", &winget_install());

        assert_eq!(
            fixture.operations.cancel(&alice.owner, &started.operation_id),
            Some(Status::Canceling)
        );
        // The manager process was launched before the broker could stop the operation.
        fixture.step(Step::Launch(at(5)));
        let launched = fixture
            .wait_until(&alice.owner, &started.operation_id, "launched", |state| {
                state.started_at.is_some()
            })
            .await;
        assert_eq!(launched.status, Status::Canceling);

        // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §cancel
        fixture.step(Step::Exit(3));
        let failed = fixture
            .wait_for(&alice.owner, &started.operation_id, Status::Failed)
            .await;
        assert_eq!(failed.exit_code, Some(3));
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §cancel
    #[tokio::test]
    async fn a_cancel_request_for_an_ended_operation_returns_its_terminal_status_and_changes_nothing() {
        let fixture = Fixture::new();
        let alice = alice();
        let started = fixture.start(&alice, "request-1", &winget_install());
        fixture.step(Step::Exit(0));
        let completed = fixture
            .wait_for(&alice.owner, &started.operation_id, Status::Completed)
            .await;

        assert_eq!(
            fixture.operations.cancel(&alice.owner, &started.operation_id),
            Some(Status::Completed)
        );
        assert_eq!(
            fixture.operations.status(&alice.owner, &started.operation_id),
            Some(completed)
        );
    }

    /// Checks that the operation `started` of `caller` ended `Failed` without running a step.
    async fn assert_failed_without_a_step(
        fixture: &Fixture,
        caller: &Caller,
        started: &StartedOperation<&'static str>,
    ) {
        assert_eq!(started.status, Status::Failed);
        let state = fixture
            .operations
            .status(&caller.owner, &started.operation_id)
            .expect("held operation");
        assert_eq!(state.status, Status::Failed);
        // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §status
        assert_eq!((state.started_at, state.exit_code), (None, None));
        assert!(state.completed_at.is_some());
        assert_eq!(fixture.executed_plans().await, 0);
    }

    // Such a request is `NotRunnable`, and "the broker runs nothing for the request" even when one gets an operation.
    // An operation with `PrePostCommands` whose token would be elevated "runs no step and ends `Failed`".
    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §not-runnable
    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §operations
    #[tokio::test]
    async fn pre_post_commands_for_an_elevated_run_end_the_operation_failed_without_a_step() {
        use now_policy_eval::{Elevation, PrePostCommands};

        for (name, commands) in [
            (
                "pre",
                PrePostCommands {
                    pre: Some("echo before".to_owned()),
                    post: None,
                },
            ),
            (
                "post",
                PrePostCommands {
                    pre: None,
                    post: Some("echo after".to_owned()),
                },
            ),
        ] {
            let fixture = Fixture::new();
            let alice = alice();
            let mut request = winget_install();
            request.elevation = Elevation::Elevated;
            request.opt_ins.pre_post_commands = Some(commands);

            let started = fixture.start(&alice, name, &request);

            assert_failed_without_a_step(&fixture, &alice, &started).await;
        }
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §operations
    #[tokio::test]
    async fn an_update_from_a_recorded_source_the_broker_has_not_read_ends_failed_without_a_step() {
        for request in super::super::plan::tests::updates_from_a_recorded_source() {
            let fixture = Fixture::new();
            let alice = alice();

            let started = fixture.start(&alice, request.manager.as_str(), &request);

            assert_failed_without_a_step(&fixture, &alice, &started).await;
        }
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §execute
    #[tokio::test]
    async fn an_operation_that_ended_without_a_step_is_an_operation_its_request_replays() {
        let fixture = Fixture::new();
        let alice = alice();
        let [request, _] = super::super::plan::tests::updates_from_a_recorded_source();
        let started = fixture.start(&alice, "request-1", &request);

        assert_eq!(
            replayed(
                fixture
                    .operations
                    .start(&alice, "request-1", "request", &request, "context")
            ),
            started
        );
        assert_eq!(
            fixture.operations.cancel(&alice.owner, &started.operation_id),
            Some(Status::Failed)
        );
    }

    /// A caller whose user is the one running the tests, which is the only one they can open an event pipe as.
    fn current_user() -> Caller {
        use win_api_wrappers::process::Process;
        use windows::Win32::Security::TOKEN_QUERY;

        let current_user = Process::current_process()
            .token(TOKEN_QUERY)
            .expect("open current process token")
            .sid_and_attributes()
            .expect("query token user SID")
            .sid;
        caller(Owner::new(&current_user, std::path::Path::new(r"C:\Tools\client.exe")))
    }

    /// Reads the next `N` bytes of the event channel `client` is connected to.
    async fn read_frames<const N: usize>(client: &mut tokio::net::windows::named_pipe::NamedPipeClient) -> [u8; N] {
        use tokio::io::AsyncReadExt as _;

        let mut frames = [0u8; N];
        tokio::time::timeout(Duration::from_secs(10), client.read_exact(&mut frames))
            .await
            .expect("the frames in time")
            .expect("the frames");
        frames
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §frames
    #[tokio::test]
    async fn the_event_channel_of_an_operation_announces_version_2_0_and_tells_each_status_change() {
        let fixture = Fixture::new();
        let caller = current_user();

        let started = fixture.start(&caller, "request-1", &winget_install());

        let pipe = started.event_pipe.expect("event pipe");
        // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §execute
        assert!(
            (1..=256).contains(&pipe.len())
                && pipe
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')),
            "{pipe}"
        );
        let mut client = tokio::net::windows::named_pipe::ClientOptions::new()
            .write(false)
            .open(format!(r"\\.\pipe\{pipe}"))
            .expect("connect to the event channel pipe");
        fixture.step(Step::Launch(at(5)));
        fixture.step(Step::Exit(0));
        let frames: [u8; 28] = read_frames(&mut client).await;

        // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §frame-order
        assert_eq!(
            frames,
            [
                0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, // HELLO, version 2.0.
                0x00, 0x00, 0x00, 0x00, 0x01, 0x00, // STATUS_UPDATED, for `Running`.
                0x00, 0x00, 0x00, 0x00, 0x01, 0x00, // STATUS_UPDATED, for `Completed`.
                0x00, 0x00, 0x00, 0x00, 0x02, 0x00, // FINISH.
            ]
        );
    }

    // The channel closes "when no connection it serves has opened 60 seconds after the operation's status became
    // terminal", so a connection that opens sooner is served.
    // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.wire.md §event-channel
    #[tokio::test]
    async fn a_client_that_connects_after_its_operation_ended_reads_the_frames_of_the_operation() {
        let fixture = Fixture::new();
        let caller = current_user();
        let started = fixture.start(&caller, "request-1", &winget_install());
        let pipe = started.event_pipe.as_deref().expect("event pipe");

        fixture.step(Step::Exit(0));
        fixture
            .wait_for(&caller.owner, &started.operation_id, Status::Completed)
            .await;
        let mut client = tokio::net::windows::named_pipe::ClientOptions::new()
            .write(false)
            .open(format!(r"\\.\pipe\{pipe}"))
            .expect("connect to the event channel pipe");

        // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.wire.md §frame-order
        assert_eq!(
            read_frames(&mut client).await,
            [
                0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, // HELLO, version 2.0.
                0x00, 0x00, 0x00, 0x00, 0x01, 0x00, // STATUS_UPDATED, for `Completed`.
                0x00, 0x00, 0x00, 0x00, 0x02, 0x00, // FINISH.
            ]
        );
    }

    // An operation whose manager process did not exit with code 0 and that no cancel request ended "ended otherwise".
    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §operations
    #[tokio::test]
    async fn an_operation_whose_steps_stop_without_an_end_fails_and_is_held_no_longer_than_another() {
        let fixture = Fixture::new();
        let caller = current_user();
        let started = fixture.start(&caller, "request-1", &winget_install());
        let pipe = started.event_pipe.as_deref().expect("event pipe");
        let mut client = tokio::net::windows::named_pipe::ClientOptions::new()
            .write(false)
            .open(format!(r"\\.\pipe\{pipe}"))
            .expect("connect to the event channel pipe");

        fixture.step(Step::Panic);

        let failed = fixture
            .wait_for(&caller.owner, &started.operation_id, Status::Failed)
            .await;
        // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §status
        assert_eq!((failed.started_at, failed.exit_code), (None, None));
        assert!(failed.completed_at.is_some());
        // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §frame-order
        assert_eq!(
            read_frames(&mut client).await,
            [
                0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, // HELLO, version 2.0.
                0x00, 0x00, 0x00, 0x00, 0x01, 0x00, // STATUS_UPDATED, for `Failed`.
                0x00, 0x00, 0x00, 0x00, 0x02, 0x00, // FINISH.
            ]
        );

        // The contract states only the least time an ended operation is held, so the time itself is the broker's.
        let after = Instant::now();
        fixture.operations.evict_expired(after + RETENTION);
        assert_eq!(fixture.operations.status(&caller.owner, &started.operation_id), None);
        assert_eq!(
            fixture.operations.existing(&caller.owner, "request-1", &"request"),
            None
        );
    }

    /// Whether the registry of `fixture` holds the sender of the event channel of the operation `operation_id`.
    fn holds_event_sender(fixture: &Fixture, operation_id: &str) -> bool {
        let state = fixture.operations.inner.state.lock();
        let record = state.operations.get(operation_id).expect("held operation");
        record.events.is_some()
    }

    // oracle: mutant keeping the sender of the event channel of an ended operation for as long as the broker holds the operation
    #[tokio::test]
    async fn an_ended_operation_releases_the_sender_of_its_event_channel() {
        let fixture = Fixture::new();
        let alice = alice();
        let started = fixture.start(&alice, "request-1", &winget_install());
        // The operation has a channel, whose sender the registry holds while the operation may still change.
        assert!(started.event_pipe.is_some());
        assert!(holds_event_sender(&fixture, &started.operation_id));

        fixture.step(Step::Exit(0));
        fixture
            .wait_for(&alice.owner, &started.operation_id, Status::Completed)
            .await;

        assert!(!holds_event_sender(&fixture, &started.operation_id));
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §operations
    #[tokio::test]
    async fn an_ended_operation_is_held_for_300_seconds() {
        let fixture = Fixture::new();
        let alice = alice();
        let before = Instant::now();
        let ended = fixture.start(&alice, "request-1", &winget_install());
        fixture.step(Step::Exit(0));
        fixture
            .wait_for(&alice.owner, &ended.operation_id, Status::Completed)
            .await;
        let running = fixture.start(&alice, "request-2", &winget_install());
        let after = Instant::now();

        // The operation ended after `before`, so less than 300 seconds have passed since.
        fixture
            .operations
            .evict_expired(before + Duration::from_secs(300) - Duration::from_nanos(1));
        assert!(fixture.operations.status(&alice.owner, &ended.operation_id).is_some());
        assert_eq!(
            replayed(
                fixture
                    .operations
                    .start(&alice, "request-1", "request", &winget_install(), "context")
            )
            .operation_id,
            ended.operation_id
        );

        // An operation that has not ended is held however long it runs.
        fixture.operations.evict_expired(after + Duration::from_secs(86_400));
        assert!(fixture.operations.status(&alice.owner, &running.operation_id).is_some());
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §operations
    #[tokio::test]
    async fn an_operation_the_broker_no_longer_holds_frees_its_request_id() {
        let fixture = Fixture::new();
        let alice = alice();
        let first = fixture.start(&alice, "request-1", &winget_install());
        fixture.step(Step::Exit(0));
        fixture
            .wait_for(&alice.owner, &first.operation_id, Status::Completed)
            .await;
        let after = Instant::now();

        // The contract states only the least time an ended operation is held, so the time itself is the broker's.
        fixture.operations.evict_expired(after + RETENTION);

        assert_eq!(fixture.operations.status(&alice.owner, &first.operation_id), None);
        assert_eq!(fixture.operations.existing(&alice.owner, "request-1", &"request"), None);
        // An unequal request with the id starts an operation instead of conflicting.
        let second = fixture
            .operations
            .start(&alice, "request-1", "another request", &winget_install(), "context");
        assert!(
            matches!(&second, Start::Started(started) if started.operation_id != first.operation_id),
            "{second:?}"
        );
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §event-channel
    #[tokio::test]
    async fn a_channel_for_the_owner_sends_its_frames_to_the_process_identified_as_the_owner_and_to_no_other() {
        use crate::event_channel::pipe_tests::{bytes_of_a_closed_connection, connect};

        let caller = current_user();
        let user = caller.owner.user_sid();
        let fixture = Fixture::identifying(vec![
            // Another executable run by the user of the owner.
            Ok(Owner::new(user, std::path::Path::new(r"C:\Tools\other.exe"))),
            // The executable of the owner run by another user.
            Ok(Owner::new(
                &everyone_sid(),
                std::path::Path::new(r"C:\Tools\client.exe"),
            )),
            // A process the broker does not authenticate.
            Err(anyhow!("the process has no signature the broker accepts")),
            // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §def-owner
            // The owner, whose path is equal ignoring case.
            Ok(Owner::new(user, std::path::Path::new(r"c:\tools\CLIENT.EXE"))),
        ]);
        let started = fixture.start(&caller, "request-1", &winget_install());
        let pipe = started.event_pipe.as_deref().expect("event pipe");
        fixture.step(Step::Exit(0));
        fixture
            .wait_for(&caller.owner, &started.operation_id, Status::Completed)
            .await;

        for refused in ["another executable", "another user", "an unauthenticated process"] {
            assert_eq!(bytes_of_a_closed_connection(pipe).await, [0u8; 0], "{refused}");
        }
        let mut owner = connect(pipe).await;

        // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §frame-order
        assert_eq!(
            read_frames(&mut owner).await,
            [
                0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, // HELLO, version 2.0.
                0x00, 0x00, 0x00, 0x00, 0x01, 0x00, // STATUS_UPDATED, for `Completed`.
                0x00, 0x00, 0x00, 0x00, 0x02, 0x00, // FINISH.
            ]
        );
    }
}
