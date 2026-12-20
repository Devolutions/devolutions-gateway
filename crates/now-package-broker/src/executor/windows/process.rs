//! Process creation helpers for Windows execution.

use std::collections::HashMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use chrono::Utc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};
use win_api_wrappers::handle::Handle;
use win_api_wrappers::process::{self, StartupInfo};
use win_api_wrappers::thread::{ThreadAttributeList, ThreadAttributeType};
use win_api_wrappers::token::Token;
use win_api_wrappers::utils::{self, CommandLine, Pipe, WideString};
use windows::Win32::Foundation::{HANDLE, HANDLE_FLAG_INHERIT, HANDLE_FLAGS, SetHandleInformation, WAIT_TIMEOUT};
use windows::Win32::System::Pipes::PeekNamedPipe;
use windows::Win32::System::Threading::{
    CREATE_NEW_CONSOLE, CREATE_NEW_PROCESS_GROUP, CREATE_SUSPENDED, NORMAL_PRIORITY_CLASS, PROCESS_CREATION_FLAGS,
    STARTF_USESHOWWINDOW, STARTF_USESTDHANDLES,
};
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

use super::elevated_env::ElevatedEnvironment;
use super::plan_job::PlanJob;
use super::user_env::UserEnv;
use crate::event_channel::{OperationEventSink, OutputStream};
use crate::executor::{
    ExecutionOutput, MAX_CAPTURED_OUTPUT_BYTES, OperationCanceled, ProcessStartedCallback, tail_utf8,
};
use crate::operation_tracker::OperationTracker;
use crate::policy_security;

/// How long a canceled process is given to exit after the graceful console
/// ctrl event before it is forcefully terminated.
pub(super) const CANCEL_GRACE_PERIOD: Duration = Duration::from_secs(60);

/// Granularity of the wait loop used to observe cancellation requests.
const WAIT_SLICE_MS: u32 = 500;

/// Output capture configuration for [`create_process`].
#[derive(Clone, Copy)]
pub(super) struct OutputCapture<'a> {
    /// Whether the child's stdout/stderr are redirected and captured at all.
    pub(super) enabled: bool,
    /// Event sink receiving raw output chunks as they arrive (when capturing).
    pub(super) event_sink: Option<&'a OperationEventSink>,
}

impl<'a> OutputCapture<'a> {
    pub(super) fn disabled() -> Self {
        Self {
            enabled: false,
            event_sink: None,
        }
    }

    pub(super) fn new(enabled: bool, event_sink: Option<&'a OperationEventSink>) -> Self {
        Self {
            enabled,
            event_sink: if enabled { event_sink } else { None },
        }
    }
}

/// Whether a process runs with an elevated token, and the environment block it gets.
#[derive(Clone, Copy)]
pub(super) enum ChildEnvironment<'a> {
    /// The process runs with the user's standard token and gets the user's own environment, loaded when the process is created.
    User,
    /// The process runs with an elevated token, so its executable must be one only administrators can change, and it gets this fixed environment.
    Elevated(&'a ElevatedEnvironment),
}

/// Create a process under the given token and wait for exit.
///
/// This is the unified process-creation path used by both SYSTEM and current-user modes.
/// The process always runs with no visible window (`STARTF_USESHOWWINDOW` + `SW_HIDE`, the
/// same approach `devolutions-session` uses). When `capture` is true, the child's
/// stdout and stderr are redirected into two separate pipes; raw chunks are forwarded to
/// `event_sink` (when present) as they arrive, and a tail-truncated combined copy is
/// returned in [`ExecutionOutput`] (limited to
/// [`crate::executor::MAX_CAPTURED_OUTPUT_BYTES`]); otherwise no output is captured.
///
/// Returns the process exit code and (when captured) its output.
///
/// A process whose token is elevated must be given [`ChildEnvironment::Elevated`], so that it never inherits variables the user controls.
///
/// When `cancel` is provided and fires while the process is running, the process is
/// stopped (gracefully first, forcefully after [`CANCEL_GRACE_PERIOD`]) and an error
/// chain containing [`OperationCanceled`] is returned.
///
/// With a `job`, the process enters the job before it runs any code, so its descendants belong to the job too.
/// Cancellation and the operation timeout then end the whole job, not only this process.
/// A process that can't enter the job is ended and the call fails.
#[allow(clippy::cast_possible_wrap)]
#[expect(
    clippy::too_many_arguments,
    reason = "each argument is an independent aspect of one spawn, and the callers pass them by name; grouping them would only move the list"
)]
pub(super) fn create_process(
    token: &Token,
    command: &[String],
    session_id: u32,
    capture: OutputCapture<'_>,
    environment: ChildEnvironment<'_>,
    process_started: Option<ProcessStartedCallback>,
    cancel: Option<&CancellationToken>,
    job: Option<&PlanJob>,
) -> anyhow::Result<ExecutionOutput> {
    let requires_elevation = matches!(environment, ChildEnvironment::Elevated(_));

    // SECURITY: An elevated process that inherits the user's environment loads code the user chose, such as a .NET profiler or startup hook, or PowerShell modules from the user's folders.
    // UNTESTED: A standard plan run with an elevated token is refused here, as `run_plan` already refuses it.
    // Tests can't obtain an elevated token; check with a broker started from an elevated shell in user mode.
    if !requires_elevation && token.is_elevated().context("failed to query process token elevation")? {
        bail!("an elevated process must not be created with the user's environment");
    }

    // Reject an already-canceled token before any setup or spawn so a cancellation arriving between plan stages never launches the next command.
    // A cancellation arriving after this check is caught by the check just before the spawn, or else by the wait loop below.
    if let Some(cancel) = cancel
        && cancel.is_cancelled()
    {
        return Err(anyhow::Error::new(OperationCanceled));
    }

    let event_sink = capture.event_sink;
    let capture = capture.enabled;
    let cmd_line = CommandLine::new(command.to_vec());

    debug!(session_id, capture, "Building process creation parameters");

    // Resolve the executable using the user's environment PATH.
    // CreateProcessAsUserW searches the CALLING process's PATH (SYSTEM) to find the
    // executable, not the child's environment block. Since tools like winget.exe live
    // in per-user directories (e.g. %LOCALAPPDATA%\Microsoft\WindowsApps), we must
    // resolve the full path ourselves using the user's environment.
    let user_vars = utils::environment_block(Some(token), false).context("failed to load user environment block")?;
    let user_env = UserEnv::for_user(&user_vars, token)?;

    let exe_name = command.first().context("empty command")?;
    // `_exe_guard` keeps the executable opened as the target user pinned (and, when
    // elevation is required, verified) until this function returns, i.e. after the spawned
    // process has finished. The service account only launches the guard's final local path.
    let (resolved_exe, _exe_guard) = match job {
        // A plan with a job is a LocalSystem Chocolatey plan, which holds the turn of such plans, so another process that holds up the open, for example with an oplock on `cmd.exe`, which every user can read, must refuse the plan rather than keep later plans waiting.
        // UNTESTED: The bound ends the wait only when `CancelSynchronousIo` reaches it, which held in every isolated run of its oplock test but not under the full suite's load, where the cancellation waited for the oplock's release; DGW-538 tracks giving up on a wait that can't be interrupted.
        // The process creation's own open of the executable isn't held up, since Windows grants the oplocks that make an open wait only on a file nobody else has open, and the guard stays open until the process exists.
        // When changing this, run `opening_the_executable_of_a_plan_with_a_job_returns_when_canceled` alone, and check that the guard is taken before the process is created and kept until then.
        Some(_) => {
            let never_canceled = CancellationToken::new();
            super::interruptible::run_interruptible(
                "open-local-system-executable",
                || format!("opening the executable '{exe_name}' of the LocalSystem Chocolatey run"),
                cancel.unwrap_or(&never_canceled),
                super::LOCAL_SYSTEM_CHECK_DEADLINE,
                |_| resolve_executable(exe_name, &user_env, requires_elevation),
            )?
        }
        None => resolve_executable(exe_name, &user_env, requires_elevation)?,
    };

    info!(
        exe = %resolved_exe.display(),
        "Resolved executable path from user environment"
    );

    // The window is always hidden. `WinSta0\Default` keeps the process on the interactive
    // desktop; `SW_HIDE` keeps any console it allocates invisible.
    let mut startup_info = StartupInfo {
        desktop: WideString::from("WinSta0\\Default"),
        flags: STARTF_USESHOWWINDOW,
        show_window: u16::try_from(SW_HIDE.0).expect("SW_HIDE fits into u16"),
        ..Default::default()
    };

    // Capture pipes are only set up when requested. They must be kept alive through
    // process creation, and the child's ends closed afterwards so the reader sees EOF.
    //
    // The read ends are never inheritable.
    // The child's ends are inheritable only during the window described at `CaptureSpawn::begin`.
    let strict_sink = event_sink.filter(|sink| sink.is_strict());
    let strict_capture = capture && strict_sink.is_some();
    let (stdout_read, stderr_read, held_write_ends, held_stdin_read) = if capture {
        let CapturePipes {
            stdout_read,
            stdout_write,
            stderr_read,
            stderr_write,
            stdin_read,
        } = CapturePipes::new()?;

        startup_info.flags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
        startup_info.std_input = stdin_read.handle.raw();
        startup_info.std_output = stdout_write.handle.raw();
        startup_info.std_error = stderr_write.handle.raw();

        (
            Some(stdout_read),
            Some(stderr_read),
            Some((stdout_write, stderr_write)),
            Some(stdin_read),
        )
    } else {
        (None, None, None, None)
    };

    // `CREATE_NEW_PROCESS_GROUP` makes the child's PID a process group ID so a
    // console ctrl event can later target the whole group for graceful cancellation.
    // A process that goes into a job starts suspended, so that it enters the job before it runs any code.
    //
    // UNTESTED: The process enters the job before it runs any code.
    // A process that ran first could start a child that outlives the plan outside the job, and the plan would neither wait for it nor end it.
    // A test can't tell: the assignment wins the race against the startup of the processes the tests use even without `CREATE_SUSPENDED`.
    // When changing this, check that the flag is set whenever a job is given and that the thread is resumed only after the assignment.
    let creation_flags = CREATE_NEW_CONSOLE
        | CREATE_NEW_PROCESS_GROUP
        | NORMAL_PRIORITY_CLASS
        | if job.is_some() {
            CREATE_SUSPENDED
        } else {
            PROCESS_CREATION_FLAGS(0)
        };

    debug!("Calling process::create_process_as_user");

    // The ignored test `local_system_captures_a_child_spawned_into_a_user_session`, which CI runs as LocalSystem, covers a capturing spawn from session 0 into a user's session.
    // It spawns with the session token directly, so the token elevation checks in `run_plan` are not part of it.
    //
    // Restrict inheritance to the child's three std handles, for as short a window as possible.
    // The guard is dropped, clearing the inherit flags, right after creation.
    let capture_spawn = match (&held_write_ends, &held_stdin_read) {
        (Some((out_write, err_write)), Some(in_read)) => Some(
            CaptureSpawn::begin(
                [&in_read.handle, &out_write.handle, &err_write.handle],
                &mut startup_info,
            )
            .context("failed to restrict handle inheritance for the output capture")?,
        ),
        _ => None,
    };

    // Taking the capture lock can wait for another spawn's process creation.
    // A cancellation that arrived during that wait must not launch the command, which could already start an installer.
    // The check at the top of this function cannot see it.
    // Dropping the guard on this path clears the inherit flags as usual.
    if let Some(cancel) = cancel
        && cancel.is_cancelled()
    {
        return Err(anyhow::Error::new(OperationCanceled));
    }

    // App Installer is registered for the requester, not the service. Open the image
    // in the same security context as the child, without inheriting the user's environment.
    let winget_user = if requires_elevation && super::executable_is(command, "winget.exe") {
        Some(crate::impersonation::ThreadImpersonation::enter(token)?)
    } else {
        None
    };
    let spawn_result = process::create_process_as_user(
        Some(token),
        Some(&resolved_exe),
        Some(&cmd_line),
        None,
        None,
        // A handle list requires inheritance, and a capturing spawn always has one.
        capture_spawn.is_some(),
        creation_flags,
        Some(environment_block(environment, &user_vars)),
        None,
        &mut startup_info,
    );
    drop(winget_user);
    drop(capture_spawn);

    let process_info = match spawn_result {
        Ok(info) => info,
        Err(error) => {
            error!(
                error = format!("{error:#}"),
                exe = %resolved_exe.display(),
                session_id,
                "create_process_as_user failed"
            );
            return Err(error).with_context(|| {
                format!(
                    "CreateProcessAsUserW failed for '{}' (session {})",
                    resolved_exe.display(),
                    session_id
                )
            });
        }
    };
    if let Some(job) = job {
        start_in_job(job, &process_info)?;
    }
    let started_at = Utc::now();
    if let Some(process_started) = process_started {
        process_started(started_at);
    }

    // Close our copies of the child's handles so the read ends observe EOF on exit.
    drop(held_write_ends);
    drop(held_stdin_read);

    info!(
        session_id,
        pid = process_info.process_id,
        capture,
        "Process spawned, waiting for exit"
    );

    // Drain each pipe on a separate thread so a child producing more output than a pipe
    // buffer can hold does not deadlock against our wait-for-exit. Chunks are forwarded
    // to the event sink as they arrive; a bounded tail is kept for diagnostics.
    //
    // The guard marks the stream incomplete on every exit path that does not confirm both
    // readers drained their pipe to EOF (early `?` returns, panics, reader failures).
    let mut completeness = CompletenessGuard::new(event_sink);
    if strict_capture && !STRICT_CAPTURE_COMPLETION_TRUSTED {
        warn!(
            session_id,
            "Strict output capture cannot be proven complete; the event stream will end without Finish"
        );
        completeness.mark_now();
    }
    // Strict sinks and plans with a job use polling readers that can be stopped, since a descendant that inherited a write end can otherwise keep a blocking read pending after the child exited.
    // A plan with a job is a LocalSystem Chocolatey plan, which holds the lock that runs one such plan at a time, and usually the machine `TEMP` cleanup folders, until it ends, so a process it leaves running must not keep it waiting for output.
    // The stopped readers close the read ends, so that process's later writes to its output fail and aren't captured.
    let bounded_drain = strict_sink.is_some() || job.is_some();
    let reader_stop = ReaderStop::default();
    let _stop_on_drop = StopOnDrop(reader_stop.clone());
    let stdout_reader = stdout_read.map(|pipe| {
        spawn_output_reader(
            pipe,
            event_sink.cloned(),
            OutputStream::Stdout,
            bounded_drain.then(|| reader_stop.clone()),
        )
    });
    let stderr_reader = stderr_read.map(|pipe| {
        spawn_output_reader(
            pipe,
            event_sink.cloned(),
            OutputStream::Stderr,
            bounded_drain.then(|| reader_stop.clone()),
        )
    });

    let deadline = Instant::now() + OperationTracker::operation_timeout();
    // Whenever the loop breaks, the process has exited or was terminated.
    // The readers then reach EOF unless a descendant retains a write end, a wait that strict sinks and plans with a job bound below.
    let outcome = loop {
        if let Some(cancel) = cancel
            && cancel.is_cancelled()
        {
            stop_canceled_process(&process_info, session_id, job)?;
            break WaitOutcome::Canceled;
        }

        if process_info
            .process
            .wait(Some(WAIT_SLICE_MS))
            .context("failed to wait for process")?
            != WAIT_TIMEOUT
        {
            break WaitOutcome::Exited;
        }

        if Instant::now() >= deadline {
            warn!(
                session_id,
                pid = process_info.process_id,
                "Process timed out; terminating"
            );
            // UNTESTED: The operation timeout ends the whole job of a plan that has one, and only the root process of a plan without one.
            // The timeout is a constant that tests can't shorten, so no test reaches this branch; check that the two arms stay in step with `stop_canceled_process`, which ends the job for cancellation.
            match job {
                Some(job) => job
                    .terminate()
                    .context("failed to terminate the timed-out plan's job")?,
                None => process_info
                    .process
                    .terminate(1)
                    .context("failed to terminate timed-out process")?,
            }
            let _ = process_info.process.wait(None);
            break WaitOutcome::TimedOut;
        }
    };

    // Join the reader threads on every outcome so they are never left detached.
    // UNTESTED: Only a plan with a job whose process exited on its own lets a cancellation end the drain early, so that its job, which the cancellation ends right after, doesn't keep running for the rest of the drain.
    // Without a job, the cancellation has nothing left to end, and on a cancellation or a timeout the process, or the plan's job, is already ended, so the readers reach EOF unless a descendant outside a job keeps a write end; ending the drain at once in these cases would drop output still in the pipes.
    // No test checks which runs pass the cancellation on; when changing this, check a cancellation after the exit with and without a job, and one that stops the process.
    let drain = bounded_drain.then_some(PostExitDrain {
        stop: &reader_stop,
        sink: event_sink,
        timeout: POST_EXIT_DRAIN_TIMEOUT,
        cancel: cancel.filter(|_| job.is_some() && matches!(outcome, WaitOutcome::Exited)),
    });
    let (stdout_tail, stderr_tail) = drain_readers(stdout_reader, stderr_reader, drain);
    let readers_complete =
        stdout_tail.as_ref().is_none_or(|r| r.complete) && stderr_tail.as_ref().is_none_or(|r| r.complete);
    if readers_complete {
        completeness.disarm();
    } else if strict_sink.is_some() {
        warn!(
            session_id,
            "Output capture was incomplete; the event stream will end without Finish"
        );
    }
    let stdout = combined_output_tail(stdout_tail.map(|r| r.tail), stderr_tail.map(|r| r.tail));

    match outcome {
        WaitOutcome::Canceled => Err(anyhow::Error::new(OperationCanceled)),
        WaitOutcome::TimedOut => bail!(
            "operation timed out after {} seconds",
            OperationTracker::operation_timeout().as_secs()
        ),
        WaitOutcome::Exited => {
            let exit_code = process_info
                .process
                .exit_code()
                .context("failed to get process exit code")?;

            Ok(ExecutionOutput {
                exit_code: exit_code as i32,
                stdout,
                started_at: Some(started_at),
            })
        }
    }
}

/// Returns the environment block of a process created with `environment`, given the user's own `user_vars`.
fn environment_block<'a>(
    environment: ChildEnvironment<'a>,
    user_vars: &'a HashMap<String, String>,
) -> &'a HashMap<String, String> {
    match environment {
        ChildEnvironment::User => user_vars,
        ChildEnvironment::Elevated(elevated) => elevated.vars(),
    }
}

/// How the wait loop in [`create_process`] concluded.
enum WaitOutcome {
    /// The process exited on its own.
    Exited,
    /// The operation was canceled and the process was stopped.
    Canceled,
    /// The operation timeout elapsed and the process was terminated.
    TimedOut,
}

/// Whether strict output capture may report a stream as complete.
///
/// `CaptureSpawn` keeps the broker's read ends and unrelated handles out of the child, but
/// the child's own pipe ends are inheritable between `begin` and `Drop`, and the Agent
/// process creates other children with unrestricted handle inheritance that no lock held
/// here can exclude. Such a child could inherit a write end, inject output, or hold the pipe
/// open. Until that cross-spawn window is closed, strict sinks never receive `Finish` for
/// captured output.
const STRICT_CAPTURE_COMPLETION_TRUSTED: bool = false;

/// Serializes the inheritable window of capturing spawns against each other.
///
/// With the window serialized, at most one spawn's three child ends are inheritable at any moment.
/// That limits what a child created elsewhere in the process with unrestricted inheritance can take.
/// Concurrent capturing spawns cannot inherit each other's ends anyway, because each passes a handle list.
static CAPTURE_SPAWN_LOCK: Mutex<()> = Mutex::new(());

/// Holds off capturing spawns, so that a process created with unrestricted inheritance meanwhile inherits none of their ends.
pub(crate) fn lock_capture_spawns() -> std::sync::MutexGuard<'static, ()> {
    CAPTURE_SPAWN_LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The pipes of one captured child: the broker's read ends and the child's ends.
///
/// Every end is non-inheritable.
/// [`CaptureSpawn`] makes the child's ends inheritable for the spawn only.
/// The stdin pipe's write end is closed at creation so the child reads EOF.
struct CapturePipes {
    stdout_read: Pipe,
    stdout_write: Pipe,
    stderr_read: Pipe,
    stderr_write: Pipe,
    stdin_read: Pipe,
}

impl CapturePipes {
    fn new() -> anyhow::Result<Self> {
        let (stdout_read, stdout_write) =
            Pipe::new_anonymous(None, 0).context("failed to create stdout capture pipe")?;
        let (stderr_read, stderr_write) =
            Pipe::new_anonymous(None, 0).context("failed to create stderr capture pipe")?;
        let (stdin_read, stdin_write) = Pipe::new_anonymous(None, 0).context("failed to create stdin pipe")?;
        drop(stdin_write);

        Ok(Self {
            stdout_read,
            stdout_write,
            stderr_read,
            stderr_write,
            stdin_read,
        })
    }
}

/// Restricts a capturing spawn to the child's three std handles.
///
/// The handles are made inheritable only for the lifetime of this value.
/// `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` ensures no other inheritable handle of the process reaches the child.
struct CaptureSpawn {
    handles: [HANDLE; 3],
    // Owns the memory `startup_info.attribute_list` points into; must outlive the spawn.
    _attributes: ThreadAttributeList,
    _handle_list: ThreadAttributeType<'static>,
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl CaptureSpawn {
    fn begin(handles: [&Handle; 3], startup_info: &mut StartupInfo) -> anyhow::Result<Self> {
        #[cfg(test)]
        tests::CAPTURE_LOCK_WAITERS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(std::thread::current().id());

        // UNTESTED: that no other child of the Agent inherits this spawn's child ends.
        // Other Agent components create children with unrestricted handle inheritance, for example `std::process::Command`, which takes its own lock, not this one.
        // No lock here excludes those spawns.
        // Between making the child's ends inheritable and clearing them, such a child can inherit this spawn's child ends (stdin read, stdout write, stderr write), never the broker's read ends.
        // It could then write into, or hold open, the operation's output.
        // Check every place the Agent creates processes when changing this window or what is inheritable inside it.
        let lock = CAPTURE_SPAWN_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let handles = handles.map(Handle::raw);

        let handle_list = ThreadAttributeType::HandleList(handles.to_vec());
        let mut attributes = ThreadAttributeList::with_count(1)?;
        attributes.update(&handle_list)?;
        startup_info.attribute_list = Some(Some(attributes.raw()));

        // Constructed first so a failure while marking handles still clears them.
        let spawn = Self {
            handles,
            _attributes: attributes,
            _handle_list: handle_list,
            _lock: lock,
        };
        for handle in spawn.handles {
            set_inheritable(handle, true)?;
        }
        Ok(spawn)
    }
}

impl Drop for CaptureSpawn {
    fn drop(&mut self) {
        for handle in self.handles {
            if let Err(error) = set_inheritable(handle, false) {
                warn!(%error, "Failed to clear handle inheritance after spawn");
            }
        }
    }
}

fn set_inheritable(handle: HANDLE, inheritable: bool) -> windows::core::Result<()> {
    let flags = if inheritable {
        HANDLE_FLAG_INHERIT
    } else {
        HANDLE_FLAGS(0)
    };
    // SAFETY: `handle` is a valid handle owned by a live `Pipe` of the caller.
    unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT.0, flags) }
}

/// What an output reader thread produced.
struct ReaderResult {
    /// Tail-bounded copy of the stream.
    tail: Vec<u8>,
    /// Whether the pipe was drained to EOF with every chunk handed to the sink.
    complete: bool,
}

/// Marks the sink incomplete on drop unless disarmed.
struct CompletenessGuard<'a> {
    sink: Option<&'a OperationEventSink>,
}

impl<'a> CompletenessGuard<'a> {
    fn new(sink: Option<&'a OperationEventSink>) -> Self {
        Self { sink }
    }

    fn disarm(&mut self) {
        self.sink = None;
    }

    /// Mark the sink incomplete now and keep it marked.
    fn mark_now(&self) {
        if let Some(sink) = self.sink {
            sink.mark_incomplete();
        }
    }
}

impl Drop for CompletenessGuard<'_> {
    fn drop(&mut self) {
        if let Some(sink) = self.sink {
            sink.mark_incomplete();
        }
    }
}

fn join_output_reader(handle: std::thread::JoinHandle<ReaderResult>) -> ReaderResult {
    handle.join().unwrap_or_else(|_| {
        error!("Output reader thread panicked");
        ReaderResult {
            tail: Vec::new(),
            complete: false,
        }
    })
}

/// How long a strict sink, or a plan with a job, waits after the process exited for the readers to reach EOF.
///
/// A descendant that inherited a write end can keep the pipe open indefinitely; output
/// is then declared incomplete rather than waiting for it.
const POST_EXIT_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// How often a polling reader checks its pipe and stop request.
const READER_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Cooperative stop request for polling output readers.
#[derive(Clone, Default)]
struct ReaderStop(Arc<AtomicBool>);

impl ReaderStop {
    fn stop(&self) {
        self.0.store(true, Ordering::Release);
    }

    fn is_stopped(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// Stops the readers on drop so no polling thread outlives `create_process`.
struct StopOnDrop(ReaderStop);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// Post-exit wait configuration for strict sinks and plans with a job.
struct PostExitDrain<'a> {
    stop: &'a ReaderStop,
    sink: Option<&'a OperationEventSink>,
    timeout: Duration,
    /// Ends the wait early, so that a plan's job, which a cancellation after the process exited ends, isn't kept running for the rest of `timeout`.
    cancel: Option<&'a CancellationToken>,
}

/// Join both readers; with `drain`, first give them `timeout` to reach EOF, or until `cancel` fires, and otherwise mark the output incomplete and stop them.
///
/// Stopping is race-free because polling readers check the request on every iteration
/// instead of blocking inside `ReadFile`, so the joins below always return.
fn drain_readers(
    stdout: Option<std::thread::JoinHandle<ReaderResult>>,
    stderr: Option<std::thread::JoinHandle<ReaderResult>>,
    drain: Option<PostExitDrain<'_>>,
) -> (Option<ReaderResult>, Option<ReaderResult>) {
    if let Some(drain) = drain {
        let deadline = Instant::now() + drain.timeout;
        let all_finished =
            || stdout.as_ref().is_none_or(|h| h.is_finished()) && stderr.as_ref().is_none_or(|h| h.is_finished());
        let canceled = || drain.cancel.is_some_and(CancellationToken::is_cancelled);
        while !all_finished() && Instant::now() < deadline && !canceled() {
            std::thread::sleep(READER_POLL_INTERVAL);
        }
        if !all_finished() {
            warn!("Output pipes stayed open after process exit; output is incomplete");
            if let Some(sink) = drain.sink {
                sink.mark_incomplete();
            }
            drain.stop.stop();
        }
    }
    (stdout.map(join_output_reader), stderr.map(join_output_reader))
}

/// Bytes currently readable from `pipe` without blocking.
fn pipe_bytes_available(pipe: &Pipe) -> std::io::Result<u32> {
    let mut available = 0u32;
    // SAFETY: the handle is a valid pipe handle owned by `pipe`, and `available` is a
    // live out-pointer; the other optional pointers are null.
    unsafe { PeekNamedPipe(pipe.handle.raw(), None, 0, None, Some(&mut available), None) }?;
    Ok(available)
}

/// A read error that merely signals the write end was closed (end of stream).
fn is_end_of_stream(error: &std::io::Error) -> bool {
    // ERROR_BROKEN_PIPE is how a closed anonymous pipe write end surfaces from `ReadFile`;
    // the wrapper reports it as the HRESULT form of the Win32 code.
    const ERROR_BROKEN_PIPE: i32 = 109;
    const HRESULT_BROKEN_PIPE: i32 = 0x8007_006Du32.cast_signed();
    error.kind() == std::io::ErrorKind::BrokenPipe
        || matches!(error.raw_os_error(), Some(ERROR_BROKEN_PIPE | HRESULT_BROKEN_PIPE))
}

/// Spawn a thread draining one output pipe until EOF.
///
/// Raw chunks are forwarded to the event sink (when present) as they arrive; the
/// thread returns a tail-bounded copy of the stream for diagnostics. A read error
/// other than end-of-stream marks the sink incomplete.
///
/// With `stop`, the thread polls the pipe instead of blocking in a read, so it can be
/// stopped while a retained write end keeps the pipe open; a stopped reader is incomplete.
fn spawn_output_reader(
    mut pipe: Pipe,
    sink: Option<OperationEventSink>,
    stream: OutputStream,
    stop: Option<ReaderStop>,
) -> std::thread::JoinHandle<ReaderResult> {
    std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 8192];
        let mut complete = true;
        loop {
            let read_result = match &stop {
                Some(stop) => {
                    if stop.is_stopped() {
                        complete = false;
                        break;
                    }
                    match pipe_bytes_available(&pipe) {
                        Ok(0) => {
                            std::thread::sleep(READER_POLL_INTERVAL);
                            continue;
                        }
                        Ok(_) => pipe.read(&mut chunk),
                        Err(error) => Err(error),
                    }
                }
                None => pipe.read(&mut chunk),
            };
            match read_result {
                Ok(0) => break,
                Ok(read) => {
                    if let Some(sink) = &sink {
                        match stream {
                            OutputStream::Stdout => sink.stdout(&chunk[..read]),
                            OutputStream::Stderr => sink.stderr(&chunk[..read]),
                        }
                    }
                    buffer.extend_from_slice(&chunk[..read]);
                    if buffer.len() > MAX_CAPTURED_OUTPUT_BYTES {
                        let excess = buffer.len() - MAX_CAPTURED_OUTPUT_BYTES;
                        buffer.drain(..excess);
                    }
                }
                Err(error) if is_end_of_stream(&error) => break,
                Err(error) => {
                    warn!(?stream, %error, "Output pipe read failed");
                    complete = false;
                    if let Some(sink) = &sink {
                        sink.mark_incomplete();
                    }
                    break;
                }
            }
        }
        ReaderResult { tail: buffer, complete }
    })
}

/// Combine the captured stdout and stderr tails into the single diagnostic string
/// kept in [`ExecutionOutput::stdout`] (used e.g. for pre-command failure notes).
fn combined_output_tail(stdout_tail: Option<Vec<u8>>, stderr_tail: Option<Vec<u8>>) -> String {
    let mut combined = stdout_tail.unwrap_or_default();
    if let Some(stderr_tail) = stderr_tail
        && !stderr_tail.is_empty()
    {
        if !combined.is_empty() && !combined.ends_with(b"\n") {
            combined.push(b'\n');
        }
        combined.extend_from_slice(&stderr_tail);
    }
    if combined.is_empty() {
        String::new()
    } else {
        tail_utf8(&combined)
    }
}

/// Resolve an executable name to its full path using the given environment's PATH.
///
/// Handles both absolute paths and bare names (e.g., `winget.exe`).
/// Appends `.exe` if no extension is present and the file is not found as-is.
///
/// The executable is opened as the target user and pinned by the returned
/// [`policy_security::VerifiedExecutable`] guard. The returned path is the guard's final
/// local path, which the service account can launch without resolving the user-derived
/// name itself. The guard must be kept alive until the process has been created.
///
/// When `requires_elevation` is true (the command will run with an elevated or
/// machine-scope token), the resolved executable must additionally be writable only by
/// trusted principals (SYSTEM, built-in Administrators, or TrustedInstaller); otherwise
/// a standard user could replace the binary (e.g. via a weakly-ACL'd `%ProgramData%`
/// install root) and have the broker launch it with elevated privileges. This check is
/// skipped for non-elevated executions, since per-user tool installs (pip venvs,
/// `~/.cargo`, etc.) are not admin-owned.
fn resolve_executable(
    exe_name: &str,
    env: &UserEnv<'_>,
    requires_elevation: bool,
) -> anyhow::Result<(PathBuf, policy_security::VerifiedExecutable)> {
    let exe_path = Path::new(exe_name);

    if exe_path.is_absolute() {
        let guard = policy_security::pin_launch_executable(env, exe_path, requires_elevation)
            .with_context(|| format!("executable not usable at absolute path: {}", exe_path.display()))?;
        return Ok((guard.path().to_owned(), guard));
    }

    if !exe_name.eq_ignore_ascii_case("winget.exe") {
        bail!("broker command executable must be an absolute path: {exe_name}");
    }

    let extensions: &[&str] = if exe_path.extension().is_some() {
        &[""]
    } else {
        &["", ".exe", ".cmd", ".bat", ".com"]
    };

    for dir in env.path_dirs() {
        for ext in extensions {
            let mut candidate = PathBuf::from(dir);
            let file_name = format!("{}{}", exe_name, ext);
            candidate.push(&file_name);
            if is_trusted_winget_path(&candidate, env) && env.exists(&candidate) {
                let guard = policy_security::pin_launch_executable(env, &candidate, requires_elevation)?;
                return Ok((guard.path().to_owned(), guard));
            }
        }
    }

    bail!("trusted executable '{exe_name}' not found in target user PATH");
}

/// Make a process created suspended run, once it is in `job`.
///
/// A process that can't enter the job, or can't be resumed, is ended instead, because it would otherwise run outside the job or never run.
fn start_in_job(job: &PlanJob, process_info: &process::ProcessInformation) -> anyhow::Result<()> {
    let started = job
        .assign(&process_info.process)
        .context("failed to assign the process to the plan's job")
        .and_then(|()| {
            process_info
                .thread
                .resume()
                .context("failed to resume the process in the plan's job")
        });
    if let Err(error) = started {
        // UNTESTED: A process that can't be assigned to the job or resumed is ended, and the call fails.
        // A process that kept running would run outside the job, or stay suspended and never exit, and tests can't make the assignment or the resume fail.
        // When changing this, check that every failure path ends the process and returns the error.
        // A suspended process that was not ended never exits, so waiting for it would hang.
        match process_info.process.terminate(1) {
            Ok(()) => {
                let _ = process_info.process.wait(None);
            }
            Err(terminate_error) => {
                warn!(
                    error = format!("{terminate_error:#}"),
                    "Failed to end a process that could not enter the plan's job"
                );
            }
        }
        return Err(error);
    }
    Ok(())
}

/// Stop a process whose operation was canceled.
///
/// Attempts a graceful stop first by delivering a `CTRL_BREAK_EVENT` to the child's
/// process group, then waits up to [`CANCEL_GRACE_PERIOD`] for the process to exit.
///
/// With a `job`, the whole job is then ended, whether or not the process exited after the event.
/// Without one, only the root process is terminated, and only if the event could not be delivered or the grace period elapsed.
/// Package managers spawn installer children (e.g. `msiexec`), and forcefully killing an MSI install mid-way can corrupt the system, so a plan without a job lets an in-flight installer finish rather than guaranteeing that the whole tree dies.
fn stop_canceled_process(
    process_info: &process::ProcessInformation,
    session_id: u32,
    job: Option<&PlanJob>,
) -> anyhow::Result<()> {
    let pid = process_info.process_id;
    info!(session_id, pid, "Cancellation requested; stopping process");

    let exited_after_event = match send_ctrl_break(pid) {
        Ok(()) => {
            let grace_ms = u32::try_from(CANCEL_GRACE_PERIOD.as_millis()).expect("grace period fits into u32");
            if process_info
                .process
                .wait(Some(grace_ms))
                .context("failed to wait for canceled process")?
                != WAIT_TIMEOUT
            {
                info!(session_id, pid, "Canceled process exited after ctrl event");
                true
            } else {
                warn!(session_id, pid, "Canceled process ignored ctrl event; terminating");
                false
            }
        }
        Err(error) => {
            warn!(
                session_id,
                pid,
                error = format!("{error:#}"),
                "Failed to deliver ctrl event to canceled process; terminating"
            );
            false
        }
    };

    // UNTESTED: What a canceled plan leaves running differs between plans with a job and plans without one.
    // A plan with a job ends every process it started, including an installer child that is mid-way, which can corrupt that installation.
    // A package's MSI runs in the Windows Installer service, outside the job, so ending the job does not reach it.
    // Only LocalSystem Chocolatey plans have a job, and tests can't obtain the elevated or LocalSystem token such a plan needs, so only the job mechanics are tested, not this choice.
    // A plan without a job ends only its root process, so its installer children keep running.
    // They run in the requester's session, where the user can answer an installer window or end it.
    // An orphaned MSI installer also holds the Windows Installer mutex, which blocks later MSI installs until it exits or an administrator ends it.
    // Check both cases when changing this function, and weigh interrupting an installation against orphaning it.
    if let Some(job) = job {
        job.terminate().context("failed to terminate the canceled plan's job")?;
        if !exited_after_event {
            let _ = process_info.process.wait(None);
        }
        info!(session_id, pid, "Canceled plan's processes terminated");
        return Ok(());
    }
    if exited_after_event {
        return Ok(());
    }

    process_info
        .process
        .terminate(1)
        .context("failed to terminate canceled process")?;
    let _ = process_info.process.wait(None);
    info!(session_id, pid, "Canceled process terminated");

    Ok(())
}

/// Deliver a `CTRL_BREAK_EVENT` to the process group identified by `pid`.
///
/// Console attachment is per-process state, so concurrent deliveries are serialized.
/// The broker temporarily attaches to the child's console; the event only targets the
/// child's process group (the broker is not part of it), so the broker is unaffected.
fn send_ctrl_break(pid: u32) -> anyhow::Result<()> {
    use windows::Win32::System::Console::{AttachConsole, CTRL_BREAK_EVENT, FreeConsole, GenerateConsoleCtrlEvent};

    static CONSOLE_LOCK: Mutex<()> = Mutex::new(());

    let _guard = CONSOLE_LOCK.lock().expect("console lock poisoned");

    // SAFETY: FFI call with no outstanding preconditions; detaching from a console we
    // are not attached to simply fails and is ignored.
    unsafe {
        let _ = FreeConsole();
    }

    // SAFETY: FFI call with no outstanding preconditions; `pid` identifies the target
    // process whose console we attach to, failure is reported as an error.
    unsafe { AttachConsole(pid) }.context("AttachConsole failed")?;

    // SAFETY: FFI call with no outstanding preconditions; the calling process is
    // attached to the target console and `pid` is a process group ID because the child
    // was created with `CREATE_NEW_PROCESS_GROUP`.
    let result = unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid) }.context("GenerateConsoleCtrlEvent failed");

    // SAFETY: FFI call with no outstanding preconditions; detach from the child's console.
    unsafe {
        let _ = FreeConsole();
    }

    result
}

fn is_trusted_winget_path(candidate: &Path, env: &UserEnv<'_>) -> bool {
    if !candidate
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("winget.exe"))
    {
        return false;
    }

    let candidate = candidate.as_os_str().to_string_lossy().to_lowercase();
    let program_files = env.var("ProgramFiles").unwrap_or(r"C:\Program Files").to_lowercase();
    let local_app_data = env.var("LOCALAPPDATA").map(str::to_lowercase);

    candidate.starts_with(&format!("{program_files}\\windowsapps\\"))
        || local_app_data.is_some_and(|path| candidate == format!("{path}\\microsoft\\windowsapps\\winget.exe"))
}

#[cfg(test)]
pub(in crate::executor::windows) mod tests {
    use std::collections::HashMap;

    use now_policy_api::event_channel::EventFrame;
    use win_api_wrappers::identity::sid::Sid;
    use win_api_wrappers::process::Process;
    use win_api_wrappers::security::acl::{
        Acl, ExplicitAccess, InheritableAcl, InheritableAclKind, Trustee, set_named_security_info,
    };
    use win_api_wrappers::security::attributes::SecurityAttributesInit;
    use win_api_wrappers::str::U16CString;
    use windows::Win32::Foundation::GENERIC_ALL;
    use windows::Win32::Security::Authorization::{GRANT_ACCESS, SE_FILE_OBJECT};
    use windows::Win32::Security::{NO_INHERITANCE, WinWorldSid};

    use super::*;
    use crate::impersonation::tests::current_process_token;

    /// Threads that entered `CaptureSpawn::begin`, recorded just before it takes `CAPTURE_SPAWN_LOCK`, so a test can act while one of them waits on it.
    pub(super) static CAPTURE_LOCK_WAITERS: Mutex<Vec<std::thread::ThreadId>> = Mutex::new(Vec::new());

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn reader_treats_closed_write_end_as_complete_end_of_stream() {
        use std::io::Write as _;

        let (read, mut write) = Pipe::new_anonymous(None, 0).expect("create pipe");
        write.write_all(b"hello").expect("write to pipe");
        drop(write);

        let result = spawn_output_reader(read, None, OutputStream::Stdout, None)
            .join()
            .expect("reader thread");
        assert!(result.complete, "closed write end is a normal EOF, not a read failure");
        assert_eq!(result.tail, b"hello");
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn polling_reader_treats_closed_write_end_as_complete_end_of_stream() {
        use std::io::Write as _;

        let (read, mut write) = Pipe::new_anonymous(None, 0).expect("create pipe");
        write.write_all(b"hello").expect("write to pipe");
        drop(write);

        let result = spawn_output_reader(read, None, OutputStream::Stdout, Some(ReaderStop::default()))
            .join()
            .expect("reader thread");
        assert!(result.complete);
        assert_eq!(result.tail, b"hello");
    }

    // oracle: mutant dropped complete output or Finish after a normal EOF
    #[tokio::test]
    async fn strict_sink_without_retained_write_end_finishes() {
        use std::io::Write as _;

        let sink = OperationEventSink::new_strict();
        let stop = ReaderStop::default();
        let (read, mut write) = Pipe::new_anonymous(None, 0).expect("create pipe");
        write.write_all(b"full").expect("write to pipe");
        drop(write);
        let reader = spawn_output_reader(read, Some(sink.clone()), OutputStream::Stdout, Some(stop.clone()));

        let drain = PostExitDrain {
            stop: &stop,
            sink: Some(&sink),
            timeout: Duration::from_secs(5),
            cancel: None,
        };
        let (stdout, _) = drain_readers(Some(reader), None, Some(drain));
        assert!(stdout.expect("stdout result").complete);
        sink.finish();

        assert_eq!(
            [
                sink.next_frame().await,
                sink.next_frame().await,
                sink.next_frame().await
            ],
            [
                Some(EventFrame::Stdout("full".to_owned())),
                Some(EventFrame::Finish),
                None
            ]
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[tokio::test]
    async fn strict_sink_with_retained_write_end_stops_readers_without_finish() {
        use std::io::Write as _;

        let sink = OperationEventSink::new_strict();
        let stop = ReaderStop::default();
        let (read, mut retained_write) = Pipe::new_anonymous(None, 0).expect("create pipe");
        retained_write.write_all(b"partial").expect("write to pipe");
        let reader = spawn_output_reader(read, Some(sink.clone()), OutputStream::Stdout, Some(stop.clone()));

        let started = Instant::now();
        let drain = PostExitDrain {
            stop: &stop,
            sink: Some(&sink),
            timeout: Duration::from_millis(300),
            cancel: None,
        };
        // The write end stays open, as when a descendant inherited it: the join must
        // still return, with the reader stopped rather than blocked forever.
        let (stdout, _) = drain_readers(Some(reader), None, Some(drain));
        // oracle: mutant reader waits indefinitely for an inherited write end
        assert!(started.elapsed() < Duration::from_secs(5), "readers were not stopped");
        let stdout = stdout.expect("stdout result");
        assert!(!stdout.complete);
        assert_eq!(stdout.tail, b"partial");
        sink.finish();

        assert_eq!(sink.next_frame().await, Some(EventFrame::Stdout("partial".to_owned())));
        assert_eq!(sink.next_frame().await, None, "no Finish may follow incomplete output");
        drop(retained_write);
    }

    // oracle: regression DGW-535
    #[test]
    #[ignore = "reliable only when run alone: under the full suite's load, the cancellation can't interrupt the held open"]
    fn opening_the_executable_of_a_plan_with_a_job_returns_when_canceled() {
        use crate::executor::windows::machine_temp::tests::HeldFile;

        let temp = tempfile::tempdir().expect("create the temporary folder");
        let exe = temp.path().join("held.exe");
        std::fs::write(&exe, "planted").expect("plant the executable");
        let command = vec![exe.display().to_string()];
        let held = HeldFile::new(&exe);
        let token = current_process_token();
        let session_id = token.session_id().expect("query token session id");
        let elevated = elevated_environment_for(&token);
        let cancel = CancellationToken::new();
        let spawning = std::thread::spawn({
            let cancel = cancel.clone();
            move || {
                let job = PlanJob::create().expect("create the job");
                create_process(
                    &token,
                    &command,
                    session_id,
                    OutputCapture::new(false, None),
                    child_environment(elevated.as_ref()),
                    None,
                    Some(&cancel),
                    Some(&job),
                )
                .map(drop)
            }
        });

        std::thread::sleep(Duration::from_secs(1));
        cancel.cancel();
        let limit = Instant::now() + Duration::from_secs(10);
        while !spawning.is_finished() && Instant::now() < limit {
            std::thread::sleep(Duration::from_millis(10));
        }
        let finished = spawning.is_finished();
        // Releasing the oplock lets an open that ignores the cancellation go on, so the join below returns either way.
        drop(held);
        let outcome = spawning.join().expect("the spawning thread");
        assert!(
            finished,
            "opening an executable held with an oplock kept a canceled plan waiting"
        );
        let error = outcome.expect_err("a canceled plan must not start");
        assert!(error.chain().any(|cause| cause.is::<OperationCanceled>()), "{error:#}");
    }

    // oracle: mutant a post-exit drain that ignores a cancellation
    #[test]
    fn a_canceled_post_exit_drain_stops_the_readers_at_once() {
        use std::io::Write as _;

        let stop = ReaderStop::default();
        let (read, mut retained_write) = Pipe::new_anonymous(None, 0).expect("create pipe");
        retained_write.write_all(b"partial").expect("write to pipe");
        let reader = spawn_output_reader(read, None, OutputStream::Stdout, Some(stop.clone()));
        let cancel = CancellationToken::new();
        cancel.cancel();

        let started = Instant::now();
        // The write end stays open, as when a descendant inherited it, so only the cancellation ends the wait before its timeout.
        let drain = PostExitDrain {
            stop: &stop,
            sink: None,
            timeout: Duration::from_secs(60),
            cancel: Some(&cancel),
        };
        let (stdout, _) = drain_readers(Some(reader), None, Some(drain));

        assert!(
            started.elapsed() < Duration::from_secs(30),
            "a canceled drain waited for its timeout"
        );
        assert!(!stdout.expect("stdout result").complete);
        drop(retained_write);
    }

    // oracle: regression DGW-516
    #[test]
    fn capture_pipes_are_created_non_inheritable() {
        use windows::Win32::Foundation::GetHandleInformation;

        let pipes = CapturePipes::new().expect("create capture pipes");
        for (name, pipe) in [
            ("stdout read", &pipes.stdout_read),
            ("stdout write", &pipes.stdout_write),
            ("stderr read", &pipes.stderr_read),
            ("stderr write", &pipes.stderr_write),
            ("stdin read", &pipes.stdin_read),
        ] {
            let mut flags = 0u32;
            // SAFETY: `pipe` owns a valid handle and `flags` is a live out-pointer.
            unsafe { GetHandleInformation(pipe.handle.raw(), &mut flags) }.expect("query handle flags");
            assert_eq!(flags & HANDLE_FLAG_INHERIT.0, 0, "{name} end is inheritable");
        }
    }

    // oracle: mutant inherited read ends or leaked inheritable write ends after spawn
    #[test]
    fn capture_spawn_makes_only_child_ends_inheritable_and_clears_them_on_drop() {
        use windows::Win32::Foundation::GetHandleInformation;

        fn is_inheritable(handle: &Handle) -> bool {
            let mut flags = 0u32;
            // SAFETY: `handle` is a valid handle and `flags` a live out-pointer.
            unsafe { GetHandleInformation(handle.raw(), &mut flags) }.expect("query handle flags");
            flags & HANDLE_FLAG_INHERIT.0 != 0
        }

        let (out_read, out_write) = Pipe::new_anonymous(None, 0).expect("create pipe");
        let (err_read, err_write) = Pipe::new_anonymous(None, 0).expect("create pipe");
        let (in_read, _in_write) = Pipe::new_anonymous(None, 0).expect("create pipe");
        assert!(!is_inheritable(&out_read.handle), "pipes start non-inheritable");

        let mut startup_info = StartupInfo::default();
        let spawn = CaptureSpawn::begin(
            [&in_read.handle, &out_write.handle, &err_write.handle],
            &mut startup_info,
        )
        .expect("begin capture spawn");
        assert!(startup_info.attribute_list.is_some());
        let ThreadAttributeType::HandleList(listed) = &spawn._handle_list else {
            panic!("the guard must carry a handle list");
        };
        // The attribute does not depend on the order of the list.
        assert_eq!(listed.len(), 3, "the handle list must hold exactly three entries");
        for (name, end) in [
            ("stdin read", &in_read.handle),
            ("stdout write", &out_write.handle),
            ("stderr write", &err_write.handle),
        ] {
            assert!(
                listed.contains(&end.raw()),
                "the handle list lacks the {name} child end"
            );
        }
        assert!(is_inheritable(&in_read.handle));
        assert!(is_inheritable(&out_write.handle));
        assert!(is_inheritable(&err_write.handle));
        assert!(!is_inheritable(&out_read.handle));
        assert!(!is_inheritable(&err_read.handle));

        drop(spawn);
        assert!(!is_inheritable(&in_read.handle));
        assert!(!is_inheritable(&out_write.handle));
        assert!(!is_inheritable(&err_write.handle));
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn reader_panic_is_reported_as_incomplete() {
        let handle = std::thread::spawn(|| -> ReaderResult { panic!("reader failure") });
        assert!(!join_output_reader(handle).complete);
    }

    /// Returns the environment `create_process` requires for an elevated `token`, so these tests also run where the test's token is elevated, as for an administrator without UAC.
    pub(in crate::executor::windows) fn elevated_environment_for(token: &Token) -> Option<ElevatedEnvironment> {
        token.is_elevated().expect("query token elevation").then(|| {
            ElevatedEnvironment::create(None, &token_user(token).lookup_account(None))
                .expect("build the elevated environment")
        })
    }

    pub(in crate::executor::windows) fn child_environment(
        elevated: Option<&ElevatedEnvironment>,
    ) -> ChildEnvironment<'_> {
        elevated.map_or(ChildEnvironment::User, ChildEnvironment::Elevated)
    }

    // oracle: mutant cancellation arriving while waiting for the capture lock still launches the command
    #[test]
    fn cancellation_while_waiting_for_the_capture_lock_launches_nothing() {
        let system_root = std::env::var("SystemRoot").expect("SystemRoot is set");
        let command = vec![
            format!(r"{system_root}\System32\WindowsPowerShell\v1.0\powershell.exe"),
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-Command".to_owned(),
            "Start-Sleep -Seconds 30".to_owned(),
        ];
        let token = current_process_token();
        let session_id = token.session_id().expect("query token session id");
        let elevated = elevated_environment_for(&token);
        let cancel = CancellationToken::new();
        let started = Arc::new(AtomicBool::new(false));

        let lock = CAPTURE_SPAWN_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let spawned = std::thread::spawn({
            let cancel = cancel.clone();
            let started = Arc::clone(&started);
            move || {
                let process_started: ProcessStartedCallback = Arc::new(move |_| started.store(true, Ordering::SeqCst));
                create_process(
                    &token,
                    &command,
                    session_id,
                    OutputCapture::new(true, None),
                    child_environment(elevated.as_ref()),
                    Some(process_started),
                    Some(&cancel),
                    None,
                )
            }
        });
        // Canceling only once the worker reaches the lock means it has passed the check at the top of `create_process`.
        let worker = spawned.thread().id();
        let deadline = Instant::now() + Duration::from_secs(30);
        while !CAPTURE_LOCK_WAITERS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&worker)
        {
            if spawned.is_finished() {
                if let Err(error) = spawned.join().expect("spawn thread") {
                    panic!("the spawn failed before reaching the capture lock: {error:#}");
                }
                panic!("the spawn returned before reaching the capture lock");
            }
            if deadline <= Instant::now() {
                // Canceling first keeps the worker from launching the command once the panic releases the lock.
                cancel.cancel();
                panic!("the spawn did not reach the capture lock within 30 seconds");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        cancel.cancel();
        drop(lock);

        let error = spawned
            .join()
            .expect("spawn thread")
            .expect_err("a canceled spawn must fail");
        assert!(
            error.chain().any(|cause| cause.is::<OperationCanceled>()),
            "unexpected error: {error:#}"
        );
        assert!(
            !started.load(Ordering::SeqCst),
            "a process was created after the cancellation"
        );
    }

    // oracle: regression DGW-516
    #[test]
    fn capturing_child_does_not_inherit_unrelated_inheritable_handles() {
        use windows::Win32::Foundation::{CloseHandle, CompareObjectHandles, DUPLICATE_SAME_ACCESS, DuplicateHandle};
        use windows::Win32::System::Threading::{GetCurrentProcess, PROCESS_DUP_HANDLE};

        /// What the probe found out about the foreign handle in the child.
        #[derive(Debug, PartialEq)]
        enum Probe {
            NotHeld,
            Held,
            Failed(String),
        }

        // Stands for an inheritable handle that another part of the process holds, such as another operation's pipe end.
        let inheritable = SecurityAttributesInit {
            inherit_handle: true,
            ..Default::default()
        }
        .init();
        let (foreign_read, _foreign_write) = Pipe::new_anonymous(Some(&inheritable), 0).expect("create pipe");

        let dir = tempfile::tempdir().expect("create temp dir");
        let pid_file = dir.path().join("pid");
        let release_file = dir.path().join("release");
        // Inside a single-quoted PowerShell string, a quote is escaped by doubling it.
        let quoted = |path: &Path| path.display().to_string().replace('\'', "''");
        let script = format!(
            "$ErrorActionPreference = 'Stop'; \
             Write-Output $PID; \
             [Console]::Error.WriteLine('stderr-marker'); \
             Set-Content -Path '{pid}' -Value $PID; \
             $limit = (Get-Date).AddSeconds(60); \
             while (-not (Test-Path '{release}') -and (Get-Date) -lt $limit) {{ Start-Sleep -Milliseconds 50 }}",
            pid = quoted(&pid_file),
            release = quoted(&release_file),
        );
        let system_root = std::env::var("SystemRoot").expect("SystemRoot is set");
        let command = vec![
            format!(r"{system_root}\System32\WindowsPowerShell\v1.0\powershell.exe"),
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-Command".to_owned(),
            script,
        ];

        let token = current_process_token();
        let session_id = token.session_id().expect("query token session id");
        let elevated = elevated_environment_for(&token);
        let cancel = CancellationToken::new();
        let spawned = std::thread::spawn({
            let cancel = cancel.clone();
            move || {
                create_process(
                    &token,
                    &command,
                    session_id,
                    OutputCapture::new(true, None),
                    child_environment(elevated.as_ref()),
                    None,
                    Some(&cancel),
                    None,
                )
            }
        });

        // Nothing below may panic before the release file exists, so a failure cannot leave the child waiting.
        // The wait ends when the child reports its PID, exits, or 5 minutes pass.
        // PowerShell reported its PID within about 25 seconds in full-suite runs, so 5 minutes is about 12 times that, while still failing inside the CI job's time limit.
        // With the test and its children capped to 0.1% of the machine's CPU in a job object, the whole test, which includes this wait, took between about 137 and 274 seconds over three runs, so this wait stayed at least about 26 seconds under the bound.
        let wait_deadline = Instant::now() + Duration::from_secs(5 * 60);
        let mut timed_out = false;
        let child_pid = loop {
            // Sampled before the read, so that a child writing its PID and exiting in between is not reported as exiting without one.
            let finished = spawned.is_finished();
            if let Some(pid) = std::fs::read_to_string(&pid_file)
                .ok()
                .and_then(|text| text.trim().parse::<u32>().ok())
            {
                break Some(pid);
            }
            if finished {
                break None;
            }
            if wait_deadline <= Instant::now() {
                // Canceling sends the child a console break, and `create_process` terminates it after `CANCEL_GRACE_PERIOD` if it still runs, whether or not the release file exists.
                // A hung child therefore costs up to the bound plus the grace period.
                // Sending the break detaches this process from its console (`FreeConsole`) without reattaching it, so a local run from a console may lose its output after a timeout.
                // Only a run that has already failed pays that cost.
                cancel.cancel();
                timed_out = true;
                break None;
            }
            std::thread::sleep(Duration::from_millis(50));
        };

        let probe = child_pid.map(|pid| {
            let child = match Process::get_by_pid(pid, PROCESS_DUP_HANDLE) {
                Ok(child) => child,
                Err(error) => return Probe::Failed(format!("open child process: {error}")),
            };
            // SAFETY: `GetCurrentProcess` has no preconditions.
            let current_process = unsafe { GetCurrentProcess() };
            let mut duplicate = HANDLE::default();
            // SAFETY: Both process handles are valid, and `duplicate` is a live out-pointer.
            let duplicated = unsafe {
                DuplicateHandle(
                    child.handle.raw(),
                    foreign_read.handle.raw(),
                    current_process,
                    &mut duplicate,
                    0,
                    false,
                    DUPLICATE_SAME_ACCESS,
                )
            };
            if duplicated.is_err() {
                // Opening the child with `PROCESS_DUP_HANDLE` already succeeded.
                // An inherited pipe end is a file object that always duplicates.
                // So a failure means the value names something else in the child.
                return Probe::NotHeld;
            }
            // SAFETY: Both handles are valid in this process.
            let same_object = unsafe { CompareObjectHandles(duplicate, foreign_read.handle.raw()) }.as_bool();
            // SAFETY: `duplicate` is a handle owned by this test.
            if let Err(error) = unsafe { CloseHandle(duplicate) } {
                return Probe::Failed(format!("close duplicated handle: {error}"));
            }
            if same_object { Probe::Held } else { Probe::NotHeld }
        });

        std::fs::write(&release_file, b"").expect("release the child");
        let created = spawned.join().expect("spawn thread");
        assert!(
            !timed_out,
            "the PowerShell child reported no PID within 5 minutes; create_process returned {created:?}"
        );
        let output = created.expect("create_process");

        let child_pid = child_pid.unwrap_or_else(|| {
            panic!(
                "the child exited with code {} without reporting its PID; captured output: {:?}",
                output.exit_code, output.stdout
            )
        });
        assert_eq!(
            probe,
            Some(Probe::NotHeld),
            "the child inherited a handle that is not one of its three capture ends"
        );
        assert_eq!(output.exit_code, 0);
        assert!(
            output.stdout.contains(&child_pid.to_string()),
            "captured output {:?} lacks the child PID {child_pid}",
            output.stdout
        );
        assert!(
            output.stdout.contains("stderr-marker"),
            "captured output {:?} lacks the stderr line",
            output.stdout
        );
    }

    /// Spawns a captured child from session 0 into a user's session, as the service does.
    ///
    /// Microsoft documents that handles cannot be inherited across sessions, yet the capture needs the child's std handles to reach it there.
    ///
    /// Requires LocalSystem in session 0 and a user logged on to an active session.
    /// The CI step `Run cross-session capture test as LocalSystem` in `.github/workflows/ci.yml` runs it with PsExec and keeps its output.
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    #[ignore = "requires LocalSystem in session 0 and a user logged on to an active session"]
    fn local_system_captures_a_child_spawned_into_a_user_session() {
        use win_api_wrappers::security::privilege;
        use win_api_wrappers::wts;
        use windows::Win32::Security::TOKEN_QUERY;

        use super::super::privileges::SharedPrivileges;
        use super::super::token::{detect_running_as_system, duplicate_as_primary, user_session_token};

        assert!(detect_running_as_system(), "this test must run as LocalSystem");
        let own_session = Process::current_process()
            .token(TOKEN_QUERY)
            .expect("open process token")
            .session_id()
            .expect("query own session id");
        assert_eq!(own_session, 0, "this test must run in session 0, as the service does");

        // These are the privileges `execute_as_system` enables for `WTSQueryUserToken` and `CreateProcessAsUserW`.
        let _privileges = SharedPrivileges::acquire(&[
            privilege::SE_TCB_NAME,
            privilege::SE_ASSIGNPRIMARYTOKEN_NAME,
            privilege::SE_INCREASE_QUOTA_NAME,
        ])
        .expect("enable privileges");

        let session_id = wts::get_sessions()
            .expect("enumerate sessions")
            .iter()
            .find(|session| session.session_id != 0 && session.state == wts::WTSConnectState::Active)
            .map(|session| session.session_id)
            .expect("no user is logged on to an active session");
        let user_sid = Token::for_session(session_id)
            .expect("query the session's user token")
            .sid_and_attributes()
            .expect("query the session's user")
            .sid;

        // This is the token `execute_as_system` prepares for a request that does not require elevation.
        let session_token = user_session_token(session_id, &user_sid).expect("session token");
        let mut token = duplicate_as_primary(&session_token).expect("duplicate as primary");
        token.set_session_id(session_id).expect("set token session");
        let elevated = elevated_environment_for(&token);

        let system_root = std::env::var("SystemRoot").expect("SystemRoot is set");
        let command = vec![
            format!(r"{system_root}\System32\WindowsPowerShell\v1.0\powershell.exe"),
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-Command".to_owned(),
            "[Console]::Out.WriteLine('session=' + [Diagnostics.Process]::GetCurrentProcess().SessionId); \
             [Console]::Out.WriteLine('user=' + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value); \
             [Console]::Error.WriteLine('stderr-marker')"
                .to_owned(),
        ];
        let output = create_process(
            &token,
            &command,
            session_id,
            OutputCapture::new(true, None),
            child_environment(elevated.as_ref()),
            None,
            None,
            None,
        )
        .expect("create_process");

        let reported = |key: &str| {
            output
                .stdout
                .lines()
                .find_map(|line| line.trim().strip_prefix(key))
                .map(str::to_owned)
        };
        assert_eq!(output.exit_code, 0, "captured output: {:?}", output.stdout);
        let child_session = reported("session=")
            .unwrap_or_else(|| panic!("captured output {:?} lacks the child's session", output.stdout))
            .parse::<u32>()
            .expect("parse the child's session");
        assert_ne!(child_session, 0, "the child must run outside session 0");
        // oracle: spec Microsoft Learn "CreateProcessAsUserW function" §Parameters
        assert_eq!(child_session, token.session_id().expect("query token session"));
        assert_eq!(reported("user="), Some(user_sid.to_string()));
        assert!(
            output.stdout.contains("stderr-marker"),
            "captured output {:?} lacks the stderr line",
            output.stdout
        );
    }

    // UNTESTED: A strict sink's post-exit drain against a real descendant holding an inherited write end.
    // Only an in-process retained write end is exercised for a strict sink; a real descendant is exercised only for a plan with a job.
    // Strict captured output is deliberately never completed (`STRICT_CAPTURE_COMPLETION_TRUSTED`).
    // Without a strict sink or a job, the operation timeout bounds only the wait for the process, and the readers then block in `ReadFile`.
    // Their join waits until every descendant holding a write end exits.
    // Check these when changing handle inheritance, the reader threads, or the spawn/drain in `create_process`.

    fn grant(permissions: u32, sid: Sid) -> ExplicitAccess {
        ExplicitAccess {
            access_permissions: permissions,
            access_mode: GRANT_ACCESS,
            inheritance: NO_INHERITANCE,
            trustee: Trustee::Sid(sid),
        }
    }

    fn make_everyone_writable(path: &Path) {
        let everyone = Sid::from_well_known(WinWorldSid, None).expect("well-known Everyone SID");
        let dacl = InheritableAcl {
            kind: InheritableAclKind::Protected,
            acl: Acl::new()
                .and_then(|acl| acl.set_entries(&[grant(GENERIC_ALL.0, everyone)]))
                .expect("build ACL with Everyone full-control entry"),
        };
        let name = U16CString::from_os_str(path.as_os_str()).expect("no interior NUL in temp path");
        set_named_security_info(&name, SE_FILE_OBJECT, None, None, Some(&dacl), None)
            .expect("set everyone-writable DACL");
    }

    #[test]
    fn elevated_execution_rejects_everyone_writable_absolute_executable() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let exe = temp_dir.path().join("fake.exe");
        std::fs::write(&exe, b"").expect("write fake executable");
        make_everyone_writable(&exe);

        let env = HashMap::new();
        let error = resolve_executable(&exe.display().to_string(), &UserEnv::without_impersonation(&env), true)
            .expect_err("an everyone-writable executable must be rejected when it will run with an elevated token");
        assert!(
            format!("{error:#}").contains("elevated package-manager executable"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn non_elevated_execution_allows_everyone_writable_absolute_executable() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let exe = temp_dir.path().join("fake.exe");
        std::fs::write(&exe, b"").expect("write fake executable");
        make_everyone_writable(&exe);

        let env = HashMap::new();
        let (resolved, guard) =
            resolve_executable(&exe.display().to_string(), &UserEnv::without_impersonation(&env), false)
                .expect("non-elevated executables are not subject to the admin-only-writable check");
        let expected = policy_security::final_path_from_handle(&std::fs::File::open(&exe).expect("open exe"))
            .expect("exe final path");
        assert!(policy_security::windows_paths_equal(&resolved, &expected));
        assert_eq!(resolved, guard.path());
    }

    #[test]
    fn resolved_executables_are_pinned_against_replacement() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let tool_dir = temp_dir.path().join("tools");
        std::fs::create_dir(&tool_dir).expect("create tool directory");
        let exe = tool_dir.join("tool.exe");
        std::fs::write(&exe, b"").expect("write fake executable");

        let env = HashMap::new();
        let (_resolved, guard) =
            resolve_executable(&exe.display().to_string(), &UserEnv::without_impersonation(&env), false)
                .expect("resolve executable");

        std::fs::rename(&tool_dir, temp_dir.path().join("moved"))
            .expect_err("the pinned executable's directory cannot be renamed");
        std::fs::remove_file(&exe).expect_err("the pinned executable cannot be deleted");
        drop(guard);
        std::fs::remove_file(&exe).expect("the executable can be deleted once released");
    }

    #[test]
    fn non_local_executable_paths_are_rejected_before_launch() {
        let env = HashMap::new();
        for path in [r"\\server\share\tool.exe", r"\\?\UNC\server\share\tool.exe"] {
            resolve_executable(path, &UserEnv::without_impersonation(&env), false)
                .expect_err("non-local executables must be rejected");
        }
    }

    /// Variables a user can set under `HKCU\Environment` to make a process load their code or reach a server they pick.
    const USER_SET_VARIABLES: [(&str, &str); 10] = [
        ("COR_ENABLE_PROFILING", "1"),
        ("COR_PROFILER", "{0A11CE00-0000-4000-8000-000000000509}"),
        ("COR_PROFILER_PATH", r"C:\Users\Public\profiler.dll"),
        ("DOTNET_STARTUP_HOOKS", r"C:\Users\Public\hook.dll"),
        ("PSModulePath", r"C:\Users\Public\Modules"),
        ("HTTP_PROXY", "http://127.0.0.1:8080"),
        ("HTTPS_PROXY", "http://127.0.0.1:8080"),
        ("ALL_PROXY", "http://127.0.0.1:8080"),
        ("NO_PROXY", "*"),
        ("NUGET_PLUGIN_PATHS", r"C:\Users\Public\plugins"),
    ];

    // oracle: regression DGW-509
    #[test]
    fn elevated_processes_get_none_of_the_variables_the_user_sets() {
        let mut user_vars =
            utils::environment_block(Some(&current_process_token()), false).expect("load the user environment block");
        user_vars.extend(USER_SET_VARIABLES.map(|(name, value)| (name.to_owned(), value.to_owned())));
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let elevated = ElevatedEnvironment::create(
            Some(temp_dir.path()),
            &token_user(&current_process_token()).lookup_account(None),
        )
        .expect("build the elevated environment");

        let block = environment_block(ChildEnvironment::Elevated(&elevated), &user_vars);

        for (name, value) in USER_SET_VARIABLES {
            let received = block
                .iter()
                .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
                .map(|(_, received)| received.as_str());
            assert_ne!(received, Some(value), "the user's {name} reached the elevated process");
        }
    }

    // oracle: regression DGW-509
    #[test]
    fn elevated_processes_are_created_with_the_elevated_environment() {
        let token = current_process_token();
        let session_id = token.session_id().expect("query the token session");
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let elevated = ElevatedEnvironment::create(
            Some(temp_dir.path()),
            &token_user(&current_process_token()).lookup_account(None),
        )
        .expect("build the elevated environment");
        let system_root = std::env::var("SystemRoot").expect("SystemRoot is set");
        let cmd = format!(r"{system_root}\System32\cmd.exe");
        // The output is decoded as UTF-8, so cmd switches to that code page first, as the broker's batch scripts do.
        let command = [cmd.as_str(), "/d", "/c", "chcp 65001 > nul & echo %USERPROFILE%"].map(str::to_owned);

        let output = create_process(
            &token,
            &command,
            session_id,
            OutputCapture::new(true, None),
            ChildEnvironment::Elevated(&elevated),
            None,
            None,
            None,
        )
        .expect("run cmd.exe");

        assert_eq!(output.exit_code, 0, "{}", output.stdout);
        assert_eq!(output.stdout.trim(), elevated.profile().display().to_string());
    }

    fn token_user(token: &Token) -> Sid {
        token.sid_and_attributes().expect("query the token user").sid
    }
}
