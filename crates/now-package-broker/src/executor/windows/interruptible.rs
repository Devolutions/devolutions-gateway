//! Work whose synchronous file I/O other processes can hold up, run under a deadline and a cancellation.
//!
//! A user can hold an oplock on a file that the broker opens, and the open then waits until the holder acknowledges the break, which an uncooperative holder never does.
//! Ending such a wait takes `CancelSynchronousIo`, which only cancels the synchronous I/O a thread waits on, so the work runs on a thread of its own while the calling thread watches.

use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use tokio_util::sync::CancellationToken;
use windows::Win32::Foundation::{DuplicateHandle, HANDLE};
use windows::Win32::System::IO::CancelSynchronousIo;
use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread, THREAD_TERMINATE};

use super::OperationCanceled;

/// How often the work is checked for having returned, and, once it is canceled or past its deadline, interrupted again.
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Run `work` on a thread of its own, and cancel its synchronous I/O, again and again until it returns, once `cancel_token` fires or `limit` elapses.
///
/// The flag passed to `work` is set before the first cancellation, so that `work` can tell a canceled I/O from a finding before it acts on one.
/// Work that is canceled fails with [`OperationCanceled`], and work that passes `limit` fails with an error saying that `doing` took longer, whatever it returned.
/// Only waits that `CancelSynchronousIo` interrupts end early, so the time this takes is not a hard limit.
pub(super) fn run_interruptible<T: Send>(
    thread_name: &str,
    doing: impl FnOnce() -> String,
    cancel_token: &CancellationToken,
    limit: Duration,
    work: impl FnOnce(&AtomicBool) -> anyhow::Result<T> + Send,
) -> anyhow::Result<T> {
    let deadline = Instant::now() + limit;
    let stop = AtomicBool::new(false);
    let worker_handle: OnceLock<OwnedHandle> = OnceLock::new();
    let mut canceled = false;
    let mut timed_out = false;

    // The scope joins the thread on every path, so the work never outlives this call.
    let outcome = std::thread::scope(|scope| {
        let worker = std::thread::Builder::new()
            .name(thread_name.to_owned())
            .spawn_scoped(scope, || {
                // Work that can't be interrupted could keep the caller waiting without limit, so it doesn't run.
                // UNTESTED: The work doesn't run when the thread's handle can't be opened.
                // Tests can't make `DuplicateHandle` fail; when changing this, check that `work` runs only once the handle is set.
                worker_handle
                    .set(current_thread_handle().context("failed to open the thread for interruption")?)
                    .expect("only this thread sets its handle");
                work(&stop)
            })
            .with_context(|| format!("failed to start the '{thread_name}' thread"))?;

        while !worker.is_finished() {
            canceled |= cancel_token.is_cancelled();
            timed_out |= deadline <= Instant::now();
            if (canceled || timed_out)
                && let Some(handle) = worker_handle.get()
            {
                // Set before the first cancellation, so that no canceled I/O can be read as a finding.
                // UNTESTED: `stop` is set before the first `CancelSynchronousIo`.
                // The tests that stop securing set the flag before it starts, so they pass in either order; when changing this, check that the store comes first.
                stop.store(true, Ordering::SeqCst);
                // Fails with `ERROR_NOT_FOUND` while the thread is between I/O calls, which the next round retries.
                // SAFETY: The handle has `THREAD_TERMINATE` access, which `CancelSynchronousIo` requires, and stays open until the scope ends.
                let _ = unsafe { CancelSynchronousIo(HANDLE(handle.as_raw_handle())) };
            }
            std::thread::sleep(POLL_INTERVAL);
        }
        match worker.join() {
            Ok(outcome) => Ok::<_, anyhow::Error>(outcome),
            Err(panic) => std::panic::resume_unwind(panic),
        }
    })?;

    if canceled {
        return Err(anyhow::Error::new(OperationCanceled));
    }
    if timed_out {
        let message = format!("{} took longer than {limit:?}", doing());
        return Err(match outcome {
            Ok(_) => anyhow::anyhow!(message),
            Err(error) => error.context(message),
        });
    }
    outcome
}

/// A handle to the calling thread with the access `CancelSynchronousIo` requires.
fn current_thread_handle() -> windows::core::Result<OwnedHandle> {
    // SAFETY: `GetCurrentProcess` has no preconditions.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: `GetCurrentThread` has no preconditions.
    let thread = unsafe { GetCurrentThread() };
    let mut handle = HANDLE::default();
    // SAFETY: Both pseudo-handles are valid in the calling thread, and `handle` is a live out-pointer.
    unsafe {
        DuplicateHandle(
            process,
            thread,
            process,
            &mut handle,
            THREAD_TERMINATE.0,
            false,
            Default::default(),
        )
    }?;
    // SAFETY: `DuplicateHandle` returned a new handle that nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle.0) })
}
