//! The job object that holds every process of a LocalSystem Chocolatey plan.
//!
//! Every such plan gets one, because its processes run in session 0, where nobody sees or ends what it leaves running, and because it holds the cleanup folders of the machine `TEMP` (see `machine_temp`), unless that `TEMP` lies in its profile.
//! The plan keeps those folders open until it ends, so that nothing deletes or renames them while a Chocolatey run may still delete them.
//! A process the plan started that outlives it, such as a nested `choco` run started by a package script, would delete the folders after the plan released them.
//! The job lets the plan find such processes and end them, and ends the whole tree if the broker dies.
//!
//! The job is created with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, and without either breakaway flag.
//! So a descendant that asks to leave, through `CreateProcess` with `CREATE_BREAKAWAY_FROM_JOB`, fails with access denied, unless `SeTcbPrivilege` lets it leave, which is unverified.
//! Outside a job the flag has no effect, so a package helper or installer that sets it works in other runs and can fail in a LocalSystem Chocolatey plan.
//!
//! The whole job is ended by a cancellation while a process of the plan runs, by the operation timeout, and by a cancellation that arrives once the plan's own command has exited and before the plan has released the job, whether or not a Chocolatey run is left.
//! A cancellation after the plan's own command exited doesn't change the plan's result, which that exit decided.
//! A plan that ends otherwise waits for the Chocolatey runs left in the job and ends them at the plan's deadline, then clears the kill-on-close limit before it closes the job.
//! A member whose image path can't be read counts as a Chocolatey run, and a listed process the plan can't open, or can't confirm as a member, makes it list the job again, since a query can fail on a Chocolatey run that is still going, for example one that is exiting or one queried under load.
//! If it still finds Chocolatey runs or processes it can't inspect, or processes still join the job, [`PAST_DEADLINE_LIMIT`] past the deadline, it ends the whole job, so that a leftover that keeps starting Chocolatey runs can't keep it, and the plans waiting for their turn, waiting without limit.
//! The plan keeps the result of its own command even when it ends a run, or the whole job, past the deadline, since the operation's result is that of the process the broker launched, and the broker's log records each ending.
//! Other leftovers keep running, unless the whole job ends, because a package may start an application on purpose, and such an application is not the plan's to end.
//! A leftover that is not a Chocolatey run, such as a script that starts `choco` later, can still run Chocolatey after the plan released the cleanup folders.
//! A package's MSI runs in the Windows Installer service, outside the job, so neither ending the job nor waiting for its processes covers it.
//!
//! UNTESTED: No descendant of a plan process leaves the job.
//! A process that holds `SeTcbPrivilege`, as the processes of LocalSystem do, may be able to break away whatever the job's limits are; this is unverified.
//! A process outside the job is neither waited for nor ended, so a Chocolatey run among them can delete the cleanup folders after the plan released them.
//! Check, from a LocalSystem process in the job, whether a descendant can leave it, for example through `CREATE_BREAKAWAY_FROM_JOB` or by assigning itself to another job.

use std::mem::{offset_of, size_of};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use tokio_util::sync::CancellationToken;
use tracing::{info, trace, warn};
use win_api_wrappers::handle::Handle;
use win_api_wrappers::process::Process;
use windows::Win32::Foundation::{ERROR_MORE_DATA, WAIT_TIMEOUT};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_BASIC_PROCESS_ID_LIST, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicAccountingInformation, JobObjectBasicProcessIdList, JobObjectExtendedLimitInformation,
    QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
};
use windows::Win32::System::Threading::{PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE};

use crate::operation_tracker::OperationTracker;

/// The exit code of a process the job ends.
const TERMINATED_EXIT_CODE: u32 = 1;

/// How long waiting for a Chocolatey run lasts before the job is listed again and the plan's cancellation is checked.
const WAIT_SLICE_MS: u32 = 100;

/// How long the plan waits for the Chocolatey runs it terminated at its deadline to exit, before it lists the job again.
const TERMINATE_WAIT: Duration = Duration::from_secs(5);

/// How long past its deadline the plan may still find Chocolatey runs to end, processes it can't inspect, or processes joining its job, before it ends the whole job.
///
/// A leftover the plan keeps can keep starting Chocolatey runs, and ending each one as the plan finds it would keep the plan waiting without limit.
const PAST_DEADLINE_LIMIT: Duration = Duration::from_secs(10);

/// A job object that holds every process of one plan.
///
/// Closing the job without [`PlanJob::release`] ends every process in it.
pub(super) struct PlanJob {
    job: Handle,
    /// When the plan must be over: the creation of the job plus the operation timeout.
    deadline: Instant,
}

impl PlanJob {
    /// Create the job, which ends its processes when it closes.
    ///
    /// The job also closes when the broker exits, and the broker runs in the Devolutions Agent service.
    /// So an install that stops the Agent, such as an upgrade of the Agent's own package, ends the plan's processes when the Agent stops.
    /// Chocolatey then doesn't record that install, and nothing after it in the same Chocolatey run happens.
    /// The Agent updates itself through `devolutions-agent-updater`, which runs detached from the Agent so that it outlives the Agent's restart.
    pub(super) fn create() -> anyhow::Result<Self> {
        let deadline = Instant::now() + OperationTracker::operation_timeout();

        // SAFETY: An unnamed job takes no security attributes or name.
        let raw = unsafe { CreateJobObjectW(None, None) }.context("failed to create the plan's job object")?;
        // SAFETY: `CreateJobObjectW` returned an open handle that only this value owns.
        let job = unsafe { Handle::new_owned(raw) }.context("failed to own the plan's job object")?;

        let job = Self { job, deadline };
        job.set_kill_on_close(true)
            .context("failed to make the plan's job end its processes when it closes")?;
        Ok(job)
    }

    /// Put `process` in the job; its descendants then belong to it.
    pub(super) fn assign(&self, process: &Process) -> anyhow::Result<()> {
        // SAFETY: Both handles are open for the call.
        unsafe { AssignProcessToJobObject(self.job.raw(), process.handle.raw()) }
            .context("AssignProcessToJobObject failed")
    }

    /// End every process in the job.
    pub(super) fn terminate(&self) -> anyhow::Result<()> {
        // SAFETY: The job handle is open for the call.
        unsafe { TerminateJobObject(self.job.raw(), TERMINATED_EXIT_CODE) }.context("TerminateJobObject failed")
    }

    /// Finish the plan's use of the job, and return `outcome`, the result of the plan's own processes.
    ///
    /// The plan waits for the Chocolatey runs left in the job until its deadline, then closes the job and leaves the other processes running.
    /// A Chocolatey run left in the job can still delete the cleanup folders at its end, so the plan, which holds them open, waits for it.
    /// A run still going at the deadline is ended and logged, and the whole job is ended at once if `cancel` has fired by the time a listing is checked, or if runs or processes it can't inspect are still found, or processes still join the job, [`PAST_DEADLINE_LIMIT`] past the deadline.
    /// None of these changes `outcome`: the plan's own processes have ended by then, and an operation ends as the exit of the process the broker launched decides.
    /// A failure to release the job is logged, and doesn't change `outcome` either.
    pub(super) fn release<T>(self, cancel: &CancellationToken, outcome: anyhow::Result<T>) -> anyhow::Result<T> {
        let deadline = self.deadline;
        if let Err(error) = self.release_by(deadline, cancel) {
            warn!(error = format!("{error:#}"), "Failed to release the plan's job object");
        }
        outcome
    }

    fn release_by(self, deadline: Instant, cancel: &CancellationToken) -> anyhow::Result<()> {
        self.release_listing_with(deadline, deadline + PAST_DEADLINE_LIMIT, cancel, &mut Self::listing)
    }

    /// [`Self::release_by`], with the whole job ended at `limit` if it is still busy then, and each listing of the job taken by `list`, through which tests choose the limit and add processes to the job.
    fn release_listing_with(
        self,
        deadline: Instant,
        limit: Instant,
        cancel: &CancellationToken,
        list: &mut dyn FnMut(&Self) -> anyhow::Result<Listing>,
    ) -> anyhow::Result<()> {
        // The runs this release terminated.
        // A terminated run executes no more Chocolatey code, so it is not waited for or terminated again, and its handle keeps its process ID from being reused meanwhile.
        // UNTESTED: A terminated run that is slow to exit is not terminated again, so its second termination can't fail and end the whole job, with the leftovers that should keep running.
        // The tests' runs exit as soon as they are terminated; when changing this, check that `pending` leaves out every run in `terminated` whose process ID can be read, and that each terminated run is added to it.
        let mut terminated: Vec<Process> = Vec::new();

        loop {
            let Listing {
                joined,
                members,
                unknown,
            } = match list(&self) {
                Ok(listed) => listed,
                Err(error) => {
                    // Without the listing, the plan can't tell whether a Chocolatey run is left, and the caller releases the cleanup folders next, which a leftover run could then delete.
                    // Ending the whole job is the one step that needs no listing, so it ends any such run.
                    // UNTESTED: A failed listing ends the whole job.
                    // A leftover Chocolatey run would otherwise delete the cleanup folders after the plan released them, and tests can't make the listing fail.
                    // When changing this, check that the job is ended on this path and that no path leaves the loop without a listing.
                    warn!(
                        error = format!("{error:#}"),
                        "Failed to list the processes left in the plan's job; ending the job"
                    );
                    self.terminate()?;
                    break;
                }
            };
            let mut pending: Vec<Process> = Vec::new();
            for process in members
                .into_iter()
                .filter(|member| member.may_be_chocolatey)
                .map(|member| member.process)
            {
                let pid = process.process_id().ok();
                if pid.is_some() && terminated.iter().any(|seen| seen.process_id().ok() == pid) {
                    continue;
                }
                // A run is left out only once a wait reports that it exited, so a wait that fails keeps it pending.
                if !process.wait(Some(0)).is_ok_and(|status| status != WAIT_TIMEOUT) {
                    pending.push(process);
                }
            }
            // A cancellation ends every process of the plan, the leftovers it would otherwise keep included, so it is checked before the release can end with none left to wait for.
            if cancel.is_cancelled() {
                info!("Plan canceled before its job was released; ending the plan's job and keeping the plan's result");
                self.terminate()?;
                // Every process in the job is ended, so the kill-on-close limit can stay.
                return Ok(());
            }
            let Some(first) = pending.first() else {
                // A listed process the release couldn't open, or couldn't confirm as a member, may be a Chocolatey run still going, so the release lists the job again rather than ending.
                // Its process ID may also belong to a process that exited, and then to another, so the release never waits for or ends it alone, and ends the whole job if it is still unknown at the limit.
                if !unknown.is_empty() {
                    if limit <= Instant::now() {
                        // UNTESTED: The process IDs still unknown at the limit are logged.
                        // They are what kept the plan waiting until then, and tests don't capture the log.
                        warn!(pids = ?unknown, "Processes in the plan's job still can't be inspected past its deadline");
                        return self.end_past_deadline();
                    }
                    std::thread::sleep(Duration::from_millis(WAIT_SLICE_MS.into()));
                    continue;
                }
                // A run the listing named may have exited before the release checked it, and may have started another run first, which joined the job after the listing.
                // So the release ends only after a listing during which no process joined the job.
                match self.processes_joined() {
                    Ok(now) if now == joined => break,
                    Ok(_) if limit <= Instant::now() => return self.end_past_deadline(),
                    Ok(_) => {
                        // Processes that keep joining the job would otherwise keep the release listing it without a pause.
                        std::thread::sleep(Duration::from_millis(WAIT_SLICE_MS.into()));
                        continue;
                    }
                    Err(error) => {
                        // Without the count, the plan can't tell whether a run joined the job, and ending the whole job ends any such run.
                        warn!(
                            error = format!("{error:#}"),
                            "Failed to count the processes of the plan's job; ending the job"
                        );
                        self.terminate()?;
                        break;
                    }
                }
            };

            if limit <= Instant::now() {
                return self.end_past_deadline();
            }
            if deadline <= Instant::now() {
                // The runs that refused termination, with the error of each.
                let mut refused = Vec::new();
                for process in &pending {
                    // UNTESTED: Each run ended at the deadline is logged with its process ID and image path.
                    // The plan keeps the result of its own command, so this log is the only record that a run was ended; tests don't capture the log.
                    // When changing this, check that the warning stays inside this loop, before the termination.
                    let image = process.exe_path().map_or_else(
                        |error| format!("unknown ({error:#})"),
                        |path| path.display().to_string(),
                    );
                    warn!(
                        pid = process.process_id().ok(),
                        image, "Terminating a leftover Chocolatey run still going at the plan's deadline"
                    );
                    if let Err(error) = process.terminate(TERMINATED_EXIT_CODE) {
                        refused.push((process, error));
                    }
                }

                // A run that just ended may have started another, which the next listing finds.
                let until = Instant::now() + TERMINATE_WAIT;
                for process in &pending {
                    let remaining = until.saturating_duration_since(Instant::now());
                    let _ = process.wait(Some(u32::try_from(remaining.as_millis()).unwrap_or(u32::MAX)));
                }

                // Windows refuses to terminate a process that is already exiting, and a wait reports it exited only once it has, which a loaded machine delays.
                // A member that is exiting is pending as a Chocolatey run whatever its image once its image path can't be read any more, which happens before the exit ends.
                // So a refusal is a failure only if the run is still going after the wait; ending the whole job at the refusal would end the leftovers that should keep running.
                let mut failed = false;
                for (process, error) in refused {
                    if !process.wait(Some(0)).is_ok_and(|status| status != WAIT_TIMEOUT) {
                        warn!(
                            pid = process.process_id().ok(),
                            %error,
                            "Failed to terminate a leftover Chocolatey run"
                        );
                        failed = true;
                    }
                }
                if failed {
                    // A run that stays alive would be found again at every listing, and would delete the cleanup folders after the plan released them.
                    self.terminate()?;
                    break;
                }

                terminated.extend(pending);
                continue;
            }

            // The wait ends as soon as this run exits, and a nested run it started is found by the next listing.
            // A wait that fails returns at once, so the release pauses instead of listing the job again at once.
            if first.wait(Some(WAIT_SLICE_MS)).is_err() {
                std::thread::sleep(Duration::from_millis(WAIT_SLICE_MS.into()));
            }
        }

        // Closing the job would end whatever is left in it, so the limit goes first.
        self.set_kill_on_close(false)
            .context("failed to let the plan's remaining processes outlive its job")
    }

    /// End the whole job, the leftovers the plan keeps included, which still has Chocolatey runs to end, processes the plan can't inspect, or processes joining it, [`PAST_DEADLINE_LIMIT`] past the plan's deadline.
    fn end_past_deadline(&self) -> anyhow::Result<()> {
        // UNTESTED: Ending the whole job past the deadline is logged.
        // The plan keeps the result of its own command, so this log is the only record that the job was ended; tests don't capture the log.
        warn!(
            "Chocolatey runs or processes the plan can't inspect are still found, or processes still join, in the plan's job past its deadline; ending the whole job, other leftovers included"
        );
        self.terminate()?;
        // Every process in the job is ended, so the kill-on-close limit can stay.
        Ok(())
    }

    /// List the job, counting the processes that joined it first, so that a process that joins the job while or after it is listed changes the count.
    fn listing(&self) -> anyhow::Result<Listing> {
        // UNTESTED: The count is read before the listing, so a process that joins the job while it is listed makes the release list again.
        // A Chocolatey run that joined unlisted and uncounted would delete the cleanup folders after the plan released them, and tests add processes only between listings.
        // When changing this, check that the count is read before `members`.
        let joined = self.processes_joined()?;
        let (members, unknown) = self.members()?;
        Ok(Listing {
            joined,
            members,
            unknown,
        })
    }

    /// The processes in the job, each opened through a handle that also proves it is in the job, and the IDs of the listed processes that couldn't be opened or confirmed as members.
    fn members(&self) -> anyhow::Result<(Vec<Member>, Vec<u32>)> {
        let mut members = Vec::new();
        let mut unknown = Vec::new();
        // UNTESTED: Every process the job lists is waited for or ended as a Chocolatey run, or counted as unknown, unless the job reports it as no member or its image path names another program.
        // A query can fail on a live Chocolatey run, for example one that is exiting or one queried under load, and skipping that run would let the release return while it can still delete the cleanup folders.
        // Tests can't make these queries fail; when changing this, check that every failure to open a listed process or query it leads to waiting for it, ending it or counting it as unknown, never to skipping it, and that the release keeps a run pending unless a wait reports that it exited.
        // A failure can repeat at every listing while the release waits, so each is logged at trace level.
        for pid in self.process_ids()? {
            // A process that exited since the listing can't be opened any more, and neither, briefly, can one that just joined the job.
            let process = match Process::get_by_pid(
                pid,
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | PROCESS_TERMINATE,
            ) {
                Ok(process) => process,
                Err(error) => {
                    trace!(
                        pid,
                        error = format!("{error:#}"),
                        "Failed to open a process in the plan's job"
                    );
                    unknown.push(pid);
                    continue;
                }
            };
            // The listing names a process by its ID, which Windows can give to another process once the first exits; the handle names the process itself.
            // UNTESTED: This check keeps a process that took a recycled process ID from being treated as a member.
            // A process outside the job would otherwise be waited for or terminated, and tests can't recycle an ID.
            // When changing this, check that only a process the job reports as its member reaches the list.
            match self.contains(&process) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(error) => {
                    trace!(
                        pid,
                        error = format!("{error:#}"),
                        "Failed to query whether a process is in the plan's job"
                    );
                    unknown.push(pid);
                    continue;
                }
            }
            let may_be_chocolatey = match process.exe_path() {
                Ok(path) => path
                    .file_name()
                    .is_some_and(|name| name.eq_ignore_ascii_case("choco.exe")),
                Err(error) => {
                    trace!(
                        pid,
                        error = format!("{error:#}"),
                        "Failed to read the image path of a process in the plan's job; counting it as a Chocolatey run"
                    );
                    true
                }
            };
            members.push(Member {
                process,
                may_be_chocolatey,
            });
        }
        Ok((members, unknown))
    }

    fn contains(&self, process: &Process) -> anyhow::Result<bool> {
        let mut result = windows::core::BOOL::default();
        // SAFETY: Both handles are open, and `result` is a live out-pointer.
        unsafe { IsProcessInJob(process.handle.raw(), Some(self.job.raw()), &mut result) }
            .context("IsProcessInJob failed")?;
        Ok(result.as_bool())
    }

    /// How many processes have joined the job since it was created, those that exited included.
    fn processes_joined(&self) -> anyhow::Result<u32> {
        let mut accounting = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        let length =
            u32::try_from(size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>()).expect("the structure is small");

        // SAFETY: The job handle is open, and `accounting` is `length` bytes long.
        unsafe {
            QueryInformationJobObject(
                Some(self.job.raw()),
                JobObjectBasicAccountingInformation,
                (&raw mut accounting).cast(),
                length,
                None,
            )
        }
        .context("QueryInformationJobObject failed")?;
        Ok(accounting.TotalProcesses)
    }

    fn process_ids(&self) -> anyhow::Result<Vec<u32>> {
        // The list is a header followed by the IDs, and a buffer of `usize` has the alignment the header needs.
        let header_words = offset_of!(JOBOBJECT_BASIC_PROCESS_ID_LIST, ProcessIdList) / size_of::<usize>();
        let mut capacity = 64;
        loop {
            let mut buffer = vec![0usize; header_words + capacity];
            let length = u32::try_from(buffer.len() * size_of::<usize>()).context("the process list is too large")?;

            // SAFETY: The job handle is open, and `buffer` is `length` bytes long.
            let queried = unsafe {
                QueryInformationJobObject(
                    Some(self.job.raw()),
                    JobObjectBasicProcessIdList,
                    buffer.as_mut_ptr().cast(),
                    length,
                    None,
                )
            };

            // SAFETY: `buffer` is aligned for the header and holds at least the header.
            let header = unsafe { buffer.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>().read() };
            match queried {
                Ok(()) => {
                    let listed = header.NumberOfProcessIdsInList as usize;
                    return Ok(buffer[header_words..header_words + listed]
                        .iter()
                        .map(|&pid| u32::try_from(pid).expect("a process ID fits into u32"))
                        .collect());
                }
                Err(error) if error.code() == ERROR_MORE_DATA.to_hresult() => {
                    // UNTESTED: The retry after `ERROR_MORE_DATA` lists every process of a job that holds more than the first buffer.
                    // Only a job with more processes than the first buffer holds reaches it, and a listing that stopped at the first buffer would miss leftover Chocolatey runs.
                    // When changing this, check that a job with more than 64 processes is listed in full.
                    // Processes can join the job between the query and the retry, so leave room.
                    capacity = capacity.max(header.NumberOfAssignedProcesses as usize + 16);
                }
                Err(error) => return Err(error).context("QueryInformationJobObject failed"),
            }
        }
    }

    fn set_kill_on_close(&self, enabled: bool) -> anyhow::Result<()> {
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        let length = u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).expect("the structure is small");

        // SAFETY: The job handle is open, and `limits` is `length` bytes long.
        unsafe {
            QueryInformationJobObject(
                Some(self.job.raw()),
                JobObjectExtendedLimitInformation,
                (&raw mut limits).cast(),
                length,
                None,
            )
        }
        .context("QueryInformationJobObject failed")?;

        let flags = &mut limits.BasicLimitInformation.LimitFlags;
        if enabled {
            *flags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        } else {
            *flags &= !JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        }

        // SAFETY: The job handle is open, and `limits` is `length` bytes long.
        unsafe {
            SetInformationJobObject(
                self.job.raw(),
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                length,
            )
        }
        .context("SetInformationJobObject failed")
    }
}

/// A listing of the job.
struct Listing {
    /// How many processes had joined the job when the listing started.
    joined: u32,
    /// The processes the listing found in the job.
    members: Vec<Member>,
    /// The IDs of the listed processes that couldn't be opened, or confirmed as members of the job.
    unknown: Vec<u32>,
}

/// A process in the job.
struct Member {
    process: Process,
    /// Whether it may be a Chocolatey run, which can still delete the cleanup folders: its image file is named `choco.exe`, or its image path can't be read.
    may_be_chocolatey: bool,
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use win_api_wrappers::process::Process;
    use win_api_wrappers::token::Token;

    use super::*;
    use crate::executor::windows::process::tests::{child_environment, elevated_environment_for};
    use crate::executor::windows::process::{CANCEL_GRACE_PERIOD, OutputCapture, create_process};
    use crate::impersonation::tests::current_process_token;

    /// How long a process that a test leaves running sleeps, if nothing ends it first.
    const SLEEP_SECONDS: u32 = 120;

    /// A process ID that a listing reports as unknown, which no process has, since Windows gives out only multiples of 4.
    const NO_PROCESS_ID: u32 = u32::MAX;

    /// Ends the processes a test started, also when the test fails.
    struct Reaper(Vec<Arc<Process>>);

    impl Reaper {
        fn adopt(&mut self, pid: u32) -> Arc<Process> {
            let process = Arc::new(open(pid));
            self.0.push(Arc::clone(&process));
            process
        }

        fn push(&mut self, process: Process) -> Arc<Process> {
            let process = Arc::new(process);
            self.0.push(Arc::clone(&process));
            process
        }
    }

    impl Drop for Reaper {
        fn drop(&mut self) {
            for process in &self.0 {
                let _ = process.terminate(TERMINATED_EXIT_CODE);
            }
            // A process still mapped keeps its image file, and so the temporary folder's removal, from succeeding.
            for process in &self.0 {
                let _ = process.wait(Some(30_000));
            }
        }
    }

    fn open(pid: u32) -> Process {
        Process::get_by_pid(
            pid,
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | PROCESS_TERMINATE,
        )
        .expect("open a process the test started")
    }

    fn is_running(process: &Process) -> bool {
        process.wait(Some(0)).expect("wait for a process") == WAIT_TIMEOUT
    }

    /// Whether `process` has exited within `seconds`.
    fn exits_within(process: &Process, seconds: u32) -> bool {
        process.wait(Some(seconds * 1000)).expect("wait for a process") != WAIT_TIMEOUT
    }

    fn system_path(relative: &str) -> PathBuf {
        let system_root = std::env::var("SystemRoot").expect("SystemRoot is set");
        Path::new(&system_root).join(relative)
    }

    fn quoted(path: &Path) -> String {
        // Inside a single-quoted PowerShell string, a quote is escaped by doubling it.
        path.display().to_string().replace('\'', "''")
    }

    /// A script that starts `exe` sleeping for `seconds` seconds, without waiting for it, and records its process ID in `pid_file`.
    fn start_sleeper(exe: &Path, seconds: u32, pid_file: &Path) -> String {
        format!(
            "$p = Start-Process -FilePath '{exe}' -ArgumentList '-n','{seconds}','127.0.0.1' -WindowStyle Hidden -PassThru; \
             Set-Content -Path '{pid_file}' -Value $p.Id; ",
            exe = quoted(exe),
            pid_file = quoted(pid_file),
        )
    }

    fn ping() -> PathBuf {
        system_path(r"System32\PING.EXE")
    }

    fn read_pid(pid_file: &Path) -> u32 {
        std::fs::read_to_string(pid_file)
            .expect("the script recorded the process ID")
            .trim()
            .parse()
            .expect("the recorded process ID is a number")
    }

    /// The command line that runs `script` in PowerShell.
    fn powershell(script: &str) -> Vec<String> {
        vec![
            system_path(r"System32\WindowsPowerShell\v1.0\powershell.exe")
                .display()
                .to_string(),
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-Command".to_owned(),
            script.to_owned(),
        ]
    }

    /// Runs `script` in PowerShell as a process of `job`, with the current user's token, and waits for it.
    fn run_in_job(
        job: &PlanJob,
        script: &str,
        cancel: Option<&CancellationToken>,
    ) -> anyhow::Result<crate::executor::ExecutionOutput> {
        run_command_in_job(job, &powershell(script), OutputCapture::disabled(), cancel)
    }

    fn run_command_in_job(
        job: &PlanJob,
        command: &[String],
        capture: OutputCapture<'_>,
        cancel: Option<&CancellationToken>,
    ) -> anyhow::Result<crate::executor::ExecutionOutput> {
        let token: Token = current_process_token();
        let session_id = token.session_id().expect("query token session id");
        let elevated = elevated_environment_for(&token);
        create_process(
            &token,
            command,
            session_id,
            capture,
            child_environment(elevated.as_ref()),
            None,
            cancel,
            Some(job),
        )
    }

    fn release_by_in(job: PlanJob, seconds: u64) -> Instant {
        let started = Instant::now();
        job.release_by(started + Duration::from_secs(seconds), &CancellationToken::new())
            .expect("release the job");
        started
    }

    // oracle: regression DGW-535
    #[test]
    fn a_child_of_a_plan_process_belongs_to_the_job() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let pid_file = dir.path().join("pid");
        let job = PlanJob::create().expect("create the job");
        let mut reaper = Reaper(Vec::new());

        // The child belongs to the job because it inherited the job from the root, which was in it when it started the child.
        run_in_job(&job, &start_sleeper(&ping(), SLEEP_SECONDS, &pid_file), None).expect("run the root");

        let child = reaper.adopt(read_pid(&pid_file));
        assert!(
            job.contains(&child).expect("query the job"),
            "the child is not in the job"
        );
    }

    // oracle: regression DGW-535
    #[test]
    fn clearing_kill_on_close_keeps_a_leftover_running_after_the_job_closes() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let pid_file = dir.path().join("pid");
        let job = PlanJob::create().expect("create the job");
        let mut reaper = Reaper(Vec::new());
        run_in_job(&job, &start_sleeper(&ping(), SLEEP_SECONDS, &pid_file), None).expect("run the root");
        let leftover = reaper.adopt(read_pid(&pid_file));
        assert!(job.contains(&leftover).expect("query the job"));

        release_by_in(job, 30);

        assert!(
            !exits_within(&leftover, 2),
            "the leftover ended when the job closed, so clearing the limit did not keep it alive"
        );
    }

    // oracle: regression DGW-535
    #[test]
    fn closing_the_job_without_clearing_kill_on_close_ends_a_leftover() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let pid_file = dir.path().join("pid");
        let job = PlanJob::create().expect("create the job");
        let mut reaper = Reaper(Vec::new());
        run_in_job(&job, &start_sleeper(&ping(), SLEEP_SECONDS, &pid_file), None).expect("run the root");
        let leftover = reaper.adopt(read_pid(&pid_file));

        drop(job);

        assert!(exits_within(&leftover, 30), "closing the job left the process running");
    }

    // oracle: regression DGW-535
    #[test]
    fn a_leftover_chocolatey_run_is_ended_at_the_deadline_while_another_leftover_keeps_running() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let choco = dir.path().join("choco.exe");
        std::fs::copy(ping(), &choco).expect("copy a harmless executable as choco.exe");
        let script = format!(
            "{}{}",
            start_sleeper(&choco, SLEEP_SECONDS, &dir.path().join("choco.pid")),
            start_sleeper(&ping(), SLEEP_SECONDS, &dir.path().join("other.pid")),
        );
        let job = PlanJob::create().expect("create the job");
        let mut reaper = Reaper(Vec::new());
        run_in_job(&job, &script, None).expect("run the root");
        let choco = reaper.adopt(read_pid(&dir.path().join("choco.pid")));
        let other = reaper.adopt(read_pid(&dir.path().join("other.pid")));
        assert!(is_running(&choco) && is_running(&other));

        let started = release_by_in(job, 3);

        assert!(
            Duration::from_secs(3) <= started.elapsed(),
            "the plan did not wait for the Chocolatey run until its deadline"
        );
        assert!(
            exits_within(&choco, 30),
            "the Chocolatey run was still going after the deadline"
        );
        assert!(
            !exits_within(&other, 2),
            "a leftover that is not a Chocolatey run was ended"
        );
    }

    /// Calls back on each log of the termination of a leftover Chocolatey run, which the release writes right before it terminates the run.
    struct OnTerminationLog(std::sync::mpsc::Sender<()>);

    impl tracing::Subscriber for OnTerminationLog {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            // That log is the only one that names the image of a process.
            if event.metadata().fields().field("image").is_some() {
                let _ = self.0.send(());
            }
        }

        fn enter(&self, _: &tracing::span::Id) {}

        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// Release a job that holds a leftover the plan keeps, with its deadline passed, and whose first listing also finds a Chocolatey run that refuses termination, which the test ends `end_run_after` the release logs that it terminates the run, if given; return the leftover.
    ///
    /// The run refuses termination because the release gets no right to terminate it, as Windows refuses to terminate a process that is already exiting.
    fn release_with_a_run_that_refuses_termination(
        reaper: &mut Reaper,
        end_run_after: Option<Duration>,
    ) -> Arc<Process> {
        let job = PlanJob::create().expect("create the job");
        let kept = reaper.push(start_in_job(&job, &ping(), SLEEP_SECONDS).expect("start the leftover the plan keeps"));
        let child = std::process::Command::new(ping())
            .args(["-n", &SLEEP_SECONDS.to_string(), "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("start the run");
        let run = reaper.adopt(child.id());
        let (logged, termination_logs) = std::sync::mpsc::channel();
        // The run is ended once the release has tried to terminate it, which follows the log at once, rather than at a time the release may not have reached.
        let ender = end_run_after.map(|delay| {
            let run = Arc::clone(&run);
            std::thread::spawn(move || {
                let attempted = termination_logs.recv().is_ok();
                if attempted {
                    std::thread::sleep(delay);
                    let _ = run.terminate(TERMINATED_EXIT_CODE);
                }
                attempted
            })
        });
        let started = Instant::now();
        let mut listed = false;

        tracing::subscriber::with_default(OnTerminationLog(logged), || {
            job.release_listing_with(
                started,
                started + Duration::from_secs(60),
                &CancellationToken::new(),
                &mut |job| {
                    let mut listing = job.listing()?;
                    if !listed {
                        listed = true;
                        listing.members.push(Member {
                            process: Process::get_by_pid(
                                run.process_id()?,
                                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                            )?,
                            may_be_chocolatey: true,
                        });
                    }
                    Ok(listing)
                },
            )
        })
        .expect("release the job");

        if let Some(ender) = ender {
            assert!(
                ender.join().expect("the thread that ends the run"),
                "the release did not log that it terminates the run, so the test could not end the run after the release tried to"
            );
        }
        kept
    }

    // oracle: regression DGW-535
    #[test]
    fn a_leftover_chocolatey_run_that_refuses_termination_then_exits_leaves_the_other_leftovers_running() {
        let mut reaper = Reaper(Vec::new());

        // The run stands for one that Windows is still ending at the deadline, which refuses termination and exits shortly after.
        // A second after the release tried to terminate it is well within the release's wait for the runs it terminated.
        let kept = release_with_a_run_that_refuses_termination(&mut reaper, Some(Duration::from_secs(1)));

        assert!(
            !exits_within(&kept, 2),
            "a leftover that is not a Chocolatey run was ended because a run that was exiting refused termination"
        );
    }

    // oracle: regression DGW-535
    #[test]
    fn a_leftover_chocolatey_run_that_refuses_termination_and_keeps_running_ends_the_whole_job() {
        let mut reaper = Reaper(Vec::new());

        let kept = release_with_a_run_that_refuses_termination(&mut reaper, None);

        assert!(
            exits_within(&kept, 30),
            "a Chocolatey run that refused termination kept running, and the release left the job's other processes running"
        );
    }

    /// What joins the job before each listing, in a test of a job still busy past its deadline.
    #[derive(Clone, Copy)]
    enum Arrival {
        /// A Chocolatey run, which the listing then finds.
        ChocolateyRun,
        /// A process that is not a Chocolatey run, which joins between the count and the listing.
        OtherProcess,
        /// A process the listing can't inspect, which starts nothing.
        UninspectableProcess,
    }

    /// Start `exe`, a copy of `ping`, for about `seconds` without a window, and add it to `job`.
    fn start_in_job(job: &PlanJob, exe: &Path, seconds: u32) -> anyhow::Result<Process> {
        use std::os::windows::process::CommandExt as _;

        use windows::Win32::System::Threading::PROCESS_SET_QUOTA;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let child = std::process::Command::new(exe)
            .args(["-n", &seconds.to_string(), "127.0.0.1"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(std::process::Stdio::null())
            .spawn()
            .context("start a process")?;
        // Assigning a process to a job takes `PROCESS_SET_QUOTA` access as well as `PROCESS_TERMINATE`.
        let process = Process::get_by_pid(
            child.id(),
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | PROCESS_TERMINATE | PROCESS_SET_QUOTA,
        )
        .context("open the started process")?;
        if let Err(error) = job.assign(&process) {
            let _ = process.terminate(TERMINATED_EXIT_CODE);
            return Err(error);
        }
        Ok(process)
    }

    /// Release a job that has a leftover the plan keeps, and whose listings each find `arrival`, with a deadline 1 second away and the limit 2 seconds past it, and check that the whole job is ended once the limit passes.
    fn assert_a_job_still_busy_past_its_deadline_is_ended(arrival: Arrival) {
        let dir = tempfile::tempdir().expect("create temp dir");
        let choco = dir.path().join("choco.exe");
        std::fs::copy(ping(), &choco).expect("copy a harmless executable as choco.exe");
        let job = PlanJob::create().expect("create the job");
        let mut reaper = Reaper(Vec::new());
        run_in_job(
            &job,
            &start_sleeper(&ping(), SLEEP_SECONDS, &dir.path().join("kept.pid")),
            None,
        )
        .expect("run the root");
        let kept = reaper.adopt(read_pid(&dir.path().join("kept.pid")));
        let started = Instant::now();
        let mut joined: Vec<Arc<Process>> = Vec::new();
        let mut join = |job: &PlanJob, exe: &Path| -> anyhow::Result<()> {
            // Spaced out, so that the test starts at most about ten processes a second.
            std::thread::sleep(Duration::from_millis(WAIT_SLICE_MS.into()));
            joined.push(Arc::new(start_in_job(job, exe, SLEEP_SECONDS)?));
            Ok(())
        };

        job.release_listing_with(
            started + Duration::from_secs(1),
            started + Duration::from_secs(3),
            &CancellationToken::new(),
            &mut |job| {
                // A release that never gives up would keep listing, so the test fails instead of hanging.
                assert!(
                    started.elapsed() < Duration::from_secs(60),
                    "the release was still listing the job 60 seconds after it started"
                );
                match arrival {
                    Arrival::ChocolateyRun => {
                        join(job, &choco)?;
                        job.listing()
                    }
                    Arrival::OtherProcess => {
                        let count = job.processes_joined()?;
                        join(job, &ping())?;
                        let (members, unknown) = job.members()?;
                        Ok(Listing {
                            joined: count,
                            members,
                            unknown,
                        })
                    }
                    Arrival::UninspectableProcess => {
                        let mut listing = job.listing()?;
                        listing.unknown.push(NO_PROCESS_ID);
                        Ok(listing)
                    }
                }
            },
        )
        .expect("release the job");
        let elapsed = started.elapsed();
        reaper.0.extend(joined.iter().cloned());

        assert!(
            Duration::from_secs(3) <= elapsed,
            "the release returned before the limit past the deadline, after {elapsed:?}"
        );
        assert!(
            exits_within(&kept, 30),
            "the leftover the plan keeps outlived a job still busy past its deadline"
        );
        assert!(
            joined.iter().all(|process| exits_within(process, 30)),
            "a process that joined the job outlived it"
        );
    }

    // oracle: regression DGW-535
    #[test]
    fn a_job_whose_listings_keep_finding_chocolatey_runs_past_its_deadline_is_ended() {
        assert_a_job_still_busy_past_its_deadline_is_ended(Arrival::ChocolateyRun);
    }

    // oracle: regression DGW-535
    #[test]
    fn a_job_that_processes_keep_joining_past_its_deadline_is_ended() {
        // A process that joins the job after the count can't be told from a Chocolatey run until a listing finds it, so a job that processes keep joining may be one in which Chocolatey runs keep appearing.
        assert_a_job_still_busy_past_its_deadline_is_ended(Arrival::OtherProcess);
    }

    // oracle: regression DGW-535
    #[test]
    fn a_job_with_a_process_that_stays_uninspectable_past_its_deadline_is_ended() {
        // A process the plan can't inspect may be a Chocolatey run, and its process ID may since belong to another process, so only ending the whole job is sure to end it.
        assert_a_job_still_busy_past_its_deadline_is_ended(Arrival::UninspectableProcess);
    }

    // oracle: regression DGW-535
    #[test]
    fn a_listing_with_a_process_the_release_cannot_inspect_is_followed_by_another() {
        let job = PlanJob::create().expect("create the job");
        let started = Instant::now();
        let mut listings: u32 = 0;

        // The job stays empty, so its count stays at 0, and only the first listing finds a process it can't inspect.
        job.release_listing_with(
            started + Duration::from_secs(60),
            started + Duration::from_secs(70),
            &CancellationToken::new(),
            &mut |_| {
                listings += 1;
                Ok(Listing {
                    joined: 0,
                    members: Vec::new(),
                    unknown: if listings == 1 { vec![NO_PROCESS_ID] } else { Vec::new() },
                })
            },
        )
        .expect("release the job");

        assert_eq!(
            listings, 2,
            "the release didn't list the job again after a listing with a process it couldn't inspect"
        );
    }

    /// Release a job whose listings each are `listing()`, with the deadline passed and the limit a second away, and check that the release pauses between listings.
    fn assert_a_busy_release_pauses_between_listings(listing: fn() -> Listing) {
        let job = PlanJob::create().expect("create the job");
        let started = Instant::now();
        let mut listings: u32 = 0;

        job.release_listing_with(
            started,
            started + Duration::from_secs(1),
            &CancellationToken::new(),
            &mut |_| {
                listings += 1;
                Ok(listing())
            },
        )
        .expect("release the job");

        // A pause of `WAIT_SLICE_MS` between listings allows a listing per pause in the second before the limit.
        assert!(
            listings <= 1000 / WAIT_SLICE_MS + 5,
            "the release listed the job {listings} times in a second"
        );
    }

    // oracle: mutant listing the job again without a pause while processes keep joining it
    #[test]
    fn a_release_whose_job_keeps_changing_pauses_between_listings() {
        // A count no job reaches makes every pass see processes that joined during the listing, without starting any.
        assert_a_busy_release_pauses_between_listings(|| Listing {
            joined: u32::MAX,
            members: Vec::new(),
            unknown: Vec::new(),
        });
    }

    // oracle: mutant listing the job again without a pause while a process stays uninspectable
    #[test]
    fn a_release_with_a_process_that_stays_uninspectable_pauses_between_listings() {
        assert_a_busy_release_pauses_between_listings(|| Listing {
            joined: 0,
            members: Vec::new(),
            unknown: vec![NO_PROCESS_ID],
        });
    }

    // oracle: regression DGW-535
    #[test]
    fn a_chocolatey_run_that_joins_the_job_after_a_listing_is_waited_for() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let choco = dir.path().join("choco.exe");
        std::fs::copy(ping(), &choco).expect("copy a harmless executable as choco.exe");
        let job = PlanJob::create().expect("create the job");
        let mut reaper = Reaper(Vec::new());
        let mut run: Option<Arc<Process>> = None;
        let started = Instant::now();

        // The run joins the job right after the first listing, as a run started by a run that exited right after a listing does, so that listing misses it.
        job.release_listing_with(
            started + Duration::from_secs(60),
            started + Duration::from_secs(70),
            &CancellationToken::new(),
            &mut |job| {
                let listing = job.listing()?;
                if run.is_none() {
                    run = Some(reaper.push(start_in_job(job, &choco, 3)?));
                }
                Ok(listing)
            },
        )
        .expect("release the job");

        let run = run.expect("the run joined the job");
        assert!(
            !is_running(&run),
            "the release ended while a Chocolatey run that joined the job after a listing was still going"
        );
        assert_eq!(
            run.exit_code().expect("query the exit code"),
            0,
            "the release ended the Chocolatey run rather than waiting for it"
        );
    }

    // oracle: regression DGW-535
    #[test]
    fn a_leftover_chocolatey_run_that_ends_before_the_deadline_is_waited_for_only_until_it_ends() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let choco = dir.path().join("choco.exe");
        std::fs::copy(ping(), &choco).expect("copy a harmless executable as choco.exe");
        let job = PlanJob::create().expect("create the job");
        let mut reaper = Reaper(Vec::new());
        run_in_job(&job, &start_sleeper(&choco, 15, &dir.path().join("choco.pid")), None).expect("run the root");
        let choco = reaper.adopt(read_pid(&dir.path().join("choco.pid")));

        let started = release_by_in(job, 60);

        assert!(
            !is_running(&choco),
            "the plan did not wait for the Chocolatey run to end"
        );
        assert_eq!(
            choco.exit_code().expect("query the exit code"),
            0,
            "the Chocolatey run was ended before it finished"
        );
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "the plan waited past the end of the Chocolatey run"
        );
    }

    // oracle: regression DGW-535
    #[test]
    fn canceling_while_a_chocolatey_run_is_left_ends_the_job_at_once_and_keeps_the_plans_result() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let choco = dir.path().join("choco.exe");
        std::fs::copy(ping(), &choco).expect("copy a harmless executable as choco.exe");
        let job = PlanJob::create().expect("create the job");
        let mut reaper = Reaper(Vec::new());
        // The root exits on its own with a code of its own, which the plan's result must carry.
        let outcome = run_in_job(
            &job,
            &format!(
                "{}exit 3",
                start_sleeper(&choco, SLEEP_SECONDS, &dir.path().join("choco.pid"))
            ),
            None,
        );
        let choco = reaper.adopt(read_pid(&dir.path().join("choco.pid")));
        assert!(is_running(&choco));
        let cancel = CancellationToken::new();
        cancel.cancel();

        let started = Instant::now();
        let outcome = job.release(&cancel, outcome);

        let output = outcome.expect("a plan canceled after its root exited on its own keeps the root's result");
        assert_eq!(output.exit_code, 3, "the plan's result is not the root's exit");
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "the canceled plan waited for the Chocolatey run"
        );
        assert!(
            exits_within(&choco, 30),
            "the canceled plan left the Chocolatey run going"
        );
    }

    // oracle: regression DGW-535
    #[test]
    fn canceling_once_no_chocolatey_run_is_left_still_ends_the_job_and_keeps_the_plans_result() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let job = PlanJob::create().expect("create the job");
        let mut reaper = Reaper(Vec::new());
        // The root leaves a process that is not a Chocolatey run, which a plan that ends normally keeps, and exits on its own with a code of its own.
        let outcome = run_in_job(
            &job,
            &format!(
                "{}exit 3",
                start_sleeper(&ping(), SLEEP_SECONDS, &dir.path().join("kept.pid"))
            ),
            None,
        );
        let kept = reaper.adopt(read_pid(&dir.path().join("kept.pid")));
        assert!(is_running(&kept));
        let cancel = CancellationToken::new();
        cancel.cancel();

        let outcome = job.release(&cancel, outcome);

        let output = outcome.expect("a plan canceled after its root exited on its own keeps the root's result");
        assert_eq!(output.exit_code, 3, "the plan's result is not the root's exit");
        assert!(
            exits_within(&kept, 30),
            "the canceled plan left a process it started running"
        );
    }

    /// Cancels the plan when dropped, so that a failure of the thread that should cancel it can't leave the plan waiting for its root.
    struct CancelOnDrop(CancellationToken);

    impl Drop for CancelOnDrop {
        fn drop(&mut self) {
            self.0.cancel();
        }
    }

    fn image_name(process: &Process) -> Option<String> {
        process
            .exe_path()
            .ok()?
            .file_name()
            .map(|name| name.to_string_lossy().to_ascii_lowercase())
    }

    // oracle: regression DGW-535
    #[test]
    fn canceling_a_plan_ends_its_whole_tree() {
        // The root exits on the ctrl event, as most console programs do.
        // The grandchild is in a console of its own, so the event does not reach it, and only ending the job can stop it.
        let signal = format!("dgw515{}", std::process::id());
        let command = vec![
            system_path(r"System32\cmd.exe").display().to_string(),
            "/d".to_owned(),
            "/c".to_owned(),
            // The command line has no quotes of its own, which the argument quoting would escape in a way `cmd` doesn't read.
            format!("start /min ping.exe -n {SLEEP_SECONDS} 127.0.0.1 & waitfor /t {SLEEP_SECONDS} {signal}"),
        ];
        let job = Arc::new(PlanJob::create().expect("create the job"));
        let cancel = CancellationToken::new();

        // The processes are opened before the cancellation, because a process that has ended can't be opened any more.
        let canceler = std::thread::spawn({
            let job = Arc::clone(&job);
            let guard = CancelOnDrop(cancel.clone());
            move || {
                let _guard = guard;
                let deadline = Instant::now() + Duration::from_secs(60);
                loop {
                    let (members, _) = job.members().expect("list the job's processes");
                    let has = |name: &str| {
                        members
                            .iter()
                            .any(|member| image_name(&member.process).as_deref() == Some(name))
                    };
                    // The plan is canceled only once `waitfor` runs.
                    // A `cmd` that gets the ctrl event before then can go on to start `waitfor`, which never sees the event, so the root would not exit on it.
                    if has("ping.exe") && has("cmd.exe") && has("waitfor.exe") {
                        return members.into_iter().map(|member| member.process).collect::<Vec<_>>();
                    }
                    assert!(Instant::now() < deadline, "the plan's processes did not start");
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        });
        let started = Instant::now();
        let result = run_command_in_job(&job, &command, OutputCapture::disabled(), Some(&cancel));
        let elapsed = started.elapsed();
        cancel.cancel();
        let members = canceler.join().expect("canceler thread");
        let mut reaper = Reaper(Vec::new());
        let members: Vec<_> = members.into_iter().map(|process| reaper.push(process)).collect();

        let error = result.expect_err("a canceled plan must fail");
        assert!(
            error
                .chain()
                .any(|cause| cause.is::<crate::executor::OperationCanceled>()),
            "unexpected error: {error:#}"
        );
        assert!(
            elapsed < CANCEL_GRACE_PERIOD.saturating_sub(Duration::from_secs(10)),
            "the root did not exit on the ctrl event, so this run did not reach the job through the root's exit"
        );
        for member in &members {
            assert!(exits_within(member, 30), "a process of the plan is still running");
        }
    }

    /// Ends every process of the job when dropped, so that a test leaves nothing running even when it fails.
    struct TerminateOnDrop(Arc<PlanJob>);

    impl Drop for TerminateOnDrop {
        fn drop(&mut self) {
            let _ = self.0.terminate();
        }
    }

    // oracle: regression DGW-535
    #[test]
    fn a_leftover_holding_the_output_pipe_does_not_keep_the_plan_waiting() {
        // `start /b` runs the leftover without a console of its own, and it inherits the root's handles, the write end of the output pipe included.
        let command = vec![
            system_path(r"System32\cmd.exe").display().to_string(),
            "/d".to_owned(),
            "/c".to_owned(),
            format!("start /b {} -n {SLEEP_SECONDS} 127.0.0.1", ping().display()),
        ];
        let job = Arc::new(PlanJob::create().expect("create the job"));
        let _terminate = TerminateOnDrop(Arc::clone(&job));
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn({
            let job = Arc::clone(&job);
            move || {
                let _ = sender.send(run_command_in_job(&job, &command, OutputCapture::new(true, None), None));
            }
        });

        // The leftover keeps the pipe open for 2 minutes, so a plan that waited for it to close would still be waiting.
        let output = match receiver.recv_timeout(Duration::from_secs(60)) {
            Ok(result) => result.expect("run the plan"),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                panic!("the plan waited for the leftover to close its output pipe")
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => panic!("the plan's thread panicked"),
        };

        assert_eq!(output.exit_code, 0, "captured output: {:?}", output.stdout);
        assert!(
            output.stdout.contains("127.0.0.1"),
            "the leftover writes to the plan's output pipe: {:?}",
            output.stdout
        );
        let leftover_running =
            job.members().expect("list the job's processes").0.iter().any(|member| {
                image_name(&member.process).as_deref() == Some("ping.exe") && is_running(&member.process)
            });
        assert!(
            leftover_running,
            "the leftover was still running when the plan returned"
        );
    }
}
