mod skip;

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::LazyLock;
use std::time::Duration;

use anyhow::{Context as _, ensure};
use serde_json::Value;
use testsuite::cli;
use tokio::process::{Child, Command};

static MOCK_BIN_PATH: LazyLock<PathBuf> = LazyLock::new(|| {
    cli::prebuilt_or_build("TESTSUITE_AGENT_IDENTITY_MOCK_BIN", || {
        escargot::CargoBuild::new()
            .manifest_path("../crates/agent-identity-mock/Cargo.toml")
            .bin("agent-identity-mock")
            .current_release()
            .current_target()
    })
});

static CONFORMANCE_BIN_PATH: LazyLock<PathBuf> = LazyLock::new(|| {
    cli::prebuilt_or_build("TESTSUITE_AGENT_IDENTITY_CONFORMANCE_BIN", || {
        escargot::CargoBuild::new()
            .manifest_path("../crates/agent-identity-conformance/Cargo.toml")
            .bin("agent-identity-conformance")
            .current_release()
            .current_target()
    })
});

fn agent_identity_mock_path() -> &'static Path {
    &MOCK_BIN_PATH
}

fn agent_identity_conformance_path() -> &'static Path {
    &CONFORMANCE_BIN_PATH
}

struct Mock {
    child: Child,
    base_url: String,
    ca_path: PathBuf,
    authority_id: String,
    app_key: String,
    app_secret: String,
}

impl Drop for Mock {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        for _ in 0..100 {
            if self.child.try_wait().ok().flatten().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[cfg(unix)]
mod process_tree {
    use anyhow::{Context as _, ensure};

    unsafe extern "C" {
        fn kill(pid: i32, signal: i32) -> i32;
        fn setsid() -> i32;
        fn getsid(pid: i32) -> i32;
    }

    pub(super) struct RunnerTree(i32);

    pub(super) fn start_session() -> std::io::Result<()> {
        // SAFETY: setsid is async-signal-safe and runs before the child execs.
        if unsafe { setsid() } == -1 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    impl RunnerTree {
        pub(super) fn attach(pid: u32) -> anyhow::Result<Self> {
            let pid = i32::try_from(pid).context("runner PID exceeds process-group range")?;
            // SAFETY: The PID is the child returned by spawn.
            ensure!(unsafe { getsid(pid) } == pid, "runner has no dedicated Unix session");
            Ok(Self(pid))
        }

        pub(super) fn terminate(&self) {
            // SAFETY: The runner leads the original group; stopping it prevents new agent launches.
            let _ = unsafe { kill(-self.0, 9) };
            // Agents use separate process groups in this dedicated session.
            // `ps` lists only PIDs and getsid finds the session members, because the `ps` session column is not portable.
            // On macOS, `sess` prints a kernel session pointer rather than a session ID.
            for _ in 0..3 {
                let output = std::process::Command::new("ps").args(["-e", "-o", "pid="]).output();
                let Ok(output) = output else {
                    break;
                };
                let mut found = false;
                for pid in String::from_utf8_lossy(&output.stdout).split_whitespace() {
                    // PID 0 would make getsid read the caller's session and kill signal the caller's group.
                    let Ok(pid) = pid.parse::<i32>() else {
                        continue;
                    };
                    if pid <= 0 {
                        continue;
                    }
                    // SAFETY: getsid only reads the session of this PID, and returns -1 once the process is gone.
                    if unsafe { getsid(pid) } == self.0 {
                        // SAFETY: This PID was verified as a member of this test's session.
                        let _ = unsafe { kill(pid, 9) };
                        found = true;
                    }
                }
                if !found {
                    break;
                }
            }
        }
    }

    pub(super) fn is_alive(pid: u32) -> bool {
        let Ok(pid) = i32::try_from(pid) else {
            return false;
        };
        // SAFETY: Signal zero probes an existing process without modifying it.
        if unsafe { kill(pid, 0) } != 0 {
            return false;
        }
        let output = std::process::Command::new("ps")
            .args(["-o", "stat=", "-p", &pid.to_string()])
            .output();
        output.is_ok_and(|output| {
            let state = String::from_utf8_lossy(&output.stdout);
            output.status.success() && !state.trim().is_empty() && !state.trim_start().starts_with('Z')
        })
    }
}

#[cfg(windows)]
mod process_tree {
    use std::ffi::c_void;
    use std::ptr;

    use anyhow::ensure;

    type Handle = *mut c_void;
    const PROCESS_TERMINATE: u32 = 0x0001;
    const PROCESS_SET_QUOTA: u32 = 0x0100;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> Handle;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn TerminateJobObject(job: Handle, exit_code: u32) -> i32;
        fn GetExitCodeProcess(process: Handle, exit_code: *mut u32) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
    }

    pub(super) struct RunnerTree(Handle);

    // SAFETY: The owned Windows job handle remains valid across threads.
    unsafe impl Send for RunnerTree {}

    impl RunnerTree {
        pub(super) fn attach(pid: u32) -> anyhow::Result<Self> {
            // SAFETY: Null security attributes and name create a private job.
            let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
            ensure!(
                !handle.is_null(),
                "create runner job: {}",
                std::io::Error::last_os_error()
            );
            let job = Self(handle);
            // SAFETY: The PID is the runner process spawned by this test.
            let process = unsafe { OpenProcess(PROCESS_TERMINATE | PROCESS_SET_QUOTA, 0, pid) };
            ensure!(
                !process.is_null(),
                "open runner process for job assignment: {}",
                std::io::Error::last_os_error()
            );
            // SAFETY: Both handles remain valid until the assignment completes.
            let assigned = unsafe { AssignProcessToJobObject(job.0, process) };
            let error = std::io::Error::last_os_error();
            // SAFETY: OpenProcess returned an owned handle.
            let _ = unsafe { CloseHandle(process) };
            ensure!(assigned != 0, "assign runner process to job: {error}");
            Ok(job)
        }

        pub(super) fn terminate(&self) {
            // SAFETY: This handle is the private job owned by the test.
            let _ = unsafe { TerminateJobObject(self.0, 1) };
        }
    }

    impl Drop for RunnerTree {
        fn drop(&mut self) {
            // SAFETY: CreateJobObjectW returned this owned handle.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    pub(super) fn is_alive(pid: u32) -> bool {
        // SAFETY: This handle is opened for a process that this test spawned.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if process.is_null() {
            return false;
        }
        let mut code = 0;
        // SAFETY: The handle remains valid while Windows writes the exit code.
        let result = unsafe { GetExitCodeProcess(process, &mut code) };
        // SAFETY: OpenProcess returned an owned handle.
        let _ = unsafe { CloseHandle(process) };
        result != 0 && code == 259
    }
}

struct RunnerProcess {
    child: Child,
    tree: process_tree::RunnerTree,
}

impl RunnerProcess {
    async fn start(mut command: Command) -> anyhow::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            // SAFETY: The pre-exec hook only calls the async-signal-safe setsid syscall.
            unsafe { command.as_std_mut().pre_exec(process_tree::start_session) };
        }
        let mut child = command.spawn().context("start Agent Identity conformance")?;
        let pid = child.id().context("runner has no process ID")?;
        let tree = match process_tree::RunnerTree::attach(pid) {
            Ok(tree) => tree,
            Err(error) => {
                let _ = child.start_kill();
                let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
                return Err(error.context("isolate conformance process tree"));
            }
        };
        Ok(Self { child, tree })
    }
}

impl Drop for RunnerProcess {
    fn drop(&mut self) {
        self.tree.terminate();
        let _ = self.child.start_kill();
        for _ in 0..100 {
            if self.child.try_wait().ok().flatten().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

async fn start_mock(state_dir: &Path) -> anyhow::Result<Mock> {
    let app_key = format!("conformance-{}", uuid::Uuid::new_v4());
    let app_secret = uuid::Uuid::new_v4().to_string();
    // The default lifetime of the mock's tokens is DVLS's, so a full run outlasts at least one of them.
    let mut child = Command::new(agent_identity_mock_path())
        .args(["--listen", "127.0.0.1:0", "--path-prefix", "/mock", "--app-key"])
        .arg(&app_key)
        .arg("--app-secret")
        .arg(&app_secret)
        .arg("--state-dir")
        .arg(state_dir)
        .stdout(Stdio::from(std::fs::File::create(state_dir.join("mock-stdout.log"))?))
        .stderr(Stdio::from(std::fs::File::create(state_dir.join("mock-stderr.log"))?))
        .kill_on_drop(true)
        .spawn()
        .context("start Agent Identity mock")?;
    let ready_path = state_dir.join("ready.json");
    let ready = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Ok(bytes) = std::fs::read(&ready_path) {
                return serde_json::from_slice::<Value>(&bytes).context("parse mock ready.json");
            }
            ensure!(child.try_wait()?.is_none(), "mock exited before ready.json");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .context("mock did not become ready")??;
    Ok(Mock {
        child,
        base_url: ready["base_url"].as_str().context("mock base_url")?.to_owned(),
        ca_path: PathBuf::from(ready["tls_ca_pem"].as_str().context("mock tls_ca_pem")?),
        authority_id: ready["authority_id"].as_str().context("mock authority_id")?.to_owned(),
        app_key,
        app_secret,
    })
}

/// How many runners share the conformance tests that may run alongside others.
///
/// The runner runs its tests one at a time, and most of them wait on the agent or the mock rather than compute, so a
/// few runners side by side take a fraction of the time one takes.
const SHARDS: usize = 4;

#[tokio::test(flavor = "multi_thread")]
async fn conformance() -> anyhow::Result<()> {
    // oracle: intent crates/agent-identity-conformance/INTENT.md §Shape
    let project_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .context("workspace root")?;
    let agent_version = std::fs::read_to_string(project_dir.join("VERSION")).context("read workspace VERSION")?;
    let agent_version = agent_version.trim();
    ensure!(!agent_version.is_empty(), "workspace VERSION is empty");
    // The agent refuses a data directory with a directory above it that an account other than the system account,
    // administrators and its own can rename or replace, as a workspace `target` directory's can be. On Windows, the
    // SYSTEM fixture's agent runs as SYSTEM, so even the user's temporary directory fails; `%ProgramData%` passes, and a
    // directory an elevated administrator creates there is owned by Administrators.
    #[cfg(windows)]
    let work_parent = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .context("ProgramData is not set")?;
    #[cfg(not(windows))]
    let work_parent = std::env::temp_dir();
    let mut work_dir = tempfile::Builder::new()
        .prefix("agent-identity-integration-")
        .tempdir_in(work_parent)?;
    // Each runner resets its mocks before every test, so runners side by side need mocks of their own.
    // The tests marked serial run last, alone, because they change machine-wide state or bound a duration that the
    // other runners' load would stretch.
    let shards = futures_util::future::join_all((0..SHARDS).map(|index| {
        run_lane(
            work_dir.path(),
            format!("shard-{index}"),
            vec!["--shard".to_owned(), format!("{index}/{SHARDS}")],
            agent_version,
        )
    }))
    .await;
    let serial = run_lane(
        work_dir.path(),
        "serial".to_owned(),
        vec!["--serial-only".to_owned()],
        agent_version,
    )
    .await;
    let failed: Vec<String> = shards
        .into_iter()
        .chain([serial])
        .filter_map(|lane| match lane {
            Ok(None) => None,
            Ok(Some(failure)) => Some(failure),
            Err(error) => Some(format!("{error:#}")),
        })
        .collect();
    if !failed.is_empty() {
        work_dir.disable_cleanup(true);
    }
    ensure!(
        failed.is_empty(),
        "Agent Identity conformance failed: {}",
        failed.join("; ")
    );
    Ok(())
}

/// Runs the conformance runner with `lane_args` against two mocks of its own, in a new directory under `work_dir`.
///
/// Returns why the runner failed, or `None` when it succeeded.
async fn run_lane(
    work_dir: &Path,
    name: String,
    lane_args: Vec<String>,
    agent_version: &str,
) -> anyhow::Result<Option<String>> {
    let mut lane_dir = tempfile::Builder::new()
        .prefix(&format!("{name}-"))
        .tempdir_in(work_dir)?;
    let first_dir = lane_dir.path().join("mock-1");
    let second_dir = lane_dir.path().join("mock-2");
    std::fs::create_dir(&first_dir)?;
    std::fs::create_dir(&second_dir)?;
    let first = start_mock(&first_dir).await?;
    let second = start_mock(&second_dir).await?;
    let stdout_path = lane_dir.path().join("runner-stdout.log");
    let stderr_path = lane_dir.path().join("runner-stderr.log");
    let mut cmd = Command::new(agent_identity_conformance_path());
    // The secrets go through the environment, which keeps them off the runner's command line.
    cmd.args(["--target", "mock", "--base-url"])
        .arg(&first.base_url)
        .arg("--app-key")
        .arg(&first.app_key)
        .env("AGENT_IDENTITY_CONFORMANCE_APP_SECRET", &first.app_secret)
        .arg("--authority-id")
        .arg(&first.authority_id)
        .arg("--extra-trusted-root")
        .arg(&first.ca_path)
        .arg("--second-base-url")
        .arg(&second.base_url)
        .arg("--second-app-key")
        .arg(&second.app_key)
        .env("AGENT_IDENTITY_CONFORMANCE_SECOND_APP_SECRET", &second.app_secret)
        .arg("--second-authority-id")
        .arg(&second.authority_id)
        .arg("--second-extra-trusted-root")
        .arg(&second.ca_path)
        .arg("--agent-bin")
        .arg(cli::agent_path())
        .arg("--agent-version")
        .arg(agent_version)
        .arg("--work-dir")
        .arg(lane_dir.path().join("runner"))
        .args(&lane_args)
        .stdout(Stdio::from(std::fs::File::create(&stdout_path)?))
        .stderr(Stdio::from(std::fs::File::create(&stderr_path)?))
        .kill_on_drop(true);
    let mut runner = RunnerProcess::start(cmd).await?;
    let status = tokio::time::timeout(Duration::from_secs(15 * 60), runner.child.wait()).await;
    let failure = match status {
        Ok(Ok(status)) if status.success() => None,
        Ok(Ok(status)) => Some(format!("{name} failed ({status})")),
        Ok(Err(error)) => Some(format!("{name}: wait for the runner: {error}")),
        Err(_) => Some(format!("{name} exceeded 15 minutes")),
    };
    drop(runner);
    if failure.is_some() {
        // UNTESTED: a failed or timed-out runner leaves its lane directory, which holds the agent data directories it
        // kept, and the testsuite then keeps the work directory above it.
        // Without them, the `KEPT` paths that the runner printed point to deleted directories.
        // No test fails the runner on purpose, so check by hand with a failing agent test when changing this.
        lane_dir.disable_cleanup(true);
        eprintln!(
            "Kept the Agent Identity conformance directory {}",
            lane_dir.path().display()
        );
    }
    // The lanes run side by side, so each one prints its output in one piece, under its name.
    let stdout = String::from_utf8_lossy(&std::fs::read(stdout_path)?).into_owned();
    let stderr = String::from_utf8_lossy(&std::fs::read(stderr_path)?).into_owned();
    print!("=== Agent Identity conformance {name} ===\n{stdout}");
    eprint!("=== Agent Identity conformance {name} ===\n{stderr}");
    Ok(failure)
}

#[test]
#[ignore = "helper for the outer-timeout process-tree regression"]
fn outer_timeout_runner_helper() -> anyhow::Result<()> {
    // `outer_timeout_kills_agent_group` needs this helper to catch its fault, so the helper carries that test's marker.
    // oracle: mutant dropping the runner kills the runner but not the agent processes it started
    let Some(pid_path) = std::env::var_os("AGENT_IDENTITY_TREE_PID_FILE") else {
        return Ok(());
    };
    let mut command = std::process::Command::new(std::env::current_exe()?);
    command
        .args(["--ignored", "--exact", "agent_identity::outer_timeout_agent_helper"])
        .env("AGENT_IDENTITY_TREE_SLEEP", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    let mut agent = command.spawn().context("spawn separate agent process group")?;
    std::fs::write(pid_path, agent.id().to_string())?;
    let _ = agent.wait();
    Ok(())
}

#[test]
#[ignore = "helper for the outer-timeout process-tree regression"]
fn outer_timeout_agent_helper() {
    // `outer_timeout_kills_agent_group` needs this helper to catch its fault, so the helper carries that test's marker.
    // oracle: mutant dropping the runner kills the runner but not the agent processes it started
    if std::env::var_os("AGENT_IDENTITY_TREE_SLEEP").is_some() {
        std::thread::sleep(Duration::from_secs(30));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn outer_timeout_kills_agent_group() -> anyhow::Result<()> {
    // oracle: mutant dropping the runner kills the runner but not the agent processes it started
    let work_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .context("workspace root")?
        .join("target")
        .join("agent-identity-timeout-tests");
    std::fs::create_dir_all(&work_dir)?;
    let scratch = tempfile::Builder::new().prefix("tree-").tempdir_in(work_dir)?;
    let pid_file = scratch.path().join("agent.pid");
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(["--ignored", "--exact", "agent_identity::outer_timeout_runner_helper"])
        .env("AGENT_IDENTITY_TREE_PID_FILE", &pid_file)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut runner = RunnerProcess::start(command).await?;
    let agent_pid = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(contents) = std::fs::read_to_string(&pid_file)
                && let Ok(pid) = contents.parse::<u32>()
            {
                return Ok::<_, anyhow::Error>(pid);
            }
            ensure!(
                runner.child.try_wait()?.is_none(),
                "runner helper exited before starting an agent"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .context("agent helper did not start")??;
    ensure!(
        process_tree::is_alive(agent_pid),
        "agent helper exited before the timeout"
    );
    ensure!(
        tokio::time::timeout(Duration::from_millis(50), runner.child.wait())
            .await
            .is_err(),
        "runner did not outlive the outer timeout"
    );
    drop(runner);
    let started = std::time::Instant::now();
    while process_tree::is_alive(agent_pid) {
        ensure!(
            started.elapsed() < Duration::from_secs(5),
            "outer timeout left an agent process alive"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(())
}
