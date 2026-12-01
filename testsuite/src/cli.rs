#![allow(clippy::unwrap_used, reason = "test infrastructure can panic on errors")]

use std::net::Ipv4Addr;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use anyhow::Context as _;

static JETSOCAT_BIN_PATH: LazyLock<std::path::PathBuf> = LazyLock::new(|| {
    let mut build = escargot::CargoBuild::new()
        .manifest_path("../jetsocat/Cargo.toml")
        .bin("jetsocat")
        .current_release()
        .current_target();

    // Match CI: on Windows, build with native-tls instead of the default rustls.
    if cfg!(windows) {
        build = build.no_default_features().features("native-tls detect-proxy");
    }

    build.run().expect("build jetsocat").path().to_path_buf()
});

pub fn jetsocat_assert_cmd() -> assert_cmd::Command {
    let mut cmd = assert_cmd::Command::new(&*JETSOCAT_BIN_PATH);
    cmd.env("RUST_BACKTRACE", "0");
    cmd
}

pub fn jetsocat_cmd() -> std::process::Command {
    let mut cmd = std::process::Command::new(&*JETSOCAT_BIN_PATH);
    cmd.env("RUST_BACKTRACE", "0");
    cmd
}

pub fn jetsocat_tokio_cmd() -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(&*JETSOCAT_BIN_PATH);
    cmd.env("RUST_BACKTRACE", "0");
    cmd
}

static DGW_BIN_PATH: LazyLock<std::path::PathBuf> = LazyLock::new(|| {
    escargot::CargoBuild::new()
        .manifest_path("../devolutions-gateway/Cargo.toml")
        .bin("devolutions-gateway")
        .current_release()
        .current_target()
        .run()
        .expect("build Devolutions Gateway")
        .path()
        .to_path_buf()
});

pub fn dgw_assert_cmd() -> assert_cmd::Command {
    let mut cmd = assert_cmd::Command::new(&*DGW_BIN_PATH);
    cmd.env("RUST_BACKTRACE", "0");
    cmd
}

pub fn dgw_cmd() -> std::process::Command {
    let mut cmd = std::process::Command::new(&*DGW_BIN_PATH);
    cmd.env("RUST_BACKTRACE", "0");
    cmd
}

pub fn dgw_tokio_cmd() -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(&*DGW_BIN_PATH);
    cmd.env("RUST_BACKTRACE", "0");
    cmd
}

/// Starts Devolutions Gateway and waits for its HTTP listener.
///
/// The caller must keep `config_handle` alive until the process exits because it owns the
/// temporary configuration directory.
pub async fn start_dgw(config_handle: &crate::dgw_config::DgwConfigHandle) -> anyhow::Result<tokio::process::Child> {
    let mut process = dgw_tokio_cmd()
        .env("DGATEWAY_CONFIG_PATH", config_handle.config_dir())
        .kill_on_drop(true)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .context("start Devolutions Gateway")?;

    if let Err(error) = wait_for_tcp_port(&mut process, config_handle.http_port()).await {
        let _ = process.kill().await;
        let _ = process.wait().await;
        return Err(error).context("wait for Devolutions Gateway HTTP listener");
    }

    Ok(process)
}

static AGENT_BIN_PATH: LazyLock<std::path::PathBuf> = LazyLock::new(|| {
    escargot::CargoBuild::new()
        .manifest_path("../devolutions-agent/Cargo.toml")
        .bin("devolutions-agent")
        .current_release()
        .current_target()
        .run()
        .expect("build Devolutions Agent")
        .path()
        .to_path_buf()
});

pub fn agent_assert_cmd() -> assert_cmd::Command {
    let mut cmd = assert_cmd::Command::new(&*AGENT_BIN_PATH);
    cmd.env("RUST_BACKTRACE", "0");
    cmd
}

pub fn agent_tokio_cmd() -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(&*AGENT_BIN_PATH);
    cmd.env("RUST_BACKTRACE", "0");
    cmd
}

pub fn agent_path() -> &'static std::path::Path {
    &AGENT_BIN_PATH
}

pub fn assert_stderr_eq(output: &assert_cmd::assert::Assert, expected: expect_test::Expect) {
    let stderr = std::str::from_utf8(&output.get_output().stderr).unwrap();
    expected.assert_eq(stderr);
}

// Devolutions Gateway creates and migrates its SQLite databases before binding its listeners.
// On a busy machine, their writes and fsyncs alone have delayed a debug build's listeners by more than 10 seconds.
const READY_TIMEOUT: Duration = Duration::from_secs(30);
const READY_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Waits until `process` accepts connections on a localhost TCP port.
///
/// Polls every 50ms for up to 30 seconds.
///
/// # Errors
/// Returns an error if the process exits first, or if the port is not ready within the timeout.
pub async fn wait_for_tcp_port(process: &mut tokio::process::Child, port: u16) -> anyhow::Result<()> {
    let deadline = Instant::now() + READY_TIMEOUT;

    loop {
        if let Some(status) = process.try_wait().context("query the process status")? {
            anyhow::bail!("process exited with {status} before port {port} became ready");
        }

        if tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .is_ok()
        {
            return Ok(());
        }

        if deadline < Instant::now() {
            anyhow::bail!("port {port} did not become ready within {READY_TIMEOUT:?}");
        }

        tokio::time::sleep(READY_POLL_INTERVAL).await;
    }
}

/// Spawns `command` and waits until the process binds a localhost TCP port, without connecting to it.
///
/// Use this instead of [`wait_for_tcp_port`] when the listener accepts only a single connection, such as the
/// `tcp-listen://` and `ws-listen://` pipes of jetsocat, because a probing connection would consume it.
/// The probe binds the port itself instead, and `AddrInUse` means the process has claimed it.
/// A process that binds while the probe holds the port fails with an address-in-use error and exits, so the process is
/// spawned again when its stderr reports one, up to three attempts.
/// A JMUX listener does not exit when its bind fails, so use [`spawn_and_wait_for_jmux_listener`] for it instead.
///
/// The process's stderr is piped and copied to the test's stderr.
///
/// # Errors
/// Returns an error if the process exits before binding the port, or if the port is not bound within 30 seconds.
pub async fn spawn_and_wait_for_port_bound(
    command: &mut tokio::process::Command,
    port: u16,
) -> anyhow::Result<tokio::process::Child> {
    const MAX_ATTEMPTS: usize = 3;

    command.stderr(std::process::Stdio::piped());

    let mut attempt = 1;

    loop {
        let mut process = command.spawn().context("spawn the listening process")?;
        let stderr = process.stderr.take().context("take the process stderr")?;
        let stderr = tokio::spawn(copy_stderr(stderr));

        let Err(error) = wait_for_port_bound(&mut process, port).await else {
            return Ok(process);
        };

        let _ = process.kill().await;
        let stderr = stderr.await.context("copy the process stderr")?;

        if !(attempt < MAX_ATTEMPTS && reports_addr_in_use(&stderr)) {
            return Err(error);
        }

        attempt += 1;
    }

    async fn copy_stderr(mut stderr: tokio::process::ChildStderr) -> String {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let mut test_stderr = tokio::io::stderr();
        let mut captured = Vec::new();
        let mut buf = [0; 1024];

        while let Ok(read @ 1..) = stderr.read(&mut buf).await {
            let _ = test_stderr.write_all(&buf[..read]).await;
            captured.extend_from_slice(&buf[..read]);
        }

        String::from_utf8_lossy(&captured).into_owned()
    }

    fn reports_addr_in_use(stderr: &str) -> bool {
        // A Rust I/O error displays the raw OS error code, which std maps to the same kind on every platform.
        stderr
            .split("(os error ")
            .skip(1)
            .filter_map(|rest| rest.split_once(')')?.0.parse().ok())
            .any(|code| std::io::Error::from_raw_os_error(code).kind() == std::io::ErrorKind::AddrInUse)
    }
}

/// Spawns a jetsocat `jmux-proxy` command and waits until its listener logs `Start listener`.
///
/// A JMUX listener binds in a background task, so jetsocat keeps running when that bind fails, and spawning it again
/// cannot restore a connection that a single-accept JMUX server has already accepted.
/// The probe of [`spawn_and_wait_for_port_bound`] could make that bind fail, so this waits for the log line instead.
/// The command must pass `--log-term --color=never`, so that jetsocat logs to stderr, which is piped.
///
/// # Errors
/// Returns an error if the process exits or a listener fails first, or if no listener starts within 30 seconds.
pub async fn spawn_and_wait_for_jmux_listener(
    command: &mut tokio::process::Command,
) -> anyhow::Result<tokio::process::Child> {
    use tokio::io::AsyncBufReadExt as _;

    command.stderr(std::process::Stdio::piped());

    let mut process = command.spawn().context("spawn jetsocat")?;
    let stderr = process.stderr.take().context("take the process stderr")?;
    let mut lines = tokio::io::BufReader::new(stderr).lines();
    let mut logged = String::new();

    let started = tokio::time::timeout(READY_TIMEOUT, async {
        while let Some(line) = lines.next_line().await? {
            if line.contains("Start listener") {
                return Ok(true);
            }

            logged.push_str(&line);
            logged.push('\n');

            if line.contains("Task failed") {
                return Ok(false);
            }
        }

        // Stderr closed: the process exited.
        Ok::<_, std::io::Error>(false)
    })
    .await;

    match started {
        Ok(Ok(true)) => {
            // Keep reading so that jetsocat never blocks on a full pipe.
            tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });

            Ok(process)
        }
        Ok(Ok(false)) => {
            let _ = process.kill().await;
            anyhow::bail!("jetsocat listener did not start; stderr:\n{logged}")
        }
        Ok(Err(error)) => {
            let _ = process.kill().await;
            Err(anyhow::Error::new(error).context("read jetsocat stderr"))
        }
        Err(_) => {
            let _ = process.kill().await;
            anyhow::bail!("jetsocat listener did not start within {READY_TIMEOUT:?}; stderr:\n{logged}")
        }
    }
}

/// Waits until `process` binds a localhost TCP port, by binding the port itself.
async fn wait_for_port_bound(process: &mut tokio::process::Child, port: u16) -> anyhow::Result<()> {
    use std::io::ErrorKind;

    let deadline = Instant::now() + READY_TIMEOUT;

    loop {
        if let Some(status) = process.try_wait().context("query the process status")? {
            anyhow::bail!("process exited with {status} before binding port {port}");
        }

        match tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await {
            // The process has not claimed the port yet.
            // Drop the listener before sleeping: a temporary in a match arm can live across an await point,
            // which would keep the port bound and prevent the process from claiming it.
            Ok(listener) => drop(listener),
            // On Linux this is AddrInUse; on Windows with SO_EXCLUSIVEADDRUSE it is PermissionDenied (WSAEACCES).
            Err(error) if matches!(error.kind(), ErrorKind::AddrInUse | ErrorKind::PermissionDenied) => return Ok(()),
            Err(error) => return Err(anyhow::Error::new(error).context("probe the port")),
        }

        if deadline < Instant::now() {
            anyhow::bail!("port {port} was not bound within {READY_TIMEOUT:?}");
        }

        tokio::time::sleep(READY_POLL_INTERVAL).await;
    }
}
