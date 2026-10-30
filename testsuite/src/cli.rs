#![allow(clippy::unwrap_used, reason = "test infrastructure can panic on errors")]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use anyhow::Context as _;

static JETSOCAT_BIN_PATH: LazyLock<PathBuf> = LazyLock::new(|| {
    prebuilt_or_build("TESTSUITE_JETSOCAT_BIN", || {
        let build = escargot::CargoBuild::new()
            .manifest_path("../jetsocat/Cargo.toml")
            .bin("jetsocat")
            .current_release()
            .current_target();

        // Match CI: on Windows, build with native-tls instead of the default rustls.
        if cfg!(windows) {
            build.no_default_features().features("native-tls detect-proxy")
        } else {
            build
        }
    })
});

/// The binary at the path that the environment variable `variable` holds, or else the one `build` builds.
///
/// A per-package build resolves features differently from a workspace build, so it compiles much of the dependency
/// graph again.
/// CI builds each binary once, in the same Cargo invocation as the test binaries, and passes its path through the
/// variable; without it, as in a local `cargo test -p testsuite`, the binary is built on first use.
///
/// # Panics
/// Panics if the variable names no file, or if the build fails.
pub fn prebuilt_or_build(variable: &str, build: fn() -> escargot::CargoBuild) -> PathBuf {
    if let Some(path) = std::env::var_os(variable) {
        let path = PathBuf::from(path);
        assert!(
            path.is_file(),
            "{variable} names {}, which is not a file",
            path.display()
        );
        return path;
    }

    build()
        .run()
        .unwrap_or_else(|error| panic!("build the binary that {variable} would name: {error}"))
        .path()
        .to_path_buf()
}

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

static DGW_BIN_PATH: LazyLock<PathBuf> = LazyLock::new(|| {
    prebuilt_or_build("TESTSUITE_DGW_BIN", || {
        escargot::CargoBuild::new()
            .manifest_path("../devolutions-gateway/Cargo.toml")
            .bin("devolutions-gateway")
            .current_release()
            .current_target()
    })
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

static AGENT_BIN_PATH: LazyLock<PathBuf> = LazyLock::new(|| {
    prebuilt_or_build("TESTSUITE_AGENT_BIN", || {
        escargot::CargoBuild::new()
            .manifest_path("../devolutions-agent/Cargo.toml")
            .bin("devolutions-agent")
            .current_release()
            .current_target()
    })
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

static CREDENTIAL_INJECTION_MOCK_BIN_PATH: LazyLock<std::path::PathBuf> = LazyLock::new(|| {
    escargot::CargoBuild::new()
        .manifest_path("../crates/credential-injection-mock/Cargo.toml")
        .bin("credential-injection-mock")
        .current_release()
        .current_target()
        .run()
        .expect("build credential-injection-mock")
        .path()
        .to_path_buf()
});

pub fn credential_injection_mock_tokio_cmd() -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(&*CREDENTIAL_INJECTION_MOCK_BIN_PATH);
    cmd.env("RUST_BACKTRACE", "0");
    cmd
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

/// Spawns jetsocat with `args`, which must start exactly one TCP or WebSocket listener, and returns the address it bound.
///
/// Bind the listener to `127.0.0.1:0`: jetsocat logs the bound address once the listener is bound, which needs no
/// reserved port and no probe of the listener, whose single-accept pipes a probing connection would consume.
/// The helper appends `--log-term --color=never` to `args`, so that jetsocat logs to stderr, which is piped.
/// Every stderr line is forwarded to the test's stderr for as long as the process runs.
///
/// # Errors
/// Returns an error if jetsocat exits or logs an error before its listener is bound, or if it is not bound within 30
/// seconds.
pub async fn spawn_jetsocat_listener(
    command: &mut tokio::process::Command,
    args: &str,
) -> anyhow::Result<(tokio::process::Child, SocketAddr)> {
    use tokio::io::AsyncBufReadExt as _;

    /// Reads a log line of the form `<timestamp> <LEVEL> <spans>: <target>: <message> <fields>`.
    fn listener_outcome(line: &str) -> Option<Result<SocketAddr, String>> {
        let mut words = line.split_whitespace();

        if words.nth(1) == Some("ERROR") {
            return Some(Err(line.to_owned()));
        }

        words
            .find_map(|word| word.strip_prefix("local_addr=")?.parse().ok())
            .map(Ok)
    }

    let mut process = command
        .env("JETSOCAT_ARGS", format!("{args} --log-term --color=never"))
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("spawn jetsocat")?;
    let stderr = process.stderr.take().context("take the jetsocat stderr")?;
    let (bound_tx, bound_rx) = tokio::sync::oneshot::channel();

    tokio::spawn(async move {
        let mut lines = tokio::io::BufReader::new(stderr).lines();
        let mut bound_tx = Some(bound_tx);

        while let Ok(Some(line)) = lines.next_line().await {
            eprintln!("{line}");

            if let Some(outcome) = listener_outcome(&line)
                && let Some(bound_tx) = bound_tx.take()
            {
                let _ = bound_tx.send(outcome);
            }
        }
    });

    let error = match tokio::time::timeout(READY_TIMEOUT, bound_rx).await {
        Ok(Ok(Ok(local_addr))) => return Ok((process, local_addr)),
        Ok(Ok(Err(line))) => anyhow::anyhow!("jetsocat logged an error before its listener was bound: {line}"),
        // Stderr closed before the listener was bound, so the process exited.
        Ok(Err(_)) => {
            let status = process.wait().await.context("wait for jetsocat")?;
            anyhow::anyhow!("jetsocat exited with {status} before its listener was bound")
        }
        Err(_) => anyhow::anyhow!("jetsocat listener was not bound within {READY_TIMEOUT:?}"),
    };

    let _ = process.kill().await;

    Err(error)
}
