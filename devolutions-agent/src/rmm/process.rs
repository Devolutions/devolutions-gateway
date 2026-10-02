use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, bail};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::Command;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use super::model::TaskOutcome;

const COLLECTOR_OUTPUT_LIMIT: u32 = 8 * 1024 * 1024;

#[derive(Debug)]
pub(super) struct ProcessOutput {
    pub(super) outcome: TaskOutcome,
    pub(super) exit_code: Option<i32>,
    pub(super) stdout: String,
    pub(super) stderr: String,
    pub(super) truncated: bool,
}

pub(super) async fn run_platform_script(
    script: &str,
    timeout: Duration,
    max_output_bytes: u32,
    cancellation: &CancellationToken,
) -> anyhow::Result<ProcessOutput> {
    let mut command = platform_script_command();
    run_command(
        &mut command,
        Some(script.as_bytes()),
        timeout,
        max_output_bytes,
        cancellation,
    )
    .await
}

pub(super) async fn run_collector(program: &str, args: &[&str]) -> anyhow::Result<String> {
    let mut command = Command::new(program);
    command.args(args);
    configure_no_window(&mut command);
    let output = run_command(
        &mut command,
        None,
        Duration::from_secs(30),
        COLLECTOR_OUTPUT_LIMIT,
        &CancellationToken::new(),
    )
    .await?;
    if !matches!(output.outcome, TaskOutcome::Succeeded) {
        bail!("collector process failed: {}", output.stderr.trim());
    }
    Ok(output.stdout)
}

#[cfg(windows)]
fn platform_script_command() -> Command {
    let mut command = Command::new("powershell.exe");
    command.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "-"]);
    configure_no_window(&mut command);
    command
}

#[cfg(target_os = "linux")]
fn platform_script_command() -> Command {
    let mut command = Command::new("/bin/sh");
    command.arg("-s");
    command
}

#[cfg(target_os = "macos")]
fn platform_script_command() -> Command {
    let mut command = Command::new("/bin/zsh");
    command.arg("-s");
    command
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn platform_script_command() -> Command {
    unimplemented!("platform-native RMM scripts require Windows, Linux, or macOS")
}

async fn run_command(
    command: &mut Command,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    max_output_bytes: u32,
    cancellation: &CancellationToken,
) -> anyhow::Result<ProcessOutput> {
    anyhow::ensure!(max_output_bytes > 0, "max output must be greater than zero");

    command
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = command.spawn().context("start process")?;
    let stdout = child.stdout.take().context("capture process stdout")?;
    let stderr = child.stderr.take().context("capture process stderr")?;
    let remaining = Arc::new(Mutex::new(
        usize::try_from(max_output_bytes).context("convert output limit")?,
    ));
    let stdout_task = tokio::spawn(read_bounded(stdout, Arc::clone(&remaining)));
    let stderr_task = tokio::spawn(read_bounded(stderr, remaining));

    if let Some(stdin_bytes) = stdin_bytes {
        let mut stdin = child.stdin.take().context("open process stdin")?;
        stdin.write_all(stdin_bytes).await.context("write process stdin")?;
        stdin.shutdown().await.context("close process stdin")?;
    }

    enum Completion {
        Exited(std::process::ExitStatus),
        Cancelled,
        TimedOut,
    }

    let completion = tokio::select! {
        biased;
        _ = cancellation.cancelled() => {
            child.kill().await.context("stop cancelled process")?;
            Completion::Cancelled
        }
        _ = tokio::time::sleep(timeout) => {
            child.kill().await.context("stop timed out process")?;
            Completion::TimedOut
        }
        status = child.wait() => Completion::Exited(status.context("wait for process")?),
    };

    let (stdout, stdout_truncated) = stdout_task.await.context("join stdout reader")??;
    let (stderr, stderr_truncated) = stderr_task.await.context("join stderr reader")??;
    let (outcome, exit_code) = match completion {
        Completion::Exited(status) if status.success() => (TaskOutcome::Succeeded, status.code()),
        Completion::Exited(status) => (TaskOutcome::Failed, status.code()),
        Completion::Cancelled => (TaskOutcome::Cancelled, None),
        Completion::TimedOut => (TaskOutcome::TimedOut, None),
    };

    Ok(ProcessOutput {
        outcome,
        exit_code,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        truncated: stdout_truncated || stderr_truncated,
    })
}

async fn read_bounded<R: AsyncRead + Unpin>(
    mut reader: R,
    remaining: Arc<Mutex<usize>>,
) -> anyhow::Result<(Vec<u8>, bool)> {
    let mut output = Vec::new();
    let mut buffer = [0u8; 8192];
    let mut truncated = false;

    loop {
        let read = reader.read(&mut buffer).await.context("read process output")?;
        if read == 0 {
            break;
        }

        let accepted = {
            let mut remaining = remaining.lock().await;
            let accepted = read.min(*remaining);
            *remaining -= accepted;
            accepted
        };
        output.extend_from_slice(&buffer[..accepted]);
        truncated |= accepted < read;
    }

    Ok((output, truncated))
}

#[cfg(windows)]
fn configure_no_window(command: &mut Command) {
    command.creation_flags(0x08000000);
}

#[cfg(not(windows))]
fn configure_no_window(_command: &mut Command) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn platform_script_output_is_bounded() {
        let script = if cfg!(windows) {
            "[Console]::Out.Write('abcdefghij')"
        } else {
            "printf abcdefghij"
        };
        let output = run_platform_script(script, Duration::from_secs(5), 4, &CancellationToken::new())
            .await
            .expect("script should run");

        assert_eq!(output.stdout.len() + output.stderr.len(), 4);
        assert!(output.truncated);
    }

    #[tokio::test]
    async fn platform_script_can_be_cancelled() {
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let script = if cfg!(windows) {
            "Start-Sleep -Seconds 30"
        } else {
            "sleep 30"
        };
        let output = run_platform_script(script, Duration::from_secs(30), 1024, &cancellation)
            .await
            .expect("cancelled script should stop");

        assert!(matches!(output.outcome, TaskOutcome::Cancelled));
    }
}
