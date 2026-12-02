//! Windows command executor.
//!
//! Uses a unified `CreateProcessAsUserW` code path for both SYSTEM (service) and
//! current-user (development) modes.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, bail};
use async_trait::async_trait;
use devolutions_agent_shared::temp_file::{BATCH_UTF8_PREAMBLE, POWERSHELL_UTF8_ENCODING_PREAMBLE, TmpFileGuard};
use now_policy_api::ManagerName;
use tracing::{debug, info, warn};
use win_api_wrappers::identity::sid::Sid;
use win_api_wrappers::process::Process;
use win_api_wrappers::security::privilege;
use win_api_wrappers::token::Token;
use win_api_wrappers::utils::WideString;
use windows::Win32::Security::TOKEN_ALL_ACCESS;

use super::{
    BROKER_SUPPORTED_MANAGERS, CommandExecutor, ExecutionContext, ExecutionOutput, OperationCanceled,
    ProcessStartedCallback, TokenElevationCheck, is_canceled_error,
};
use crate::command_builder::BATCH_METACHARACTERS;
use crate::policy_security;

mod privileges;
mod process;
mod token;
mod user_env;

use privileges::SharedPrivileges;
use process::{OutputCapture, create_process, create_process_with_timeout};
use token::{detect_running_as_system, find_user_session, get_elevated_token, user_session_token};
use user_env::UserEnv;

pub(crate) fn ensure_session_user(session_id: u32, user_sid: &Sid) -> anyhow::Result<()> {
    if session_id == 0 {
        bail!("process is not in a user session");
    }

    let _privileges = SharedPrivileges::acquire(&[privilege::SE_TCB_NAME]).context("failed to enable SeTcb")?;
    let token = Token::for_session(session_id).context("failed to query logged-on session user")?;
    let session_user = token
        .sid_and_attributes()
        .context("failed to query logged-on session user SID")?;
    if session_user.sid != *user_sid {
        bail!("process user does not match the logged-on session user");
    }
    Ok(())
}

/// Windows command executor using `win-api-wrappers` safe abstractions.
///
/// Detects whether it runs as SYSTEM (service mode) or as a normal user (dev mode).
/// Both modes use a unified `create_process_as_user` code path.
pub struct WindowsExecutor {
    is_system: bool,
}

impl Default for WindowsExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsExecutor {
    pub fn new() -> Self {
        let is_system = detect_running_as_system();
        if is_system {
            info!("Executor initialized in SYSTEM (service) mode");
        } else {
            info!("Executor initialized in user (development) mode");
        }
        Self { is_system }
    }
}

#[async_trait]
impl CommandExecutor for WindowsExecutor {
    async fn execute(
        &self,
        ctx: &ExecutionContext,
        process_started: Option<ProcessStartedCallback>,
    ) -> anyhow::Result<ExecutionOutput> {
        let requires_elevation = ctx.requires_elevation();
        reject_unsupported_vcpkg_elevation(ctx)?;

        // SECURITY: Defense in depth — the broker server already rejects such
        // requests, and `run_plan` re-checks the actual execution token; never
        // run policy-ungoverned pre/post commands elevated.
        if requires_elevation && (ctx.pre_command.is_some() || ctx.post_command.is_some()) {
            bail!("pre/post operation commands are only allowed for non-elevated execution");
        }

        if !self.is_system && requires_elevation {
            bail!(
                "elevated execution requested but broker is not running as SYSTEM; \
                 elevation is only supported in service mode"
            );
        }

        let is_system = self.is_system;
        let ctx = ctx.clone();
        let process_started = process_started.clone();

        // All Win32 calls are blocking — run in a blocking thread.
        tokio::task::spawn_blocking(move || {
            if is_system {
                execute_as_system(&ctx, process_started)
            } else {
                execute_as_current_user(&ctx, process_started)
            }
        })
        .await
        .context("blocking task panicked")?
    }

    async fn probe_managers(&self, user_sid: &Sid) -> Vec<ManagerName> {
        let is_system = self.is_system;
        let user_sid = user_sid.clone();

        // All Win32 calls are blocking — run in a blocking thread.
        let probed = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<ManagerName>> {
            let (token, vars) = probe_user_environment(is_system, &user_sid)?;
            let user_env = UserEnv::for_user(&vars, &token)?;
            Ok(BROKER_SUPPORTED_MANAGERS
                .into_iter()
                .filter(|manager| manager_is_available(*manager, &user_env))
                .collect())
        })
        .await
        .context("blocking task panicked")
        .and_then(std::convert::identity);

        match probed {
            Ok(managers) => managers,
            Err(error) => {
                // Fail closed: the same session/environment lookup is required for execution,
                // so a manager that cannot be verified cannot run either.
                warn!(
                    error = format!("{error:#}"),
                    "Failed to probe package manager availability; advertising no managers"
                );
                Vec::new()
            }
        }
    }
}

/// Load the token and environment block of the target user identified by `user_sid`.
///
/// In SYSTEM (service) mode the token comes from the user's active session, matching the
/// token later used for execution. In user (development) mode the current process token is used.
fn probe_user_environment(is_system: bool, user_sid: &Sid) -> anyhow::Result<(Token, HashMap<String, String>)> {
    let token = if is_system {
        // WTSQueryUserToken (used by find_user_session) requires the SeTcb privilege.
        let _privileges = SharedPrivileges::acquire(&[privilege::SE_TCB_NAME]).context("failed to enable SeTcb")?;

        let (_session_id, user_token) =
            find_user_session(user_sid).context("failed to find active session for user")?;
        user_token
    } else {
        Process::current_process()
            .token(TOKEN_ALL_ACCESS)
            .context("failed to open current process token")?
    };

    let vars = win_api_wrappers::utils::environment_block(Some(&token), false)
        .context("failed to load user environment block")?;

    Ok((token, vars))
}

/// Check whether a package manager is usable for the target user, mirroring the executable
/// resolution rules the execution path applies for that manager.
fn manager_is_available(manager: ManagerName, user_env: &UserEnv<'_>) -> bool {
    match manager {
        // Probing is not an elevated execution, so no executable ACL verification is needed.
        ManagerName::Winget => resolve_winget_executable(user_env, false).is_ok(),
        ManagerName::Chocolatey => default_chocolatey_install_dir()
            .and_then(|root| resolve_trusted_chocolatey_executable(Some(user_env), &root, false))
            .is_ok(),
        ManagerName::Bun => resolve_bun_executable("bun", user_env).is_ok(),
        ManagerName::Cargo => resolve_cargo_executable(user_env).is_ok(),
        ManagerName::Dotnet => Path::new(&crate::command_builder::dotnet::trusted_dotnet_executable()).is_file(),
        // The Microsoft Store installation shortcut stands in for `python.exe` when Python is not installed.
        ManagerName::Pip => resolve_python_executable("python.exe", user_env).is_ok_and(|python| {
            policy_security::app_exec_alias_kind(user_env, &python)
                != Some(policy_security::AppExecAliasKind::StoreInstallerRedirect)
        }),
        // npm runs through the user PATH `npm` shim inside the trusted Windows PowerShell wrapper,
        // so both the shim and the host must exist.
        ManagerName::Npm => {
            Path::new(&trusted_windows_powershell_executable()).is_file()
                && path_contains_executable(user_env, &["npm.cmd", "npm.exe"])
        }
        ManagerName::PowerShell => Path::new(&trusted_windows_powershell_executable()).is_file(),
        ManagerName::PowerShell7 => resolve_powershell7_executable(user_env, false).is_ok(),
        // Scoop is driven through the user's `scoop.ps1` shim (resolved via `Get-Command
        // -CommandType ExternalScript`) inside the trusted Windows PowerShell wrapper.
        ManagerName::Scoop => {
            Path::new(&trusted_windows_powershell_executable()).is_file()
                && path_contains_executable(user_env, &["scoop.ps1"])
        }
        ManagerName::Vcpkg => resolve_vcpkg_executable(user_env).is_ok(),
        _ => false,
    }
}

/// Return true when any of `names` exists as a file in a directory listed in the environment PATH.
fn path_contains_executable(env: &UserEnv<'_>, names: &[&str]) -> bool {
    env.path_dirs()
        .any(|dir| names.iter().any(|name| env.is_file(&PathBuf::from(dir).join(name))))
}

/// Execute a command in the context of the target user's session (SYSTEM mode).
///
/// Steps:
/// 1. Query the user token of the pipe client's session, which must belong to the client user.
/// 2. If elevated execution is requested, obtain the linked elevated token.
/// 3. Set the token session ID and create the process.
/// 4. Wait for the process to exit and return the exit code.
fn execute_as_system(
    ctx: &ExecutionContext,
    process_started: Option<ProcessStartedCallback>,
) -> anyhow::Result<ExecutionOutput> {
    let requires_elevation = ctx.requires_elevation();

    info!(
        effective_user = %ctx.effective_user,
        requires_elevation,
        "Starting SYSTEM-mode execution"
    );

    // Enable privileges required by CreateProcessAsUserW when running as SYSTEM.
    // These are held by SYSTEM but not enabled by default. The guard is reference-counted
    // process-wide so concurrent requests (and availability probes) cannot disable a
    // privilege out from under one another.
    debug!("Enabling SeTcb, SeAssignPrimaryToken and SeIncreaseQuota privileges");
    let _privileges = SharedPrivileges::acquire(&[
        privilege::SE_TCB_NAME,
        privilege::SE_ASSIGNPRIMARYTOKEN_NAME,
        privilege::SE_INCREASE_QUOTA_NAME,
    ])
    .context("failed to enable privileges required for SYSTEM-mode execution")?;

    debug!("All privileges enabled, querying the pipe client session");

    let session_id = ctx.session_id;
    let user_token = user_session_token(session_id, &ctx.user_sid).context(
        "failed to use the pipe client session; \
         user-scope and interactive operations require the user to be logged on",
    )?;

    info!(
        effective_user = %ctx.effective_user,
        user_sid = %ctx.user_sid,
        session_id,
        "Found user session"
    );

    debug!("Duplicating user token as primary");
    let primary_token = token::duplicate_as_primary(&user_token).context("failed to duplicate token as primary")?;

    let mut execution_token = if requires_elevation {
        debug!("Attempting to get elevated token");
        let elevated = get_elevated_token(&primary_token).context("failed to obtain elevated token")?;
        info!("Using elevated (linked) token");
        elevated
    } else {
        debug!("Using non-elevated primary token");
        primary_token
    };

    // Assign the target session to the token before process creation.
    debug!(session_id, "Setting token session ID");
    execution_token
        .set_session_id(session_id)
        .context("failed to set token session ID")?;

    info!(session_id, "Running execution plan");

    let output = run_plan(&execution_token, ctx, session_id, process_started)?;

    info!(
        effective_user = %ctx.effective_user,
        exit_code = output.exit_code,
        "Plan completed under user token"
    );

    Ok(output)
}

/// Execute a command as the current user (non-SYSTEM mode).
///
/// This path is taken whenever the broker does not run as SYSTEM, regardless of build
/// profile — e.g. when the agent binary is launched manually as a regular user instead
/// of as the Windows service.
///
/// Opens the current process token and uses the same `create_process_as_user`
/// code path as SYSTEM mode, ensuring consistent behavior (environment, desktop, flags).
///
/// The client identity must match the broker process user: the process token defines
/// the target profile (`%LOCALAPPDATA%`, HKCU) and desktop session, so executing on
/// behalf of a different pipe client would put user-scope installs into the wrong
/// profile and interactive UIs on the wrong desktop.
fn execute_as_current_user(
    ctx: &ExecutionContext,
    process_started: Option<ProcessStartedCallback>,
) -> anyhow::Result<ExecutionOutput> {
    info!(
        effective_user = %ctx.effective_user,
        "Executing command as current user (non-SYSTEM mode)"
    );

    let token = Process::current_process()
        .token(TOKEN_ALL_ACCESS)
        .context("failed to open current process token")?;

    let process_user_sid = token
        .sid_and_attributes()
        .context("failed to query current process token user SID")?
        .sid;
    if process_user_sid != ctx.user_sid {
        bail!(
            "pipe client user SID '{}' does not match broker process user SID '{}'; \
             user-scope execution is only supported when the client \
             and the broker run as the same user (broker is not running as SYSTEM)",
            ctx.user_sid,
            process_user_sid,
        );
    }

    let session_id = token.session_id().context("failed to query token session ID")?;
    if session_id != ctx.session_id {
        bail!(
            "pipe client session {} does not match broker process session {session_id}; \
             execution is only supported in the broker session when the broker is not running as SYSTEM",
            ctx.session_id,
        );
    }

    let output = run_plan(&token, ctx, session_id, process_started)?;

    info!(exit_code = output.exit_code, "Plan completed under current user token");

    Ok(output)
}

fn verify_token_elevation(required: bool, actual: bool) -> anyhow::Result<()> {
    if required != actual {
        bail!(
            "execution token elevation (elevated: {actual}) does not match the authorized requirement (elevated: {required})"
        );
    }
    Ok(())
}

/// Run the full execution plan under `token`: best-effort process kills, an
/// optional pre-operation command (must succeed), the main package-manager
/// command, then an optional post-operation command (failures are logged).
///
/// Returns the exit code and captured output of the main command.
fn run_plan(
    token: &Token,
    ctx: &ExecutionContext,
    session_id: u32,
    process_started: Option<ProcessStartedCallback>,
) -> anyhow::Result<ExecutionOutput> {
    if ctx.cancel_token.is_cancelled() {
        return Err(anyhow::Error::new(OperationCanceled));
    }

    let requires_elevation = ctx.requires_elevation();
    if requires_elevation && command_is_bun(&ctx.command) {
        bail!("elevated Bun package operations are not supported by the broker");
    }

    let token_is_elevated = token
        .is_elevated()
        .context("failed to query execution token elevation")?;
    check_execution_token_elevation(ctx, token_is_elevated)?;

    // Defense in depth: the server rejects these names before policy evaluation.
    if let Some(process_name) = ctx
        .kill_processes
        .iter()
        .find(|name| !crate::evaluator::is_acceptable_kill_process_name(name))
    {
        bail!("unacceptable kill-before-operation process name '{process_name}'");
    }

    let vars = win_api_wrappers::utils::environment_block(Some(token), false)
        .context("failed to load user environment block")?;
    let user_env = UserEnv::for_user(&vars, token)?;

    // SECURITY: An elevated install into a folder that non-administrators can write lets them
    // replace what the administrator token installed. The guard keeps the ancestors of the
    // verified folder from being renamed until the plan completes.
    let _install_location_guard = match &ctx.custom_install_location {
        Some(location) if requires_elevation => {
            Some(policy_security::verify_elevated_install_location(&user_env, location)?)
        }
        _ => None,
    };

    // Elevated kills are limited to the requester's processes in the requester's session.
    let kill_user = if requires_elevation && !ctx.kill_processes.is_empty() {
        Some(account_display_name(&ctx.user_sid)?)
    } else {
        None
    };

    // 1. Kill requested processes (best-effort; a missing process is not an error,
    //    but a cancellation request must still be honored).
    for process_name in &ctx.kill_processes {
        let kill_cmd = kill_command(process_name, session_id, kill_user.as_deref());
        match create_process(
            token,
            &kill_cmd,
            session_id,
            OutputCapture::disabled(),
            requires_elevation,
            None,
            Some(&ctx.cancel_token),
        ) {
            Ok(out) => info!(%process_name, exit_code = out.exit_code, "Kill-before-operation completed"),
            Err(error) if is_canceled_error(&error) => return Err(error),
            Err(error) => warn!(%process_name, %error, "Kill-before-operation failed (ignored)"),
        }
    }

    // 2. Pre-operation command — must succeed before the main operation runs.
    if let Some(pre) = &ctx.pre_command {
        info!("Running pre-operation command");
        let command = prepare_shell_command(token, pre)?;
        let out = create_process(
            token,
            command.args(),
            session_id,
            OutputCapture::new(ctx.capture_output, ctx.event_sink.as_ref()),
            requires_elevation,
            None,
            Some(&ctx.cancel_token),
        )
        .context("failed to run pre-operation command")?;
        if out.exit_code != 0 {
            bail!(
                "pre-operation command exited with code {}: {}",
                out.exit_code,
                out.stdout.trim()
            );
        }
    }

    // 3. Main package-manager command. The environment is reloaded because the pre-operation
    //    command may have updated persisted variables such as `PATH`.
    let main_vars = win_api_wrappers::utils::environment_block(Some(token), false)
        .context("failed to load user environment block")?;
    let main_env = UserEnv::for_user(&main_vars, token)?;
    verify_winget_machine_installed_with(&ctx.command, requires_elevation, |check_command| {
        let prepared = prepare_winget_script(check_command, None, Some(&main_env), requires_elevation)?;
        create_process_with_timeout(
            token,
            prepared.args(),
            session_id,
            OutputCapture::new(true, None),
            requires_elevation,
            None,
            Some(&ctx.cancel_token),
            WINGET_MACHINE_INSTALLED_CHECK_TIMEOUT,
        )
    })?;
    let command = prepare_main_command_in(&ctx.command, None, Some(&main_env), requires_elevation)?;
    let output = create_process(
        token,
        command.args(),
        session_id,
        OutputCapture::new(ctx.capture_output, ctx.event_sink.as_ref()),
        requires_elevation,
        process_started,
        Some(&ctx.cancel_token),
    )?;

    // 4. Post-operation command — runs after the main command; failures are logged only
    //    so a completed main operation is never reported as failed by its post-hook.
    //    Skipped when cancellation was requested, and cancellable while it runs.
    if let Some(post) = &ctx.post_command {
        if ctx.cancel_token.is_cancelled() {
            info!("Skipping post-operation command: operation was canceled");
        } else {
            info!("Running post-operation command");
            match prepare_shell_command(token, post) {
                Ok(command) => {
                    match create_process(
                        token,
                        command.args(),
                        session_id,
                        OutputCapture::disabled(),
                        requires_elevation,
                        None,
                        Some(&ctx.cancel_token),
                    ) {
                        Ok(out) if out.exit_code == 0 => {}
                        Ok(out) => warn!(exit_code = out.exit_code, "Post-operation command exited non-zero"),
                        Err(error) => warn!(%error, "Post-operation command failed"),
                    }
                }
                Err(error) => warn!(%error, "Failed to prepare post-operation command"),
            }
        }
    }

    Ok(output)
}

/// Verify that the token running the plan has the elevation the request was evaluated for.
///
/// The token actually running the plan is what matters (e.g. a broker launched from an elevated
/// shell, or a full session token when UAC is disabled), so the caller queries the token itself.
fn check_execution_token_elevation(ctx: &ExecutionContext, token_is_elevated: bool) -> anyhow::Result<()> {
    // An exact check rejects a mismatch in either direction: a standard token for an elevated requirement, and an
    // elevated token for a standard one, as in a UAC-disabled session where the regular token is already elevated.
    // UNTESTED: The selected execution token has the expected elevation on real UAC-enabled and UAC-disabled systems.
    // A mismatch could run an operation with unintended privileges; check both request levels in SYSTEM mode.
    if ctx.token_elevation_check == TokenElevationCheck::Exact {
        verify_token_elevation(ctx.requires_elevation(), token_is_elevated)?;
    }

    // SECURITY: Running a standard plan elevated would apply standard-execution policy rules, and
    // skip the elevated safeguards, while the administrator token runs without a UAC prompt.
    if token_is_elevated && !ctx.requires_elevation() {
        bail!(
            "the package broker can't run requests for a full administrator token without UAC \
             (User Account Control is disabled, the account is the built-in Administrator, \
             or the broker runs elevated outside service mode)"
        );
    }

    // SECURITY: Pre/post commands are raw strings whose content is not governed by
    // the policy, so they must never run elevated.
    if token_is_elevated && (ctx.pre_command.is_some() || ctx.post_command.is_some()) {
        bail!("pre/post operation commands are only allowed for non-elevated execution");
    }

    Ok(())
}

// The Agent trusts recorded exit codes only for managers whose every launch path here preserves them (`outcome_for_exit` in devolutions-agent's device_management/operation.rs); re-check that list when a launch path changes.
fn prepare_main_command_in(
    command: &[String],
    temp_dir: Option<&Path>,
    user_env: Option<&UserEnv<'_>>,
    requires_elevation: bool,
) -> anyhow::Result<PreparedCommand> {
    if let Some((script, command_arg_index)) = powershell_inline_script(command) {
        return prepare_powershell_script(command, command_arg_index, script, user_env, requires_elevation);
    }

    if executable_is(command, "winget.exe") {
        return prepare_winget_script(command, temp_dir, user_env, requires_elevation);
    }

    if executable_is(command, "choco.exe") {
        return prepare_chocolatey_script(command, temp_dir, user_env, requires_elevation);
    }

    if executable_is(command, "cargo.exe") {
        return prepare_cargo_script(command, temp_dir, user_env);
    }

    if executable_is(command, "vcpkg.exe") {
        return prepare_vcpkg_script(command, temp_dir, user_env);
    }

    if is_pip_python_command(command) {
        return prepare_pip_command(command, temp_dir, user_env, requires_elevation);
    }

    if command_is_bun(command) {
        return prepare_bun_command(command, temp_dir, user_env, requires_elevation);
    }

    if executable_is(command, "dotnet.exe") {
        return prepare_dotnet_command(command, user_env, requires_elevation);
    }

    Ok(PreparedCommand::raw(command))
}

/// `taskkill` command line terminating `process_name` in `session_id`, owned by `user` when given.
///
/// `/IM` alone matches processes of every session and user the execution token can reach.
fn kill_command(process_name: &str, session_id: u32, user: Option<&str>) -> Vec<String> {
    let mut command = vec![
        trusted_system32_executable("taskkill.exe"),
        "/F".to_owned(),
        "/FI".to_owned(),
        format!("SESSION eq {session_id}"),
    ];
    if let Some(user) = user {
        command.extend(["/FI".to_owned(), format!("USERNAME eq {user}")]);
    }
    command.extend(["/IM".to_owned(), process_name.to_owned()]);
    command
}

/// `DOMAIN\name` of the account identified by `sid`, as `taskkill` reports process owners.
fn account_display_name(sid: &Sid) -> anyhow::Result<String> {
    let account = sid
        .lookup_account(None)
        .with_context(|| format!("failed to look up the account name of '{sid}'"))?;
    Ok(format!(
        "{}\\{}",
        account.domain_name.to_string_lossy(),
        account.name.to_string_lossy()
    ))
}

fn reject_unsupported_vcpkg_elevation(ctx: &ExecutionContext) -> anyhow::Result<()> {
    if executable_is(&ctx.command, "vcpkg.exe") && ctx.requires_elevation() {
        bail!("vcpkg elevated or machine-scope operations are not supported by the broker");
    }

    Ok(())
}

fn prepare_shell_command(_token: &Token, payload: &str) -> anyhow::Result<PreparedCommand> {
    prepare_shell_command_in(payload, None)
}

/// Build a `cmd.exe` invocation for a client-supplied shell payload using a temporary batch file.
///
/// The code page is switched to UTF-8 so captured output can be decoded consistently.
fn prepare_shell_command_in(payload: &str, temp_dir: Option<&Path>) -> anyhow::Result<PreparedCommand> {
    let script = format!("{BATCH_UTF8_PREAMBLE}\r\n{payload}");
    let temp_script = broker_temp_script("bat", temp_dir)?;
    temp_script.write_content(&script).with_context(|| {
        format!(
            "failed to write broker temporary script at {}",
            temp_script.path().display()
        )
    })?;

    let command = vec![
        trusted_system32_executable("cmd.exe"),
        "/D".to_owned(),
        "/V:OFF".to_owned(),
        "/Q".to_owned(),
        "/C".to_owned(),
        temp_script.path_string(),
    ];

    Ok(PreparedCommand::with_script(command, temp_script))
}

fn prepare_powershell_script(
    command: &[String],
    command_arg_index: usize,
    script: &str,
    user_env: Option<&UserEnv<'_>>,
    requires_elevation: bool,
) -> anyhow::Result<PreparedCommand> {
    command.first().context("empty PowerShell command")?;
    let is_windows_powershell = executable_is(command, "powershell.exe");

    let mut prepared = command[..command_arg_index].to_vec();
    let mut exe_guard = None;
    prepared[0] = if is_windows_powershell {
        trusted_windows_powershell_executable()
    } else {
        let (executable, guard) = user_env.map_or_else(
            || Ok((PathBuf::from(trusted_powershell7_executable()), None)),
            |env| resolve_powershell7_executable(env, requires_elevation),
        )?;
        exe_guard = guard;
        executable.display().to_string()
    };
    prepared.push("-Command".to_owned());
    prepared.push(powershell_inline_command(
        script,
        is_windows_powershell,
        requires_elevation,
    ));

    Ok(PreparedCommand::raw(&prepared).with_exe_guard(exe_guard))
}

/// Returns the `-Command` text that runs `script` inline and exits with the script's own exit code.
///
/// Execution policy governs script files, not `-Command` text, so the script itself also runs under the default `Restricted` policy.
/// Modules the script loads remain subject to the policy: under `Restricted`, Windows PowerShell loads only catalog-signed modules such as the inbox PowerShellGet, so a PowerShellGet updated from the Gallery fails to load and the operation fails.
/// `-EncodedCommand` is avoided because Windows PowerShell then writes redirected error output as CLIXML.
/// The sentinel makes a script that sets no exit code, because it runs no native command and never calls `exit`, report failure rather than success.
/// The generated manager scripts therefore always end with an explicit `exit`.
/// When `requires_elevation` is true, `$env:PSModulePath` is pinned to machine-only directories before running
/// `script`, because PowerShell automatically prepends the user's `Documents\...\Modules` folder at startup.
fn powershell_inline_command(script: &str, is_windows_powershell: bool, requires_elevation: bool) -> String {
    let module_path_pin = if !requires_elevation {
        ""
    } else if is_windows_powershell {
        "$env:PSModulePath = (Join-Path $env:ProgramFiles 'WindowsPowerShell\\Modules') + ';' + (Join-Path $env:SystemRoot 'System32\\WindowsPowerShell\\v1.0\\Modules')\r\n"
    } else {
        "$env:PSModulePath = (Join-Path $env:ProgramFiles 'PowerShell\\Modules') + ';' + (Join-Path $PSHOME 'Modules') + ';' + (Join-Path $env:SystemRoot 'System32\\WindowsPowerShell\\v1.0\\Modules')\r\n"
    };
    format!(
        "{POWERSHELL_UTF8_ENCODING_PREAMBLE}\r\n{module_path_pin}$global:LASTEXITCODE = 1\r\n{script}\r\nexit $LASTEXITCODE"
    )
}

/// Maximum duration for the pre-execution WinGet machine-scope installed check.
const WINGET_MACHINE_INSTALLED_CHECK_TIMEOUT: Duration = Duration::from_secs(60);

/// WinGet `APPINSTALLER_CLI_ERROR_NO_APPLICATIONS_FOUND` (`0x8A150014`).
const WINGET_NO_APPLICATIONS_FOUND: i32 = 0x8A15_0014u32.cast_signed();

#[derive(Debug, PartialEq, Eq)]
struct WingetUpgradeTarget<'a> {
    id: &'a str,
    source: Option<&'a str>,
    has_machine_scope: bool,
    has_skip_dependencies: bool,
}

/// Extract the target package identifier and optional source from a `winget.exe upgrade` command.
///
/// Returns `Ok(None)` when `command` is not a WinGet upgrade.
/// Fails closed if an elevated upgrade targets a non-machine scope or lacks an exact package ID selector.
fn parse_winget_upgrade_target(command: &[String]) -> anyhow::Result<Option<WingetUpgradeTarget<'_>>> {
    if !executable_is(command, "winget.exe") {
        return Ok(None);
    }
    if !command.get(1).is_some_and(|op| op.eq_ignore_ascii_case("upgrade")) {
        return Ok(None);
    }

    let mut id: Option<&str> = None;
    let mut source: Option<&str> = None;
    let mut exact = false;
    let mut has_machine_scope = false;
    let mut has_skip_dependencies = false;

    let mut args = command[2..].iter();
    while let Some(arg) = args.next() {
        if arg.eq_ignore_ascii_case("--exact") || arg == "-e" {
            exact = true;
            continue;
        }
        if arg.eq_ignore_ascii_case("--skip-dependencies") {
            has_skip_dependencies = true;
            continue;
        }
        if arg.eq_ignore_ascii_case("--id") {
            let value = args
                .next()
                .map(String::as_str)
                .filter(|v| !v.is_empty() && !v.starts_with('-'))
                .context("elevated WinGet upgrade command is missing a valid --id value")?;
            if id.replace(value).is_some() {
                bail!("elevated WinGet upgrade command specifies --id more than once");
            }
            continue;
        }
        if let Some(value) = strip_ascii_prefix_ignore_case(arg, "--id=") {
            if value.is_empty() || value.starts_with('-') {
                bail!("elevated WinGet upgrade command is missing a valid --id value");
            }
            if id.replace(value).is_some() {
                bail!("elevated WinGet upgrade command specifies --id more than once");
            }
            continue;
        }
        if arg.eq_ignore_ascii_case("--source") || arg == "-s" {
            let value = args
                .next()
                .map(String::as_str)
                .filter(|v| !v.is_empty() && !v.starts_with('-'))
                .context("elevated WinGet upgrade command is missing a valid --source value")?;
            if source.replace(value).is_some() {
                bail!("elevated WinGet upgrade command specifies --source more than once");
            }
            continue;
        }
        if let Some(value) = strip_ascii_prefix_ignore_case(arg, "--source=") {
            if value.is_empty() || value.starts_with('-') {
                bail!("elevated WinGet upgrade command is missing a valid --source value");
            }
            if source.replace(value).is_some() {
                bail!("elevated WinGet upgrade command specifies --source more than once");
            }
            continue;
        }
        if arg.eq_ignore_ascii_case("--scope") {
            let scope = args
                .next()
                .map(String::as_str)
                .context("elevated WinGet upgrade command is missing a --scope value")?;
            if !scope.eq_ignore_ascii_case("machine") {
                bail!("elevated WinGet updates must target machine scope");
            }
            has_machine_scope = true;
            continue;
        }
        if let Some(scope) = strip_ascii_prefix_ignore_case(arg, "--scope=") {
            if !scope.eq_ignore_ascii_case("machine") {
                bail!("elevated WinGet updates must target machine scope");
            }
            has_machine_scope = true;
        }
    }

    if !exact {
        bail!("elevated WinGet upgrade requires --exact package matching");
    }
    let id = id.context("elevated WinGet upgrade requires an exact --id selector")?;

    Ok(Some(WingetUpgradeTarget {
        id,
        source,
        has_machine_scope,
        has_skip_dependencies,
    }))
}

fn strip_ascii_prefix_ignore_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let head = value.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| &value[prefix.len()..])
}

fn build_winget_machine_installed_check_command(target: &WingetUpgradeTarget<'_>) -> Vec<String> {
    let mut command = vec![
        "winget.exe".to_owned(),
        "list".to_owned(),
        "--id".to_owned(),
        target.id.to_owned(),
        "--exact".to_owned(),
    ];
    if let Some(source) = target.source {
        command.push("--source".to_owned());
        command.push(source.to_owned());
    }
    command.extend([
        "--scope".to_owned(),
        "machine".to_owned(),
        "--accept-source-agreements".to_owned(),
        "--disable-interactivity".to_owned(),
    ]);
    command
}

/// Verify before an elevated `winget.exe upgrade` that the package is already installed in machine scope.
///
/// Prevents a standard user from installing an unapproved package in `User` scope without UAC
/// and then escalating it via an elevated `winget upgrade`.
fn verify_winget_machine_installed_with<F>(
    command: &[String],
    requires_elevation: bool,
    run_check: F,
) -> anyhow::Result<()>
where
    F: FnOnce(&[String]) -> anyhow::Result<ExecutionOutput>,
{
    if !requires_elevation {
        return Ok(());
    }
    let Some(target) = parse_winget_upgrade_target(command)? else {
        return Ok(());
    };

    let check_command = build_winget_machine_installed_check_command(&target);
    let output = run_check(&check_command).with_context(|| {
        format!(
            "failed to verify machine-scope installation for WinGet package '{}'",
            target.id
        )
    })?;

    if output.exit_code == 0 {
        return Ok(());
    }
    if output.exit_code == WINGET_NO_APPLICATIONS_FOUND {
        bail!("WinGet package '{}' is not installed in machine scope", target.id);
    }
    bail!(
        "failed to verify machine-scope installation for WinGet package '{}' (winget list exited with code {})",
        target.id,
        output.exit_code
    );
}

fn prepare_winget_script(
    command: &[String],
    temp_dir: Option<&Path>,
    user_env: Option<&UserEnv<'_>>,
    requires_elevation: bool,
) -> anyhow::Result<PreparedCommand> {
    let mut script = String::new();
    script.push_str("@echo off\r\n");
    script.push_str(BATCH_UTF8_PREAMBLE);
    script.push_str("\r\nset \"NO_COLOR=1\"\r\nset \"ERRORLEVEL=\"\r\n");

    let (executable, args) = command.split_first().context("empty WinGet command")?;
    let elevated_upgrade = if requires_elevation {
        parse_winget_upgrade_target(command)?
    } else {
        None
    };
    let (executable, exe_guard) = user_env.map_or_else(
        || Ok((executable.clone(), None)),
        |env| {
            resolve_winget_executable(env, requires_elevation).map(|(path, guard)| (path.display().to_string(), guard))
        },
    )?;
    append_batch_executable(&mut script, &executable)?;
    for arg in args {
        script.push(' ');
        append_batch_argument(&mut script, arg)?;
    }
    if let Some(target) = elevated_upgrade {
        if !target.has_machine_scope {
            script.push(' ');
            append_batch_argument(&mut script, "--scope")?;
            script.push(' ');
            append_batch_argument(&mut script, "machine")?;
        }
        if !target.has_skip_dependencies {
            script.push(' ');
            append_batch_argument(&mut script, "--skip-dependencies")?;
        }
    }
    script.push_str("\r\nexit /b %ERRORLEVEL%\r\n");

    let temp_script = broker_temp_script("bat", temp_dir)?;
    temp_script.write_content(&script).with_context(|| {
        format!(
            "failed to write broker temporary script at {}",
            temp_script.path().display()
        )
    })?;

    let prepared = vec![
        trusted_system32_executable("cmd.exe"),
        "/D".to_owned(),
        "/V:OFF".to_owned(),
        "/Q".to_owned(),
        "/C".to_owned(),
        temp_script.path_string(),
    ];

    Ok(PreparedCommand::with_script(prepared, temp_script).with_exe_guard(exe_guard))
}

fn prepare_chocolatey_script(
    command: &[String],
    temp_dir: Option<&Path>,
    user_env: Option<&UserEnv<'_>>,
    requires_elevation: bool,
) -> anyhow::Result<PreparedCommand> {
    prepare_chocolatey_script_in(command, temp_dir, user_env, requires_elevation)
}

fn prepare_chocolatey_script_in(
    command: &[String],
    temp_dir: Option<&Path>,
    user_env: Option<&UserEnv<'_>>,
    requires_elevation: bool,
) -> anyhow::Result<PreparedCommand> {
    let default_install_root = default_chocolatey_install_dir()?;
    prepare_chocolatey_script_in_with_default_install_root(
        command,
        temp_dir,
        user_env,
        &default_install_root,
        requires_elevation,
    )
}

fn prepare_chocolatey_script_in_with_default_install_root(
    command: &[String],
    temp_dir: Option<&Path>,
    user_env: Option<&UserEnv<'_>>,
    default_install_root: &Path,
    requires_elevation: bool,
) -> anyhow::Result<PreparedCommand> {
    let mut script = String::new();
    script.push_str("@echo off\r\n");
    script.push_str(BATCH_UTF8_PREAMBLE);
    script.push_str("\r\nset \"NO_COLOR=1\"\r\nset \"ERRORLEVEL=\"\r\n");

    let (_executable, args) = command.split_first().context("empty Chocolatey command")?;
    let (executable, install_root, exe_guard) =
        resolve_trusted_chocolatey_executable(user_env, default_install_root, requires_elevation)?;
    if args.first().is_some_and(|op| op.eq_ignore_ascii_case("upgrade")) {
        let package_id = args
            .get(1)
            .context("Chocolatey upgrade command is missing a package identifier")?;
        verify_chocolatey_package_installed(&install_root, package_id, requires_elevation)?;
    }
    append_batch_set_value(&mut script, "ChocolateyInstall", &install_root.display().to_string())?;
    script.push_str("\r\n");
    append_batch_executable(&mut script, &executable.display().to_string())?;
    for arg in args {
        script.push(' ');
        append_batch_argument(&mut script, arg)?;
    }
    script.push_str("\r\nset \"CHOCO_EXIT_CODE=%ERRORLEVEL%\"");
    script.push_str("\r\nif \"%CHOCO_EXIT_CODE%\"==\"1605\" exit /b 0");
    script.push_str("\r\nif \"%CHOCO_EXIT_CODE%\"==\"1614\" exit /b 0");
    script.push_str("\r\nif \"%CHOCO_EXIT_CODE%\"==\"1641\" exit /b 0");
    script.push_str("\r\nif \"%CHOCO_EXIT_CODE%\"==\"3010\" exit /b 0");
    script.push_str("\r\nexit /b %CHOCO_EXIT_CODE%\r\n");

    let temp_script = broker_temp_script("bat", temp_dir)?;
    temp_script.write_content(&script).with_context(|| {
        format!(
            "failed to write broker temporary script at {}",
            temp_script.path().display()
        )
    })?;

    let prepared = vec![
        trusted_system32_executable("cmd.exe"),
        "/D".to_owned(),
        "/V:OFF".to_owned(),
        "/Q".to_owned(),
        "/C".to_owned(),
        temp_script.path_string(),
    ];

    Ok(PreparedCommand::with_script(prepared, temp_script).with_exe_guard(exe_guard))
}

fn prepare_vcpkg_script(
    command: &[String],
    temp_dir: Option<&Path>,
    user_env: Option<&UserEnv<'_>>,
) -> anyhow::Result<PreparedCommand> {
    let mut script = String::new();
    script.push_str("@echo off\r\n");
    script.push_str(BATCH_UTF8_PREAMBLE);
    script.push_str("\r\nset \"NO_COLOR=1\"\r\nset \"ERRORLEVEL=\"\r\n");

    let (executable, args) = command.split_first().context("empty vcpkg command")?;
    let executable = user_env.map_or_else(
        || Ok(executable.clone()),
        |env| resolve_vcpkg_executable(env).map(|path| path.display().to_string()),
    )?;
    append_batch_executable(&mut script, &executable)?;
    for arg in args {
        script.push(' ');
        append_batch_argument(&mut script, arg)?;
    }
    script.push_str("\r\nexit /b %ERRORLEVEL%\r\n");

    let temp_script = broker_temp_script("bat", temp_dir)?;
    temp_script.write_content(&script).with_context(|| {
        format!(
            "failed to write broker temporary script at {}",
            temp_script.path().display()
        )
    })?;

    let prepared = vec![
        trusted_system32_executable("cmd.exe"),
        "/D".to_owned(),
        "/V:OFF".to_owned(),
        "/Q".to_owned(),
        "/C".to_owned(),
        temp_script.path_string(),
    ];

    Ok(PreparedCommand::with_script(prepared, temp_script))
}

fn prepare_cargo_script(
    command: &[String],
    temp_dir: Option<&Path>,
    user_env: Option<&UserEnv<'_>>,
) -> anyhow::Result<PreparedCommand> {
    let mut script = String::new();
    script.push_str("@echo off\r\n");
    script.push_str(BATCH_UTF8_PREAMBLE);
    script.push_str("\r\nset \"NO_COLOR=1\"\r\nset \"ERRORLEVEL=\"\r\n");

    let (executable, args) = command.split_first().context("empty Cargo command")?;
    let executable = user_env.map_or_else(
        || Ok(executable.clone()),
        |env| resolve_cargo_executable(env).map(|path| path.display().to_string()),
    )?;
    append_batch_executable(&mut script, &executable)?;
    for arg in args {
        script.push(' ');
        append_batch_argument(&mut script, arg)?;
    }
    script.push_str("\r\nexit /b %ERRORLEVEL%\r\n");

    let temp_script = broker_temp_script("bat", temp_dir)?;
    temp_script.write_content(&script).with_context(|| {
        format!(
            "failed to write broker temporary script at {}",
            temp_script.path().display()
        )
    })?;

    let prepared = vec![
        trusted_system32_executable("cmd.exe"),
        "/D".to_owned(),
        "/V:OFF".to_owned(),
        "/Q".to_owned(),
        "/C".to_owned(),
        temp_script.path_string(),
    ];

    Ok(PreparedCommand::with_script(prepared, temp_script))
}

fn prepare_pip_command(
    command: &[String],
    temp_dir: Option<&Path>,
    user_env: Option<&UserEnv<'_>>,
    requires_elevation: bool,
) -> anyhow::Result<PreparedCommand> {
    let (executable, args) = command.split_first().context("empty pip command")?;
    let env = user_env.context("target user environment is required to resolve python.exe")?;
    let executable = resolve_python_executable(executable, env)?;

    let alias = policy_security::app_exec_alias_kind(env, &executable);
    prepare_user_executable("pip", &executable, args, alias, requires_elevation, temp_dir)
}

/// How a package-manager executable resolved from the target user environment is launched.
#[derive(Debug, PartialEq, Eq)]
enum UserExecutableLaunch {
    /// Pinned by the broker and launched directly.
    Pinned,
    /// Launched through a batch script run by the target user, which resolves the executable itself.
    UserBatch,
}

/// Choose how to launch a user-resolved executable, given whether it is an app execution alias.
///
/// Aliases cannot be opened and pinned, so the target user's own process resolves them.
/// They are per-user Microsoft Store apps, so they are never launched elevated.
fn user_executable_launch(
    manager: &str,
    executable: &Path,
    alias: Option<policy_security::AppExecAliasKind>,
    requires_elevation: bool,
) -> anyhow::Result<UserExecutableLaunch> {
    match alias {
        None => Ok(UserExecutableLaunch::Pinned),
        Some(_) if requires_elevation => bail!(
            "Microsoft Store app execution aliases are not supported for elevated {manager} operations: {}",
            executable.display()
        ),
        Some(policy_security::AppExecAliasKind::StoreInstallerRedirect) => bail!(
            "{manager} executable '{}' is the Microsoft Store installation shortcut; install the package manager first",
            executable.display()
        ),
        Some(policy_security::AppExecAliasKind::App) => Ok(UserExecutableLaunch::UserBatch),
    }
}

fn prepare_user_executable(
    manager: &str,
    executable: &Path,
    args: &[String],
    alias: Option<policy_security::AppExecAliasKind>,
    requires_elevation: bool,
    temp_dir: Option<&Path>,
) -> anyhow::Result<PreparedCommand> {
    match user_executable_launch(manager, executable, alias, requires_elevation)? {
        UserExecutableLaunch::Pinned => {
            let mut prepared = Vec::with_capacity(args.len() + 1);
            prepared.push(executable.display().to_string());
            prepared.extend_from_slice(args);
            Ok(PreparedCommand::raw(&prepared))
        }
        UserExecutableLaunch::UserBatch => prepare_user_batch_script(&executable.display().to_string(), args, temp_dir),
    }
}

/// Run `executable` with `args` through a generated batch script under the target user's token.
fn prepare_user_batch_script(
    executable: &str,
    args: &[String],
    temp_dir: Option<&Path>,
) -> anyhow::Result<PreparedCommand> {
    let mut script = String::new();
    script.push_str("@echo off\r\n");
    script.push_str(BATCH_UTF8_PREAMBLE);
    script.push_str("\r\nset \"NO_COLOR=1\"\r\nset \"ERRORLEVEL=\"\r\n");
    append_batch_executable(&mut script, executable)?;
    for arg in args {
        script.push(' ');
        append_batch_argument(&mut script, arg)?;
    }
    script.push_str("\r\nexit /b %ERRORLEVEL%\r\n");

    let temp_script = broker_temp_script("bat", temp_dir)?;
    temp_script.write_content(&script).with_context(|| {
        format!(
            "failed to write broker temporary script at {}",
            temp_script.path().display()
        )
    })?;

    let prepared = vec![
        trusted_system32_executable("cmd.exe"),
        "/D".to_owned(),
        "/V:OFF".to_owned(),
        "/Q".to_owned(),
        "/C".to_owned(),
        temp_script.path_string(),
    ];

    Ok(PreparedCommand::with_script(prepared, temp_script))
}

fn powershell_inline_script(command: &[String]) -> Option<(&str, usize)> {
    if !(executable_is(command, "powershell.exe") || executable_is(command, "pwsh.exe")) {
        return None;
    }

    let command_arg_index = command.iter().position(|arg| arg.eq_ignore_ascii_case("-Command"))?;
    if command_arg_index + 2 == command.len() {
        Some((command[command_arg_index + 1].as_str(), command_arg_index))
    } else {
        None
    }
}

fn prepare_bun_command(
    command: &[String],
    temp_dir: Option<&Path>,
    user_env: Option<&UserEnv<'_>>,
    requires_elevation: bool,
) -> anyhow::Result<PreparedCommand> {
    let (executable, args) = command.split_first().context("empty Bun command")?;
    let executable = user_env.map_or_else(
        || Ok(PathBuf::from(executable)),
        |env| resolve_bun_executable(executable, env),
    )?;

    if executable
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("cmd"))
    {
        return prepare_bun_cmd_script(&executable.display().to_string(), args, temp_dir);
    }

    let alias = user_env.and_then(|env| policy_security::app_exec_alias_kind(env, &executable));
    prepare_user_executable("Bun", &executable, args, alias, requires_elevation, temp_dir)
}

fn prepare_bun_cmd_script(
    executable: &str,
    args: &[String],
    temp_dir: Option<&Path>,
) -> anyhow::Result<PreparedCommand> {
    let mut script = String::new();
    script.push_str("@echo off\r\n");
    script.push_str(BATCH_UTF8_PREAMBLE);
    script.push_str("\r\nset \"ERRORLEVEL=\"\r\ncall ");
    // `call` expands the line a second time, so percent signs and carets would not survive literally.
    if executable.contains(['%', '^']) {
        bail!("bun.cmd path cannot contain percent signs or carets");
    }
    append_batch_executable(&mut script, executable)?;
    for arg in args {
        script.push(' ');
        append_batch_argument(&mut script, arg)?;
    }
    // A shim can leave an `ERRORLEVEL` variable set, which would shadow the real exit code below.
    // In a `.bat` script, `set` does not change the errorlevel itself.
    script.push_str("\r\nset \"ERRORLEVEL=\"\r\nexit /b %ERRORLEVEL%\r\n");

    let temp_script = broker_temp_script("bat", temp_dir)?;
    temp_script.write_content(&script).with_context(|| {
        format!(
            "failed to write broker temporary script at {}",
            temp_script.path().display()
        )
    })?;

    let prepared = vec![
        trusted_system32_executable("cmd.exe"),
        "/D".to_owned(),
        "/V:OFF".to_owned(),
        "/Q".to_owned(),
        "/C".to_owned(),
        temp_script.path_string(),
    ];

    Ok(PreparedCommand::with_script(prepared, temp_script))
}

// Owner keeps full control; interactive users only need read access to execute the script.
// The DACL is protected (`P`) so permissive entries are never inherited from the parent directory.
const SCRIPT_DACL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)(A;;FR;;;BU)";

/// Creates the broker temporary script atomically with [`SCRIPT_DACL`].
///
/// The security descriptor is supplied at creation time (`SECURITY_ATTRIBUTES`), so the file
/// never exists with permissions inherited from the parent directory.
fn broker_temp_script(extension: &str, temp_dir: Option<&Path>) -> anyhow::Result<TmpFileGuard> {
    let security_descriptor =
        OwnedSecurityDescriptor::from_sddl(SCRIPT_DACL).context("failed to build broker script security descriptor")?;

    TmpFileGuard::with_prefix_in_using("devolutions-broker-", extension, temp_dir, |path| {
        create_file_with_security_descriptor(path, &security_descriptor)
    })
    .context("failed to create broker temporary script")
}

/// A self-relative security descriptor allocated with `LocalAlloc`, freed on drop.
struct OwnedSecurityDescriptor(windows::Win32::Security::PSECURITY_DESCRIPTOR);

impl OwnedSecurityDescriptor {
    fn from_sddl(sddl: &str) -> anyhow::Result<Self> {
        use windows::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows::Win32::Security::PSECURITY_DESCRIPTOR;

        let sddl = WideString::from(sddl);
        let mut descriptor = Self(PSECURITY_DESCRIPTOR::default());

        // SAFETY: `sddl` is a valid null-terminated UTF-16 string and the output pointer is valid.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_pcwstr(),
                SDDL_REVISION_1,
                &mut descriptor.0 as *mut PSECURITY_DESCRIPTOR,
                None,
            )
        }
        .context("failed to convert SDDL string to security descriptor")?;

        Ok(descriptor)
    }
}

impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        use windows::Win32::Foundation::{HLOCAL, LocalFree};

        if self.0.0.is_null() {
            return;
        }
        // SAFETY: The descriptor pointer is returned by `ConvertStringSecurityDescriptorToSecurityDescriptorW`,
        // which allocates it with `LocalAlloc`.
        unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
    }
}

/// Creates a new file at `path` with the provided security descriptor applied atomically.
///
/// Fails with `io::ErrorKind::AlreadyExists` if the file already exists (`CREATE_NEW`), which
/// lets the caller retry with a different random name.
fn create_file_with_security_descriptor(
    path: &Path,
    descriptor: &OwnedSecurityDescriptor,
) -> std::io::Result<std::fs::File> {
    use std::os::windows::io::{FromRawHandle as _, OwnedHandle};

    use windows::Win32::Foundation::FALSE;
    use windows::Win32::Security::SECURITY_ATTRIBUTES;
    use windows::Win32::Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_NONE,
    };

    let security_attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).expect("SECURITY_ATTRIBUTES size fits in u32"),
        lpSecurityDescriptor: descriptor.0.0,
        bInheritHandle: FALSE,
    };

    let path = WideString::from(path);

    // SAFETY: `path` is a valid null-terminated UTF-16 path and `security_attributes` points to
    // a valid structure that outlives the call; the kernel copies the descriptor at creation.
    let handle = unsafe {
        CreateFileW(
            path.as_pcwstr(),
            FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0,
            FILE_SHARE_NONE,
            Some(&security_attributes as *const SECURITY_ATTRIBUTES),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .map_err(|error| std::io::Error::from_raw_os_error(error.code().0 & 0xFFFF))?;

    // SAFETY: `CreateFileW` succeeded and returned a valid file handle that we now own.
    let handle = unsafe { OwnedHandle::from_raw_handle(handle.0) };

    Ok(std::fs::File::from(handle))
}

fn executable_is(command: &[String], expected_name: &str) -> bool {
    command.first().is_some_and(|executable| {
        Path::new(executable)
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case(expected_name))
    })
}

fn is_pip_python_command(command: &[String]) -> bool {
    command.len() >= 4
        && executable_is(command, "python.exe")
        && command[1] == "-m"
        && command[2].eq_ignore_ascii_case("pip")
}

fn command_is_bun(command: &[String]) -> bool {
    executable_is(command, "bun") || executable_is(command, "bun.exe") || executable_is(command, "bun.cmd")
}

fn trusted_system32_executable(name: &str) -> String {
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
    PathBuf::from(system_root)
        .join("System32")
        .join(name)
        .display()
        .to_string()
}

fn trusted_windows_powershell_executable() -> String {
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
    PathBuf::from(system_root)
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
        .display()
        .to_string()
}

fn trusted_powershell7_executable() -> String {
    let program_files = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_owned());
    PathBuf::from(program_files)
        .join("PowerShell")
        .join("7")
        .join("pwsh.exe")
        .display()
        .to_string()
}

/// Resolve PowerShell 7 for the target user, mirroring how the client finds `pwsh.exe`.
///
/// The machine-wide MSI installation is preferred. Otherwise, the Microsoft Store
/// installation is used through the user's `pwsh.exe` app execution alias; it is only
/// accepted when it validates as an alias of the Microsoft PowerShell package. The
/// returned path is then the pinned `WindowsApps` target, and the guard keeps it pinned
/// until the command has finished running.
fn resolve_powershell7_executable(
    user_env: &UserEnv<'_>,
    requires_elevation: bool,
) -> anyhow::Result<(PathBuf, Option<policy_security::VerifiedExecutable>)> {
    let msi = PathBuf::from(trusted_powershell7_executable());
    if msi.is_file() {
        return Ok((msi, None));
    }

    let alias = user_env
        .var("LOCALAPPDATA")
        .filter(|value| !value.trim().is_empty())
        .map(|local_app_data| PathBuf::from(local_app_data).join(r"Microsoft\WindowsApps\pwsh.exe"));
    if let Some(alias) = alias {
        let guard = policy_security::pin_app_exec_alias_target(user_env, &alias, requires_elevation)
            .with_context(|| format!("PowerShell 7 app execution alias is not usable: {}", alias.display()))?;
        if let Some(guard) = guard {
            return Ok((guard.path().to_owned(), Some(guard)));
        }
    }

    bail!(
        "PowerShell 7 was not found at {} nor as a Microsoft Store installation for the target user",
        msi.display()
    );
}

fn system_program_data_dir() -> anyhow::Result<PathBuf> {
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{FOLDERID_ProgramData, KF_FLAG_DEFAULT, SHGetKnownFolderPath};

    // SAFETY: The known-folder ID is valid and no token handle is supplied.
    let raw_path = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, KF_FLAG_DEFAULT, None) }
        .context("failed to resolve system ProgramData folder")?;

    // SAFETY: `SHGetKnownFolderPath` returns a valid null-terminated UTF-16 string on success.
    let path = unsafe { raw_path.to_string() }.context("system ProgramData folder is not valid UTF-16")?;

    // SAFETY: The returned string is allocated by the shell with `CoTaskMemAlloc`.
    unsafe { CoTaskMemFree(Some(raw_path.as_ptr().cast())) };

    Ok(PathBuf::from(path))
}

fn default_chocolatey_install_dir() -> anyhow::Result<PathBuf> {
    Ok(system_program_data_dir()?.join("chocolatey"))
}

fn resolve_trusted_chocolatey_executable(
    user_env: Option<&UserEnv<'_>>,
    default_install_root: &Path,
    requires_elevation: bool,
) -> anyhow::Result<(PathBuf, PathBuf, Option<policy_security::VerifiedExecutable>)> {
    let install_root = user_env
        .and_then(|env| env.var("ChocolateyInstall"))
        .filter(|value| !value.trim().is_empty())
        .map_or_else(|| default_install_root.to_owned(), PathBuf::from);
    let executable = install_root.join("bin").join("choco.exe");

    // Check the trusted location before touching the environment-derived path.
    if !is_trusted_chocolatey_install_dir(&install_root, default_install_root) {
        bail!(
            "ChocolateyInstall points to {}; only the trusted system Chocolatey folder at {} is supported by the broker",
            install_root.display(),
            default_install_root.display()
        );
    }

    let executable_found = match user_env {
        Some(env) => env.is_file(&executable),
        None => executable.is_file(),
    };
    if !executable_found {
        bail!(
            "Chocolatey executable was not found at {}; set ChocolateyInstall to the Chocolatey installation root",
            executable.display()
        );
    }

    let opener: &dyn policy_security::PathOpener = match user_env {
        Some(env) => env,
        None => &policy_security::ServiceOpener,
    };
    let guard = policy_security::verify_elevated_executable_security(opener, &executable, requires_elevation)?;
    let executable = guard.as_ref().map_or(executable, |g| g.path().to_owned());

    Ok((executable, install_root, guard))
}

fn is_trusted_chocolatey_install_dir(install_root: &Path, default_install_root: &Path) -> bool {
    paths_eq_ignore_ascii_case(install_root, default_install_root)
}

/// Verify that `package_id` is already installed under `<install_root>\lib`.
///
/// `choco.exe upgrade` installs packages that are not yet present, so the broker
/// fails closed unless a matching package directory containing a `.nupkg` or
/// `.nuspec` file already exists under the trusted Chocolatey `lib` folder.
fn verify_chocolatey_package_installed(
    install_root: &Path,
    package_id: &str,
    requires_elevation: bool,
) -> anyhow::Result<()> {
    if package_id.is_empty()
        || package_id.starts_with('-')
        || matches!(package_id, "." | "..")
        || package_id.contains(['\\', '/', ':', '\0'])
    {
        bail!("invalid Chocolatey package identifier '{package_id}'");
    }

    let lib_dir = install_root.join("lib");
    open_directory_no_reparse(&lib_dir, "Chocolatey lib directory")
        .map_err(|error| anyhow::anyhow!("Chocolatey package '{package_id}' is not installed: {error:#}"))?;
    if requires_elevation {
        policy_security::verify_elevated_directory_security(&lib_dir, "Chocolatey lib directory")?;
    }

    let entries = std::fs::read_dir(&lib_dir)
        .with_context(|| format!("failed to read Chocolatey lib directory '{}'", lib_dir.display()))?;
    let mut matched_dir = None;
    for entry in entries {
        let entry = entry.with_context(|| format!("failed to read entry in '{}'", lib_dir.display()))?;
        if policy_security::os_strings_match_case_insensitive(&entry.file_name(), std::ffi::OsStr::new(package_id)) {
            matched_dir = Some(entry.path());
            break;
        }
    }

    let Some(package_dir) = matched_dir else {
        bail!("Chocolatey package '{package_id}' is not installed");
    };

    open_directory_no_reparse(&package_dir, "Chocolatey package directory")
        .map_err(|error| anyhow::anyhow!("Chocolatey package '{package_id}' is not installed: {error:#}"))?;
    if requires_elevation {
        policy_security::verify_elevated_directory_security(&package_dir, "Chocolatey package directory")?;
    }

    let package_entries = std::fs::read_dir(&package_dir).with_context(|| {
        format!(
            "failed to read Chocolatey package directory '{}'",
            package_dir.display()
        )
    })?;
    let mut has_package_metadata = false;
    for entry in package_entries {
        let entry = entry.with_context(|| format!("failed to read entry in '{}'", package_dir.display()))?;
        let file_type = entry
            .file_type()
            .with_context(|| format!("failed to inspect entry '{}'", entry.path().display()))?;
        if file_type.is_file()
            && entry
                .path()
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("nupkg") || ext.eq_ignore_ascii_case("nuspec"))
        {
            has_package_metadata = true;
            break;
        }
    }

    if !has_package_metadata {
        bail!("Chocolatey package '{package_id}' is not installed (missing .nupkg or .nuspec metadata)");
    }

    Ok(())
}

fn open_directory_no_reparse(path: &Path, subject: &str) -> anyhow::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt as _;

    use windows::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL,
    };

    let handle = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)
        .with_context(|| format!("failed to open {subject} '{}'", path.display()))?;

    if policy_security::is_reparse_point(&handle).with_context(|| format!("failed to inspect {subject}"))? {
        bail!("{subject} '{}' is a reparse point", path.display());
    }
    if !handle
        .metadata()
        .with_context(|| format!("failed to inspect {subject}"))?
        .is_dir()
    {
        bail!("{subject} '{}' is not a directory", path.display());
    }

    Ok(handle)
}

fn paths_eq_ignore_ascii_case(lhs: &Path, rhs: &Path) -> bool {
    lhs.as_os_str()
        .to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .eq_ignore_ascii_case(rhs.as_os_str().to_string_lossy().trim_end_matches(['\\', '/']))
}

fn resolve_winget_executable(
    env: &UserEnv<'_>,
    requires_elevation: bool,
) -> anyhow::Result<(PathBuf, Option<policy_security::VerifiedExecutable>)> {
    for dir in env.path_dirs() {
        let candidate = PathBuf::from(dir).join("winget.exe");
        if is_trusted_winget_path(&candidate, env) && env.exists(&candidate) {
            // Trust verification of the resolved path runs as the broker service account.
            let guard = policy_security::verify_elevated_executable_security(env, &candidate, requires_elevation)?;
            let candidate = guard.as_ref().map_or(candidate, |g| g.path().to_owned());
            return Ok((candidate, guard));
        }
    }
    bail!("trusted winget.exe not found in target user PATH");
}

fn resolve_vcpkg_executable(env: &UserEnv<'_>) -> anyhow::Result<PathBuf> {
    if let Some(root) = env.var("VCPKG_ROOT").map(str::trim).filter(|value| !value.is_empty()) {
        let candidate = PathBuf::from(root).join("vcpkg.exe");
        if env.exists(&candidate) {
            return Ok(candidate);
        }
    }

    find_in_path(env, &["vcpkg.exe"]).context("vcpkg.exe not found in target user VCPKG_ROOT or PATH")
}

fn resolve_cargo_executable(env: &UserEnv<'_>) -> anyhow::Result<PathBuf> {
    find_in_path(env, &["cargo.exe"]).context("cargo.exe not found in target user PATH")
}

fn resolve_python_executable(exe_name: &str, env: &UserEnv<'_>) -> anyhow::Result<PathBuf> {
    if !Path::new(exe_name)
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("python.exe"))
    {
        bail!("pip command executable must be python.exe");
    }

    find_in_path(env, &["python.exe"]).context("python.exe not found in target user PATH")
}

fn resolve_bun_executable(executable: &str, env: &UserEnv<'_>) -> anyhow::Result<PathBuf> {
    let executable_path = Path::new(executable);
    if executable_path.is_absolute() {
        if env.exists(executable_path) {
            return Ok(executable_path.to_owned());
        }
        bail!(
            "bun executable not found at absolute path: {}",
            executable_path.display()
        );
    }

    let Some(file_name) = executable_path.file_name().and_then(|name| name.to_str()) else {
        bail!("invalid Bun executable name: {executable}");
    };

    let candidate_names: &[&str] = match file_name.to_ascii_lowercase().as_str() {
        "bun" => &["bun.exe", "bun.cmd"],
        "bun.exe" => &["bun.exe"],
        "bun.cmd" => &["bun.cmd"],
        _ => bail!("invalid Bun executable name: {executable}"),
    };

    find_in_path(env, candidate_names).context("bun executable not found in target user PATH")
}

/// Return the first existing `PATH` candidate, trying `names` in order within each directory.
fn find_in_path(env: &UserEnv<'_>, names: &[&str]) -> Option<PathBuf> {
    env.path_dirs()
        .flat_map(|dir| names.iter().map(move |name| PathBuf::from(dir).join(name)))
        .find(|candidate| env.exists(candidate))
}

fn is_trusted_winget_path(candidate: &Path, env: &UserEnv<'_>) -> bool {
    let candidate = candidate.as_os_str().to_string_lossy().to_lowercase();
    let program_files = env.var("ProgramFiles").unwrap_or(r"C:\Program Files").to_lowercase();
    let local_app_data = env.var("LOCALAPPDATA").map(str::to_lowercase);

    candidate.starts_with(&format!("{program_files}\\windowsapps\\"))
        || local_app_data.is_some_and(|path| candidate == format!("{path}\\microsoft\\windowsapps\\winget.exe"))
}

/// Append a broker-resolved executable path as a quoted batch token.
fn append_batch_executable(script: &mut String, path: &str) -> anyhow::Result<()> {
    if path.contains(['\0', '\r', '\n', '"']) {
        bail!("package manager executable path cannot contain control line separators or quotes");
    }

    script.push('"');
    script.push_str(&path.replace('%', "%%"));
    script.push('"');

    Ok(())
}

/// Append a package manager argument as a quoted batch token.
///
/// Values containing batch metacharacters are rejected rather than escaped.
fn append_batch_argument(script: &mut String, value: &str) -> anyhow::Result<()> {
    if value.contains(BATCH_METACHARACTERS) {
        bail!("package manager command arguments cannot contain batch metacharacters");
    }

    script.push('"');
    script.push_str(value);
    // Double trailing backslashes so the target program does not read them as escaping the closing quote.
    let trailing_backslashes = value.len() - value.trim_end_matches('\\').len();
    script.extend(std::iter::repeat_n('\\', trailing_backslashes));
    script.push('"');

    Ok(())
}

fn append_batch_set_value(script: &mut String, name: &str, value: &str) -> anyhow::Result<()> {
    if value.contains(['\0', '\r', '\n', '"']) {
        bail!("batch environment values cannot contain control line separators or quotes");
    }

    script.push_str("set \"");
    script.push_str(name);
    script.push('=');
    script.push_str(&value.replace('%', "%%"));
    script.push('"');

    Ok(())
}

/// Enforce tool-path isolation and installed-package verification for elevated `dotnet tool update` commands.
///
/// Rejects `--global` (user-writable `%USERPROFILE%\.dotnet\tools`), requires `--tool-path`
/// to point to an existing administrator-protected directory verified with `policy_security`
/// trusted-writer checks, and requires the requested package to already be installed under
/// `<tool-path>\.store\<package-id>` because `dotnet tool update` installs missing tools.
fn prepare_dotnet_command(
    command: &[String],
    user_env: Option<&UserEnv<'_>>,
    requires_elevation: bool,
) -> anyhow::Result<PreparedCommand> {
    let is_tool_update = command.get(1).is_some_and(|arg| arg.eq_ignore_ascii_case("tool"))
        && command.get(2).is_some_and(|arg| arg.eq_ignore_ascii_case("update"));
    if !requires_elevation || !is_tool_update {
        return Ok(PreparedCommand::raw(command));
    }

    let (package_id, tool_path) = extract_elevated_dotnet_update_target(command)?;
    if !policy_security::is_plain_local_drive_path(tool_path) {
        bail!("elevated .NET --tool-path must be a plain local drive path");
    }

    let opener: &dyn policy_security::PathOpener = match user_env {
        Some(env) => env,
        None => &policy_security::ServiceOpener,
    };
    let tool_path = Path::new(tool_path);
    let guard = policy_security::verify_existing_elevated_install_location(opener, tool_path)?;
    verify_dotnet_tool_installed(tool_path, package_id, requires_elevation)?;

    Ok(PreparedCommand::raw(command).with_install_location_guard(Some(guard)))
}

fn extract_elevated_dotnet_update_target(command: &[String]) -> anyhow::Result<(&str, &str)> {
    let package_id = command
        .get(3)
        .map(String::as_str)
        .filter(|id| {
            !id.is_empty()
                && !id.starts_with('-')
                && !matches!(*id, "." | "..")
                && !id.contains(['\\', '/', ':', '@', '\0'])
        })
        .context("elevated .NET tool update is missing a valid package identifier")?;

    let mut tool_path: Option<&str> = None;
    let mut args = command[4..].iter();
    while let Some(arg) = args.next() {
        if arg.eq_ignore_ascii_case("--global") || arg == "-g" {
            bail!("elevated .NET tool updates cannot use --global");
        }
        if arg.eq_ignore_ascii_case("--local")
            || arg.eq_ignore_ascii_case("--all")
            || arg.eq_ignore_ascii_case("--tool-manifest")
            || strip_ascii_prefix_ignore_case(arg, "--tool-manifest=").is_some()
        {
            bail!("elevated .NET tool updates require an explicit package and --tool-path");
        }
        if arg.eq_ignore_ascii_case("--tool-path") {
            let value = args
                .next()
                .map(String::as_str)
                .filter(|v| !v.trim().is_empty())
                .context("elevated .NET tool update is missing a --tool-path value")?;
            if tool_path.replace(value).is_some() {
                bail!("elevated .NET tool update specifies --tool-path more than once");
            }
            continue;
        }
        if let Some(value) = strip_ascii_prefix_ignore_case(arg, "--tool-path=") {
            if value.trim().is_empty() {
                bail!("elevated .NET tool update is missing a --tool-path value");
            }
            if tool_path.replace(value).is_some() {
                bail!("elevated .NET tool update specifies --tool-path more than once");
            }
        }
    }

    let tool_path = tool_path.context("elevated .NET tool updates require an administrator-protected --tool-path")?;
    Ok((package_id, tool_path))
}

/// Verify that `package_id` is already installed in `tool_path`'s `.store` directory.
///
/// `dotnet tool install --tool-path <dir> <id>` places package metadata at
/// `<dir>\.store\<id>\<version>\project.assets.json`. Because `dotnet tool update`
/// installs missing packages, elevated updates fail closed unless this structure exists
/// without reparse points and passes elevated directory security checks.
fn verify_dotnet_tool_installed(tool_path: &Path, package_id: &str, requires_elevation: bool) -> anyhow::Result<()> {
    if package_id.is_empty()
        || package_id.starts_with('-')
        || matches!(package_id, "." | "..")
        || package_id.contains(['\\', '/', ':', '@', '\0'])
    {
        bail!("invalid .NET tool package identifier '{package_id}'");
    }

    let store_dir = tool_path.join(".store");
    open_directory_no_reparse(&store_dir, ".NET tool store directory").map_err(|error| {
        anyhow::anyhow!(
            ".NET tool '{package_id}' is not installed in '{}': {error:#}",
            tool_path.display()
        )
    })?;
    if requires_elevation {
        policy_security::verify_elevated_directory_security(&store_dir, ".NET tool store directory")?;
    }

    let entries = std::fs::read_dir(&store_dir)
        .with_context(|| format!("failed to read .NET tool store directory '{}'", store_dir.display()))?;
    let mut matched_dir = None;
    for entry in entries {
        let entry = entry.with_context(|| format!("failed to read entry in '{}'", store_dir.display()))?;
        if policy_security::os_strings_match_case_insensitive(&entry.file_name(), std::ffi::OsStr::new(package_id)) {
            matched_dir = Some(entry.path());
            break;
        }
    }

    let Some(package_dir) = matched_dir else {
        bail!(".NET tool '{package_id}' is not installed in '{}'", tool_path.display());
    };

    open_directory_no_reparse(&package_dir, ".NET tool package directory").map_err(|error| {
        anyhow::anyhow!(
            ".NET tool '{package_id}' is not installed in '{}': {error:#}",
            tool_path.display()
        )
    })?;
    if requires_elevation {
        policy_security::verify_elevated_directory_security(&package_dir, ".NET tool package directory")?;
    }

    let version_entries = std::fs::read_dir(&package_dir)
        .with_context(|| format!("failed to read .NET tool package directory '{}'", package_dir.display()))?;
    for entry in version_entries {
        let entry = entry.with_context(|| format!("failed to read entry in '{}'", package_dir.display()))?;
        let version_dir = entry.path();
        if open_directory_no_reparse(&version_dir, ".NET tool version directory").is_err() {
            continue;
        }
        if requires_elevation {
            policy_security::verify_elevated_directory_security(&version_dir, ".NET tool version directory")?;
        }
        let assets = version_dir.join("project.assets.json");
        if open_regular_file_no_reparse(&assets).is_ok() {
            return Ok(());
        }
    }

    bail!(
        ".NET tool '{package_id}' is not installed in '{}' (missing installed version metadata)",
        tool_path.display()
    );
}

fn open_regular_file_no_reparse(path: &Path) -> anyhow::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt as _;

    use windows::Win32::Storage::FileSystem::{
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    let handle = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES.0)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)
        .with_context(|| format!("failed to open '{}'", path.display()))?;

    if policy_security::is_reparse_point(&handle)? {
        bail!("'{}' is a reparse point", path.display());
    }
    if !handle.metadata()?.is_file() {
        bail!("'{}' is not a regular file", path.display());
    }

    Ok(handle)
}

struct PreparedCommand {
    command: Vec<String>,
    _script: Option<TmpFileGuard>,
    /// Keeps a verified elevated executable embedded in the generated script locked
    /// against modification and replacement until the command has finished running.
    _exe_guard: Option<policy_security::VerifiedExecutable>,
    /// Keeps a verified elevated target directory (such as `.NET --tool-path`) pinned
    /// against rename until the command has finished running.
    _install_location_guard: Option<policy_security::VerifiedInstallLocation>,
}

impl PreparedCommand {
    fn raw(command: &[String]) -> Self {
        Self {
            command: command.to_vec(),
            _script: None,
            _exe_guard: None,
            _install_location_guard: None,
        }
    }

    fn with_script(command: Vec<String>, script: TmpFileGuard) -> Self {
        Self {
            command,
            _script: Some(script),
            _exe_guard: None,
            _install_location_guard: None,
        }
    }

    fn with_exe_guard(mut self, exe_guard: Option<policy_security::VerifiedExecutable>) -> Self {
        self._exe_guard = exe_guard;
        self
    }

    fn with_install_location_guard(
        mut self,
        install_location_guard: Option<policy_security::VerifiedInstallLocation>,
    ) -> Self {
        self._install_location_guard = install_location_guard;
        self
    }

    fn args(&self) -> &[String] {
        &self.command
    }
}

/// Runs a manager command as the executor prepares it and returns the process exit code.
///
/// `path_prefix`, when set, is searched first for the manager, so tests can substitute a fake one.
#[cfg(test)]
pub(crate) fn run_prepared_for_test(command: &[String], path_prefix: Option<&Path>) -> Option<i32> {
    output_of_prepared_for_test(command, path_prefix, &[]).status.code()
}

/// Runs a manager command as [`run_prepared_for_test`] does, with `env` added to its environment, and returns its output.
///
/// The arguments are encoded with the same `CommandLine` encoder the executor uses.
#[cfg(test)]
pub(crate) fn output_of_prepared_for_test(
    command: &[String],
    path_prefix: Option<&Path>,
    env: &[(&str, &str)],
) -> std::process::Output {
    use std::os::windows::process::CommandExt as _;

    let temp_dir = tempfile::tempdir().expect("create temp dir");
    let prepared =
        prepare_main_command_in(command, Some(temp_dir.path()), None, false).expect("prepare manager command");
    let mut process = std::process::Command::new(&prepared.args()[0]);
    process
        .raw_arg(win_api_wrappers::utils::CommandLine::new(prepared.args()[1..].to_vec()).to_command_line())
        .envs(env.iter().copied())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if let Some(prefix) = path_prefix {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let paths = std::iter::once(prefix.to_path_buf()).chain(std::env::split_paths(&path));
        process.env("PATH", std::env::join_paths(paths).expect("join PATH"));
    }
    process.output().expect("run manager command")
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::Path;

    use now_policy_api::{Elevation, Scope};
    use win_api_wrappers::identity::sid::Sid;
    use win_api_wrappers::process::Process;
    use win_api_wrappers::security::acl::{
        Acl, ExplicitAccess, InheritableAcl, InheritableAclKind, Trustee, set_named_security_info,
    };
    use win_api_wrappers::str::U16CString;
    use windows::Win32::Foundation::GENERIC_ALL;
    use windows::Win32::Security::Authorization::{GRANT_ACCESS, SE_FILE_OBJECT};
    use windows::Win32::Security::{NO_INHERITANCE, TOKEN_ALL_ACCESS, WinWorldSid};

    use super::{
        BATCH_METACHARACTERS, UserEnv, WindowsExecutor, account_display_name, append_batch_executable,
        execute_as_current_user, kill_command, prepare_bun_cmd_script,
        prepare_chocolatey_script_in_with_default_install_root, prepare_main_command_in, prepare_shell_command_in,
        reject_unsupported_vcpkg_elevation, resolve_trusted_chocolatey_executable, resolve_winget_executable, run_plan,
        trusted_system32_executable, verify_token_elevation,
    };
    use crate::executor::{CommandExecutor as _, ExecutionContext, TokenElevationCheck};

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
    fn shell_command_uses_utf8_temp_batch_file() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let command = prepare_shell_command_in("echo héllo", Some(temp_dir.path())).expect("prepare shell command");

        assert!(command.args()[0].ends_with(r"\System32\cmd.exe"));
        assert_eq!(command.args()[1], "/D");
        assert_eq!(command.args()[2], "/V:OFF");
        assert_eq!(command.args()[3], "/Q");
        assert_eq!(command.args()[4], "/C");
        assert!(command.args()[5].ends_with(".bat"));

        let script = std::fs::read_to_string(&command.args()[5]).expect("read temp script");
        assert_eq!(script, "@chcp 65001 > nul\r\necho héllo");
    }

    // oracle: mutant writing the script to a temporary `.ps1` file, which a `Restricted` execution policy refuses to run
    #[test]
    fn powershell_command_runs_its_script_inline() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        for (host, trusted_suffix) in [
            ("powershell.exe", r"\System32\WindowsPowerShell\v1.0\powershell.exe"),
            ("pwsh.exe", r"\PowerShell\7\pwsh.exe"),
        ] {
            let command = [
                host,
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Write-Output 'héllo'; exit 0",
            ]
            .map(str::to_owned);
            let command = prepare_main_command_in(&command, Some(temp_dir.path()), None, false)
                .expect("prepare PowerShell command");

            assert!(command.args()[0].ends_with(trusted_suffix), "{host}");
            assert_eq!(
                command.args()[1..4],
                ["-NoProfile", "-NonInteractive", "-Command"],
                "{host}"
            );
            assert_eq!(command.args().len(), 5, "{host}");
            assert!(command.args()[4].contains("Write-Output 'héllo'; exit 0"), "{host}");
        }
        assert_eq!(
            std::fs::read_dir(temp_dir.path()).expect("read temp dir").count(),
            0,
            "no script file is written"
        );
    }

    fn powershell_under_restricted_policy(host: &str, script: &str) -> [String; 7] {
        [
            host,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Restricted",
            "-Command",
            script,
        ]
        .map(str::to_owned)
    }

    fn powershell_hosts() -> Vec<&'static str> {
        let mut hosts = vec!["powershell.exe"];
        // PowerShell 7 is optional on Windows; skip it when absent.
        if Path::new(&super::trusted_powershell7_executable()).exists() {
            hosts.push("pwsh.exe");
        }
        hosts
    }

    // oracle: spec PowerShell about_Quoting_Rules §Single-quoted strings
    #[test]
    fn quoted_values_reach_the_inline_script_unchanged() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let marker = temp_dir.path().join("escaped");
        let create = format!("New-Item -ItemType File -Path '{}'", marker.display());
        let values = [
            "héllo".to_owned(),
            format!("x'; {create}; '"),
            format!("x\u{2019}; {create}; \u{2019}"),
            format!("x\"; {create}; \""),
            format!("x\\\"; {create}; \\\""),
            "x\\".to_owned(),
            format!("$({create})"),
            format!("x`'; {create}; `'"),
            format!("x\n{create}\n"),
            format!("x\r\n{create}\r\n"),
            format!("x # {create}"),
        ];
        for host in powershell_hosts() {
            for value in &values {
                let script = format!(
                    "Write-Output {}; exit 0",
                    crate::command_builder::quote_powershell_literal(value)
                );
                let output =
                    super::output_of_prepared_for_test(&powershell_under_restricted_policy(host, &script), None, &[]);

                assert_eq!(output.status.code(), Some(0), "{host}: {value:?}");
                assert_eq!(
                    String::from_utf8_lossy(&output.stdout).strip_suffix("\r\n"),
                    Some(value.as_str()),
                    "{host}"
                );
                assert!(!marker.exists(), "{host}: {value:?} escaped its literal");
            }
        }
    }

    /// Runs `script` as the executor prepares it, under a `Restricted` execution policy for this process only, as on a default Windows client.
    fn run_powershell_script(host: &str, script: &str) -> Option<i32> {
        super::run_prepared_for_test(&powershell_under_restricted_policy(host, script), None)
    }

    fn assert_powershell_host_reports_script_exit(host: &str) {
        assert_eq!(
            run_powershell_script(host, "exit 7"),
            Some(7),
            "{host}: exact exit code"
        );
        assert_eq!(run_powershell_script(host, "exit 0"), Some(0), "{host}: success");
        assert_eq!(
            run_powershell_script(
                host,
                "$ErrorActionPreference = 'Stop'; [Console]::Error.WriteLine('note'); exit 0"
            ),
            Some(0),
            "{host}: stderr output alone is not a failure"
        );
        assert_ne!(
            run_powershell_script(
                host,
                "$ErrorActionPreference = 'Stop'; Get-Item 'Z:\\no\\such\\item'; exit 0"
            ),
            Some(0),
            "{host}: a terminating error is a failure"
        );
        assert_ne!(
            run_powershell_script(
                host,
                "$ErrorActionPreference = 'Stop'; cmd /c exit 0; Get-Item 'Z:\\no\\such\\item'; exit 0"
            ),
            Some(0),
            "{host}: a terminating error after a successful native command is a failure"
        );
        assert_ne!(
            run_powershell_script(host, "$ErrorActionPreference = 'Stop'; no-such-command-xyz; exit 0"),
            Some(0),
            "{host}: a missing command is a failure"
        );
        assert_ne!(
            run_powershell_script(host, "Write-Output 'done'"),
            Some(0),
            "{host}: a script that ends without `exit` or a native command is a failure"
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn windows_powershell_host_reports_the_script_exit_code() {
        assert_powershell_host_reports_script_exit("powershell.exe");
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn powershell7_host_reports_the_script_exit_code() {
        if !Path::new(&super::trusted_powershell7_executable()).exists() {
            // PowerShell 7 is optional on Windows; nothing to check without it.
            return;
        }
        assert_powershell_host_reports_script_exit("pwsh.exe");
    }

    fn manager_exit_probe() -> Vec<String> {
        vec![
            super::trusted_windows_powershell_executable(),
            "-NoProfile".to_owned(),
            "-Command".to_owned(),
            "exit 7".to_owned(),
        ]
    }

    fn assert_batch_preserves_manager_exit(command: &super::PreparedCommand) {
        let run = |shadow_errorlevel: bool| {
            let mut process = std::process::Command::new(&command.args()[0]);
            process.args(&command.args()[1..]);
            if shadow_errorlevel {
                process.env("ERRORLEVEL", "0");
            } else {
                process.env_remove("ERRORLEVEL");
            }
            process.status().expect("run generated batch").code()
        };
        assert_eq!(run(false), Some(7), "the manager probe must exit with 7");
        assert_eq!(run(true), Some(7), "an inherited ERRORLEVEL must not mask the exit");
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn winget_batch_preserves_exit_with_inherited_errorlevel() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let command = super::prepare_winget_script(&manager_exit_probe(), Some(temp_dir.path()), None, false)
            .expect("prepare WinGet batch");
        assert_batch_preserves_manager_exit(&command);
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn winget_batch_reports_failure_when_the_manager_cannot_start() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let missing = temp_dir.path().join("missing-winget.exe");
        let command =
            super::prepare_winget_script(&[missing.display().to_string()], Some(temp_dir.path()), None, false)
                .expect("prepare WinGet batch");
        let output = std::process::Command::new(&command.args()[0])
            .args(&command.args()[1..])
            .env("ERRORLEVEL", "0")
            .output()
            .expect("run generated batch");
        assert_eq!(output.status.code(), Some(9009));
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn cargo_batch_preserves_exit_with_inherited_errorlevel() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let command = super::prepare_cargo_script(&manager_exit_probe(), Some(temp_dir.path()), None)
            .expect("prepare Cargo batch");
        assert_batch_preserves_manager_exit(&command);
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn vcpkg_batch_preserves_exit_with_inherited_errorlevel() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let command = super::prepare_vcpkg_script(&manager_exit_probe(), Some(temp_dir.path()), None)
            .expect("prepare vcpkg batch");
        assert_batch_preserves_manager_exit(&command);
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn user_alias_batch_preserves_exit_with_inherited_errorlevel() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let probe = manager_exit_probe();
        let command = super::prepare_user_batch_script(&probe[0], &probe[1..], Some(temp_dir.path()))
            .expect("prepare user alias batch");
        assert_batch_preserves_manager_exit(&command);
    }

    // oracle: mutant an inherited ERRORLEVEL masks a nonzero manager exit
    #[test]
    fn bun_batch_preserves_exit_with_inherited_errorlevel() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let probe = temp_dir.path().join("bun.cmd");
        std::fs::write(&probe, "@exit /b 7\r\n").expect("write Bun probe");
        let command = prepare_bun_cmd_script(&probe.display().to_string(), &[], Some(temp_dir.path()))
            .expect("prepare Bun batch");
        assert_batch_preserves_manager_exit(&command);
    }

    // oracle: mutant a shim that leaves an ERRORLEVEL variable set masks its exit code
    #[test]
    fn bun_batch_preserves_exit_when_the_shim_sets_errorlevel() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let shims = [
            ("sets", "@set \"ERRORLEVEL=0\"\r\n@cmd /d /c exit 7\r\n"),
            (
                "leaks",
                "@cmd /d /c exit 7\r\n@set \"ERRORLEVEL=0\"\r\n@cmd /d /c exit 7\r\n",
            ),
        ];
        for (name, shim) in shims {
            let probe = temp_dir.path().join(format!("{name}-bun.cmd"));
            std::fs::write(&probe, shim).expect("write Bun probe");
            let command = prepare_bun_cmd_script(&probe.display().to_string(), &[], Some(temp_dir.path()))
                .expect("prepare Bun batch");
            assert_batch_preserves_manager_exit(&command);
        }
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn bun_batch_reports_success_and_a_missing_shim_as_failure() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let run = |shim: &Path| {
            let command = prepare_bun_cmd_script(&shim.display().to_string(), &[], Some(temp_dir.path()))
                .expect("prepare Bun batch");
            std::process::Command::new(&command.args()[0])
                .args(&command.args()[1..])
                .env("ERRORLEVEL", "0")
                .output()
                .expect("run generated batch")
                .status
                .code()
        };
        let success = temp_dir.path().join("bun.cmd");
        std::fs::write(&success, "@set \"ERRORLEVEL=7\"\r\n@exit /b 0\r\n").expect("write Bun probe");
        assert_eq!(run(&success), Some(0));
        assert_ne!(run(&temp_dir.path().join("missing-bun.cmd")), Some(0));
    }

    // oracle: mutant an inherited ERRORLEVEL masks a nonzero manager exit
    #[test]
    fn chocolatey_batch_preserves_exit_with_inherited_errorlevel() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let install_root = temp_dir.path().join("chocolatey");
        let bin = install_root.join("bin");
        std::fs::create_dir_all(&bin).expect("create fake Chocolatey bin");
        std::fs::copy(super::trusted_windows_powershell_executable(), bin.join("choco.exe"))
            .expect("create exit-code probe");
        let command = vec![
            "choco.exe".to_owned(),
            "-NoProfile".to_owned(),
            "-Command".to_owned(),
            "exit 7".to_owned(),
        ];
        let command = prepare_chocolatey_script_in_with_default_install_root(
            &command,
            Some(temp_dir.path()),
            None,
            &install_root,
            false,
        )
        .expect("prepare Chocolatey batch");
        assert_batch_preserves_manager_exit(&command);
    }

    #[test]
    fn winget_command_uses_batch_wrapper_for_utf8_output() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let command = vec![
            "winget.exe".to_owned(),
            "install".to_owned(),
            "--id".to_owned(),
            "Vendor.Package".to_owned(),
            "--location".to_owned(),
            "C:\\Tools\\".to_owned(),
        ];
        let command =
            prepare_main_command_in(&command, Some(temp_dir.path()), None, false).expect("prepare WinGet command");

        assert!(command.args()[0].ends_with(r"\System32\cmd.exe"));
        assert_eq!(command.args()[1], "/D");
        assert_eq!(command.args()[2], "/V:OFF");
        assert_eq!(command.args()[3], "/Q");
        assert_eq!(command.args()[4], "/C");

        let script = std::fs::read_to_string(&command.args()[5]).expect("read temp script");
        assert!(script.starts_with("@echo off\r\n@chcp 65001 > nul\r\nset \"NO_COLOR=1\""));
        assert!(
            script.contains("\"winget.exe\" \"install\" \"--id\" \"Vendor.Package\" \"--location\" \"C:\\Tools\\\\\"")
        );
        assert!(script.contains("exit /b %ERRORLEVEL%"));
    }

    #[test]
    fn batch_wrapper_rejects_metacharacters_for_every_batch_manager() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        for executable in ["winget.exe", "cargo.exe", "vcpkg.exe"] {
            for metacharacter in BATCH_METACHARACTERS {
                let command = vec![
                    executable.to_owned(),
                    "install".to_owned(),
                    format!("Vendor{metacharacter}Package"),
                ];
                let error = match prepare_main_command_in(&command, Some(temp_dir.path()), None, false) {
                    Ok(_) => panic!("{executable} argument with {metacharacter:?} must be rejected"),
                    Err(error) => error,
                };
                assert!(
                    error.to_string().contains("batch metacharacters"),
                    "unexpected error for {executable} with {metacharacter:?}: {error:#}"
                );
            }
        }

        for metacharacter in BATCH_METACHARACTERS {
            let error = match prepare_bun_cmd_script(
                r"C:\Tools\bun.cmd",
                &["add".to_owned(), format!("typescript{metacharacter}")],
                Some(temp_dir.path()),
            ) {
                Ok(_) => panic!("bun.cmd argument with {metacharacter:?} must be rejected"),
                Err(error) => error,
            };
            assert!(error.to_string().contains("batch metacharacters"));
        }

        for executable in [
            r"C:\Users\100%\bun.cmd",
            r"C:\Users\%USERNAME%\bun.cmd",
            r"C:\Tools^\bun.cmd",
        ] {
            let error = match prepare_bun_cmd_script(executable, &["add".to_owned()], Some(temp_dir.path())) {
                Ok(_) => panic!("{executable} must be rejected for the call line"),
                Err(error) => error,
            };
            assert!(error.to_string().contains("percent signs or carets"));
        }
    }

    #[test]
    fn batch_executable_path_escapes_percent_and_rejects_quotes() {
        let mut script = String::new();
        append_batch_executable(&mut script, r"C:\Users\100%\bin\tool.exe").expect("append executable");
        assert_eq!(script, r#""C:\Users\100%%\bin\tool.exe""#);

        append_batch_executable(&mut String::new(), "C:\\Tools\\\"x\".exe")
            .expect_err("a quoted executable path must be rejected");
    }

    #[test]
    fn winget_elevated_execution_rejects_everyone_writable_executable() {
        let program_files = tempfile::tempdir().expect("create fake ProgramFiles");
        let windows_apps = program_files.path().join("WindowsApps");
        std::fs::create_dir_all(&windows_apps).expect("create fake WindowsApps dir");
        let winget_path = windows_apps.join("winget.exe");
        std::fs::write(&winget_path, b"").expect("write winget placeholder");
        make_everyone_writable(&winget_path);

        let env = HashMap::from([
            ("PATH".to_owned(), windows_apps.display().to_string()),
            ("ProgramFiles".to_owned(), program_files.path().display().to_string()),
        ]);

        let error = resolve_winget_executable(&UserEnv::without_impersonation(&env), true)
            .expect_err("an everyone-writable winget.exe must be rejected for elevated execution");
        assert!(
            error.to_string().contains("elevated package-manager executable"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn winget_non_elevated_execution_allows_everyone_writable_executable() {
        let program_files = tempfile::tempdir().expect("create fake ProgramFiles");
        let windows_apps = program_files.path().join("WindowsApps");
        std::fs::create_dir_all(&windows_apps).expect("create fake WindowsApps dir");
        let winget_path = windows_apps.join("winget.exe");
        std::fs::write(&winget_path, b"").expect("write winget placeholder");
        make_everyone_writable(&winget_path);

        let env = HashMap::from([
            ("PATH".to_owned(), windows_apps.display().to_string()),
            ("ProgramFiles".to_owned(), program_files.path().display().to_string()),
        ]);

        let (resolved, guard) = resolve_winget_executable(&UserEnv::without_impersonation(&env), false)
            .expect("non-elevated resolution is not subject to the ACL check");
        assert_eq!(resolved, winget_path);
        assert!(guard.is_none(), "no guard is produced for non-elevated executions");
    }

    #[test]
    fn bun_cmd_command_uses_trusted_cmd_batch_wrapper() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let bun_path = temp_dir.path().join("bun.cmd");
        std::fs::write(&bun_path, "@echo off\r\n").expect("write bun wrapper");
        let mut user_env = HashMap::new();
        user_env.insert("PATH".to_owned(), temp_dir.path().display().to_string());
        let command = vec![
            "bun".to_owned(),
            "add".to_owned(),
            "typescript@5.7.3".to_owned(),
            "--global".to_owned(),
        ];

        let command = prepare_main_command_in(
            &command,
            Some(temp_dir.path()),
            Some(&UserEnv::without_impersonation(&user_env)),
            false,
        )
        .expect("prepare Bun command");

        assert!(command.args()[0].ends_with(r"\System32\cmd.exe"));
        assert_eq!(command.args()[1], "/D");
        assert_eq!(command.args()[2], "/V:OFF");
        assert_eq!(command.args()[3], "/Q");
        assert_eq!(command.args()[4], "/C");

        let script = std::fs::read_to_string(&command.args()[5]).expect("read temp script");
        // oracle: mutant layout change that drops the inherited ERRORLEVEL reset before `call`
        assert!(script.starts_with("@echo off\r\n@chcp 65001 > nul\r\nset \"ERRORLEVEL=\"\r\ncall "));
        assert!(script.contains(&format!(
            "\"{}\" \"add\" \"typescript@5.7.3\" \"--global\"",
            bun_path.display()
        )));
        assert!(script.contains("exit /b %ERRORLEVEL%"));
    }

    #[test]
    fn user_executable_launch_routes_aliases_through_user_batch_scripts() {
        use crate::policy_security::AppExecAliasKind;

        let python = Path::new(r"C:\Users\user\AppData\Local\Microsoft\WindowsApps\python.exe");
        assert_eq!(
            super::user_executable_launch("pip", python, None, false).expect("plain executable"),
            super::UserExecutableLaunch::Pinned
        );
        assert_eq!(
            super::user_executable_launch("pip", python, Some(AppExecAliasKind::App), false).expect("app alias"),
            super::UserExecutableLaunch::UserBatch
        );

        let error = super::user_executable_launch("pip", python, Some(AppExecAliasKind::App), true)
            .expect_err("aliases are never launched elevated");
        assert!(
            error
                .to_string()
                .contains("Microsoft Store app execution aliases are not supported for elevated pip operations"),
            "{error:#}"
        );

        let error = super::user_executable_launch("pip", python, Some(AppExecAliasKind::StoreInstallerRedirect), false)
            .expect_err("the Store installation shortcut is not run");
        assert!(
            error.to_string().contains("Microsoft Store installation shortcut"),
            "{error:#}"
        );
    }

    fn pip_command() -> Vec<String> {
        [
            "python.exe",
            "-m",
            "pip",
            "--isolated",
            "install",
            "requests==2.31.0",
            "--user",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }

    #[test]
    fn pip_through_an_app_execution_alias_runs_in_a_user_batch_script() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let alias_dir = temp_dir.path().join("100% WindowsApps");
        std::fs::create_dir(&alias_dir).expect("create alias dir");
        let python = alias_dir.join("python.exe");
        crate::policy_security::create_app_exec_alias_for_tests(
            &python,
            "PythonSoftwareFoundation.Python.3.12_qbz5n2kfra8p0",
            Path::new(
                r"C:\Program Files\WindowsApps\PythonSoftwareFoundation.Python.3.12_3.12.0.0_x64__qbz5n2kfra8p0\python3.12.exe",
            ),
        );
        let vars = HashMap::from([("PATH".to_owned(), alias_dir.display().to_string())]);
        let env = UserEnv::without_impersonation(&vars);

        let command = prepare_main_command_in(&pip_command(), Some(temp_dir.path()), Some(&env), false)
            .expect("prepare pip command through an alias");
        assert!(command.args()[0].ends_with(r"\System32\cmd.exe"));
        assert_eq!(&command.args()[1..5], ["/D", "/V:OFF", "/Q", "/C"]);
        let script = std::fs::read_to_string(&command.args()[5]).expect("read temp script");
        let expected_executable = python.display().to_string().replace('%', "%%");
        assert!(
            script.contains(&format!(
                "\"{expected_executable}\" \"-m\" \"pip\" \"--isolated\" \"install\" \"requests==2.31.0\" \"--user\""
            )),
            "{script}"
        );

        let error = match prepare_main_command_in(&pip_command(), Some(temp_dir.path()), Some(&env), true) {
            Ok(_) => panic!("an elevated alias must be rejected"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("Microsoft Store app execution aliases are not supported for elevated pip operations"),
            "{error:#}"
        );

        let mut metacharacter = pip_command();
        metacharacter[5] = "requests&x".to_owned();
        let error = match prepare_main_command_in(&metacharacter, Some(temp_dir.path()), Some(&env), false) {
            Ok(_) => panic!("batch metacharacters must be rejected"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("batch metacharacters"), "{error:#}");
    }

    #[test]
    fn pip_through_the_store_installation_shortcut_is_rejected() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let python = temp_dir.path().join("python.exe");
        crate::policy_security::create_app_exec_alias_for_tests(
            &python,
            "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe",
            Path::new(
                r"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.0.0.0_x64__8wekyb3d8bbwe\AppInstallerPythonRedirector.exe",
            ),
        );
        let vars = HashMap::from([("PATH".to_owned(), temp_dir.path().display().to_string())]);
        let env = UserEnv::without_impersonation(&vars);

        let error = match prepare_main_command_in(&pip_command(), Some(temp_dir.path()), Some(&env), false) {
            Ok(_) => panic!("the Store installation shortcut must not be run"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("Microsoft Store installation shortcut"),
            "{error:#}"
        );
        assert!(!super::manager_is_available(now_policy_api::ManagerName::Pip, &env));
    }

    #[test]
    fn pip_with_a_regular_python_executable_is_launched_directly() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let python = temp_dir.path().join("python.exe");
        std::fs::write(&python, b"").expect("write python placeholder");
        let vars = HashMap::from([("PATH".to_owned(), temp_dir.path().display().to_string())]);
        let env = UserEnv::without_impersonation(&vars);

        let command = prepare_main_command_in(&pip_command(), Some(temp_dir.path()), Some(&env), false)
            .expect("prepare pip command");
        assert_eq!(command.args()[0], python.display().to_string());
        assert_eq!(&command.args()[1..], &pip_command()[1..]);
    }

    #[test]
    fn bun_exe_command_resolves_from_user_path_without_script_wrapper() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let bun_path = temp_dir.path().join("bun.exe");
        std::fs::write(&bun_path, b"").expect("write bun exe placeholder");
        let mut user_env = HashMap::new();
        user_env.insert("PATH".to_owned(), temp_dir.path().display().to_string());
        let command = vec![
            "bun".to_owned(),
            "add".to_owned(),
            "typescript@5.7.3".to_owned(),
            "--global".to_owned(),
        ];

        let command = prepare_main_command_in(&command, None, Some(&UserEnv::without_impersonation(&user_env)), false)
            .expect("prepare Bun command");

        assert_eq!(command.args()[0], bun_path.display().to_string());
        assert_eq!(command.args()[1], "add");
        assert_eq!(command.args()[2], "typescript@5.7.3");
        assert_eq!(command.args()[3], "--global");
    }

    #[test]
    fn temp_script_is_created_with_target_dacl() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let temp_script = super::broker_temp_script("bat", Some(temp_dir.path())).expect("create temp script");

        let dacl = read_file_dacl_sddl(temp_script.path());
        assert_eq!(dacl, super::SCRIPT_DACL);
    }

    /// Verifies that a non-admin user token can read the broker temporary script from the
    /// broker's temporary directory in real SYSTEM mode.
    ///
    /// Requires running as SYSTEM with at least one active interactive user session:
    ///
    /// ```text
    /// psexec -s cargo test -p devolutions-agent temp_script_is_readable_by_user_token_in_system_mode -- --ignored
    /// ```
    #[test]
    #[ignore = "requires running as SYSTEM with an active interactive user session"]
    fn temp_script_is_readable_by_user_token_in_system_mode() {
        use win_api_wrappers::process::Process;
        use win_api_wrappers::security::privilege::{self, ScopedPrivileges};
        use win_api_wrappers::token::Token;
        use win_api_wrappers::wts;
        use windows::Win32::Security::{TOKEN_ADJUST_PRIVILEGES, TOKEN_QUERY};

        assert!(
            super::token::detect_running_as_system(),
            "this test must run under the SYSTEM account"
        );

        // Create and populate the script exactly as the broker does in SYSTEM mode
        // (default temporary directory).
        let temp_script = super::broker_temp_script("ps1", None).expect("create temp script");
        temp_script
            .write_content("Write-Output 'hello'")
            .expect("write temp script");

        // Find an active interactive user session.
        let sessions = wts::get_sessions().expect("enumerate WTS sessions");
        let session_id = sessions
            .iter()
            .find(|session| session.session_id != 0 && session.state == wts::WTSConnectState::Active)
            .map(|session| session.session_id)
            .expect("no active interactive user session found");

        // Grab the session's (non-elevated) user token and impersonate it while reading.
        let mut process_token = Process::current_process()
            .token(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY)
            .expect("open process token");
        let _priv_tcb = ScopedPrivileges::enter(&mut process_token, &[privilege::SE_TCB_NAME]).expect("enable SeTcb");

        let user_token = Token::for_session(session_id).expect("query user token for session");
        let _impersonation = user_token.impersonate().expect("impersonate user token");

        let content =
            std::fs::read_to_string(temp_script.path()).expect("user token failed to read broker temp script");
        assert_eq!(content, "Write-Output 'hello'");
    }

    /// Reads back the DACL of `path` as an SDDL string (`D:...`).
    fn read_file_dacl_sddl(path: &Path) -> String {
        use win_api_wrappers::utils::WideString;
        use windows::Win32::Foundation::{ERROR_SUCCESS, HLOCAL, LocalFree};
        use windows::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1,
            SE_FILE_OBJECT,
        };
        use windows::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
        use windows::core::PWSTR;

        let path = WideString::from(path);
        let mut descriptor = PSECURITY_DESCRIPTOR::default();

        // SAFETY: `path` is a valid null-terminated UTF-16 path and the output pointer is valid.
        let result = unsafe {
            GetNamedSecurityInfoW(
                path.as_pcwstr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                None,
                &mut descriptor as *mut PSECURITY_DESCRIPTOR,
            )
        };
        assert_eq!(result, ERROR_SUCCESS, "GetNamedSecurityInfoW failed");

        let mut sddl = PWSTR::null();

        // SAFETY: `descriptor` is a valid security descriptor returned by `GetNamedSecurityInfoW`
        // and the output pointer is valid.
        unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut sddl,
                None,
            )
        }
        .expect("convert security descriptor to SDDL");

        // SAFETY: `sddl` is a valid null-terminated UTF-16 string allocated by the call above.
        let sddl_string = unsafe { sddl.to_string() }.expect("SDDL is valid UTF-16");

        // SAFETY: `sddl` is a `LocalAlloc` allocation owned by us.
        unsafe { LocalFree(Some(HLOCAL(sddl.0.cast()))) };
        // SAFETY: `descriptor` is a `LocalAlloc` allocation owned by us.
        unsafe { LocalFree(Some(HLOCAL(descriptor.0))) };

        sddl_string
    }

    #[test]
    fn chocolatey_command_uses_chocolateyinstall_path_and_batch_wrapper() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let trusted_program_data = tempfile::tempdir().expect("create fake trusted ProgramData");
        let install_root = trusted_program_data.path().join("chocolatey");
        let choco_bin = install_root.join("bin");
        std::fs::create_dir_all(&choco_bin).expect("create fake Chocolatey bin");
        std::fs::write(choco_bin.join("choco.exe"), "").expect("create fake choco");
        let untrusted_program_data = tempfile::tempdir().expect("create fake untrusted ProgramData");
        let env = HashMap::from([
            ("ChocolateyInstall".to_owned(), install_root.display().to_string()),
            (
                "ProgramData".to_owned(),
                untrusted_program_data.path().display().to_string(),
            ),
        ]);

        let command = vec![
            "choco.exe".to_owned(),
            "install".to_owned(),
            "Vendor.Package".to_owned(),
            "--version=1.2.3".to_owned(),
        ];
        let command = prepare_chocolatey_script_in_with_default_install_root(
            &command,
            Some(temp_dir.path()),
            Some(&UserEnv::without_impersonation(&env)),
            &install_root,
            false,
        )
        .expect("prepare Chocolatey command");

        assert!(command.args()[0].ends_with(r"\System32\cmd.exe"));
        assert_eq!(command.args()[1], "/D");
        assert_eq!(command.args()[2], "/V:OFF");
        assert_eq!(command.args()[3], "/Q");
        assert_eq!(command.args()[4], "/C");

        let script = std::fs::read_to_string(&command.args()[5]).expect("read temp script");
        assert!(script.starts_with("@echo off\r\n@chcp 65001 > nul\r\nset \"NO_COLOR=1\""));
        assert!(script.contains(&format!("set \"ChocolateyInstall={}\"", install_root.display())));
        assert!(script.contains(&format!(
            "\"{}\" \"install\" \"Vendor.Package\" \"--version=1.2.3\"",
            choco_bin.join("choco.exe").display()
        )));
        assert!(script.contains("if \"%CHOCO_EXIT_CODE%\"==\"3010\" exit /b 0"));
        assert!(script.contains("exit /b %CHOCO_EXIT_CODE%"));
    }

    #[test]
    fn chocolatey_command_rejects_missing_chocolateyinstall_executable() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let program_data = tempfile::tempdir().expect("create fake ProgramData");
        let install_root = program_data.path().join("chocolatey");
        let env = HashMap::from([
            ("ChocolateyInstall".to_owned(), install_root.display().to_string()),
            ("ProgramData".to_owned(), program_data.path().display().to_string()),
        ]);
        let command = vec!["choco.exe".to_owned(), "install".to_owned(), "git".to_owned()];

        let error = match prepare_chocolatey_script_in_with_default_install_root(
            &command,
            Some(temp_dir.path()),
            Some(&UserEnv::without_impersonation(&env)),
            &install_root,
            false,
        ) {
            Ok(_) => panic!("missing trusted choco should fail"),
            Err(error) => error,
        };

        assert!(error.to_string().contains("Chocolatey executable was not found"));
    }

    #[test]
    fn chocolatey_command_rejects_non_system_chocolateyinstall_path() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let install_root = tempfile::tempdir().expect("create fake ChocolateyInstall");
        let choco_bin = install_root.path().join("bin");
        std::fs::create_dir_all(&choco_bin).expect("create fake Chocolatey bin");
        std::fs::write(choco_bin.join("choco.exe"), "").expect("create fake choco");
        let trusted_program_data = tempfile::tempdir().expect("create fake trusted ProgramData");
        let trusted_install_root = trusted_program_data.path().join("chocolatey");
        let env = HashMap::from([
            (
                "ChocolateyInstall".to_owned(),
                install_root.path().display().to_string(),
            ),
            ("ProgramData".to_owned(), install_root.path().display().to_string()),
        ]);
        let command = vec!["choco.exe".to_owned(), "install".to_owned(), "git".to_owned()];

        let error = match prepare_chocolatey_script_in_with_default_install_root(
            &command,
            Some(temp_dir.path()),
            Some(&UserEnv::without_impersonation(&env)),
            &trusted_install_root,
            false,
        ) {
            Ok(_) => panic!("non-system ChocolateyInstall should fail"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("trusted system Chocolatey folder"));
    }

    #[test]
    fn chocolatey_elevated_execution_rejects_everyone_writable_executable() {
        let program_data = tempfile::tempdir().expect("create fake ProgramData");
        let install_root = program_data.path().join("chocolatey");
        let choco_bin = install_root.join("bin");
        std::fs::create_dir_all(&choco_bin).expect("create fake Chocolatey bin");
        let choco_path = choco_bin.join("choco.exe");
        std::fs::write(&choco_path, "").expect("create fake choco");
        make_everyone_writable(&choco_path);

        let error = resolve_trusted_chocolatey_executable(None, &install_root, true)
            .expect_err("an everyone-writable choco.exe must be rejected for elevated execution");
        assert!(
            error.to_string().contains("elevated package-manager executable"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn chocolatey_non_elevated_execution_allows_everyone_writable_executable() {
        let program_data = tempfile::tempdir().expect("create fake ProgramData");
        let install_root = program_data.path().join("chocolatey");
        let choco_bin = install_root.join("bin");
        std::fs::create_dir_all(&choco_bin).expect("create fake Chocolatey bin");
        let choco_path = choco_bin.join("choco.exe");
        std::fs::write(&choco_path, "").expect("create fake choco");
        make_everyone_writable(&choco_path);

        let (resolved, resolved_root, guard) = resolve_trusted_chocolatey_executable(None, &install_root, false)
            .expect("non-elevated resolution is not subject to the ACL check");
        assert_eq!(resolved, choco_path);
        assert_eq!(resolved_root, install_root);
        assert!(guard.is_none(), "no guard is produced for non-elevated executions");
    }

    #[test]
    fn cargo_command_uses_batch_wrapper_for_utf8_output() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let command = vec![
            "cargo.exe".to_owned(),
            "install".to_owned(),
            "ripgrep".to_owned(),
            "--version".to_owned(),
            "15.1.0".to_owned(),
        ];
        let command =
            prepare_main_command_in(&command, Some(temp_dir.path()), None, false).expect("prepare Cargo command");

        assert!(command.args()[0].ends_with(r"\System32\cmd.exe"));
        assert_eq!(command.args()[1], "/D");
        assert_eq!(command.args()[2], "/V:OFF");
        assert_eq!(command.args()[3], "/Q");
        assert_eq!(command.args()[4], "/C");

        let script = std::fs::read_to_string(&command.args()[5]).expect("read temp script");
        assert!(script.starts_with("@echo off\r\n@chcp 65001 > nul\r\nset \"NO_COLOR=1\""));
        assert!(script.contains("\"cargo.exe\" \"install\" \"ripgrep\" \"--version\" \"15.1.0\""));
        assert!(script.contains("exit /b %ERRORLEVEL%"));
    }

    #[test]
    fn cargo_command_resolves_executable_from_user_path() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let cargo_home = temp_dir.path().join(".cargo").join("bin");
        std::fs::create_dir_all(&cargo_home).expect("create cargo bin dir");
        std::fs::write(cargo_home.join("cargo.exe"), b"").expect("write cargo executable placeholder");

        let mut env = HashMap::new();
        env.insert("PATH".to_owned(), cargo_home.display().to_string());

        let command = vec!["cargo.exe".to_owned(), "uninstall".to_owned(), "ripgrep".to_owned()];
        let command = prepare_main_command_in(
            &command,
            Some(temp_dir.path()),
            Some(&UserEnv::without_impersonation(&env)),
            false,
        )
        .expect("prepare Cargo command");

        let script = std::fs::read_to_string(&command.args()[5]).expect("read temp script");
        assert!(script.contains(&format!(
            "\"{}\" \"uninstall\" \"ripgrep\"",
            cargo_home.join("cargo.exe").display()
        )));
    }

    #[test]
    fn batch_wrapper_rejects_quotes_before_writing_script() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let command = vec![
            "cargo.exe".to_owned(),
            "install".to_owned(),
            "ripgrep".to_owned(),
            "--root".to_owned(),
            "C:\\Tools\\\"& whoami &\"".to_owned(),
        ];

        let error = match prepare_main_command_in(&command, Some(temp_dir.path()), None, false) {
            Ok(_) => panic!("quote should fail"),
            Err(error) => error,
        };

        assert!(error.to_string().contains("batch metacharacters"));
    }

    #[test]
    fn vcpkg_command_uses_batch_wrapper_with_user_resolved_executable() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let vcpkg_root = temp_dir.path().join("vcpkg-root");
        std::fs::create_dir(&vcpkg_root).expect("create vcpkg root");
        std::fs::write(vcpkg_root.join("vcpkg.exe"), []).expect("create vcpkg exe");

        let command = vec![
            "vcpkg.exe".to_owned(),
            "install".to_owned(),
            "zlib:x64-windows".to_owned(),
        ];
        let user_env = HashMap::from([("VCPKG_ROOT".to_owned(), vcpkg_root.display().to_string())]);
        let command = prepare_main_command_in(
            &command,
            Some(temp_dir.path()),
            Some(&UserEnv::without_impersonation(&user_env)),
            false,
        )
        .expect("prepare vcpkg command");

        assert!(command.args()[0].ends_with(r"\System32\cmd.exe"));
        assert_eq!(command.args()[1], "/D");
        assert_eq!(command.args()[2], "/V:OFF");
        assert_eq!(command.args()[3], "/Q");
        assert_eq!(command.args()[4], "/C");

        let script = std::fs::read_to_string(&command.args()[5]).expect("read temp script");
        assert!(script.starts_with("@echo off\r\n@chcp 65001 > nul\r\nset \"NO_COLOR=1\""));
        assert!(script.contains("\"install\" \"zlib:x64-windows\""));
        assert!(script.contains("vcpkg.exe"));
        assert!(script.contains("exit /b %ERRORLEVEL%"));
    }

    #[test]
    fn vcpkg_elevated_execution_is_rejected() {
        // oracle: mutant Running an elevated vcpkg plan or rejecting its demoted user-scope plan.
        let mut ctx = ExecutionContext {
            kill_processes: Vec::new(),
            pre_command: None,
            command: vec![
                "vcpkg.exe".to_owned(),
                "install".to_owned(),
                "zlib:x64-windows".to_owned(),
            ],
            post_command: None,
            effective_user: "DOMAIN\\user".to_owned(),
            user_sid: Sid::from_well_known(WinWorldSid, None).expect("well-known Everyone SID"),
            session_id: 1,
            elevation: Elevation::Elevated,
            scope: None,
            token_elevation_check: TokenElevationCheck::Unchecked,
            custom_install_location: None,
            capture_output: false,
            cancel_token: tokio_util::sync::CancellationToken::new(),
            event_sink: None,
        };

        let error = reject_unsupported_vcpkg_elevation(&ctx).expect_err("elevated vcpkg should fail");
        assert!(error.to_string().contains("elevated"));

        ctx.elevation = Elevation::Standard;
        ctx.scope = Some(Scope::Machine);
        let error = reject_unsupported_vcpkg_elevation(&ctx).expect_err("machine-scope vcpkg should fail");
        assert!(error.to_string().contains("machine-scope"));

        // Elevated user-scope requests run with the standard token.
        ctx.elevation = Elevation::Elevated;
        ctx.scope = Some(Scope::User);
        assert!(!ctx.requires_elevation());
        reject_unsupported_vcpkg_elevation(&ctx).expect("elevated user-scope vcpkg runs with the standard token");
    }

    #[test]
    fn kill_command_is_scoped_to_the_requester_session() {
        // oracle: regression Devolutions/devolutions-gateway#2036 discussion_r4192110409
        let taskkill = trusted_system32_executable("taskkill.exe");

        assert_eq!(
            kill_command("Code.exe", 3, None),
            [taskkill.as_str(), "/F", "/FI", "SESSION eq 3", "/IM", "Code.exe"]
        );
        assert_eq!(
            kill_command("Code.exe", 3, Some(r"CONTOSO\alice")),
            [
                taskkill.as_str(),
                "/F",
                "/FI",
                "SESSION eq 3",
                "/FI",
                r"USERNAME eq CONTOSO\alice",
                "/IM",
                "Code.exe"
            ]
        );
    }

    #[test]
    fn account_display_name_uses_domain_and_name() {
        // oracle: mutant Omitting the domain separator from the taskkill account filter.
        let system = Sid::from_well_known(windows::Win32::Security::WinLocalSystemSid, None).expect("SYSTEM SID");
        let name = account_display_name(&system).expect("look up SYSTEM");
        assert!(name.ends_with(r"\SYSTEM"), "{name}");
    }

    #[tokio::test]
    async fn elevated_pre_post_commands_are_rejected_by_executor() {
        // oracle: regression Devolutions/devolutions-gateway#1903
        let ctx = ExecutionContext {
            kill_processes: Vec::new(),
            pre_command: Some("echo before".to_owned()),
            command: vec!["winget.exe".to_owned(), "install".to_owned()],
            post_command: None,
            effective_user: "DOMAIN\\user".to_owned(),
            user_sid: Sid::from_well_known(WinWorldSid, None).expect("well-known Everyone SID"),
            session_id: 1,
            elevation: Elevation::Elevated,
            scope: None,
            token_elevation_check: TokenElevationCheck::Unchecked,
            custom_install_location: None,
            capture_output: false,
            cancel_token: tokio_util::sync::CancellationToken::new(),
            event_sink: None,
        };

        let executor = WindowsExecutor { is_system: true };
        let error = executor
            .execute(&ctx, None)
            .await
            .expect_err("elevated pre-command should fail");
        assert!(error.to_string().contains("non-elevated"));
    }

    #[test]
    fn non_system_mode_rejects_client_user_different_from_broker_user() {
        // oracle: regression Devolutions/devolutions-gateway#1892
        let ctx = ExecutionContext {
            kill_processes: Vec::new(),
            pre_command: None,
            command: vec![
                r"C:\Windows\System32\cmd.exe".to_owned(),
                "/C".to_owned(),
                "exit".to_owned(),
            ],
            post_command: None,
            effective_user: "DOMAIN\\other".to_owned(),
            // The Everyone (World) SID never matches the test process user SID.
            user_sid: Sid::from_well_known(WinWorldSid, None).expect("well-known Everyone SID"),
            session_id: 1,
            elevation: Elevation::Standard,
            scope: Some(Scope::User),
            token_elevation_check: TokenElevationCheck::Unchecked,
            custom_install_location: None,
            capture_output: false,
            cancel_token: tokio_util::sync::CancellationToken::new(),
            event_sink: None,
        };

        let error = execute_as_current_user(&ctx, None).expect_err("mismatched client SID should fail");
        assert!(error.to_string().contains("does not match broker process user SID"));
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn token_elevation_must_match_requirement_exactly() {
        verify_token_elevation(true, true).expect("elevated token for an elevated requirement");
        verify_token_elevation(false, false).expect("regular token for a regular requirement");
        verify_token_elevation(true, false).expect_err("regular token cannot satisfy an elevated requirement");
        // Covers UAC-disabled sessions, where the regular session token is already elevated.
        verify_token_elevation(false, true).expect_err("elevated token cannot satisfy a regular requirement");
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn grant_elevation_is_independent_of_the_manager_scope() {
        let mut ctx = ExecutionContext {
            kill_processes: Vec::new(),
            pre_command: None,
            command: vec!["pwsh.exe".to_owned()],
            post_command: None,
            effective_user: "user".to_owned(),
            user_sid: Sid::from_well_known(WinWorldSid, None).expect("create world SID"),
            session_id: 1,
            elevation: Elevation::Standard,
            scope: Some(Scope::Machine),
            token_elevation_check: TokenElevationCheck::Exact,
            custom_install_location: None,
            capture_output: false,
            cancel_token: tokio_util::sync::CancellationToken::new(),
            event_sink: None,
        };
        assert!(!ctx.requires_elevation());

        ctx.token_elevation_check = TokenElevationCheck::Unchecked;
        assert!(ctx.requires_elevation());
        ctx.token_elevation_check = TokenElevationCheck::Exact;
        ctx.elevation = Elevation::Elevated;
        assert!(ctx.requires_elevation());
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn exact_check_rejects_actual_token_mismatch_before_launch() {
        let token = Process::current_process()
            .token(TOKEN_ALL_ACCESS)
            .expect("open current process token");
        let actual = token.is_elevated().expect("query token elevation");
        let user_sid = token.sid_and_attributes().expect("token user SID").sid;
        let session_id = token.session_id().expect("token session ID");

        // Require the opposite of what the token is: the plan must fail before any process starts.
        let ctx = ExecutionContext {
            kill_processes: vec!["now-package-broker-test-never-running.exe".to_owned()],
            pre_command: None,
            command: vec![
                r"C:\Windows\System32\cmd.exe".to_owned(),
                "/C".to_owned(),
                "exit".to_owned(),
            ],
            post_command: None,
            effective_user: "DOMAIN\\user".to_owned(),
            user_sid,
            session_id,
            elevation: if actual {
                Elevation::Standard
            } else {
                Elevation::Elevated
            },
            scope: Some(Scope::User),
            token_elevation_check: TokenElevationCheck::Exact,
            custom_install_location: None,
            capture_output: false,
            cancel_token: tokio_util::sync::CancellationToken::new(),
            event_sink: None,
        };

        let error = run_plan(&token, &ctx, session_id, None).expect_err("mismatched token must be rejected");
        assert!(error.to_string().contains("does not match the authorized requirement"));
    }

    #[test]
    fn non_system_mode_rejects_client_session_different_from_broker_session() {
        // oracle: regression Devolutions/devolutions-gateway#2036 discussion_r4192110409
        let token = Process::current_process()
            .token(windows::Win32::Security::TOKEN_QUERY)
            .expect("open current process token");
        let ctx = ExecutionContext {
            kill_processes: vec!["notepad.exe".to_owned()],
            pre_command: None,
            command: vec![
                r"C:\Windows\System32\cmd.exe".to_owned(),
                "/C".to_owned(),
                "exit".to_owned(),
            ],
            post_command: None,
            effective_user: "DOMAIN\\user".to_owned(),
            user_sid: token.sid_and_attributes().expect("query token user SID").sid,
            session_id: token.session_id().expect("query token session ID") + 1,
            elevation: Elevation::Standard,
            scope: Some(Scope::User),
            token_elevation_check: TokenElevationCheck::Unchecked,
            custom_install_location: None,
            capture_output: false,
            cancel_token: tokio_util::sync::CancellationToken::new(),
            event_sink: None,
        };

        let error = execute_as_current_user(&ctx, None).expect_err("mismatched client session should fail");
        assert!(
            error.to_string().contains("does not match broker process session"),
            "{error:#}"
        );
    }

    #[test]
    fn elevated_tokens_are_rejected_for_standard_plans() {
        // oracle: regression Devolutions/devolutions-gateway#2036 discussion_r4192110367
        let mut ctx = ExecutionContext {
            kill_processes: vec!["notepad.exe".to_owned()],
            pre_command: None,
            command: vec!["winget.exe".to_owned(), "install".to_owned()],
            post_command: None,
            effective_user: "DOMAIN\\user".to_owned(),
            user_sid: Sid::from_well_known(WinWorldSid, None).expect("well-known Everyone SID"),
            session_id: 1,
            elevation: Elevation::Standard,
            scope: None,
            token_elevation_check: TokenElevationCheck::Unchecked,
            custom_install_location: None,
            capture_output: false,
            cancel_token: tokio_util::sync::CancellationToken::new(),
            event_sink: None,
        };

        let error = super::check_execution_token_elevation(&ctx, true).expect_err("standard plan with elevated token");
        assert!(
            error.to_string().contains("full administrator token without UAC"),
            "{error:#}"
        );
        super::check_execution_token_elevation(&ctx, false).expect("standard plan with standard token");

        // An elevated user-scope request is a standard plan.
        ctx.elevation = Elevation::Elevated;
        ctx.scope = Some(Scope::User);
        assert!(super::check_execution_token_elevation(&ctx, true).is_err());

        ctx.scope = None;
        super::check_execution_token_elevation(&ctx, true).expect("elevated plan with elevated token");

        ctx.pre_command = Some("echo before".to_owned());
        let error = super::check_execution_token_elevation(&ctx, true).expect_err("elevated pre-command");
        assert!(error.to_string().contains("non-elevated"), "{error:#}");
    }

    #[test]
    fn session_zero_is_never_used_for_execution() {
        // oracle: mutant Using the service process token for a session-zero request.
        let sid = Sid::from_well_known(WinWorldSid, None).expect("well-known Everyone SID");
        let error = super::user_session_token(0, &sid).expect_err("session 0 must be rejected");
        assert!(error.to_string().contains("session 0"), "{error:#}");
    }

    #[test]
    fn pip_command_resolves_python_without_shell_wrapper() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let python_path = temp_dir.path().join("python.exe");
        std::fs::write(&python_path, b"").expect("write python placeholder");
        let user_env = HashMap::from([("PATH".to_owned(), temp_dir.path().display().to_string())]);
        let command = vec![
            "python.exe".to_owned(),
            "-m".to_owned(),
            "pip".to_owned(),
            "--isolated".to_owned(),
            "install".to_owned(),
            "requests==2.31.0".to_owned(),
            "--no-input".to_owned(),
        ];
        let command = prepare_main_command_in(
            &command,
            Some(temp_dir.path()),
            Some(&UserEnv::without_impersonation(&user_env)),
            false,
        )
        .expect("prepare Pip command");

        assert_eq!(command.args()[0], python_path.display().to_string());
        assert_eq!(command.args()[1], "-m");
        assert_eq!(command.args()[2], "pip");
        assert_eq!(command.args()[3], "--isolated");
        assert_eq!(command.args()[4], "install");
        assert_eq!(command.args()[5], "requests==2.31.0");
        assert_eq!(command.args()[6], "--no-input");
    }

    #[test]
    fn chocolatey_upgrade_requires_installed_package_under_lib() {
        // oracle: mutant Allowing `choco.exe upgrade` to install a package that is not already present under `<install_root>\lib`.
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let install_root = temp_dir.path().join("chocolatey");
        let choco_bin = install_root.join("bin");
        std::fs::create_dir_all(&choco_bin).expect("create fake Chocolatey bin");
        std::fs::write(choco_bin.join("choco.exe"), "").expect("create fake choco");

        let upgrade_cmd = vec![
            "choco.exe".to_owned(),
            "upgrade".to_owned(),
            "git".to_owned(),
            "-y".to_owned(),
        ];

        // Missing `lib` directory fails closed.
        let error = match prepare_chocolatey_script_in_with_default_install_root(
            &upgrade_cmd,
            Some(temp_dir.path()),
            None,
            &install_root,
            false,
        ) {
            Ok(_) => panic!("missing Chocolatey lib directory must fail"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("not installed"), "{error:#}");

        // Existing `lib` with only a prefix-matching sibling (`git.install`) fails closed.
        let lib_dir = install_root.join("lib");
        let sibling_dir = lib_dir.join("git.install");
        std::fs::create_dir_all(&sibling_dir).expect("create sibling package dir");
        std::fs::write(sibling_dir.join("git.install.nupkg"), b"").expect("write sibling nupkg");
        assert!(
            prepare_chocolatey_script_in_with_default_install_root(
                &upgrade_cmd,
                Some(temp_dir.path()),
                None,
                &install_root,
                false,
            )
            .is_err(),
            "prefix-only match must not satisfy exact package ID check"
        );

        // Exact package directory without `.nupkg` or `.nuspec` fails closed.
        let pkg_dir = lib_dir.join("Git");
        std::fs::create_dir_all(&pkg_dir).expect("create package dir");
        std::fs::write(pkg_dir.join("README.txt"), b"not metadata").expect("write decoy file");
        let error = match prepare_chocolatey_script_in_with_default_install_root(
            &upgrade_cmd,
            Some(temp_dir.path()),
            None,
            &install_root,
            false,
        ) {
            Ok(_) => panic!("package directory without .nupkg or .nuspec must fail"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("nupkg"), "{error:#}");

        // Case-insensitive exact match with `.nuspec` succeeds.
        let nuspec = pkg_dir.join("git.nuspec");
        std::fs::write(&nuspec, b"<package/>").expect("write nuspec");
        prepare_chocolatey_script_in_with_default_install_root(
            &upgrade_cmd,
            Some(temp_dir.path()),
            None,
            &install_root,
            false,
        )
        .expect("installed package with .nuspec should pass");

        // Replacing `.nuspec` with `.nupkg` also succeeds.
        std::fs::remove_file(&nuspec).expect("remove nuspec");
        std::fs::write(pkg_dir.join("git.nupkg"), b"zip").expect("write nupkg");
        prepare_chocolatey_script_in_with_default_install_root(
            &upgrade_cmd,
            Some(temp_dir.path()),
            None,
            &install_root,
            false,
        )
        .expect("installed package with .nupkg should pass");
    }

    #[test]
    fn chocolatey_upgrade_rejects_junction_package_dir_and_insecure_elevated_lib() {
        // oracle: mutant Accepting a junction in Chocolatey `lib` or an everyone-writable `lib` directory on elevated upgrade.
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let install_root = temp_dir.path().join("chocolatey");
        let choco_bin = install_root.join("bin");
        let lib_dir = install_root.join("lib");
        let decoy_target = temp_dir.path().join("decoy-pkg");
        std::fs::create_dir_all(&choco_bin).expect("create fake Chocolatey bin");
        std::fs::create_dir_all(&lib_dir).expect("create fake Chocolatey lib");
        std::fs::create_dir_all(&decoy_target).expect("create decoy target");
        std::fs::write(choco_bin.join("choco.exe"), "").expect("create fake choco");
        std::fs::write(decoy_target.join("git.nupkg"), b"").expect("write decoy nupkg");

        let junction = lib_dir.join("git");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&decoy_target)
            .stdout(std::process::Stdio::null())
            .status()
            .expect("spawn mklink");
        assert!(status.success(), "create junction");

        let error = super::verify_chocolatey_package_installed(&install_root, "git", false)
            .expect_err("junction standing in for Chocolatey package directory must be rejected");
        assert!(error.to_string().contains("reparse point"), "{error:#}");
        std::fs::remove_dir(&junction).expect("remove junction");

        // Elevated check must reject an everyone-writable `lib` directory even when package metadata exists.
        let pkg_dir = lib_dir.join("git");
        std::fs::create_dir_all(&pkg_dir).expect("create package dir");
        std::fs::write(pkg_dir.join("git.nupkg"), b"").expect("write nupkg");
        make_everyone_writable(&lib_dir);
        super::verify_chocolatey_package_installed(&install_root, "git", true)
            .expect_err("elevated upgrade must reject an everyone-writable Chocolatey lib directory");
    }

    #[test]
    fn winget_elevated_upgrade_precheck_passes_for_machine_installed_and_fails_closed_otherwise() {
        // oracle: mutant Skipping or mis-evaluating the machine-scope pre-check for elevated WinGet upgrades.
        let upgrade_no_scope = vec![
            "winget.exe".to_owned(),
            "upgrade".to_owned(),
            "--id".to_owned(),
            "Mozilla.Firefox".to_owned(),
            "--source".to_owned(),
            "winget".to_owned(),
            "--exact".to_owned(),
            "--accept-source-agreements".to_owned(),
        ];

        // Pass path (exit code 0), including when `options.scope` was omitted (`None`).
        let mut observed_check = Vec::new();
        super::verify_winget_machine_installed_with(&upgrade_no_scope, true, |cmd| {
            observed_check = cmd.to_vec();
            Ok(crate::executor::ExecutionOutput {
                exit_code: 0,
                stdout: String::new(),
                started_at: None,
            })
        })
        .expect("machine-installed package should pass pre-check");
        assert_eq!(
            observed_check,
            [
                "winget.exe",
                "list",
                "--id",
                "Mozilla.Firefox",
                "--exact",
                "--source",
                "winget",
                "--scope",
                "machine",
                "--accept-source-agreements",
                "--disable-interactivity",
            ]
        );

        // User-only or not-installed package (`APPINSTALLER_CLI_ERROR_NO_APPLICATIONS_FOUND`).
        let error = super::verify_winget_machine_installed_with(&upgrade_no_scope, true, |_| {
            Ok(crate::executor::ExecutionOutput {
                exit_code: super::WINGET_NO_APPLICATIONS_FOUND,
                stdout: String::new(),
                started_at: None,
            })
        })
        .expect_err("user-only or missing package must fail closed");
        assert!(
            error.to_string().contains("not installed in machine scope"),
            "{error:#}"
        );

        // Unexpected non-zero exit code fails closed.
        let error = super::verify_winget_machine_installed_with(&upgrade_no_scope, true, |_| {
            Ok(crate::executor::ExecutionOutput {
                exit_code: 1,
                stdout: String::new(),
                started_at: None,
            })
        })
        .expect_err("non-zero winget list exit must fail closed");
        assert!(error.to_string().contains("exited with code 1"), "{error:#}");

        // Runner error (such as timeout or cancellation) fails closed.
        let error = super::verify_winget_machine_installed_with(&upgrade_no_scope, true, |_| {
            anyhow::bail!("operation timed out after 60 seconds")
        })
        .expect_err("pre-check timeout must fail closed");
        assert!(
            error
                .to_string()
                .contains("failed to verify machine-scope installation"),
            "{error:#}"
        );

        // Remote-grant style upgrade without `--source` omits `--source` from `winget list`.
        let upgrade_no_source = vec![
            "winget.exe".to_owned(),
            "upgrade".to_owned(),
            "--id".to_owned(),
            "7zip.7zip".to_owned(),
            "--exact".to_owned(),
            "--scope".to_owned(),
            "machine".to_owned(),
        ];
        let mut observed_no_source = Vec::new();
        super::verify_winget_machine_installed_with(&upgrade_no_source, true, |cmd| {
            observed_no_source = cmd.to_vec();
            Ok(crate::executor::ExecutionOutput::default())
        })
        .expect("machine-installed package without source should pass");
        assert!(!observed_no_source.contains(&"--source".to_owned()));
        assert!(observed_no_source.contains(&"--scope".to_owned()));
        assert!(observed_no_source.contains(&"machine".to_owned()));

        // User-scope elevated upgrade, missing `--exact`, and missing `--id` fail closed before running `winget list`.
        for invalid in [
            vec![
                "winget.exe".to_owned(),
                "upgrade".to_owned(),
                "--id".to_owned(),
                "Mozilla.Firefox".to_owned(),
                "--exact".to_owned(),
                "--scope".to_owned(),
                "user".to_owned(),
            ],
            vec![
                "winget.exe".to_owned(),
                "upgrade".to_owned(),
                "--id".to_owned(),
                "Mozilla.Firefox".to_owned(),
                "--exact".to_owned(),
                "--scope=user".to_owned(),
            ],
            vec![
                "winget.exe".to_owned(),
                "upgrade".to_owned(),
                "--id".to_owned(),
                "Mozilla.Firefox".to_owned(),
            ],
            vec!["winget.exe".to_owned(), "upgrade".to_owned(), "--exact".to_owned()],
        ] {
            super::verify_winget_machine_installed_with(&invalid, true, |_| {
                panic!("invalid elevated upgrade must fail before spawning winget list")
            })
            .expect_err(&format!("invalid elevated upgrade must fail: {invalid:?}"));
        }

        // Non-elevated upgrades and elevated installs skip the machine-installed pre-check.
        super::verify_winget_machine_installed_with(&upgrade_no_scope, false, |_| {
            panic!("non-elevated upgrade must not run machine-installed pre-check")
        })
        .expect("non-elevated upgrade skips pre-check");

        let install_cmd = vec![
            "winget.exe".to_owned(),
            "install".to_owned(),
            "--id".to_owned(),
            "Mozilla.Firefox".to_owned(),
            "--exact".to_owned(),
        ];
        super::verify_winget_machine_installed_with(&install_cmd, true, |_| {
            panic!("install must not run machine-installed pre-check")
        })
        .expect("install skips pre-check");
    }

    #[test]
    fn dotnet_elevated_update_rejects_global_and_user_writable_tool_path_and_accepts_admin_path() {
        // oracle: mutant Allowing an elevated `dotnet tool update` to run against `--global` or a user-writable `--tool-path`.
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let user_tool_path = temp_dir.path().join("tools");
        std::fs::create_dir(&user_tool_path).expect("create user tool dir");
        make_everyone_writable(&user_tool_path);

        let dotnet = crate::command_builder::dotnet::trusted_dotnet_executable();

        // Elevated `--global` is rejected.
        let global_cmd = vec![
            dotnet.clone(),
            "tool".to_owned(),
            "update".to_owned(),
            "dotnetsay".to_owned(),
            "--global".to_owned(),
        ];
        let error = match prepare_main_command_in(&global_cmd, None, None, true) {
            Ok(_) => panic!("elevated dotnet --global update must fail"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("--global"), "{error:#}");

        // Elevated `-g` is rejected.
        let short_global_cmd = vec![
            dotnet.clone(),
            "tool".to_owned(),
            "update".to_owned(),
            "dotnetsay".to_owned(),
            "-g".to_owned(),
        ];
        assert!(prepare_main_command_in(&short_global_cmd, None, None, true).is_err());

        // Elevated update without `--tool-path` is rejected.
        let missing_path_cmd = vec![
            dotnet.clone(),
            "tool".to_owned(),
            "update".to_owned(),
            "dotnetsay".to_owned(),
        ];
        assert!(prepare_main_command_in(&missing_path_cmd, None, None, true).is_err());

        // Elevated update with a user-writable `--tool-path` is rejected.
        let user_path_cmd = vec![
            dotnet.clone(),
            "tool".to_owned(),
            "update".to_owned(),
            "dotnetsay".to_owned(),
            "--tool-path".to_owned(),
            user_tool_path.display().to_string(),
        ];
        assert!(
            prepare_main_command_in(&user_path_cmd, None, None, true).is_err(),
            "user-writable --tool-path must be rejected for elevated dotnet tool update"
        );

        // Elevated update with a non-existent `--tool-path` under Program Files is rejected.
        let program_files = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_owned());
        let missing_admin_dir =
            Path::new(&program_files).join(format!("now-package-broker-missing-{}", uuid::Uuid::new_v4()));
        let missing_admin_cmd = vec![
            dotnet.clone(),
            "tool".to_owned(),
            "update".to_owned(),
            "dotnetsay".to_owned(),
            "--tool-path".to_owned(),
            missing_admin_dir.display().to_string(),
        ];
        assert!(
            prepare_main_command_in(&missing_admin_cmd, None, None, true).is_err(),
            "non-existent --tool-path must be rejected for elevated dotnet tool update"
        );

        // Existing admin-protected `--tool-path` without the requested package installed MUST be rejected
        // because `dotnet tool update` installs missing tools.
        let admin_dir = Path::new(&program_files).join("Common Files");
        assert!(admin_dir.is_dir(), "expected {} to exist", admin_dir.display());
        let admin_path_cmd = vec![
            dotnet,
            "tool".to_owned(),
            "update".to_owned(),
            "dotnetsay".to_owned(),
            "--tool-path".to_owned(),
            admin_dir.display().to_string(),
        ];
        let error = match prepare_main_command_in(&admin_path_cmd, None, None, true) {
            Ok(_) => panic!("uninstalled .NET tool in admin-protected directory must fail closed"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("is not installed"), "{error:#}");

        // Non-elevated `--global` and user-writable `--tool-path` updates remain allowed.
        prepare_main_command_in(&global_cmd, None, None, false).expect("standard --global update should pass");
        prepare_main_command_in(&user_path_cmd, None, None, false).expect("standard user-path update should pass");
    }

    #[test]
    fn dotnet_tool_installed_check_verifies_store_package_metadata() {
        // oracle: mutant Accepting an elevated `.NET` tool update when the package is missing from `<tool-path>\.store`.
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let tool_path = temp_dir.path().join("dotnet-tools");
        std::fs::create_dir(&tool_path).expect("create tool dir");

        // Missing `.store` directory fails closed.
        let error =
            super::verify_dotnet_tool_installed(&tool_path, "dotnetsay", false).expect_err("missing .store must fail");
        assert!(error.to_string().contains("is not installed"), "{error:#}");

        // Sibling package name (`dotnetsay.extra`) must not satisfy exact package ID check.
        let store_dir = tool_path.join(".store");
        let sibling_ver = store_dir.join("dotnetsay.extra").join("1.0.0");
        std::fs::create_dir_all(&sibling_ver).expect("create sibling version dir");
        std::fs::write(sibling_ver.join("project.assets.json"), b"{}").expect("write sibling assets");
        super::verify_dotnet_tool_installed(&tool_path, "dotnetsay", false)
            .expect_err("prefix-only sibling must not satisfy exact package match");

        // Exact package dir without version metadata fails closed.
        let pkg_dir = store_dir.join("DotnetSay");
        let version_dir = pkg_dir.join("2.1.7");
        std::fs::create_dir_all(&version_dir).expect("create version dir");
        super::verify_dotnet_tool_installed(&tool_path, "dotnetsay", false)
            .expect_err("missing project.assets.json must fail closed");

        // Adding `project.assets.json` inside `<tool-path>\.store\<pkg>\<version>` succeeds (case-insensitive).
        std::fs::write(version_dir.join("project.assets.json"), b"{}").expect("write assets");
        super::verify_dotnet_tool_installed(&tool_path, "dotnetsay", false)
            .expect("installed .NET tool with version metadata should pass");

        // Elevated check must reject an everyone-writable `.store` directory.
        make_everyone_writable(&store_dir);
        super::verify_dotnet_tool_installed(&tool_path, "dotnetsay", true)
            .expect_err("elevated check must reject an everyone-writable .store directory");
    }

    #[test]
    fn winget_elevated_upgrade_batch_pins_machine_scope_and_skips_dependencies() {
        // oracle: mutant Executing an elevated `winget upgrade` without `--scope machine` or `--skip-dependencies`.
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let upgrade_cmd = vec![
            "winget.exe".to_owned(),
            "upgrade".to_owned(),
            "--id".to_owned(),
            "Mozilla.Firefox".to_owned(),
            "--exact".to_owned(),
        ];

        let prepared = super::prepare_winget_script(&upgrade_cmd, Some(temp_dir.path()), None, true)
            .expect("prepare elevated WinGet upgrade");
        let script = std::fs::read_to_string(&prepared.args()[5]).expect("read temp script");
        assert!(script.contains("\"--scope\" \"machine\""), "{script}");
        assert!(script.contains("\"--skip-dependencies\""), "{script}");

        // Non-elevated upgrade leaves arguments unchanged.
        let standard = super::prepare_winget_script(&upgrade_cmd, Some(temp_dir.path()), None, false)
            .expect("prepare standard WinGet upgrade");
        let standard_script = std::fs::read_to_string(&standard.args()[5]).expect("read temp script");
        assert!(!standard_script.contains("\"--scope\""), "{standard_script}");
        assert!(
            !standard_script.contains("\"--skip-dependencies\""),
            "{standard_script}"
        );

        // Elevated upgrade with non-machine scope is rejected even if passed directly to script preparation.
        let mut user_scope = upgrade_cmd;
        user_scope.extend(["--scope".to_owned(), "user".to_owned()]);
        assert!(super::prepare_winget_script(&user_scope, Some(temp_dir.path()), None, true).is_err());
    }

    #[test]
    fn elevated_powershell_inline_command_pins_machine_only_psmodulepath() {
        // oracle: mutant Letting elevated PowerShell load user-controlled modules from Documents\WindowsPowerShell\Modules or Documents\PowerShell\Modules.
        let ps5_elevated = super::powershell_inline_command("exit 0", true, true);
        assert!(
            ps5_elevated.contains("$env:PSModulePath = (Join-Path $env:ProgramFiles 'WindowsPowerShell\\Modules')"),
            "{ps5_elevated}"
        );
        assert!(
            ps5_elevated.contains("System32\\WindowsPowerShell\\v1.0\\Modules"),
            "{ps5_elevated}"
        );

        let ps7_elevated = super::powershell_inline_command("exit 0", false, true);
        assert!(
            ps7_elevated.contains("$env:PSModulePath = (Join-Path $env:ProgramFiles 'PowerShell\\Modules')"),
            "{ps7_elevated}"
        );
        assert!(ps7_elevated.contains("(Join-Path $PSHOME 'Modules')"), "{ps7_elevated}");

        let ps5_standard = super::powershell_inline_command("exit 0", true, false);
        assert!(!ps5_standard.contains("$env:PSModulePath"), "{ps5_standard}");
    }
}
