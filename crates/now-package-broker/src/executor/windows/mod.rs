//! Windows command executor.
//!
//! Uses a unified `CreateProcessAsUserW` code path for both SYSTEM (service) and
//! current-user (development) modes.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use async_trait::async_trait;
use devolutions_agent_shared::temp_file::{BATCH_UTF8_PREAMBLE, POWERSHELL_UTF8_ENCODING_PREAMBLE, TmpFileGuard};
use now_policy_api::ManagerName;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use win_api_wrappers::identity::account::AccountWithType;
use win_api_wrappers::identity::sid::Sid;
use win_api_wrappers::process::Process;
use win_api_wrappers::security::privilege;
use win_api_wrappers::token::Token;
use win_api_wrappers::utils::WideString;
use windows::Win32::Foundation::ERROR_ALREADY_EXISTS;
use windows::Win32::Security::TOKEN_ALL_ACCESS;

use super::{
    BROKER_SUPPORTED_MANAGERS, CommandExecutor, ElevatedAccount, ExecutionContext, ExecutionOutput,
    MachineInstallation, OperationCanceled, ProcessStartedCallback, TokenElevationCheck, is_canceled_error,
};
use crate::command_builder::BATCH_METACHARACTERS;
use crate::{machine_install, policy_security};

mod elevated_env;
mod interruptible;
mod machine_temp;
mod plan_job;
mod privileges;
mod process;
mod token;
mod user_env;

use elevated_env::ElevatedEnvironment;
use plan_job::PlanJob;
use privileges::SharedPrivileges;
pub(crate) use process::lock_capture_spawns;
use process::{ChildEnvironment, OutputCapture, create_process};
pub(crate) use token::detect_running_as_system;
use token::{find_user_session, get_elevated_token, user_session_token};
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

/// A token of the user logged on to one session, for looking up paths that user supplied with that user's rights.
///
/// Opening such a path as SYSTEM could follow a link the user created to a remote share and authenticate there with the machine account.
pub struct SessionUser {
    token: Token,
}

impl SessionUser {
    /// Takes the token of the user logged on to session `session_id`, failing unless that user is `user_sid`.
    ///
    /// A disconnected session qualifies: its user is still logged on, and their processes still run.
    pub fn new(session_id: u32, user_sid: &Sid) -> anyhow::Result<Self> {
        if session_id == 0 {
            bail!("session 0 has no interactive user");
        }
        let _privileges = SharedPrivileges::acquire(&[privilege::SE_TCB_NAME]).context("failed to enable SeTcb")?;
        let sessions = win_api_wrappers::wts::get_sessions().context("failed to enumerate WTS sessions")?;
        let logged_on = sessions.iter().any(|session| {
            session.session_id == session_id
                && matches!(
                    session.state,
                    win_api_wrappers::wts::WTSConnectState::Active
                        | win_api_wrappers::wts::WTSConnectState::Disconnected
                )
        });
        if !logged_on {
            bail!("session {session_id} has no logged-on user");
        }
        let token = Token::for_session(session_id)
            .with_context(|| format!("failed to query the user token of session {session_id}"))?;
        let session_user = token
            .sid_and_attributes()
            .with_context(|| format!("failed to query the user of session {session_id}"))?
            .sid;
        if session_user != *user_sid {
            bail!("session {session_id} belongs to another user");
        }
        Ok(Self {
            token: crate::impersonation::impersonation_token(&token)?,
        })
    }

    /// Runs `f` on the calling thread while impersonating the user.
    pub fn run(&self, f: &mut dyn FnMut()) -> anyhow::Result<()> {
        let _impersonation = crate::impersonation::ThreadImpersonation::enter(&self.token)?;
        f();
        Ok(())
    }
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
/// 2. If elevated execution is requested, obtain the linked elevated token, and switch to a LocalSystem token in session 0 when the context selects that account.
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
        // SECURITY: A LocalSystem run needs the requester's linked token too, so only a requester who would get an elevated run with it gets one as LocalSystem.
        // UNTESTED: A requester without an elevated linked token gets no LocalSystem run.
        // CI runners have no account with a linked token, so no test reaches this point with one; keep `get_elevated_token` and the elevation check before the account switch.
        let elevated = get_elevated_token(&primary_token).context("failed to obtain elevated token")?;
        if !elevated
            .is_elevated()
            .context("failed to query the elevation of the linked token")?
        {
            bail!("the linked token of the requester is not elevated");
        }
        if ctx.elevated_account == ElevatedAccount::LocalSystem {
            return run_as_local_system(ctx, process_started);
        }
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

    let output = run_plan(
        &execution_token,
        ctx,
        session_id,
        &RequesterAccount::new(&ctx.user_sid),
        process_started,
    )?;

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

    let output = run_plan(
        &token,
        ctx,
        session_id,
        &RequesterAccount::new(&ctx.user_sid),
        process_started,
    )?;

    info!(exit_code = output.exit_code, "Plan completed under current user token");

    Ok(output)
}

/// Session of a plan that runs as LocalSystem, which has no interactive desktop.
const LOCAL_SYSTEM_SESSION_ID: u32 = 0;

/// How long a LocalSystem plan may take to check its main command and module folders, and to open the executable it starts, before it is refused.
///
/// The plan holds its turn while they run, so a check that another process holds up must end.
/// The module folder checks read the owner and DACL of every entry below each module folder, which took about 0.4 milliseconds per entry with a warm cache, so 30 seconds is enough for about 75,000 entries.
// UNTESTED: The checks of large module sets end well within this deadline.
// A deadline they outlast refuses every LocalSystem Chocolatey plan with an error saying the checks took longer; check this deadline against a machine with large module sets when changing it or the checks.
const LOCAL_SYSTEM_CHECK_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// Run the elevated plan `ctx` as LocalSystem in session 0, once the caller has obtained the requester's elevated linked token.
///
/// The broker runs as a LocalSystem service with no service SID or privilege restriction, so a duplicate of its own token is a full LocalSystem token.
/// Kills still target the requester's processes in the requester's session.
// UNTESTED: The Agent service's token is a full LocalSystem token, so installers get every group and privilege of SYSTEM.
// The end-to-end test runs this code through PsExec, not the service; check an elevated Chocolatey install through the service after restricting its SID type or required privileges.
fn run_as_local_system(
    ctx: &ExecutionContext,
    process_started: Option<ProcessStartedCallback>,
) -> anyhow::Result<ExecutionOutput> {
    check_local_system_plan(ctx)?;
    // A plan already canceled doesn't wait for a lookup that nothing can interrupt.
    // UNTESTED: A plan canceled before this point returns without looking up its requester's account.
    // `wait_for_other_plans` reports the same cancellation right after the lookup, so no test can tell whether the lookup ran; keep this check before `lookup`.
    if ctx.cancel_token.is_cancelled() {
        return Err(anyhow::Error::new(OperationCanceled));
    }
    // The account lookup may wait on a domain controller that nothing can interrupt, so it runs before the plan takes its turn, which later plans wait for.
    // UNTESTED: A LocalSystem plan looks up its requester's account before it takes its turn, and `run_plan` reuses that lookup.
    // Nothing a test can observe tells when the lookup runs, and a plan that passes `check_local_system_plan` goes on to secure the machine `TEMP`; check that `lookup` is called before `wait_for_other_plans`, and that `run_plan` gets this `requester`.
    let requester = RequesterAccount::new(&ctx.user_sid);
    let _ = requester.lookup();
    // The plan takes its turn before `run_plan` reads the machine environment and checks the module folders, since the plan before it can change both, for example with an installer that adds a folder to the machine `PSModulePath`, which Chocolatey reads from the registry when it starts.
    // UNTESTED: The plan holds the lock from before `run_plan` reads the machine environment until `run_plan` returns and closes its cleanup folders, so its checks see what the plan before it left, and another LocalSystem Chocolatey plan of the broker never finds the folders open and fails.
    // Only the ignored end-to-end test reaches this line, and it runs one plan at a time; check that the guard is taken before `run_plan` and stays bound to a named variable until the end of the function.
    let _one_at_a_time = machine_temp::wait_for_other_plans(&ctx.cancel_token)?;

    let own = Process::current_process()
        .token(TOKEN_ALL_ACCESS)
        .context("failed to open the broker process token")?;
    let mut token = token::duplicate_as_primary(&own).context("failed to duplicate the broker token as primary")?;
    token
        .set_session_id(LOCAL_SYSTEM_SESSION_ID)
        .context("failed to set token session ID")?;

    info!(
        effective_user = %ctx.effective_user,
        "Running the elevated plan as LocalSystem in session 0"
    );
    let output = run_plan(&token, ctx, LOCAL_SYSTEM_SESSION_ID, &requester, process_started)?;
    info!(
        effective_user = %ctx.effective_user,
        exit_code = output.exit_code,
        "Plan completed as LocalSystem"
    );

    Ok(output)
}

/// Refuse to run `ctx` as LocalSystem unless it is a silent elevated Chocolatey plan without a custom install location, the only plan the routes give that account.
///
/// The plan runs in session 0, where nobody sees an installer's window, so an interactive installer would wait until the operation is canceled.
/// Chocolatey's option parser reads an option name after one `--`, `-` or `/` prefix, ignoring case, up to a value after `=` or `:`, and reads a trailing `+` or `-` as a boolean toggle, so the check recognizes each of these forms.
fn check_local_system_plan(ctx: &ExecutionContext) -> anyhow::Result<()> {
    if !ctx.requires_elevation() || !executable_is(&ctx.command, "choco.exe") {
        bail!("only elevated Chocolatey plans run as LocalSystem");
    }
    let is_not_silent = |arg: &String| {
        let Some(option) = arg.strip_prefix("--").or_else(|| arg.strip_prefix(['-', '/'])) else {
            return false;
        };
        let name = option.find(['=', ':']).map_or(option, |end| &option[..end]);
        let name = name.strip_suffix(['+', '-']).unwrap_or(name);
        name.eq_ignore_ascii_case("notsilent") || name.eq_ignore_ascii_case("not-silent")
    };
    if ctx.command.iter().any(is_not_silent) {
        bail!("interactive elevated Chocolatey operations are not supported");
    }
    // The install location check opens folders that other processes can hold up, without a deadline, and would run while the plan holds its turn.
    if ctx.custom_install_location.is_some() {
        bail!("Chocolatey custom install locations are not supported by the broker");
    }
    Ok(())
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
/// Processes start in `spawn_session_id`, which is the requester's session except for a LocalSystem plan, while kills target the requester's session.
///
/// Returns the exit code and captured output of the main command.
fn run_plan(
    token: &Token,
    ctx: &ExecutionContext,
    spawn_session_id: u32,
    requester: &RequesterAccount<'_>,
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

    // SECURITY: An update rule must neither install a package nor elevate one that its user installed without UAC.
    // The proof holds for the `winget.exe` and DLL it was made with, which stay pinned until the plan completes.
    let proven = match &ctx.machine_installation {
        Some(installation) => {
            let proven = require_machine_installation(&ctx.cancel_token, &user_env, installation);
            // A cancellation during the query or the proof takes precedence over their outcome.
            if ctx.cancel_token.is_cancelled() {
                return Err(anyhow::Error::new(OperationCanceled));
            }
            Some(proven?)
        }
        None => None,
    };

    // SECURITY: An elevated install into a folder that non-administrators can write lets them
    // replace what the administrator token installed. The guard keeps the ancestors of the
    // verified folder from being renamed until the plan completes.
    let _install_location_guard = match &ctx.custom_install_location {
        Some(location) if requires_elevation => {
            Some(policy_security::verify_elevated_install_location(&user_env, location)?)
        }
        _ => None,
    };

    // SECURITY: Every elevated process of the plan gets the machine environment, with profile folders that only administrators can write; see `elevated_env`.
    // UNTESTED: Elevated plans pass this environment to every process they create.
    // Tests can't obtain an elevated token, and a call that passed `ChildEnvironment::User` would run an elevated process with the user's environment, or fail in `create_process`; check that each `create_process` call below passes `child_env`.
    let elevated_env = if requires_elevation {
        let mut environment = ElevatedEnvironment::create(None, requester.lookup())?;
        if executable_is(&ctx.command, "winget.exe") {
            environment.set_var("NO_COLOR", "1");
        }
        Some(environment)
    } else {
        None
    };
    let child_env = elevated_env
        .as_ref()
        .map_or(ChildEnvironment::User, ChildEnvironment::Elevated);

    // SECURITY: An elevated PowerShell run loads modules from the folders on its module path, so a non-administrator who can write one of them chooses code the administrator token runs.
    // Elevated plans have no pre-operation command, so their main command is prepared, and those folders verified, before any process starts.
    // UNTESTED: The folders are verified before the first process of an elevated plan starts.
    // Tests can't obtain an elevated token; check that an elevated plan whose module folder grants users write access fails without running its kill commands.
    let elevated_command = match &elevated_env {
        Some(elevated) => {
            // UNTESTED: A LocalSystem plan, which holds its turn here, prepares its command within `LOCAL_SYSTEM_CHECK_DEADLINE`, so a check another process holds up refuses that plan instead of keeping later plans waiting without limit.
            // Tests can't obtain the elevated token a LocalSystem plan needs, so only the bounded check itself is tested; check that this branch stays for every plan that `run_as_local_system` runs.
            let command = if ctx.elevated_account == ElevatedAccount::LocalSystem {
                prepare_local_system_command(ctx, &user_env, elevated)
            } else {
                prepare_verified_elevated_command(ctx, &user_env, elevated)
            };
            // The folder checks, and the account lookup of a plan that doesn't run as LocalSystem, can take a second or more, and a cancellation during them takes precedence over their outcome.
            // UNTESTED: An elevated plan canceled during these checks reports the cancellation, even when a check failed.
            // Tests can't obtain an elevated token; check that this test stays between the checks and the first process.
            if ctx.cancel_token.is_cancelled() {
                return Err(anyhow::Error::new(OperationCanceled));
            }
            Some(command?)
        }
        None => None,
    };
    // The proof holds only for the `winget.exe` it was made with.
    // UNTESTED: The elevated command runs the pinned `winget.exe` the proof resolved, and `proven` keeps it and the DLL pinned until the plan returns.
    // Another `winget.exe`, or a file released early, could act on an installation the proof did not cover; tests cannot run WinGet as SYSTEM, so check the comparison and that `proven` lives to the end of `run_plan` when changing either.
    if let Some(proven) = &proven
        && elevated_command.as_ref().and_then(PreparedCommand::executable) != Some(proven.winget.path())
    {
        bail!("the update would run another winget.exe than the one the machine-wide installation was proven with");
    }

    let cleanup_folders = if let Some(elevated) = &elevated_env
        && ctx.elevated_account == ElevatedAccount::LocalSystem
    {
        // SECURITY: Package scripts of a LocalSystem run keep `TEMP` in the run's profile only if Chocolatey's environment refresh reads the user variables; see `set_account_variables`.
        // UNTESTED: A LocalSystem plan whose requester's account name is unknown, can't be compared, or equals `SYSTEM` or the computer account as Chocolatey compares names, is refused before any process starts.
        // No test has an elevated requester with such a name; check that this call stays before the first process.
        elevated
            .verify_refresh_keeps_profile_temp()
            .context("refused to run Chocolatey as LocalSystem")?;

        // SECURITY: As LocalSystem, Chocolatey deletes folders of the machine `TEMP`, where users can create entries, at the end of the run; see `machine_temp`.
        // The plan keeps the cleanup folders open until it ends, so nothing deletes or renames them while its Chocolatey run may still delete them.
        // The end-to-end step checks that Chocolatey's own cleanup leaves `NuGetScratch` and that a second plan secures the folders again.
        // UNTESTED: The plan passes its profile, so a machine `TEMP` named after a profile variable keeps no folder open in it and the profile can be removed after the run.
        // No runner has such a machine `TEMP`; check that this argument stays the plan's own profile.
        let secured = machine_temp::secure_cleanup_folders(elevated.vars(), elevated.profile(), &ctx.cancel_token);
        // Securing the folders checks every entry below a folder found there, and a cancellation meanwhile ends it and takes precedence over the outcome.
        // UNTESTED: A LocalSystem plan canceled while the folders were being secured reports the cancellation, even when securing them failed.
        // Tests can't obtain an elevated token; check that this test stays between securing the folders and the first process.
        if ctx.cancel_token.is_cancelled() {
            return Err(anyhow::Error::new(OperationCanceled));
        }
        Some(secured.context("refused to run Chocolatey as LocalSystem")?)
    } else {
        None
    };

    // Elevated kills are limited to the requester's processes in the requester's session, also when the plan itself runs as LocalSystem in session 0.
    let kill_user = if requires_elevation && !ctx.kill_processes.is_empty() {
        Some(account_display_name(requester)?)
    } else {
        None
    };

    // SECURITY: A LocalSystem Chocolatey plan runs every process it starts in one job object, so that canceling the plan, its timeout or the broker exiting ends all of them, and nothing the plan started outlives it unnoticed.
    // Its processes run in session 0, where nobody sees or ends what is left, and a Chocolatey run that outlives the plan would delete the cleanup folders after the plan released them.
    // UNTESTED: Every LocalSystem Chocolatey plan runs its processes in the job, and the job ends, or waits for, what is left before `run_plan` returns and releases the folders.
    // Tests can't obtain an elevated or LocalSystem token, so no test checks that `run_plan` takes its job from `plan_job`, that the job is released before the folders, or that every `create_process` call passes it.
    // The ignored end-to-end test `local_system_runs_an_elevated_chocolatey_plan_in_session_0` runs commands through the job, but not those checks.
    // Check with an elevated Chocolatey plan through the service that a nested `choco.exe` is waited for, that canceling the plan ends its whole tree, and that every `create_process` call below passes `job`.
    let job = plan_job(cleanup_folders.as_ref())?;
    let job_ref = job.as_ref();

    let result = (|| -> anyhow::Result<ExecutionOutput> {
        // 1. Kill requested processes (best-effort; a missing process is not an error,
        //    but a cancellation request must still be honored).
        for process_name in &ctx.kill_processes {
            let kill_cmd = kill_command(process_name, ctx.session_id, kill_user.as_deref());
            match create_process(
                token,
                &kill_cmd,
                spawn_session_id,
                OutputCapture::disabled(),
                child_env,
                None,
                Some(&ctx.cancel_token),
                job_ref,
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
                spawn_session_id,
                OutputCapture::new(ctx.capture_output, ctx.event_sink.as_ref()),
                child_env,
                None,
                Some(&ctx.cancel_token),
                job_ref,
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

        // 3. Main package-manager command.
        //    A standard plan reloads the environment, because its pre-operation command may have updated persisted variables such as `PATH`.
        //    The elevated command is borrowed, so its working folder and the guards on its configuration folders last until `run_plan` returns, after the job has waited for what is left.
        // UNTESTED: A Chocolatey run still going when the main command ends keeps its working folder, and the configuration folders stay guarded, until the job has waited for it.
        // Such a run still reads the configuration through those folders and uses that folder as its current directory, so releasing them early would let a folder on the configuration path be renamed or replaced while it runs, and would empty its current directory.
        // No test leaves such a run behind, the ignored LocalSystem end-to-end test included; check that `elevated_command` is borrowed here and dropped only after `job.release`.
        let prepared;
        let command = match &elevated_command {
            Some(command) => command,
            None => {
                let main_vars = win_api_wrappers::utils::environment_block(Some(token), false)
                    .context("failed to load user environment block")?;
                let main_env = UserEnv::for_user(&main_vars, token)?;
                prepared = prepare_main_command_in(&ctx.command, None, Some(&main_env), requires_elevation)?;
                &prepared
            }
        };
        let output = create_process(
            token,
            command.args(),
            spawn_session_id,
            OutputCapture::new(ctx.capture_output, ctx.event_sink.as_ref()),
            child_env,
            process_started,
            Some(&ctx.cancel_token),
            job_ref,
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
                            spawn_session_id,
                            OutputCapture::disabled(),
                            child_env,
                            None,
                            Some(&ctx.cancel_token),
                            job_ref,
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
    })();

    // Ending the plan's processes comes before this function returns, while `cleanup_folders` is still open.
    // The release returns the plan's result unchanged, also when it ends the whole job on a cancellation or past the deadline, since how the main command ended has already decided it.
    return match job {
        Some(job) => job.release(&ctx.cancel_token, result),
        None => result,
    };

    /// Prepare the main command of a LocalSystem plan as `prepare_verified_elevated_command` does, within `LOCAL_SYSTEM_CHECK_DEADLINE`.
    ///
    /// The checks open files that other processes can hold up, for example with an oplock they never release, such as Chocolatey's configuration file and the modules below the module folders.
    ///
    /// UNTESTED: The checks wait on other processes only in synchronous file I/O, which `CancelSynchronousIo` interrupts.
    /// A wait it can't interrupt would keep later LocalSystem plans waiting past the deadline, and only an oplock on the first open of a module folder is tested.
    /// `CancelSynchronousIo` doesn't always reach such a wait under load, as the ignored test of the executable open in `create_process` shows, so the opens of `choco.exe` and `chocolatey.config` may outlast the deadline too; DGW-538 tracks giving up on a wait that can't be interrupted.
    /// When adding a check to `prepare_verified_elevated_command`, check that whatever it can wait on is synchronous file I/O.
    fn prepare_local_system_command(
        ctx: &ExecutionContext,
        user_env: &UserEnv<'_>,
        elevated: &ElevatedEnvironment,
    ) -> anyhow::Result<PreparedCommand> {
        interruptible::run_interruptible(
            "check-local-system-chocolatey-command",
            || "checking the command and module folders of the LocalSystem Chocolatey run".to_owned(),
            &ctx.cancel_token,
            LOCAL_SYSTEM_CHECK_DEADLINE,
            |_| prepare_verified_elevated_command(ctx, user_env, elevated),
        )
    }

    fn prepare_verified_elevated_command(
        ctx: &ExecutionContext,
        user_env: &UserEnv<'_>,
        elevated: &ElevatedEnvironment,
    ) -> anyhow::Result<PreparedCommand> {
        let main_command = elevated_main_command(&ctx.command, elevated)?;
        let command = prepare_main_command_in(&main_command, None, Some(user_env), true)?;
        for folder in elevated_plan_module_folders(ctx, &command, elevated)? {
            policy_security::verify_elevated_module_folder(&folder)
                .context("failed to verify the module folders of the elevated run")?;
        }
        Ok(command)
    }
}

/// The job that holds every process of a plan whose cleanup folders are `cleanup_folders`, which only a LocalSystem Chocolatey plan has.
///
/// Such a plan gets the job even when its machine `TEMP` lies in its profile and it holds no folder open: its processes still run in session 0, and canceling the plan or its timeout must end all of them.
fn plan_job(cleanup_folders: Option<&machine_temp::CleanupFolders>) -> anyhow::Result<Option<PlanJob>> {
    cleanup_folders.map(|_| PlanJob::create()).transpose()
}

/// Refuses an elevated WinGet update unless an administrator installed the package machine-wide.
///
/// App Installer's in-process WinGet API, beside the `winget.exe` that performs the update, names the installed package that the update would act on.
/// That installation must be a machine-wide uninstall entry that only administrators could have written.
/// Returns the pinned `winget.exe` the proof was made with, which the update must run, with the pinned DLL the query loaded.
// UNTESTED: The DLL is the one beside the verified `winget.exe`, stays pinned until the child exits, and must be signed by Microsoft.
// Another DLL would run its code as SYSTEM; tests cannot run WinGet as SYSTEM, so when changing this function, check that the DLL path is built from the verified `winget.exe`'s folder and passes `verify_app_installer_dll` while its handle is held across `installed_package_in_child`.
fn require_machine_installation(
    cancel: &CancellationToken,
    user_env: &UserEnv<'_>,
    installation: &MachineInstallation,
) -> anyhow::Result<ProvenWinget> {
    let package_id = &installation.package_id;
    let (_, winget) = resolve_winget_executable(user_env, true)?;
    let winget = winget.context("winget.exe was not verified")?;
    let dll = winget
        .path()
        .parent()
        .context("winget.exe has no folder")?
        .join("WindowsPackageManager.dll");
    let dll = policy_security::verify_elevated_executable_security(user_env, &dll, true)?
        .context("WinGet's in-process API was not verified")?;
    machine_install::winget::verify_app_installer_dll(&|| cancel.is_cancelled(), dll.path(), dll.file())?;

    let local_id =
        machine_install::winget::installed_package_in_child(cancel, dll.path(), &installation.source, package_id)
            .with_context(|| format!("cannot tell which installation of '{package_id}' an update would act on"))?;
    machine_install::prove_machine_entry(cancel, user_env, &local_id).with_context(|| {
        format!("'{package_id}' ({local_id}) is not a machine-wide installation that only administrators could make")
    })?;

    info!(%package_id, %local_id, "Proved a machine-wide installation before an elevated update");
    Ok(ProvenWinget { winget, _dll: dll })
}

/// The files an elevated WinGet update was proven with, pinned until it is dropped.
struct ProvenWinget {
    /// The `winget.exe` the update must run.
    winget: policy_security::VerifiedExecutable,
    _dll: policy_security::VerifiedExecutable,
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
        return prepare_winget_command(command, temp_dir, user_env, requires_elevation);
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

/// The account of a plan's requester, looked up at most once.
///
/// A lookup may wait on a domain controller that nothing can interrupt, so a plan can look it up before it takes its turn.
struct RequesterAccount<'a> {
    sid: &'a Sid,
    lookup: std::cell::OnceCell<anyhow::Result<AccountWithType>>,
}

impl<'a> RequesterAccount<'a> {
    fn new(sid: &'a Sid) -> Self {
        Self {
            sid,
            lookup: std::cell::OnceCell::new(),
        }
    }

    /// The requester's account, looked up on the first call.
    fn lookup(&self) -> &anyhow::Result<AccountWithType> {
        self.lookup.get_or_init(|| self.sid.lookup_account(None))
    }
}

/// `DOMAIN\name` of the requester's account, as `taskkill` reports process owners.
fn account_display_name(requester: &RequesterAccount<'_>) -> anyhow::Result<String> {
    let account = requester.lookup().as_ref().map_err(|error| {
        anyhow::anyhow!("{error:#}").context(format!("failed to look up the account name of '{}'", requester.sid))
    })?;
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

    // SECURITY: PowerShell adds the user's module folders to `PSModulePath` when it starts, from `HKCU\Environment`, the user's Documents folder and the user's PowerShell configuration, so an elevated run could load the user's version of a module it imports, such as PowerShellGet.
    // The script first resets the path to the host's own modules and the machine-wide modules folder.
    let script = if requires_elevation {
        format!("{}\r\n{script}", powershell_machine_module_path(is_windows_powershell))
    } else {
        script.to_owned()
    };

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
    prepared.push(powershell_inline_command(&script));

    Ok(PreparedCommand::raw(&prepared).with_exe_guard(exe_guard))
}

/// Returns the statement that sets `PSModulePath` to the PowerShell host's own modules folder, then the machine-wide modules folder of that PowerShell edition.
///
/// Elevated runs get `ProgramFiles` from the machine environment.
fn powershell_machine_module_path(is_windows_powershell: bool) -> &'static str {
    if is_windows_powershell {
        r"$env:PSModulePath = $PSHOME + '\Modules;' + $env:ProgramFiles + '\WindowsPowerShell\Modules'"
    } else {
        r"$env:PSModulePath = $PSHOME + '\Modules;' + $env:ProgramFiles + '\PowerShell\Modules'"
    }
}

/// Returns the folders on the module path of an elevated run of `command`, prepared as `prepared` with the `elevated` environment.
///
/// A PowerShell script resets the path to its host's own modules folder and the machine-wide modules folder of its edition, as `powershell_machine_module_path` writes it.
/// Chocolatey runs package scripts in a Windows PowerShell host that starts from the elevated environment's path.
/// Other managers load no PowerShell modules themselves.
///
/// SECURITY: Chocolatey adds the module folders of the user's environment and Documents folder to that path before it runs a package script, so these folders don't cover what those scripts can load.
/// For a plan that runs as LocalSystem, `local_system_chocolatey_module_folders` lists those folders.
fn elevated_module_folders(
    command: &[String],
    prepared: &PreparedCommand,
    elevated: &ElevatedEnvironment,
) -> anyhow::Result<Vec<PathBuf>> {
    if powershell_inline_script(command).is_some() {
        let host = prepared
            .args()
            .first()
            .and_then(|executable| Path::new(executable).parent())
            .context("the prepared PowerShell command has no host folder")?;
        let program_files = elevated
            .var("ProgramFiles")
            .context("the elevated environment has no ProgramFiles")?;
        let edition = if executable_is(command, "powershell.exe") {
            "WindowsPowerShell"
        } else {
            "PowerShell"
        };
        return Ok(vec![
            host.join("Modules"),
            Path::new(program_files).join(edition).join("Modules"),
        ]);
    }

    if executable_is(command, "choco.exe") {
        let module_path = elevated
            .var("PSModulePath")
            .context("the elevated environment has no PSModulePath")?;
        return Ok(module_path
            .split(';')
            .filter(|folder| !folder.is_empty())
            .map(normalized_module_folder)
            .collect());
    }

    Ok(Vec::new())
}

/// Module folders the main command of the elevated plan `ctx` loads from, each once, which must pass the module folder check.
fn elevated_plan_module_folders(
    ctx: &ExecutionContext,
    prepared: &PreparedCommand,
    elevated: &ElevatedEnvironment,
) -> anyhow::Result<Vec<PathBuf>> {
    let mut folders = elevated_module_folders(&ctx.command, prepared, elevated)?;
    if ctx.elevated_account == ElevatedAccount::LocalSystem {
        folders.extend(local_system_chocolatey_module_folders(elevated)?);
    }

    // The machine value usually repeats the folders of the process value, and checking a folder means reading every module in it.
    let mut seen = std::collections::HashSet::new();
    folders.retain(|folder| seen.insert(folder.as_os_str().to_ascii_lowercase()));
    Ok(folders)
}

/// Returns the main command of an elevated plan, with Chocolatey's cache in the run's temporary folder.
///
/// SECURITY: Chocolatey downloads packages and installers into its cache folder, `%TEMP%\chocolatey` by default, and runs them from there.
/// As LocalSystem it takes `TEMP` from the machine environment, `C:\Windows\Temp`, where users can create entries, so a user could swap a download before the run executes it, while the run's temporary folder is in a profile only administrators can write.
/// The argument also overrides a `cacheLocation` set in Chocolatey's configuration, which could name a shared folder.
///
/// The argument covers neither the folders Chocolatey deletes from the machine `TEMP` at the end of a LocalSystem run nor the cache of a Chocolatey run that a package script starts, which gets no such argument.
/// As LocalSystem, such a run caches in `chocolatey` in the machine `TEMP`, which `machine_temp` secures with those folders, unless Chocolatey's configuration sets `cacheLocation`.
/// It uses a configured `cacheLocation` as is: only administrators can set one, since `verify_elevated_configuration_file` requires the configuration file to be changeable only by administrators, and the broker doesn't check who can change the folder it names, which is their choice.
fn elevated_main_command<'a>(
    command: &'a [String],
    elevated: &ElevatedEnvironment,
) -> anyhow::Result<std::borrow::Cow<'a, [String]>> {
    if !executable_is(command, "choco.exe") {
        return Ok(std::borrow::Cow::Borrowed(command));
    }

    let temp = elevated.var("TEMP").context("the elevated environment has no TEMP")?;
    let mut command = command.to_vec();
    command.push(format!(r"--cache-location={temp}\chocolatey"));
    Ok(std::borrow::Cow::Owned(command))
}

/// Module folders the PowerShell host inside Chocolatey may load from when it runs as LocalSystem, besides those of the process `PSModulePath`.
///
/// Chocolatey adds the `PSModulePath` values of `HKCU\Environment` and of the machine environment, which it reads from the registry, and a Documents module folder.
/// As LocalSystem, the `HKCU` value is SYSTEM's own, and the machine value lists any folder an administrator or an installer added, which can be one users can write.
/// Chocolatey resolves Documents through the process `USERPROFILE`, inside the run's administrator-only profile; the list also holds SYSTEM's own Documents module folder, which a host resolving it from the token would use.
// UNTESTED: The folders include those of SYSTEM's `HKCU\Environment` value.
// No runner sets a `PSModulePath` value under `HKEY_USERS\S-1-5-18\Environment`; check with one that names a folder users can write.
fn local_system_chocolatey_module_folders(elevated: &ElevatedEnvironment) -> anyhow::Result<Vec<PathBuf>> {
    use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, HKEY_USERS};
    use windows::Win32::UI::Shell::{FOLDERID_Documents, KF_FLAG_DONT_VERIFY};

    // The broker runs as LocalSystem here, so its own Documents folder is SYSTEM's.
    // The folder need not exist, and a missing one gets the check of its nearest existing ancestor.
    let documents = known_folder_path(&FOLDERID_Documents, KF_FLAG_DONT_VERIFY)
        .context("failed to resolve SYSTEM's Documents folder")?;
    let values = [
        registry_string(HKEY_USERS, r"S-1-5-18\Environment", "PSModulePath")?,
        registry_string(
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            "PSModulePath",
        )?,
    ];

    Ok(chocolatey_module_folders(
        &documents,
        values.iter().flatten(),
        elevated.vars(),
    ))
}

/// Module folders of Chocolatey's PowerShell host: the `documents` module folder, then the folders each registry value lists.
///
/// A value of type `REG_EXPAND_SZ` is expanded against `vars`, the process environment, as Chocolatey reads it through .NET.
fn chocolatey_module_folders<'a>(
    documents: &Path,
    values: impl IntoIterator<Item = &'a RegistryString>,
    vars: &HashMap<String, String>,
) -> Vec<PathBuf> {
    let mut folders = vec![documents.join("WindowsPowerShell").join("Modules")];
    for value in values {
        let value = if value.expandable {
            elevated_env::expand_variables(&value.value, vars)
        } else {
            value.value.clone()
        };
        folders.extend(
            value
                .split(';')
                .map(str::trim)
                .filter(|entry| !entry.is_empty())
                .map(normalized_module_folder),
        );
    }
    folders
}

/// The folder a `PSModulePath` entry under a drive letter names, resolved by `GetFullPathNameW` as Windows resolves it before opening it, without a trailing separator, so the folder checks see that path.
///
/// Installers write entries with repeated or trailing separators, as SQL Server writes a trailing backslash, or with `..` components, and the checks refuse a path that resolves to another spelling.
/// An entry that is not under a drive letter, such as a UNC or relative path, is kept as written, and the checks refuse what they can't verify, as they refuse an 8.3 short name.
fn normalized_module_folder(entry: &str) -> PathBuf {
    let bytes = entry.as_bytes();
    let is_drive_path =
        3 <= bytes.len() && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && matches!(bytes[2], b'\\' | b'/');
    let resolved = match std::path::absolute(entry) {
        Ok(resolved) if is_drive_path => resolved,
        _ => return PathBuf::from(entry),
    };

    match resolved.to_str() {
        // Keep the separator of a drive root, which names the root rather than the drive's current folder.
        Some(path) if 3 < path.len() => PathBuf::from(path.trim_end_matches('\\')),
        _ => resolved,
    }
}

/// A string value read from the registry as written, and whether it is `REG_EXPAND_SZ`.
struct RegistryString {
    value: String,
    expandable: bool,
}

/// Reads the string value `name` of the key `subkey` under `root`, without expanding it.
///
/// Returns `None` when the key or the value is missing.
fn registry_string(
    root: windows::Win32::System::Registry::HKEY,
    subkey: &str,
    name: &str,
) -> anyhow::Result<Option<RegistryString>> {
    use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA};
    use windows::Win32::System::Registry::{
        REG_EXPAND_SZ, REG_VALUE_TYPE, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegGetValueW,
    };

    let subkey_wide = WideString::from(subkey);
    let name_wide = WideString::from(name);
    let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND;
    let mut buffer: Vec<u16> = Vec::new();
    loop {
        let mut value_type = REG_VALUE_TYPE::default();
        let mut size = u32::try_from(buffer.len() * size_of::<u16>()).context("registry value buffer too large")?;
        // SAFETY: Both names are valid null-terminated UTF-16 strings, and `buffer` holds `size` bytes, which bounds what the call writes.
        let status = unsafe {
            RegGetValueW(
                root,
                subkey_wide.as_pcwstr(),
                name_wide.as_pcwstr(),
                flags,
                Some(&mut value_type),
                (!buffer.is_empty()).then(|| buffer.as_mut_ptr().cast()),
                Some(&mut size),
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        // The first call only measures the value, and a value that grew since is measured again.
        if status == ERROR_MORE_DATA || (status.is_ok() && buffer.is_empty()) {
            let length = usize::try_from(size).context("registry value too large")?;
            buffer = vec![0; length.div_ceil(size_of::<u16>()) + 1];
            continue;
        }
        status
            .ok()
            .with_context(|| format!(r"failed to read the registry value '{subkey}\{name}'"))?;

        let length = usize::try_from(size).context("registry value too large")? / size_of::<u16>();
        let value = &buffer[..length];
        let value = value.strip_suffix(&[0]).unwrap_or(value);
        let value = String::from_utf16(value)
            .with_context(|| format!(r"registry value '{subkey}\{name}' is not valid UTF-16"))?;
        return Ok(Some(RegistryString {
            value,
            expandable: value_type == REG_EXPAND_SZ,
        }));
    }
}

/// Returns the `-Command` text that runs `script` inline and exits with the script's own exit code.
///
/// Execution policy governs script files, not `-Command` text, so the script itself also runs under the default `Restricted` policy.
/// Modules the script loads remain subject to the policy: under `Restricted`, Windows PowerShell loads only catalog-signed modules such as the inbox PowerShellGet, so a PowerShellGet updated from the Gallery fails to load and the operation fails.
/// `-EncodedCommand` is avoided because Windows PowerShell then writes redirected error output as CLIXML.
/// The sentinel makes a script that sets no exit code, because it runs no native command and never calls `exit`, report failure rather than success.
/// The generated manager scripts therefore always end with an explicit `exit`.
fn powershell_inline_command(script: &str) -> String {
    format!("{POWERSHELL_UTF8_ENCODING_PREAMBLE}\r\n$global:LASTEXITCODE = 1\r\n{script}\r\nexit $LASTEXITCODE")
}

fn prepare_winget_command(
    command: &[String],
    temp_dir: Option<&Path>,
    user_env: Option<&UserEnv<'_>>,
    requires_elevation: bool,
) -> anyhow::Result<PreparedCommand> {
    let (executable, args) = command.split_first().context("empty WinGet command")?;
    let (executable, exe_guard) = user_env.map_or_else(
        || Ok((executable.clone(), None)),
        |env| {
            resolve_winget_executable(env, requires_elevation).map(|(path, guard)| (path.display().to_string(), guard))
        },
    )?;
    // A launcher started with the private profile can fail to start App Installer with access denied.
    // Launch the pinned executable itself and pass the private environment to it as before.
    if requires_elevation {
        crate::command_builder::validate_batch_arguments("WinGet", args)?;
        let mut prepared = PreparedCommand::raw(command);
        prepared.command[0] = executable;
        return Ok(prepared.with_exe_guard(exe_guard));
    }

    let mut script = String::new();
    script.push_str("@echo off\r\n");
    script.push_str(BATCH_UTF8_PREAMBLE);
    script.push_str("\r\nset \"NO_COLOR=1\"\r\nset \"ERRORLEVEL=\"\r\n");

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
    append_batch_set_value(&mut script, "ChocolateyInstall", &install_root.display().to_string())?;
    script.push_str("\r\n");
    // SECURITY: An elevated run resolves a source name only through configuration that administrators control.
    // Chocolatey reads its sources from `config\chocolatey.config` under the install root.
    // It reads a name that no configured source has as a folder relative to its current directory, such as the user-writable `System32\Tasks`.
    // So that file must be administrator-only, and the run starts in an empty folder only administrators can write.
    // A process the install leaves running keeps that folder as its current directory, so it may outlive the run.
    // UNTESTED: Chocolatey reads sources only from that file, and resolves an unconfigured name against its current directory.
    // Only the ignored LocalSystem end-to-end test builds the elevated script, and it doesn't check how Chocolatey resolves a source name.
    // A script without the change of folder, or a Chocolatey with another source input, would let a user redirect elevated installs.
    // Check with a source name that no configured source has and a matching folder under `System32\Tasks`.
    let (working_dir, config_folder_guards) = if requires_elevation {
        let opener: &dyn policy_security::PathOpener = match user_env {
            Some(env) => env,
            None => &policy_security::ServiceOpener,
        };
        let config_folder_guards = policy_security::verify_elevated_configuration_file(
            opener,
            &install_root.join("config").join("chocolatey.config"),
            "Chocolatey configuration file",
        )?;
        ensure_chocolatey_http_cache(&system_program_data_dir()?)?;
        let working_dir = AdminOnlyTempDir::create(temp_dir)?;
        append_batch_change_directory(&mut script, &working_dir.path().display().to_string())?;
        script.push_str("\r\n");
        (Some(working_dir), config_folder_guards)
    } else {
        (None, Vec::new())
    };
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

    Ok(PreparedCommand::with_script(prepared, temp_script)
        .with_exe_guard(exe_guard)
        .with_temp_dir(working_dir)
        .with_folder_guards(config_folder_guards))
}

/// Folder of the HTTP cache that elevated Chocolatey runs use, under `ProgramData`.
///
/// Chocolatey appends `HttpCache` to its `ProgramData\Chocolatey` path without a separator.
const CHOCOLATEY_HTTP_CACHE_FOLDER: &str = "ChocolateyHttpCache";

/// DACL Chocolatey gives its HTTP cache folder: administrators change it, and users read it.
const CHOCOLATEY_HTTP_CACHE_DACL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

/// Create the HTTP cache folder of elevated Chocolatey runs in `program_data` when it is missing, and verify that only administrators can change it.
///
/// SECURITY: An elevated Chocolatey run keeps its HTTP cache of feed responses in this folder, and a feed response names where each package is downloaded from.
/// Users can create folders in `ProgramData`, so one could create this folder before Chocolatey does and plant responses that make an elevated run install a package of their choice.
// UNTESTED: A folder the broker creates as SYSTEM, or the one Chocolatey created, passes the verification with the feed responses elevated Chocolatey runs wrote into it, and elevated Chocolatey 2.x runs use this folder.
// Tests can't create SYSTEM-owned folders, so a verification that refused the broker's own folder or its entries would block every elevated Chocolatey run; check two elevated Chocolatey installs in a row on a machine without the folder, and one on a machine where Chocolatey already created it.
fn ensure_chocolatey_http_cache(program_data: &Path) -> anyhow::Result<()> {
    let folder = program_data.join(CHOCOLATEY_HTTP_CACHE_FOLDER);
    let descriptor = OwnedSecurityDescriptor::from_sddl(CHOCOLATEY_HTTP_CACHE_DACL)
        .context("failed to build the Chocolatey HTTP cache security descriptor")?;

    // An existing folder is left as it is, and the verification below decides whether it can be used.
    match elevated_env::create_directory_with_security_descriptor(&folder, &descriptor) {
        Ok(()) => {}
        Err(error)
            if error
                .downcast_ref::<windows::core::Error>()
                .is_some_and(|error| error.code() == ERROR_ALREADY_EXISTS.to_hresult()) => {}
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "failed to create the Chocolatey HTTP cache folder '{}'",
                    folder.display()
                )
            });
        }
    }

    // The folder only caches feed responses, so removing it loses nothing the next run can't fetch again.
    policy_security::verify_elevated_cache_folder(&folder, "Chocolatey HTTP cache folder").context(
        "elevated Chocolatey runs can't use the Chocolatey HTTP cache folder until an administrator deletes it",
    )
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

/// A folder created for one command with [`elevated_env::ADMIN_ONLY_DIRECTORY_DACL`], removed on drop.
///
/// The SYSTEM broker creates the folder before it launches the command, so the owner is SYSTEM or built-in Administrators.
/// The command itself runs with the requesting user's linked administrator token, which reaches the folder through the built-in Administrators entry, or as LocalSystem, which reaches it through the SYSTEM entry.
// UNTESTED: Non-administrators can't replace the folder, because they can't delete or rename entries of the broker's temporary folder.
// For SYSTEM, `std::env::temp_dir` calls `GetTempPath2W`, which returns `C:\Windows\SystemTemp`, a folder that processes not running as SYSTEM can't open.
// Without `GetTempPath2W`, it returns `C:\Windows\Temp`, where users can create entries but not delete them.
// A temporary folder that let users delete entries would let them swap in a folder of their own.
// Check the rights on the broker's temporary folder whenever the broker changes how it picks that folder.
struct AdminOnlyTempDir {
    path: PathBuf,
}

impl AdminOnlyTempDir {
    /// Creates the folder in `parent`, or in the broker's temporary folder.
    ///
    /// The security descriptor is supplied at creation time, so the folder never exists with permissions inherited from its parent.
    fn create(parent: Option<&Path>) -> anyhow::Result<Self> {
        let descriptor = OwnedSecurityDescriptor::from_sddl(elevated_env::ADMIN_ONLY_DIRECTORY_DACL)
            .context("failed to build broker folder security descriptor")?;
        let parent = parent.map_or_else(std::env::temp_dir, Path::to_owned);
        let path = parent.join(format!("devolutions-broker-{}", uuid::Uuid::new_v4()));
        elevated_env::create_directory_with_security_descriptor(&path, &descriptor)
            .with_context(|| format!("failed to create broker folder {}", path.display()))?;

        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for AdminOnlyTempDir {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.path) {
            warn!(%error, path = %self.path.display(), "Failed to remove broker folder");
        }
    }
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
    use windows::Win32::UI::Shell::{FOLDERID_ProgramData, KF_FLAG_DEFAULT};

    known_folder_path(&FOLDERID_ProgramData, KF_FLAG_DEFAULT).context("failed to resolve system ProgramData folder")
}

/// Path of the known folder `id` of the broker's own account.
fn known_folder_path(
    id: &windows::core::GUID,
    flags: windows::Win32::UI::Shell::KNOWN_FOLDER_FLAG,
) -> anyhow::Result<PathBuf> {
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::SHGetKnownFolderPath;

    // SAFETY: The known-folder ID is valid and no token handle is supplied.
    let raw_path = unsafe { SHGetKnownFolderPath(id, flags, None) }.context("SHGetKnownFolderPath failed")?;

    // SAFETY: `SHGetKnownFolderPath` returns a valid null-terminated UTF-16 string on success.
    let path = unsafe { raw_path.to_string() };

    // SAFETY: The returned string is allocated by the shell with `CoTaskMemAlloc`.
    unsafe { CoTaskMemFree(Some(raw_path.as_ptr().cast())) };

    Ok(PathBuf::from(
        path.context("the known folder path is not valid UTF-16")?,
    ))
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

/// Append a command that makes the broker-resolved folder `path` current, ending the script if it can't.
fn append_batch_change_directory(script: &mut String, path: &str) -> anyhow::Result<()> {
    if path.contains(['\0', '\r', '\n', '"']) {
        bail!("batch working folder cannot contain control line separators or quotes");
    }

    script.push_str("cd /d \"");
    script.push_str(&path.replace('%', "%%"));
    script.push_str("\" || exit /b 1");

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

struct PreparedCommand {
    command: Vec<String>,
    _script: Option<TmpFileGuard>,
    /// Keeps the verified elevated executable locked
    /// against modification and replacement until the command has finished running.
    _exe_guard: Option<policy_security::VerifiedExecutable>,
    /// A folder the command uses, removed once the command has finished running.
    temp_dir: Option<AdminOnlyTempDir>,
    /// Handles that stop the verified folders the command reads from being renamed or replaced until the command has finished running.
    _folder_guards: Vec<std::fs::File>,
}

impl PreparedCommand {
    fn raw(command: &[String]) -> Self {
        Self {
            command: command.to_vec(),
            _script: None,
            _exe_guard: None,
            temp_dir: None,
            _folder_guards: Vec::new(),
        }
    }

    fn with_script(command: Vec<String>, script: TmpFileGuard) -> Self {
        Self {
            command,
            _script: Some(script),
            _exe_guard: None,
            temp_dir: None,
            _folder_guards: Vec::new(),
        }
    }

    fn with_exe_guard(mut self, exe_guard: Option<policy_security::VerifiedExecutable>) -> Self {
        self._exe_guard = exe_guard;
        self
    }

    fn with_temp_dir(mut self, temp_dir: Option<AdminOnlyTempDir>) -> Self {
        self.temp_dir = temp_dir;
        self
    }

    fn with_folder_guards(mut self, folder_guards: Vec<std::fs::File>) -> Self {
        self._folder_guards = folder_guards;
        self
    }

    fn args(&self) -> &[String] {
        &self.command
    }

    /// The verified executable the command runs, when it pins one.
    fn executable(&self) -> Option<&Path> {
        self._exe_guard.as_ref().map(policy_security::VerifiedExecutable::path)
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
    use std::collections::{BTreeSet, HashMap};
    use std::path::{Path, PathBuf};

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
    use crate::executor::{CommandExecutor as _, ElevatedAccount, ExecutionContext, TokenElevationCheck};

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

    // oracle: mutant creating the folder with permissions inherited from its parent, or leaving it behind
    #[test]
    fn admin_only_folder_is_protected_and_removed_on_drop() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let folder = super::AdminOnlyTempDir::create(Some(temp_dir.path())).expect("create folder");
        let path = folder.path().to_owned();
        assert_eq!(path.parent(), Some(temp_dir.path()));
        assert_eq!(
            read_file_dacl_sddl(&path),
            super::elevated_env::ADMIN_ONLY_DIRECTORY_DACL
        );

        drop(folder);
        assert!(!path.exists(), "the folder is removed on drop");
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

    // oracle: regression DGW-509
    #[test]
    fn elevated_powershell_scripts_ignore_module_folders_added_for_the_user() {
        let modules = tempfile::tempdir().expect("create module folder");
        let module = modules.path().join("BrokerUserModule");
        std::fs::create_dir(&module).expect("create module");
        std::fs::write(module.join("BrokerUserModule.psm1"), "function Get-BrokerUserMarker {}").expect("write module");
        let module_path = format!(
            "{};{}",
            modules.path().display(),
            std::env::var("PSModulePath").unwrap_or_default()
        );
        let script = "if (Get-Module -ListAvailable -Name BrokerUserModule) { exit 3 }; exit 0";

        for host in powershell_hosts() {
            let command = powershell_under_restricted_policy(host, script);
            let run = |requires_elevation| {
                use std::os::windows::process::CommandExt as _;

                let temp_dir = tempfile::tempdir().expect("create temp dir");
                let prepared = prepare_main_command_in(&command, Some(temp_dir.path()), None, requires_elevation)
                    .expect("prepare PowerShell command");
                std::process::Command::new(&prepared.args()[0])
                    .raw_arg(win_api_wrappers::utils::CommandLine::new(prepared.args()[1..].to_vec()).to_command_line())
                    .env("PSModulePath", &module_path)
                    .stdin(std::process::Stdio::null())
                    .output()
                    .expect("run PowerShell")
                    .status
                    .code()
            };

            assert_eq!(run(false), Some(3), "{host}: a standard run finds the user's module");
            assert_eq!(
                run(true),
                Some(0),
                "{host}: an elevated run must not find the user's module"
            );
        }
    }

    // oracle: reference the module path each PowerShell host reports after the elevated script's reset
    #[test]
    fn elevated_module_folder_check_covers_the_module_path_powershell_uses() {
        use std::os::windows::process::CommandExt as _;

        let user_modules = tempfile::tempdir().expect("create module folder");
        let module_path = format!(
            "{};{}",
            user_modules.path().display(),
            std::env::var("PSModulePath").unwrap_or_default()
        );
        let profile_parent = tempfile::tempdir().expect("create profile parent");
        let user = crate::impersonation::tests::current_process_token()
            .sid_and_attributes()
            .expect("query the token user")
            .sid;
        let elevated = super::ElevatedEnvironment::create(Some(profile_parent.path()), &user.lookup_account(None))
            .expect("build the elevated environment");

        for host in powershell_hosts() {
            let command = powershell_under_restricted_policy(host, "Write-Output $env:PSModulePath; exit 0");
            let temp_dir = tempfile::tempdir().expect("create temp dir");
            let prepared = prepare_main_command_in(&command, Some(temp_dir.path()), None, true)
                .expect("prepare PowerShell command");
            let output = std::process::Command::new(&prepared.args()[0])
                .raw_arg(win_api_wrappers::utils::CommandLine::new(prepared.args()[1..].to_vec()).to_command_line())
                .env("PSModulePath", &module_path)
                .stdin(std::process::Stdio::null())
                .output()
                .expect("run PowerShell");
            assert_eq!(output.status.code(), Some(0), "{host}: {output:?}");

            let reported = String::from_utf8_lossy(&output.stdout);
            let reported: Vec<String> = reported
                .trim()
                .split(';')
                .filter(|folder| !folder.is_empty())
                .map(str::to_lowercase)
                .collect();
            let checked: Vec<String> = super::elevated_module_folders(&command, &prepared, &elevated)
                .expect("list the module folders")
                .iter()
                .map(|folder| folder.display().to_string().to_lowercase())
                .collect();
            assert_eq!(
                checked, reported,
                "{host}: the checked folders differ from the module path"
            );
        }
    }

    // oracle: reference the module path Windows PowerShell reports in the elevated environment, which Chocolatey's host starts from
    #[test]
    fn elevated_module_folder_check_covers_the_module_path_chocolatey_starts_with() {
        let profile_parent = tempfile::tempdir().expect("create profile parent");
        let user = crate::impersonation::tests::current_process_token()
            .sid_and_attributes()
            .expect("query the token user")
            .sid;
        let elevated = super::ElevatedEnvironment::create(Some(profile_parent.path()), &user.lookup_account(None))
            .expect("build the elevated environment");
        let output = std::process::Command::new(super::trusted_windows_powershell_executable())
            .args(["-NoProfile", "-NonInteractive", "-Command", "$env:PSModulePath"])
            .env_clear()
            .envs(elevated.vars())
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run Windows PowerShell");
        assert!(output.status.success(), "{output:?}");
        let reported: Vec<String> = String::from_utf8_lossy(&output.stdout)
            .trim()
            .split(';')
            .filter(|folder| !folder.is_empty())
            .map(str::to_lowercase)
            .collect();

        let command = ["choco.exe", "install", "example"].map(str::to_owned);
        let checked: Vec<String> =
            super::elevated_module_folders(&command, &super::PreparedCommand::raw(&command), &elevated)
                .expect("list the module folders")
                .iter()
                .map(|folder| folder.display().to_string().to_lowercase())
                .collect();

        assert_eq!(checked, reported, "the checked folders differ from the module path");
    }

    // oracle: mutant refusing the Windows PowerShell modules folder Windows installs, which every elevated Windows PowerShell and Chocolatey run loads from
    #[test]
    fn windows_powershell_modules_folder_passes_the_module_folder_check() {
        let host = PathBuf::from(super::trusted_windows_powershell_executable());
        let folder = host.parent().expect("the host has a folder").join("Modules");

        crate::policy_security::verify_elevated_module_folder(&folder).expect("the Windows PowerShell modules folder");
    }

    // oracle: regression DGW-535
    #[test]
    fn a_module_folder_check_held_up_by_another_process_ends_at_its_deadline() {
        use std::time::{Duration, Instant};

        let temp = tempfile::tempdir().expect("create the temporary folder");
        // A file held with an oplock stands in for a module folder: the check's first open of it breaks the oplock and waits for an acknowledgement that never comes.
        let module_folder = temp.path().join("Modules");
        std::fs::write(&module_folder, "planted").expect("plant the file");
        let held = super::machine_temp::tests::HeldFile::new(&module_folder);
        let started = Instant::now();
        let checking = std::thread::spawn(move || {
            super::interruptible::run_interruptible(
                "test-module-folder-check",
                || "checking the module folder".to_owned(),
                &tokio_util::sync::CancellationToken::new(),
                Duration::from_secs(1),
                |_| crate::policy_security::verify_elevated_module_folder(&module_folder),
            )
        });

        let limit = Instant::now() + Duration::from_secs(10);
        while !checking.is_finished() && Instant::now() < limit {
            std::thread::sleep(Duration::from_millis(10));
        }
        let finished = checking.is_finished();
        let elapsed = started.elapsed();
        // Releasing the oplock first lets a check that ignores its deadline end, so it fails the test instead of hanging it.
        drop(held);
        let outcome = checking.join().expect("the checking thread");

        assert!(
            finished,
            "a module folder check held up by an oplock did not end within 10 seconds"
        );
        let error = outcome.expect_err("a check held up by another process must refuse the plan");
        assert!(!crate::executor::is_canceled_error(&error), "{error:#}");
        // The planted file is no folder, so a check the oplock didn't hold up fails at once, before the deadline.
        assert!(
            Duration::from_secs(1) <= elapsed,
            "the check ended after {elapsed:?}, before its deadline: {error:#}"
        );
    }

    fn plan_context(command: &[&str], elevation: Elevation) -> ExecutionContext {
        ExecutionContext {
            kill_processes: Vec::new(),
            pre_command: None,
            command: command.iter().map(|arg| (*arg).to_owned()).collect(),
            post_command: None,
            effective_user: "DOMAIN\\user".to_owned(),
            user_sid: Sid::from_well_known(WinWorldSid, None).expect("well-known Everyone SID"),
            session_id: 1,
            elevation,
            scope: None,
            token_elevation_check: TokenElevationCheck::Unchecked,
            elevated_account: ElevatedAccount::LocalSystem,
            custom_install_location: None,
            machine_installation: None,
            capture_output: false,
            cancel_token: tokio_util::sync::CancellationToken::new(),
            event_sink: None,
        }
    }

    // oracle: mutant running a plan other than an elevated Chocolatey plan as LocalSystem
    #[test]
    fn only_elevated_chocolatey_plans_run_as_local_system() {
        super::check_local_system_plan(&plan_context(
            &["choco.exe", "install", "example", "-y"],
            Elevation::Elevated,
        ))
        .expect("an elevated Chocolatey plan runs as LocalSystem");

        for (name, command, elevation) in [
            ("standard Chocolatey", ["choco.exe", "--version"], Elevation::Standard),
            ("elevated WinGet", ["winget.exe", "--version"], Elevation::Elevated),
            ("elevated PowerShell 7", ["pwsh.exe", "-Version"], Elevation::Elevated),
        ] {
            // Run through the entry point, which must refuse before it switches the account.
            let error = super::run_as_local_system(&plan_context(&command, elevation), None).expect_err(name);
            assert_eq!(
                error.to_string(),
                "only elevated Chocolatey plans run as LocalSystem",
                "{name}"
            );
        }
    }

    // oracle: regression DGW-535
    #[test]
    fn local_system_plans_with_a_custom_install_location_are_refused() {
        let mut ctx = plan_context(&["choco.exe", "install", "example", "-y"], Elevation::Elevated);
        super::check_local_system_plan(&ctx).expect("the same plan without an install location runs as LocalSystem");
        ctx.custom_install_location = Some(PathBuf::from(r"C:\Tools"));

        // `run_as_local_system` runs this check before the plan takes its turn.
        super::check_local_system_plan(&ctx).expect_err("a LocalSystem plan with a custom install location runs");
    }

    // oracle: regression DGW-535
    #[test]
    fn interactive_chocolatey_plans_never_run_as_local_system() {
        // `--not-silent` is the other spelling Chocolatey accepts for the option, and it matches option names without regard to case.
        // It runs the option whatever value follows `=` or `:`, and reads `+` as turning a boolean option on.
        for option in [
            "--notsilent",
            "--not-silent",
            "--NotSilent",
            "-notsilent",
            "/notsilent",
            "--notsilent=true",
            "/not-silent:1",
            "-notsilent+",
        ] {
            let error = super::run_as_local_system(
                &plan_context(&["choco.exe", "--version", option], Elevation::Elevated),
                None,
            )
            .expect_err(option);
            assert_eq!(
                error.to_string(),
                "interactive elevated Chocolatey operations are not supported",
                "{option}"
            );
        }
    }

    // oracle: regression DGW-535
    #[test]
    fn elevated_chocolatey_keeps_its_cache_in_the_run_profile() {
        let profile_parent = tempfile::tempdir().expect("create profile parent");
        let user = crate::impersonation::tests::current_process_token()
            .sid_and_attributes()
            .expect("query the token user")
            .sid;
        let elevated = super::ElevatedEnvironment::create(Some(profile_parent.path()), &user.lookup_account(None))
            .expect("build the elevated environment");
        let chocolatey = ["choco.exe", "install", "example", "-y"].map(str::to_owned);

        let command = super::elevated_main_command(&chocolatey, &elevated).expect("build the command");

        let cache = elevated.profile().join(r"AppData\Local\Temp\chocolatey");
        assert_eq!(command[..chocolatey.len()], chocolatey);
        assert_eq!(
            command[chocolatey.len()..],
            [format!("--cache-location={}", cache.display())]
        );

        let winget = ["winget.exe", "install", "example"].map(str::to_owned);
        assert_eq!(
            *super::elevated_main_command(&winget, &elevated).expect("build the command"),
            winget
        );
    }

    // oracle: reference .NET's Documents folder and machine `PSModulePath`, compared in the spelling `normalized_module_folder` gives
    #[test]
    fn local_system_chocolatey_plans_check_the_folders_powershell_loads_as_system() {
        let output = std::process::Command::new(super::trusted_windows_powershell_executable())
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$text = [Environment]::GetFolderPath('MyDocuments', 'DoNotVerify') + \"`n\" + [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine'); \
                 $bytes = [Text.Encoding]::UTF8.GetBytes($text); [Console]::OpenStandardOutput().Write($bytes, 0, $bytes.Length)",
            ])
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run Windows PowerShell");
        assert!(output.status.success(), "{output:?}");
        let output = String::from_utf8(output.stdout).expect("UTF-8 output");
        let (documents, machine) = output
            .split_once('\n')
            .expect("the Documents folder, then the machine value");
        let resolved = |value: &str| -> BTreeSet<String> {
            value
                .split(';')
                .map(str::trim)
                .filter(|entry| !entry.is_empty())
                .map(|entry| {
                    super::normalized_module_folder(entry)
                        .display()
                        .to_string()
                        .to_lowercase()
                })
                .collect()
        };
        let machine = resolved(machine);
        assert!(!machine.is_empty(), "the machine has no PSModulePath");
        let documents_modules = Path::new(documents)
            .join(r"WindowsPowerShell\Modules")
            .display()
            .to_string()
            .to_lowercase();

        let profile_parent = tempfile::tempdir().expect("create profile parent");
        let user = crate::impersonation::tests::current_process_token()
            .sid_and_attributes()
            .expect("query the token user")
            .sid;
        let elevated = super::ElevatedEnvironment::create(Some(profile_parent.path()), &user.lookup_account(None))
            .expect("build the elevated environment");
        let mut ctx = plan_context(&["choco.exe", "install", "example", "-y"], Elevation::Elevated);
        let prepared = super::PreparedCommand::raw(&ctx.command);
        let lowercase = |folders: Vec<PathBuf>| -> Vec<String> {
            folders
                .iter()
                .map(|folder| folder.display().to_string().to_lowercase())
                .collect()
        };

        // The broker's own Documents folder, which is SYSTEM's when the broker runs as a service.
        let local_system = lowercase(
            super::elevated_plan_module_folders(&ctx, &prepared, &elevated).expect("list the LocalSystem folders"),
        );
        assert!(
            local_system.contains(&documents_modules),
            "{documents_modules} is missing from {local_system:?}"
        );
        let unique: BTreeSet<&String> = local_system.iter().collect();
        assert_eq!(unique.len(), local_system.len(), "{local_system:?} repeats a folder");

        let system_folders = lowercase(
            super::local_system_chocolatey_module_folders(&elevated).expect("list the folders of SYSTEM's environment"),
        );
        for entry in &machine {
            assert!(
                system_folders.contains(entry),
                "{entry} is missing from {system_folders:?}"
            );
        }

        // The linked token's own folders are not SYSTEM's, so its plans keep the folders of the process value.
        ctx.elevated_account = ElevatedAccount::RequesterLinkedToken;
        let linked = lowercase(
            super::elevated_plan_module_folders(&ctx, &prepared, &elevated).expect("list the linked token folders"),
        );
        let process_value = elevated
            .var("PSModulePath")
            .expect("the elevated environment has a PSModulePath");
        assert_eq!(linked.into_iter().collect::<BTreeSet<_>>(), resolved(process_value));
    }

    // oracle: reference Microsoft's "File path formats on Windows", where `C:` without a separator names drive C's current folder, and the rule that entries not under a drive letter stay as written for the checks to refuse
    #[test]
    fn module_folder_entries_keep_a_root_separator_and_other_spellings() {
        for (entry, expected) in [
            (r"C:\", r"C:\"),
            (r"C:\Modules\", r"C:\Modules"),
            (r"\\server\share\Modules\", r"\\server\share\Modules\"),
            (r"Modules\", r"Modules\"),
        ] {
            assert_eq!(super::normalized_module_folder(entry), Path::new(expected), "{entry}");
        }
    }

    // oracle: regression DGW-535
    #[test]
    fn machine_module_folders_written_in_another_spelling_pass_the_module_folder_check() {
        let system_root = std::env::var("SystemRoot").expect("SystemRoot is set");
        let profile_parent = tempfile::tempdir().expect("create profile parent");
        let user = crate::impersonation::tests::current_process_token()
            .sid_and_attributes()
            .expect("query the token user")
            .sid;
        let mut elevated = super::ElevatedEnvironment::create(Some(profile_parent.path()), &user.lookup_account(None))
            .expect("build the elevated environment");
        let command = vec!["choco.exe".to_owned(), "install".to_owned(), "example".to_owned()];
        let prepared = super::PreparedCommand::raw(&command);
        for written in [
            format!(r"{system_root}\System32\WindowsPowerShell\v1.0\Modules\"),
            format!(r"{system_root}\\System32\WindowsPowerShell\\v1.0\Modules"),
            format!(r"{system_root}/System32/WindowsPowerShell/v1.0/Modules"),
            format!(r"{system_root}\System32\WindowsPowerShell\v1.0\..\v1.0\Modules"),
        ] {
            crate::policy_security::verify_elevated_module_folder(Path::new(&written))
                .expect_err("the check refuses a spelling Windows resolves to another path");

            let folders = super::chocolatey_module_folders(
                Path::new(r"C:\Documents"),
                &[super::RegistryString {
                    value: written.clone(),
                    expandable: false,
                }],
                &HashMap::new(),
            );

            crate::policy_security::verify_elevated_module_folder(&folders[1])
                .unwrap_or_else(|error| panic!("{written}: {error:#}"));

            // The process value carries the machine entries as written too.
            elevated.set_var("PSModulePath", &written);
            let folders =
                super::elevated_module_folders(&command, &prepared, &elevated).expect("list the process value folders");
            crate::policy_security::verify_elevated_module_folder(&folders[0])
                .unwrap_or_else(|error| panic!("process value {written}: {error:#}"));
        }
    }

    // oracle: reference .NET `RegistryKey.GetValue`, through which Chocolatey reads the values and expands only `REG_EXPAND_SZ` ones against its environment
    #[test]
    fn chocolatey_module_folders_follow_each_registry_value() {
        let vars = HashMap::from([("ProgramFiles".to_owned(), r"C:\Program Files".to_owned())]);
        let values = [
            super::RegistryString {
                value: r"%ProgramFiles%\Contoso\Modules; ;\\server\share\Modules".to_owned(),
                expandable: true,
            },
            super::RegistryString {
                value: r"%ProgramFiles%\Fabrikam\Modules;".to_owned(),
                expandable: false,
            },
        ];

        let folders = super::chocolatey_module_folders(Path::new(r"C:\Users\Documents"), &values, &vars);

        assert_eq!(
            folders,
            [
                r"C:\Users\Documents\WindowsPowerShell\Modules",
                r"C:\Program Files\Contoso\Modules",
                r"\\server\share\Modules",
                r"%ProgramFiles%\Fabrikam\Modules",
            ]
            .map(PathBuf::from)
        );
    }

    /// Runs an elevated Chocolatey plan as LocalSystem from session 0, as the broker does once it has the requester's linked token.
    ///
    /// CI prepares the runner first: it sets `BROKER_E2E_USER_VARIABLE` and a user module folder in the logged-on user's `HKCU\Environment`, shows that a Chocolatey run as that user sees both, and publishes a probe package whose script reports what it sees.
    /// The probe's script also starts a nested Chocolatey run of a second package, whose script reports the cache folder that run uses.
    /// The plan also kills a process the user runs, while a process of the same name in session 0 must survive.
    // oracle: reference the identity, session and environment the package script of a Chocolatey run reports, and Windows' own process list
    #[test]
    #[ignore = "requires LocalSystem in session 0, a logged-on user and the probe package CI publishes"]
    fn local_system_runs_an_elevated_chocolatey_plan_in_session_0() {
        use std::time::{Duration, Instant};

        use win_api_wrappers::security::privilege;
        use win_api_wrappers::token::Token;
        use win_api_wrappers::wts;
        use windows::Win32::Security::TOKEN_QUERY;

        use super::privileges::SharedPrivileges;
        use super::token::{detect_running_as_system, duplicate_as_primary, user_session_token};

        assert!(detect_running_as_system(), "this test must run as LocalSystem");
        let own_session = Process::current_process()
            .token(TOKEN_QUERY)
            .expect("open process token")
            .session_id()
            .expect("query own session id");
        assert_eq!(own_session, 0, "this test must run in session 0, as the service does");
        let source = std::env::var("BROKER_E2E_CHOCOLATEY_SOURCE").expect("BROKER_E2E_CHOCOLATEY_SOURCE is set");
        let package = std::env::var("BROKER_E2E_CHOCOLATEY_PACKAGE").expect("BROKER_E2E_CHOCOLATEY_PACKAGE is set");

        // These are the privileges `execute_as_system` enables.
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

        // A process the requester runs in their session, and one of the same name in session 0.
        // The runner's user has a full administrator token, and an elevated process must start from a folder only administrators can change.
        let system_root = std::env::var("SystemRoot").expect("SystemRoot is set");
        let program_data = std::env::var("ProgramData").expect("ProgramData is set");
        let victim_folder = Path::new(&program_data).join(format!("broker-e2e-victim-{}", uuid::Uuid::new_v4()));
        let descriptor = super::OwnedSecurityDescriptor::from_sddl("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
            .expect("build the folder security descriptor");
        super::elevated_env::create_directory_with_security_descriptor(&victim_folder, &descriptor)
            .expect("create the victim folder");
        let victim_name = "broker-e2e-victim.exe";
        let victim = victim_folder.join(victim_name);
        std::fs::copy(format!(r"{system_root}\System32\PING.EXE"), &victim).expect("copy ping");
        let victim_command = vec![
            victim.display().to_string(),
            "-n".to_owned(),
            "300".to_owned(),
            "127.0.0.1".to_owned(),
        ];
        let mut decoy = std::process::Command::new(&victim)
            .args(&victim_command[1..])
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("start the session 0 process");
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let victim_cancel = tokio_util::sync::CancellationToken::new();
        let user_process = {
            let user_sid = user_sid.clone();
            let victim_cancel = victim_cancel.clone();
            std::thread::spawn(move || {
                let session_token = user_session_token(session_id, &user_sid).expect("session token");
                let mut token = duplicate_as_primary(&session_token).expect("duplicate as primary");
                token.set_session_id(session_id).expect("set token session");
                let elevated = token.is_elevated().expect("query token elevation").then(|| {
                    super::ElevatedEnvironment::create(None, &user_sid.lookup_account(None))
                        .expect("elevated environment")
                });
                let started: crate::executor::ProcessStartedCallback = std::sync::Arc::new(move |_| {
                    let _ = started_tx.send(());
                });
                super::create_process(
                    &token,
                    &victim_command,
                    session_id,
                    super::OutputCapture::disabled(),
                    elevated
                        .as_ref()
                        .map_or(super::ChildEnvironment::User, super::ChildEnvironment::Elevated),
                    Some(started),
                    Some(&victim_cancel),
                    None,
                )
                .map(|output| output.exit_code)
            })
        };
        if started_rx.recv_timeout(Duration::from_secs(60)).is_err() {
            victim_cancel.cancel();
            let _ = decoy.kill();
            panic!("the user's process did not start: {:?}", user_process.join());
        }

        let ctx = ExecutionContext {
            kill_processes: vec![victim_name.to_owned()],
            pre_command: None,
            command: [
                "choco.exe",
                "install",
                &package,
                "-y",
                "--no-progress",
                "--source",
                &source,
            ]
            .map(str::to_owned)
            .to_vec(),
            post_command: None,
            effective_user: "requester".to_owned(),
            user_sid,
            session_id,
            elevation: Elevation::Elevated,
            scope: Some(Scope::Machine),
            token_elevation_check: TokenElevationCheck::Unchecked,
            elevated_account: ElevatedAccount::LocalSystem,
            custom_install_location: None,
            machine_installation: None,
            capture_output: true,
            cancel_token: tokio_util::sync::CancellationToken::new(),
            event_sink: None,
        };
        let output = super::run_as_local_system(&ctx, None);

        let deadline = Instant::now() + Duration::from_secs(30);
        while !user_process.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        let user_process_killed = user_process.is_finished();
        victim_cancel.cancel();
        let user_process_exit = user_process.join().expect("join the user's process");
        let decoy_survived = decoy.try_wait().expect("query the session 0 process").is_none();
        let _ = decoy.kill();
        let _ = decoy.wait();
        let _ = std::fs::remove_dir_all(&victim_folder);

        let output = output.expect("run the plan as LocalSystem");
        assert_eq!(output.exit_code, 0, "Chocolatey failed: {}", output.stdout);
        assert!(
            user_process_killed,
            "the plan did not kill the requester's process: {user_process_exit:?}"
        );
        assert!(
            decoy_survived,
            "the plan killed a process outside the requester's session"
        );

        let reported = |key: &str| {
            output
                .stdout
                .lines()
                .find_map(|line| line.trim().strip_prefix("BROKER_E2E ")?.strip_prefix(key))
                .unwrap_or_else(|| panic!("the package script did not report {key}: {}", output.stdout))
                .to_owned()
        };
        assert_eq!(reported("identity="), r"NT AUTHORITY\SYSTEM");
        assert_eq!(reported("session="), "0");
        assert_eq!(reported("user-variable="), "");
        assert_eq!(reported("user-module="), "False");
        assert_eq!(reported("refreshed-user-variable="), "");
        // The requester would get `WRITE_DAC` on what the run creates if the run's token made them the default owner.
        let owner = reported("created-owner=");
        assert!(
            ["S-1-5-18", "S-1-5-32-544"].contains(&owner.as_str()),
            "a file the plan created is owned by {owner}, not SYSTEM or Administrators"
        );
        let profile_prefix = std::env::temp_dir()
            .join("devolutions-broker-profile-")
            .display()
            .to_string()
            .to_lowercase();
        for key in ["temp=", "refreshed-temp="] {
            let temp = reported(key);
            assert!(
                temp.to_lowercase().starts_with(&profile_prefix)
                    && temp.to_lowercase().contains(r"\appdata\local\temp"),
                "{key}{temp} is not in the run's profile"
            );
        }
        // A nested run gets no `--cache-location`, so it uses the machine `TEMP`'s `chocolatey`, which the broker secures; the CI script checks that folder after the plan.
        // oracle: regression DGW-535
        let nested_cache = reported("nested-temp=");
        assert_eq!(
            nested_cache.trim_end_matches('\\').to_lowercase(),
            format!(r"{system_root}\Temp\chocolatey").to_lowercase(),
            "the nested Chocolatey run doesn't use the machine TEMP's chocolatey folder"
        );

        // A second plan secures the cleanup folders again, and its Chocolatey run, whose cleanup can't delete them, still succeeds.
        let mut command = ctx.command.clone();
        command.push("--force".to_owned());
        let again = ExecutionContext {
            kill_processes: Vec::new(),
            command,
            ..ctx
        };
        let second = super::run_as_local_system(&again, None).expect("run a second plan as LocalSystem");
        assert_eq!(
            second.exit_code, 0,
            "the second Chocolatey run failed: {}",
            second.stdout
        );
        assert!(
            second.stdout.contains("BROKER_E2E identity="),
            "the second Chocolatey run didn't reinstall the package: {}",
            second.stdout
        );
    }

    // oracle: reference .NET `Microsoft.Win32.Registry`, read without expansion
    #[test]
    fn registry_strings_are_read_as_written() {
        use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;

        let key = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
        let output = std::process::Command::new(super::trusted_windows_powershell_executable())
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!(
                    "$key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('{key}'); \
                     $text = [string]$key.GetValueKind('Path') + \"`r`n\" + $key.GetValue('Path', $null, 'DoNotExpandEnvironmentNames'); \
                     $bytes = [Text.Encoding]::UTF8.GetBytes($text); [Console]::OpenStandardOutput().Write($bytes, 0, $bytes.Length)"
                ),
            ])
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run Windows PowerShell");
        assert!(output.status.success(), "{output:?}");
        let reported = String::from_utf8(output.stdout).expect("UTF-8 output");
        let (kind, value) = reported.split_once("\r\n").expect("kind and value");

        let read = super::registry_string(HKEY_LOCAL_MACHINE, key, "Path")
            .expect("read the value")
            .expect("the value exists");
        assert_eq!(read.value, value);
        assert_eq!(read.expandable, kind == "ExpandString");

        assert!(
            super::registry_string(HKEY_LOCAL_MACHINE, key, "DevolutionsBrokerMissingValue")
                .expect("read a missing value")
                .is_none()
        );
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
        let command = super::prepare_winget_command(&manager_exit_probe(), Some(temp_dir.path()), None, false)
            .expect("prepare WinGet batch");
        assert_batch_preserves_manager_exit(&command);
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn winget_batch_reports_failure_when_the_manager_cannot_start() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let missing = temp_dir.path().join("missing-winget.exe");
        let command =
            super::prepare_winget_command(&[missing.display().to_string()], Some(temp_dir.path()), None, false)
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

    // oracle: regression #2325
    #[test]
    fn elevated_winget_starts_without_an_intermediate_launcher() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let command = [r"C:\Program Files\WindowsApps\AppInstaller\winget.exe", "--version"].map(str::to_owned);
        let prepared = prepare_main_command_in(&command, Some(temp_dir.path()), None, true).expect("prepare WinGet");
        assert_eq!(prepared.args(), command);
    }

    // oracle: mutant direct launch omits the broker's argument validation
    #[test]
    fn elevated_winget_rejects_batch_metacharacters_without_a_shell() {
        let command = ["winget.exe", "install", "--id", "Vendor&Package"].map(str::to_owned);
        assert!(prepare_main_command_in(&command, None, None, true).is_err());
    }

    // oracle: regression #2325
    #[test]
    #[ignore = "requires LocalSystem and a logged-on administrator with App Installer and the WinGet alias"]
    fn service_launches_elevated_winget_with_a_private_profile() {
        use win_api_wrappers::security::privilege;
        use win_api_wrappers::token::Token;
        use win_api_wrappers::wts;

        assert!(super::detect_running_as_system(), "this test must run as LocalSystem");
        let mut ctx = plan_context(&["winget.exe", "--version"], Elevation::Elevated);
        ctx.session_id = wts::get_sessions()
            .expect("enumerate sessions")
            .iter()
            .find(|session| session.session_id != 0 && session.state == wts::WTSConnectState::Active)
            .map(|session| session.session_id)
            .expect("no user is logged on to an active session");
        ctx.user_sid = {
            let _privileges = super::SharedPrivileges::acquire(&[privilege::SE_TCB_NAME]).expect("enable TCB");
            Token::for_session(ctx.session_id)
                .expect("query the session's user token")
                .sid_and_attributes()
                .expect("query the session's user")
                .sid
        };
        ctx.elevated_account = ElevatedAccount::RequesterLinkedToken;
        ctx.token_elevation_check = TokenElevationCheck::Exact;
        ctx.capture_output = true;

        let version = super::execute_as_system(&ctx, None).expect("run WinGet");
        assert_eq!(version.exit_code, 0, "{}", version.stdout);
        assert!(version.stdout.trim().starts_with('v'));

        // The direct launch no longer runs chcp. Check captured output beyond ASCII as well.
        let invalid_option = "--Grüße-東京";
        ctx.command[1] = invalid_option.to_owned();
        let error = super::execute_as_system(&ctx, None).expect("run WinGet with an invalid option");
        assert_eq!(error.exit_code.cast_unsigned(), 0x8A15_0002, "{}", error.stdout);
        assert!(error.stdout.contains(invalid_option), "{}", error.stdout);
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

    // oracle: reference cmd.exe, which runs the generated line
    #[test]
    fn batch_change_directory_enters_the_folder_or_ends_the_script() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let folder = temp_dir.path().join("100%");
        std::fs::create_dir(&folder).expect("create folder");
        let run = |target: &Path| {
            let mut script = String::new();
            super::append_batch_change_directory(&mut script, &target.display().to_string())
                .expect("append change directory");
            script.push_str("\r\ncd\r\nexit /b 7\r\n");
            let batch = temp_dir.path().join("change-directory.bat");
            std::fs::write(&batch, script).expect("write script");
            std::process::Command::new(trusted_system32_executable("cmd.exe"))
                .args(["/D", "/Q", "/C"])
                .arg(&batch)
                .output()
                .expect("run cmd.exe")
        };

        let output = run(&folder);
        assert_eq!(output.status.code(), Some(7));
        assert!(
            crate::policy_security::windows_paths_equal(
                Path::new(String::from_utf8_lossy(&output.stdout).trim()),
                &folder
            ),
            "{output:?}"
        );

        let output = run(&temp_dir.path().join("missing"));
        assert_eq!(output.status.code(), Some(1), "{output:?}");

        for path in ["C:\\Tools\\\"x\"", "C:\\Tools\r\nx", "C:\\Tools\0"] {
            super::append_batch_change_directory(&mut String::new(), path).expect_err(path);
        }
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
    pub(super) fn read_file_dacl_sddl(path: &Path) -> String {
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
            elevated_account: ElevatedAccount::RequesterLinkedToken,
            custom_install_location: None,
            machine_installation: None,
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
        let name = account_display_name(&super::RequesterAccount::new(&system)).expect("look up SYSTEM");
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
            elevated_account: ElevatedAccount::RequesterLinkedToken,
            custom_install_location: None,
            machine_installation: None,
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
            elevated_account: ElevatedAccount::RequesterLinkedToken,
            custom_install_location: None,
            machine_installation: None,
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
            elevated_account: ElevatedAccount::RequesterLinkedToken,
            custom_install_location: None,
            machine_installation: None,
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
            elevated_account: ElevatedAccount::RequesterLinkedToken,
            custom_install_location: None,
            machine_installation: None,
            capture_output: false,
            cancel_token: tokio_util::sync::CancellationToken::new(),
            event_sink: None,
        };

        let error = run_plan(
            &token,
            &ctx,
            session_id,
            &super::RequesterAccount::new(&ctx.user_sid),
            None,
        )
        .expect_err("mismatched token must be rejected");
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
            elevated_account: ElevatedAccount::RequesterLinkedToken,
            custom_install_location: None,
            machine_installation: None,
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
            elevated_account: ElevatedAccount::RequesterLinkedToken,
            custom_install_location: None,
            machine_installation: None,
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

    // oracle: regression DGW-509
    #[test]
    fn chocolatey_http_cache_created_by_a_user_is_refused() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        // The long path, so the folder's resolved path matches and its own security is what gets checked.
        let canonical = std::fs::canonicalize(temp_dir.path()).expect("resolve the temp dir");
        let program_data = PathBuf::from(
            canonical
                .to_str()
                .expect("temp dir path is valid Unicode")
                .trim_start_matches(r"\\?\"),
        );
        std::fs::create_dir(program_data.join("ChocolateyHttpCache")).expect("create the cache folder as a user");

        let error = super::ensure_chocolatey_http_cache(&program_data)
            .expect_err("a cache folder a user created must be refused");

        let message = format!("{error:#}");
        assert!(
            message.contains("Chocolatey HTTP cache folder") && message.contains("is writable by non-administrators"),
            "{message}"
        );
    }

    // oracle: reference the DACL Chocolatey 2.7.4 gives `ProgramData\ChocolateyHttpCache`
    #[test]
    fn missing_chocolatey_http_cache_is_created_for_administrators() {
        let program_data = tempfile::tempdir().expect("create temp dir");

        // Verification fails because the test user owns what it creates; the folder's DACL is what matters here.
        let _ = super::ensure_chocolatey_http_cache(program_data.path());

        let dacl = read_file_dacl_sddl(&program_data.path().join("ChocolateyHttpCache"));
        assert_eq!(
            dacl.strip_prefix("D:P"),
            Some("(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)")
        );
    }
}
