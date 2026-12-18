//! Module in charge of elevating tokens.

mod local_admin_elevator;
mod virtual_account_elevator;

use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::LazyLock;

use anyhow::{Context as _, Result};
use devolutions_pedm_shared::policy::{ElevationMethod, ElevationRequest, ElevationResult};
use local_admin_elevator::LocalAdminElevator;
use virtual_account_elevator::VirtualAccountElevator;
use win_api_wrappers::Error;
use win_api_wrappers::process::{ProcessInformation, StartupInfo};
use win_api_wrappers::raw::Win32::Foundation::{ERROR_ACCESS_DISABLED_BY_POLICY, ERROR_INVALID_PARAMETER, LUID};
use win_api_wrappers::raw::Win32::System::Threading::PROCESS_CREATION_FLAGS;
use win_api_wrappers::security::privilege::{self, SharedPrivileges};
use win_api_wrappers::token::{Token, TokenElevationType, TokenSecurityAttribute, TokenSecurityAttributeValues};
use win_api_wrappers::undoc::{TOKEN_SECURITY_ATTRIBUTE_FLAG, TOKEN_SECURITY_ATTRIBUTE_OPERATION};
use win_api_wrappers::utils::{CommandLine, environment_block};

use crate::db::DbHandle;
use crate::log;
use crate::policy::{self, Policy, application_from_path};
use crate::utils::start_process;

static LOCAL_ADMIN_ELEVATOR: LazyLock<LocalAdminElevator> = LazyLock::new(|| {
    LocalAdminElevator::new(
        b"DevoPEDM",
        LUID {
            HighPart: 0,
            LowPart: 0x1337,
        },
    )
});

static VIRTUAL_ACCOUNT_ELEVATOR: LazyLock<VirtualAccountElevator> =
    LazyLock::new(|| VirtualAccountElevator::new("_DEPM".to_owned(), 99));

trait Elevator {
    fn elevate_token(&self, token: &Token) -> Result<Token>;
}

fn elevator(method: ElevationMethod) -> &'static dyn Elevator {
    match method {
        ElevationMethod::LocalAdmin => &*LOCAL_ADMIN_ELEVATOR,
        ElevationMethod::VirtualAccount => &*VIRTUAL_ACCOUNT_ELEVATOR,
    }
}

fn elevate_token(policy: &Policy, token: &Token) -> Result<Token> {
    match token.elevation_type()? {
        TokenElevationType::Default => {
            let elevation_method = policy
                .profile
                .as_ref()
                .ok_or_else(|| Error::from_win32(ERROR_ACCESS_DISABLED_BY_POLICY))?
                .elevation_method;
            elevator(elevation_method).elevate_token(token)
        }
        TokenElevationType::Full => token.try_clone(),
        TokenElevationType::Limited => token.linked_token(),
    }
}

fn validate_elevation(
    db_handle: &DbHandle,
    policy: &Policy,
    client_token: &Token,
    client_pid: u32,
    executable_path: Option<&Path>,
    command_line: Option<&CommandLine>,
    working_directory: Option<&Path>,
) -> Result<()> {
    let asker = policy::application_from_process(client_pid)?;
    let working_directory = working_directory
        .unwrap_or(asker.working_directory.as_path())
        .to_owned();

    let (executable_path, command_line) = match (executable_path, command_line) {
        (None, None) => Err(Error::from_win32(ERROR_INVALID_PARAMETER)),
        (None, Some(command_line)) => Ok::<_, Error>((
            command_line
                .args()
                .first()
                .and_then(|x| PathBuf::from_str(x).ok())
                .ok_or_else(|| Error::from_win32(ERROR_INVALID_PARAMETER))?,
            command_line.clone(),
        )),
        (Some(executable_path), None) => Ok((
            executable_path.to_owned(),
            CommandLine::new(vec![
                executable_path
                    .to_str()
                    .ok_or_else(|| Error::from_win32(ERROR_INVALID_PARAMETER))?
                    .to_owned(),
            ]),
        )),
        (Some(executable_path), Some(command_line)) => Ok((executable_path.to_owned(), command_line.clone())),
    }?;

    let target = application_from_path(executable_path, command_line, working_directory, asker.user.clone())?;

    let req = ElevationRequest::new(asker, target);

    let validation = policy.validate(client_token.session_id()?, &req);

    let elevation_result = ElevationResult {
        request: req,
        successful: validation.is_ok(),
    };

    log::log_elevation(db_handle, elevation_result);

    validation
}

#[expect(
    clippy::too_many_arguments,
    reason = "refactoring into a structure is not worth the effort"
)]
pub(crate) fn try_start_elevated(
    db_handle: &DbHandle,
    policy: &Policy,
    client_token: &Token,
    client_pid: u32,
    executable_path: Option<&Path>,
    command_line: Option<&CommandLine>,
    creation_flags: PROCESS_CREATION_FLAGS,
    current_directory: Option<&Path>,
    startup_info: &mut StartupInfo,
) -> Result<ProcessInformation> {
    validate_elevation(
        db_handle,
        policy,
        client_token,
        client_pid,
        executable_path,
        command_line,
        current_directory,
    )?;

    let elevation = elevate_and_tag(|| elevate_token(policy, client_token))?;

    // Build environment with client token, as admin token might be Virtual Account.
    let environment = environment_block(Some(client_token), false)?;

    start_process(
        &elevation,
        executable_path,
        command_line,
        false,
        creation_flags,
        Some(&environment),
        current_directory,
        startup_info,
    )
}

/// Elevates with `elevate`, then duplicates the result for impersonation and tags it as started by PEDM.
///
/// Setting a token's session ID, getting a usable linked token and adding a security attribute all need SeTcbPrivilege
/// enabled on the process token, so the guard covers every step rather than rely on the service account enabling it by default.
fn elevate_and_tag(elevate: impl FnOnce() -> Result<Token>) -> Result<Token> {
    // UNTESTED: the guard must be taken before `elevate()`, which gets a UAC administrator's linked token: without
    // SeTcbPrivilege that token is identification-level and cannot be duplicated. When changing this, elevate a split-token
    // administrator as LocalSystem with SeTcbPrivilege disabled.
    let _tcb = SharedPrivileges::acquire(&[privilege::SE_TCB_NAME]).context("enable SeTcbPrivilege")?;

    let mut elevation = elevate()?.duplicate_impersonation()?;

    let attribute = TokenSecurityAttribute {
        name: win_api_wrappers::str::u16cstr!("PEDM_TAGGED").to_owned(),
        flags: TOKEN_SECURITY_ATTRIBUTE_FLAG(0),
        values: TokenSecurityAttributeValues::Uint64(vec![0x1337, 1337]),
    };

    elevation.apply_security_attribute(
        TOKEN_SECURITY_ATTRIBUTE_OPERATION::TOKEN_SECURITY_ATTRIBUTE_OPERATION_ADD,
        &attribute,
    )?;

    Ok(elevation)
}
