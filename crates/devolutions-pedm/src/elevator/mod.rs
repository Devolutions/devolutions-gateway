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
    // Taken before `elevate()`, which gets a UAC administrator's linked token: without SeTcbPrivilege that token is
    // identification-level and cannot be duplicated.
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

/// These tests need LocalSystem and a user logged on to an active session.
/// They change SeTcbPrivilege on the process token, so they must run on one thread.
/// The CI step `Run PEDM elevation tests as LocalSystem` in `.github/workflows/ci.yml` runs them with PsExec.
#[cfg(test)]
mod tests {
    use win_api_wrappers::handle::HandleWrapper as _;
    use win_api_wrappers::process::Process;
    use win_api_wrappers::raw::Win32::Security;
    use win_api_wrappers::wts;

    use super::*;

    fn tcb_luid() -> LUID {
        privilege::lookup_privilege_value(None, privilege::SE_TCB_NAME).expect("look up SeTcbPrivilege")
    }

    fn process_tcb_enabled() -> bool {
        let tcb = tcb_luid();

        Process::current_process()
            .token(Security::TOKEN_QUERY)
            .expect("open the process token")
            .privileges()
            .expect("query the process token privileges")
            .as_slice()
            .iter()
            .any(|held| held.Luid == tcb && held.Attributes.0 & Security::SE_PRIVILEGE_ENABLED.0 != 0)
    }

    /// Changes SeTcbPrivilege behind the guards' back, as code outside this repository's wrappers could.
    fn set_process_tcb(enabled: bool) {
        let token = Process::current_process()
            .token(Security::TOKEN_ADJUST_PRIVILEGES | Security::TOKEN_QUERY)
            .expect("open the process token");

        let privileges = Security::TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [Security::LUID_AND_ATTRIBUTES {
                Luid: tcb_luid(),
                Attributes: if enabled {
                    Security::SE_PRIVILEGE_ENABLED
                } else {
                    Security::TOKEN_PRIVILEGES_ATTRIBUTES(0)
                },
            }],
        };

        // SAFETY: `privileges` announces the one element it holds, and the token is open with TOKEN_ADJUST_PRIVILEGES.
        unsafe {
            Security::AdjustTokenPrivileges(token.handle().raw(), false, Some(&raw const privileges), 0, None, None)
        }
        .expect("adjust SeTcbPrivilege");

        assert_eq!(process_tcb_enabled(), enabled);
    }

    /// Keeps SeTcbPrivilege disabled on the process token, and enables it again on drop for the next test.
    struct TcbDisabled;

    impl TcbDisabled {
        fn new() -> Self {
            set_process_tcb(false);
            Self
        }
    }

    impl Drop for TcbDisabled {
        fn drop(&mut self) {
            set_process_tcb(true);
        }
    }

    /// Gets the token of the user logged on to the active session under a guard, as the session manager does.
    fn session_user_token() -> Token {
        let _tcb = SharedPrivileges::acquire(&[privilege::SE_TCB_NAME]).expect("enable SeTcbPrivilege");

        let session_id = wts::get_sessions()
            .expect("enumerate WTS sessions")
            .iter()
            .find(|session| session.session_id != 0 && session.state == wts::WTSConnectState::Active)
            .map(|session| session.session_id)
            .expect("no active user session");

        Token::for_session(session_id).expect("query the session user token")
    }

    #[track_caller]
    fn assert_elevated_in_session_of(elevated: &Token, user: &Token) {
        assert!(elevated.is_elevated().expect("query the token elevation"));
        assert_eq!(
            elevated.session_id().expect("query the elevated token session"),
            user.session_id().expect("query the user token session")
        );
    }

    // oracle: regression DGW-582
    #[test]
    #[ignore = "requires LocalSystem and a user logged on to an active session"]
    fn local_system_elevates_as_local_admin() {
        let user_token = session_user_token();
        assert!(
            process_tcb_enabled(),
            "the guard must leave SeTcbPrivilege enabled, as LocalSystem has it"
        );

        let _disabled = TcbDisabled::new();
        let elevator = elevator(ElevationMethod::LocalAdmin);

        let admin_token = elevator
            .elevate_token(&user_token)
            .expect("elevate the session user token");
        assert_elevated_in_session_of(&admin_token, &user_token);

        // The elevator's guard put the privilege back off, so the steps after the elevator must enable it themselves too.
        assert!(!process_tcb_enabled());
        let tagged = elevate_and_tag(|| elevator.elevate_token(&user_token)).expect("elevate and tag the token");
        assert_elevated_in_session_of(&tagged, &user_token);
    }

    // oracle: spec https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-token_linked_token
    #[test]
    #[ignore = "requires LocalSystem and a UAC administrator logged on to an active session"]
    fn local_system_elevates_a_split_token_administrator() {
        let user_token = session_user_token();
        assert!(
            matches!(
                user_token.elevation_type().expect("query the token elevation type"),
                TokenElevationType::Limited
            ),
            "the test needs the session user to be an administrator with a filtered token"
        );

        let _disabled = TcbDisabled::new();

        let tagged = elevate_and_tag(|| user_token.linked_token()).expect("elevate and tag the linked token");
        assert_elevated_in_session_of(&tagged, &user_token);
    }

    // oracle: regression DGW-582
    #[test]
    #[ignore = "requires LocalSystem and a user logged on to an active session, and leaves a virtual account profile"]
    fn local_system_elevates_as_virtual_account() {
        let user_token = session_user_token();

        let _disabled = TcbDisabled::new();
        let elevator = elevator(ElevationMethod::VirtualAccount);

        let admin_token = elevator
            .elevate_token(&user_token)
            .expect("elevate the session user token");
        assert_elevated_in_session_of(&admin_token, &user_token);

        // The second elevation takes the cached virtual account, and still sets the session ID on its own copy.
        assert!(!process_tcb_enabled());
        let tagged = elevate_and_tag(|| elevator.elevate_token(&user_token)).expect("elevate and tag the token");
        assert_elevated_in_session_of(&tagged, &user_token);
    }
}
