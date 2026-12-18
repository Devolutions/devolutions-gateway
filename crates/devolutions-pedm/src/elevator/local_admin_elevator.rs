//! Elevator in charge of local admin elevation.
//!
//! This works without ever adding the target user to the administrator group.
//! A token is manually created using `NtCreateToken`, and the administrator group is specified.
//! This has the advantage of granting the user a token for admin purposes we can control without a timespan where the user
//! is free to do what they want in the admin group.

use anyhow::Context as _;
use win_api_wrappers::identity::sid::{Sid, SidAndAttributes};
use win_api_wrappers::raw::Win32::Foundation::LUID;
use win_api_wrappers::raw::Win32::Security;
use win_api_wrappers::raw::Win32::System::SystemServices;
use win_api_wrappers::security::privilege::{self, DEFAULT_ADMIN_PRIVILEGES, SharedPrivileges};
use win_api_wrappers::token::Token;

use crate::elevator::Elevator;

pub(crate) struct LocalAdminElevator {
    source: Security::TOKEN_SOURCE,
}

impl LocalAdminElevator {
    pub(crate) fn new(source_name: &[u8; 8], source_identifier: LUID) -> Self {
        let mut source = Security::TOKEN_SOURCE {
            SourceIdentifier: source_identifier,
            ..Default::default()
        };

        // Wrapping is what we want.
        #[expect(clippy::cast_possible_wrap)]
        source
            .SourceName
            .iter_mut()
            .zip(source_name.iter())
            .for_each(|(x, y)| *x = *y as i8);

        Self { source }
    }
}

impl Elevator for LocalAdminElevator {
    fn elevate_token(&self, token: &Token) -> anyhow::Result<Token> {
        let stats = token.statistics().context("fetch token status")?;

        let owner_sid = Sid::from_well_known(Security::WinBuiltinAdministratorsSid, None)?;

        let mut groups = token.groups().context("fetch token groups")?;

        groups.push(SidAndAttributes {
            sid: Sid::from_well_known(Security::WinLocalAccountAndAdministratorSid, None)?,
            attributes: (SystemServices::SE_GROUP_ENABLED
                | SystemServices::SE_GROUP_ENABLED_BY_DEFAULT
                | SystemServices::SE_GROUP_MANDATORY) as u32,
        });

        groups.push(SidAndAttributes {
            sid: owner_sid.clone(),
            attributes: (SystemServices::SE_GROUP_ENABLED
                | SystemServices::SE_GROUP_ENABLED_BY_DEFAULT
                | SystemServices::SE_GROUP_MANDATORY
                | SystemServices::SE_GROUP_OWNER) as u32,
        });

        groups.push(SidAndAttributes {
            sid: Sid::from_well_known(Security::WinHighLabelSid, None)?,
            attributes: (SystemServices::SE_GROUP_ENABLED
                | SystemServices::SE_GROUP_ENABLED_BY_DEFAULT
                | SystemServices::SE_GROUP_MANDATORY) as u32,
        });

        let mut admin_token = Token::create_token(
            &stats.AuthenticationId,
            stats.ExpirationTime,
            &token.sid_and_attributes()?,
            &groups,
            &DEFAULT_ADMIN_PRIVILEGES,
            &owner_sid,
            &token.primary_group()?,
            token.default_dacl()?.as_ref(),
            &self.source,
        )
        .context("create token")?;

        // Setting a token's session ID requires SeTcbPrivilege enabled on the process token.
        // Take it explicitly rather than rely on the service account enabling it by default.
        let _tcb = SharedPrivileges::acquire(&[privilege::SE_TCB_NAME]).context("enable SeTcbPrivilege")?;

        admin_token
            .set_session_id(token.session_id()?)
            .context("set session ID on admin token")?;

        admin_token
            .set_mandatory_policy(token.mandatory_policy()?)
            .context("set mandatory policy on admin token")?;

        Ok(admin_token)
    }
}

#[cfg(test)]
mod tests {
    use win_api_wrappers::process::Process;
    use win_api_wrappers::token::TokenPrivilegesAdjustment;
    use win_api_wrappers::wts;

    use super::*;

    fn process_tcb_enabled() -> bool {
        let tcb = privilege::lookup_privilege_value(None, privilege::SE_TCB_NAME).expect("look up SeTcbPrivilege");

        Process::current_process()
            .token(Security::TOKEN_QUERY)
            .expect("open the process token")
            .privileges()
            .expect("query the process token privileges")
            .as_slice()
            .iter()
            .any(|held| held.Luid == tcb && held.Attributes.0 & Security::SE_PRIVILEGE_ENABLED.0 != 0)
    }

    /// Requires LocalSystem and a user logged on to an active session.
    /// The CI step `Run PEDM elevation test as LocalSystem` in `.github/workflows/ci.yml` runs it with PsExec.
    // oracle: regression DGW-582
    #[test]
    #[ignore = "requires LocalSystem and a user logged on to an active session"]
    fn local_system_elevates_a_session_user_after_a_tcb_guard_drops() {
        // As the session manager does before PEDM gets a request, take the session user's token under a guard, then drop the guard.
        let user_token = {
            let _tcb = SharedPrivileges::acquire(&[privilege::SE_TCB_NAME]).expect("enable SeTcbPrivilege");
            let session_id = wts::get_sessions()
                .expect("enumerate WTS sessions")
                .iter()
                .find(|session| session.session_id != 0 && session.state == wts::WTSConnectState::Active)
                .map(|session| session.session_id)
                .expect("no active user session");
            Token::for_session(session_id).expect("query the session user token")
        };

        assert!(
            process_tcb_enabled(),
            "the guard must leave SeTcbPrivilege enabled, as LocalSystem has it"
        );

        // Code outside the guard may still turn the privilege off: the elevator must enable it itself.
        let tcb = privilege::lookup_privilege_value(None, privilege::SE_TCB_NAME).expect("look up SeTcbPrivilege");
        Process::current_process()
            .token(Security::TOKEN_ADJUST_PRIVILEGES | Security::TOKEN_QUERY)
            .expect("open the process token")
            .adjust_privileges(&TokenPrivilegesAdjustment::Disable(vec![tcb]))
            .expect("disable SeTcbPrivilege");
        assert!(!process_tcb_enabled());

        let elevator = LocalAdminElevator::new(b"DevoPEDM", LUID::default());
        let admin_token = elevator
            .elevate_token(&user_token)
            .expect("elevate the session user token");

        assert_eq!(
            admin_token.session_id().expect("query the admin token session"),
            user_token.session_id().expect("query the user token session")
        );

        // The elevator's guard put the privilege back off, so the steps after the elevator must enable it themselves too.
        assert!(!process_tcb_enabled());
        let tagged = crate::elevator::elevate_and_tag(|| elevator.elevate_token(&user_token))
            .expect("elevate and tag the session user token");

        assert_eq!(
            tagged.session_id().expect("query the tagged token session"),
            user_token.session_id().expect("query the user token session")
        );
    }
}
