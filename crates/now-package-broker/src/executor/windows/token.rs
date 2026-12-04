//! Token and session helpers for Windows execution.

use anyhow::{Context as _, bail};
use tracing::debug;
use win_api_wrappers::identity::sid::Sid;
use win_api_wrappers::process::Process;
use win_api_wrappers::security::acl::{Acl, ExplicitAccess, Trustee};
use win_api_wrappers::token::{Token, TokenElevationType};
use win_api_wrappers::wts;
use windows::Win32::Foundation::{GENERIC_ALL, GENERIC_EXECUTE, GENERIC_READ};
use windows::Win32::Security::Authorization::GRANT_ACCESS;
use windows::Win32::Security::{
    NO_INHERITANCE, SecurityImpersonation, TOKEN_ALL_ACCESS, TOKEN_QUERY, TokenPrimary, WinBuiltinAdministratorsSid,
    WinLocalSystemSid,
};

/// Detect whether the current process is running under the SYSTEM account.
///
/// Compares the process token SID against S-1-5-18 (LocalSystem).
pub(super) fn detect_running_as_system() -> bool {
    let Ok(token) = Process::current_process().token(TOKEN_QUERY) else {
        return false;
    };

    let Ok(sid_and_attrs) = token.sid_and_attributes() else {
        return false;
    };

    let Ok(system_sid) = Sid::from_well_known(WinLocalSystemSid, None) else {
        return false;
    };

    sid_and_attrs.sid == system_sid
}

pub(super) fn duplicate_as_primary(token: &Token) -> anyhow::Result<Token> {
    token.duplicate(TOKEN_ALL_ACCESS, None, SecurityImpersonation, TokenPrimary)
}

/// Enumerate WTS sessions to find the active one whose user token belongs to `user_sid`.
///
/// Matching is performed on the session token user SID rather than on the
/// `DOMAIN\username` display strings, so distinct accounts sharing the same
/// name (e.g. `MACHINE\alice` vs `DOMAIN\alice`) cannot be confused.
///
/// Returns the session ID together with the session user token.
/// The caller must have the SeTcb privilege enabled (required by `WTSQueryUserToken`).
pub(super) fn find_user_session(user_sid: &Sid) -> anyhow::Result<(u32, Token)> {
    let sessions = wts::get_sessions().context("failed to enumerate WTS sessions")?;

    for session in &sessions {
        if session.session_id == 0 {
            continue;
        }
        if session.state != wts::WTSConnectState::Active {
            continue;
        }

        // Sessions without a logged-in user (or otherwise unqueryable) are skipped.
        let token = match Token::for_session(session.session_id) {
            Ok(token) => token,
            Err(error) => {
                debug!(session_id = session.session_id, %error, "Skipping session: failed to query user token");
                continue;
            }
        };

        match token.sid_and_attributes() {
            Ok(sid_and_attributes) if sid_and_attributes.sid == *user_sid => {
                return Ok((session.session_id, token));
            }
            Ok(_) => {}
            Err(error) => {
                debug!(session_id = session.session_id, %error, "Skipping session: failed to query token user SID");
            }
        }
    }

    bail!("no active session found for user SID '{user_sid}'")
}

/// Return the user token of the active session `session_id`, requiring it to belong to `user_sid`.
///
/// Execution uses the session of the authenticated pipe client rather than any session of the
/// same user, so a user logged on several times only affects the requesting session.
/// The caller must have the SeTcb privilege enabled (required by `WTSQueryUserToken`).
pub(super) fn user_session_token(session_id: u32, user_sid: &Sid) -> anyhow::Result<Token> {
    if session_id == 0 {
        bail!("the pipe client runs in session 0, which has no interactive user");
    }

    let sessions = wts::get_sessions().context("failed to enumerate WTS sessions")?;
    let is_active = sessions
        .iter()
        .any(|session| session.session_id == session_id && session.state == wts::WTSConnectState::Active);
    if !is_active {
        bail!("pipe client session {session_id} is not an active session");
    }

    let token = Token::for_session(session_id)
        .with_context(|| format!("failed to query the user token of session {session_id}"))?;
    let session_user = token
        .sid_and_attributes()
        .with_context(|| format!("failed to query the user of session {session_id}"))?
        .sid;
    if session_user != *user_sid {
        bail!("session {session_id} belongs to '{session_user}', not to the pipe client user '{user_sid}'");
    }

    Ok(token)
}

/// Attempt to obtain an elevated (linked) token from a filtered/limited token.
///
/// On UAC-enabled systems with split tokens, the standard user token has a linked
/// elevated token. This function retrieves it when elevation is requested.
pub(super) fn get_elevated_token(token: &Token) -> anyhow::Result<Token> {
    let elevation_type = token.elevation_type().context("failed to query elevation type")?;

    let mut elevated = match elevation_type {
        TokenElevationType::Full => {
            // Already elevated — duplicate as primary.
            duplicate_as_primary(token).context("failed to duplicate full token")?
        }
        TokenElevationType::Limited => {
            // Obtain the linked (elevated) token and duplicate as primary.
            let linked = token.linked_token().context("failed to get linked token")?;
            duplicate_as_primary(&linked).context("failed to duplicate linked token")?
        }
        TokenElevationType::Default => {
            bail!("token elevation type is Default; cannot elevate (UAC may be disabled)");
        }
    };
    // UNTESTED: Every token this function returns has gone through `set_administrators_default_security`.
    // A token that skipped it could keep the user as default owner, whose standard token could then make writable what the elevated run creates.
    // Tests check the helper directly, because a test process can't count on a token whose elevation type is full or limited.
    // Keep the call on the only path that returns a token.
    set_administrators_default_security(&mut elevated)?;

    Ok(elevated)
}

/// Makes the built-in Administrators group the default owner of what processes started with the elevated `token` create, and gives the token the default DACL Windows gives elevated tokens under its default policy.
///
/// SECURITY: The owner of an object can always change its DACL, and an object that inherits no ACE gets the token's default DACL.
/// When the "Default owner for objects created by members of the Administrators group" policy is "Object creator", the elevated token's default owner is the user, so the user's standard token could make writable every file and folder an elevated run creates, such as installed files.
/// The default DACL grants full access to Administrators and SYSTEM, and read and execute access to the logon session, so it never names the user either.
/// Windows lets the Administrators group be the default owner of an elevated token, where the group has the `SE_GROUP_OWNER` attribute, and refuses it otherwise, which refuses the run.
fn set_administrators_default_security(token: &mut Token) -> anyhow::Result<()> {
    // UNTESTED: On a machine whose "Default owner for objects created by members of the Administrators group" policy is "Object creator", the Administrators group of a user's linked elevated token can still be its default owner.
    // Otherwise every elevated run there is refused; the tests only stand in for that policy's defaults on the test process's own token.
    // Check it with an elevated install on such a machine, which must succeed and create files owned by Administrators.
    let administrators =
        Sid::from_well_known(WinBuiltinAdministratorsSid, None).context("failed to build the Administrators SID")?;
    token
        .set_default_owner(&administrators)
        .context("failed to make Administrators the default owner of the elevated token")?;

    let system = Sid::from_well_known(WinLocalSystemSid, None).context("failed to build the SYSTEM SID")?;
    let logon_session = token
        .logon_sid()
        .context("failed to find the logon session of the elevated token")?;
    let grant = |access_permissions: u32, sid: Sid| ExplicitAccess {
        access_permissions,
        access_mode: GRANT_ACCESS,
        inheritance: NO_INHERITANCE,
        trustee: Trustee::Sid(sid),
    };
    let dacl = Acl::new()
        .and_then(|empty| {
            empty.set_entries(&[
                grant(GENERIC_ALL.0, administrators),
                grant(GENERIC_ALL.0, system),
                grant(GENERIC_READ.0 | GENERIC_EXECUTE.0, logon_session),
            ])
        })
        .context("failed to build the default DACL of the elevated token")?;
    token
        .set_default_dacl(&dacl)
        .context("failed to set the default DACL of the elevated token")
}

#[cfg(test)]
mod tests {
    use std::mem::offset_of;
    use std::ptr;

    use win_api_wrappers::handle::{Handle, HandleWrapper as _};
    use win_api_wrappers::security::acl::{InheritableAcl, InheritableAclKind, set_named_security_info};
    use win_api_wrappers::security::descriptor::SecurityDescriptor;
    use win_api_wrappers::str::U16CString;
    use windows::Win32::Foundation::{ERROR_INVALID_OWNER, GENERIC_WRITE, HANDLE};
    use windows::Win32::Security::Authorization::SE_FILE_OBJECT;
    use windows::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, CreateRestrictedToken, GENERIC_MAPPING, GetAce, GetSecurityDescriptorDacl,
        LUA_TOKEN, MapGenericMask, PSID,
    };
    use windows::Win32::Storage::FileSystem::{
        DELETE, FILE_ALL_ACCESS, FILE_APPEND_DATA, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
        FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA, WRITE_DAC, WRITE_OWNER,
    };
    use windows::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;
    use windows::core::BOOL;

    use super::*;
    use crate::impersonation::{ThreadImpersonation, impersonation_token};

    // oracle: regression DGW-509
    #[test]
    #[expect(
        clippy::print_stdout,
        reason = "the test reports when it skips for lack of elevation"
    )]
    fn a_file_an_elevated_run_creates_gets_the_default_elevated_owner_and_dacl() {
        let process_token = crate::impersonation::tests::current_process_token();
        if !process_token.is_elevated().expect("query elevation") {
            assert!(std::env::var_os("CI").is_none(), "this test requires elevation in CI");
            println!("SKIP: the elevated token test requires elevation");
            return;
        }
        // The elevated token of a user session never belongs to SYSTEM, which the default DACL grants full access.
        if detect_running_as_system() {
            println!("SKIP: the elevated token test needs a user's token, not SYSTEM's");
            return;
        }
        let user = process_token.sid_and_attributes().expect("query the user").sid;
        let grant_user = |inheritance| ExplicitAccess {
            access_permissions: GENERIC_ALL.0,
            access_mode: GRANT_ACCESS,
            inheritance,
            trustee: Trustee::Sid(user.clone()),
        };
        let mut token = duplicate_as_primary(&process_token).expect("duplicate the process token");
        // These stand in for the defaults of an elevated token under the "Object creator" default owner policy.
        token.set_default_owner(&user).expect("make the user the default owner");
        let user_dacl = Acl::new()
            .and_then(|empty| empty.set_entries(&[grant_user(NO_INHERITANCE)]))
            .expect("build a default DACL granting the user");
        token
            .set_default_dacl(&user_dacl)
            .expect("set a default DACL granting the user");

        set_administrators_default_security(&mut token).expect("set the default security");

        // A folder without inheritable entries leaves a new file the creator's default owner and DACL.
        let folder = tempfile::tempdir().expect("create a folder");
        let folder_dacl = InheritableAcl {
            kind: InheritableAclKind::Protected,
            acl: Acl::new()
                .and_then(|empty| empty.set_entries(&[grant_user(NO_INHERITANCE)]))
                .expect("build the folder DACL"),
        };
        let folder_name = U16CString::from_os_str(folder.path().as_os_str()).expect("no NUL in the folder path");
        set_named_security_info(&folder_name, SE_FILE_OBJECT, None, None, Some(&folder_dacl), None)
            .expect("protect the folder DACL");
        let file = folder.path().join("installed.txt");
        {
            let impersonated = impersonation_token(&token).expect("duplicate for impersonation");
            let _impersonation = ThreadImpersonation::enter(&impersonated).expect("impersonate");
            std::fs::write(&file, "installed").expect("create the file");
        }

        let file_name = U16CString::from_os_str(file.as_os_str()).expect("no NUL in the file path");
        let descriptor = SecurityDescriptor::of_path(&file_name, SE_FILE_OBJECT).expect("read the file security");
        let administrators = Sid::from_well_known(WinBuiltinAdministratorsSid, None).expect("Administrators SID");
        let system = Sid::from_well_known(WinLocalSystemSid, None).expect("SYSTEM SID");
        assert_eq!(
            descriptor.owner().expect("read the owner"),
            Some(administrators.clone())
        );
        // The user's standard token holds groups such as the logon session, Users and Everyone, so no entry but these two may grant a right that changes the file.
        let change_rights = GENERIC_ALL.0
            | GENERIC_WRITE.0
            | FILE_WRITE_DATA.0
            | FILE_APPEND_DATA.0
            | FILE_WRITE_EA.0
            | FILE_WRITE_ATTRIBUTES.0
            | DELETE.0
            | WRITE_DAC.0
            | WRITE_OWNER.0;
        let entries = allowed_entries(&descriptor);
        assert!(
            entries
                .iter()
                .all(|(sid, mask)| *sid == administrators || *sid == system || mask & change_rights == 0),
            "the file lets others than Administrators and SYSTEM change it: {entries:?}"
        );
        assert!(
            entries.iter().all(|(sid, _)| *sid != user),
            "the file names the user: {entries:?}"
        );
        // Windows gives elevated tokens these grants under its default policy, and services and the user's own processes rely on them to open what elevated runs create.
        let file_mapping = GENERIC_MAPPING {
            GenericRead: FILE_GENERIC_READ.0,
            GenericWrite: FILE_GENERIC_WRITE.0,
            GenericExecute: FILE_GENERIC_EXECUTE.0,
            GenericAll: FILE_ALL_ACCESS.0,
        };
        let rights_of = |trustee: &Sid| {
            let mut rights = entries
                .iter()
                .filter(|(sid, _)| sid == trustee)
                .fold(0, |rights, (_, mask)| rights | mask);
            // SAFETY: `rights` is a live, writable `u32` and `file_mapping` a live `GENERIC_MAPPING`.
            unsafe { MapGenericMask(&mut rights, &file_mapping) };
            rights
        };
        let logon_session = process_token.logon_sid().expect("find the logon session");
        let read_execute = FILE_GENERIC_READ.0 | FILE_GENERIC_EXECUTE.0;
        assert_eq!(
            rights_of(&administrators) & FILE_ALL_ACCESS.0,
            FILE_ALL_ACCESS.0,
            "{entries:?}"
        );
        assert_eq!(rights_of(&system) & FILE_ALL_ACCESS.0, FILE_ALL_ACCESS.0, "{entries:?}");
        assert_eq!(rights_of(&logon_session) & read_execute, read_execute, "{entries:?}");
    }

    /// Returns the trustee and access mask of each entry of the DACL of `descriptor`, which must hold only access-allowed entries.
    fn allowed_entries(descriptor: &SecurityDescriptor<'_>) -> Vec<(Sid, u32)> {
        let mut present = BOOL::default();
        let mut defaulted = BOOL::default();
        let mut acl: *mut ACL = ptr::null_mut();
        // SAFETY: The descriptor is live, and all output pointers are writable.
        unsafe { GetSecurityDescriptorDacl(descriptor.as_raw(), &mut present, &mut acl, &mut defaulted) }
            .expect("read the DACL");
        assert!(present.as_bool() && !acl.is_null(), "the file has no DACL");
        // SAFETY: GetSecurityDescriptorDacl returned a live ACL within the descriptor.
        let count = unsafe { (*acl).AceCount };
        (0..u32::from(count))
            .map(|index| {
                let mut ace = ptr::null_mut();
                // SAFETY: The index is less than the ACL's ACE count, and the output pointer is writable.
                unsafe { GetAce(acl, index, &mut ace) }.expect("read an ACE");
                // SAFETY: GetAce returned a live entry that starts with an ACE_HEADER.
                let header = unsafe { &*ace.cast::<ACE_HEADER>() };
                assert_eq!(
                    u32::from(header.AceType),
                    ACCESS_ALLOWED_ACE_TYPE,
                    "unexpected ACE type"
                );
                // SAFETY: This is an access-allowed ACE, so Mask exists.
                let mask = unsafe { (*ace.cast::<ACCESS_ALLOWED_ACE>()).Mask };
                // SAFETY: An access-allowed ACE holds a valid SID starting at SidStart, within the entry GetAce returned.
                let sid_start = unsafe { ace.cast::<u8>().add(offset_of!(ACCESS_ALLOWED_ACE, SidStart)) };
                // SAFETY: `sid_start` points to that SID.
                let sid = unsafe { Sid::from_psid(PSID(sid_start.cast())) }.expect("read a trustee");
                (sid, mask)
            })
            .collect()
    }

    // oracle: spec Microsoft TOKEN_OWNER structure §Members, which accepts only the user or a group with the SE_GROUP_OWNER attribute
    #[test]
    fn a_token_whose_administrators_group_cannot_own_objects_is_refused() {
        // A LUA token has no group that can own objects, whatever account the test runs as.
        let current = crate::impersonation::tests::current_process_token();
        let mut restricted = HANDLE::default();
        // SAFETY: `current` is a valid token handle and `restricted` receives a new handle owned below.
        unsafe { CreateRestrictedToken(current.handle().raw(), LUA_TOKEN, None, None, None, &mut restricted) }
            .expect("create a LUA token");
        // SAFETY: CreateRestrictedToken returned a new handle that nothing else owns.
        let mut token = Token::from(unsafe { Handle::new_owned(restricted) }.expect("own the LUA token"));

        let error = set_administrators_default_security(&mut token).expect_err("the LUA token must be refused");

        assert!(
            format!("{error:#}").contains("failed to make Administrators the default owner"),
            "unexpected error: {error:#}"
        );
        let root_cause = error.root_cause().downcast_ref::<windows::core::Error>();
        assert_eq!(
            root_cause.map(windows::core::Error::code),
            Some(ERROR_INVALID_OWNER.to_hresult()),
            "unexpected error: {error:#}"
        );
    }
}
