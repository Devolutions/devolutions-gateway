use std::mem;
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

use anyhow::Context as _;
use tracing::error;
use windows::Win32::Foundation::LUID;
use windows::Win32::Security;
use windows::Win32::System::Diagnostics::ToolHelp::TH32CS_SNAPPROCESS;
use windows::Win32::System::Threading::PROCESS_QUERY_INFORMATION;
use windows::core::PCWSTR;

use crate::dst::{Win32Dst, Win32DstDef};
use crate::process::Process;
use crate::str::{U16CStr, U16CStrExt, u16cstr};
use crate::token::{Token, TokenPrivilegesAdjustment};
use crate::utils::Snapshot;

pub const SE_ASSIGNPRIMARYTOKEN_NAME: &U16CStr = u16cstr!("SeAssignPrimaryTokenPrivilege");
pub const SE_AUDIT_NAME: &U16CStr = u16cstr!("SeAuditPrivilege");
pub const SE_BACKUP_NAME: &U16CStr = u16cstr!("SeBackupPrivilege");
pub const SE_CHANGE_NOTIFY_NAME: &U16CStr = u16cstr!("SeChangeNotifyPrivilege");
pub const SE_CREATE_GLOBAL_NAME: &U16CStr = u16cstr!("SeCreateGlobalPrivilege");
pub const SE_CREATE_PAGEFILE_NAME: &U16CStr = u16cstr!("SeCreatePagefilePrivilege");
pub const SE_CREATE_PERMANENT_NAME: &U16CStr = u16cstr!("SeCreatePermanentPrivilege");
pub const SE_CREATE_SYMBOLIC_LINK_NAME: &U16CStr = u16cstr!("SeCreateSymbolicLinkPrivilege");
pub const SE_CREATE_TOKEN_NAME: &U16CStr = u16cstr!("SeCreateTokenPrivilege");
pub const SE_DEBUG_NAME: &U16CStr = u16cstr!("SeDebugPrivilege");
pub const SE_DELEGATE_SESSION_USER_IMPERSONATE_NAME: &U16CStr = u16cstr!("SeDelegateSessionUserImpersonatePrivilege");
pub const SE_ENABLE_DELEGATION_NAME: &U16CStr = u16cstr!("SeEnableDelegationPrivilege");
pub const SE_IMPERSONATE_NAME: &U16CStr = u16cstr!("SeImpersonatePrivilege");
pub const SE_INCREASE_QUOTA_NAME: &U16CStr = u16cstr!("SeIncreaseQuotaPrivilege");
pub const SE_INC_BASE_PRIORITY_NAME: &U16CStr = u16cstr!("SeIncreaseBasePriorityPrivilege");
pub const SE_INC_WORKING_SET_NAME: &U16CStr = u16cstr!("SeIncreaseWorkingSetPrivilege");
pub const SE_LOAD_DRIVER_NAME: &U16CStr = u16cstr!("SeLoadDriverPrivilege");
pub const SE_LOCK_MEMORY_NAME: &U16CStr = u16cstr!("SeLockMemoryPrivilege");
pub const SE_MACHINE_ACCOUNT_NAME: &U16CStr = u16cstr!("SeMachineAccountPrivilege");
pub const SE_MANAGE_VOLUME_NAME: &U16CStr = u16cstr!("SeManageVolumePrivilege");
pub const SE_PROF_SINGLE_PROCESS_NAME: &U16CStr = u16cstr!("SeProfileSingleProcessPrivilege");
pub const SE_RELABEL_NAME: &U16CStr = u16cstr!("SeRelabelPrivilege");
pub const SE_REMOTE_SHUTDOWN_NAME: &U16CStr = u16cstr!("SeRemoteShutdownPrivilege");
pub const SE_RESTORE_NAME: &U16CStr = u16cstr!("SeRestorePrivilege");
pub const SE_SECURITY_NAME: &U16CStr = u16cstr!("SeSecurityPrivilege");
pub const SE_SHUTDOWN_NAME: &U16CStr = u16cstr!("SeShutdownPrivilege");
pub const SE_SYNC_AGENT_NAME: &U16CStr = u16cstr!("SeSyncAgentPrivilege");
pub const SE_SYSTEMTIME_NAME: &U16CStr = u16cstr!("SeSystemtimePrivilege");
pub const SE_SYSTEM_ENVIRONMENT_NAME: &U16CStr = u16cstr!("SeSystemEnvironmentPrivilege");
pub const SE_SYSTEM_PROFILE_NAME: &U16CStr = u16cstr!("SeSystemProfilePrivilege");
pub const SE_TAKE_OWNERSHIP_NAME: &U16CStr = u16cstr!("SeTakeOwnershipPrivilege");
pub const SE_TCB_NAME: &U16CStr = u16cstr!("SeTcbPrivilege");
pub const SE_TIME_ZONE_NAME: &U16CStr = u16cstr!("SeTimeZonePrivilege");
pub const SE_TRUSTED_CREDMAN_ACCESS_NAME: &U16CStr = u16cstr!("SeTrustedCredManAccessPrivilege");
pub const SE_UNDOCK_NAME: &U16CStr = u16cstr!("SeUndockPrivilege");
pub const SE_UNSOLICITED_INPUT_NAME: &U16CStr = u16cstr!("SeUnsolicitedInputPrivilege");

pub static DEFAULT_ADMIN_PRIVILEGES: LazyLock<TokenPrivileges> = LazyLock::new(|| {
    use windows::Win32::Security::{
        SE_PRIVILEGE_ENABLED, SE_PRIVILEGE_ENABLED_BY_DEFAULT, TOKEN_PRIVILEGES_ATTRIBUTES,
    };

    const NO_ATTRIBUTE: TOKEN_PRIVILEGES_ATTRIBUTES = TOKEN_PRIVILEGES_ATTRIBUTES(0);

    fn new_privilege(name: &U16CStr, attr: TOKEN_PRIVILEGES_ATTRIBUTES) -> Security::LUID_AND_ATTRIBUTES {
        Security::LUID_AND_ATTRIBUTES {
            Luid: lookup_privilege_value(None, name).expect("known privilege name"),
            Attributes: attr,
        }
    }

    let mut privileges = TokenPrivileges::new((), new_privilege(SE_INCREASE_QUOTA_NAME, NO_ATTRIBUTE));

    privileges.push(new_privilege(SE_SECURITY_NAME, NO_ATTRIBUTE));
    privileges.push(new_privilege(SE_TAKE_OWNERSHIP_NAME, NO_ATTRIBUTE));
    privileges.push(new_privilege(SE_LOAD_DRIVER_NAME, NO_ATTRIBUTE));
    privileges.push(new_privilege(SE_SYSTEM_PROFILE_NAME, NO_ATTRIBUTE));
    privileges.push(new_privilege(SE_SYSTEMTIME_NAME, NO_ATTRIBUTE));
    privileges.push(new_privilege(SE_PROF_SINGLE_PROCESS_NAME, NO_ATTRIBUTE));
    privileges.push(new_privilege(SE_INC_BASE_PRIORITY_NAME, NO_ATTRIBUTE));
    privileges.push(new_privilege(SE_CREATE_PAGEFILE_NAME, NO_ATTRIBUTE));
    privileges.push(new_privilege(SE_BACKUP_NAME, NO_ATTRIBUTE));
    privileges.push(new_privilege(SE_RESTORE_NAME, NO_ATTRIBUTE));
    privileges.push(new_privilege(SE_SHUTDOWN_NAME, NO_ATTRIBUTE));
    privileges.push(new_privilege(SE_DEBUG_NAME, NO_ATTRIBUTE));
    privileges.push(new_privilege(SE_SYSTEM_ENVIRONMENT_NAME, NO_ATTRIBUTE));
    privileges.push(new_privilege(SE_REMOTE_SHUTDOWN_NAME, NO_ATTRIBUTE));
    privileges.push(new_privilege(SE_UNDOCK_NAME, NO_ATTRIBUTE));
    privileges.push(new_privilege(SE_MANAGE_VOLUME_NAME, NO_ATTRIBUTE));
    privileges.push(new_privilege(SE_INC_WORKING_SET_NAME, NO_ATTRIBUTE));
    privileges.push(new_privilege(SE_TIME_ZONE_NAME, NO_ATTRIBUTE));
    privileges.push(new_privilege(SE_CREATE_SYMBOLIC_LINK_NAME, NO_ATTRIBUTE));
    privileges.push(new_privilege(SE_DELEGATE_SESSION_USER_IMPERSONATE_NAME, NO_ATTRIBUTE));

    privileges.push(new_privilege(
        SE_CHANGE_NOTIFY_NAME,
        SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT,
    ));
    privileges.push(new_privilege(
        SE_IMPERSONATE_NAME,
        SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT,
    ));
    privileges.push(new_privilege(
        SE_CREATE_GLOBAL_NAME,
        SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT,
    ));

    privileges
});

pub struct TokenPrivilegesDstDef;

// SAFETY:
// - The offests are in bounds of the container (ensured via the offset_of! macro).
// - The container (TOKEN_PRIVILEGES) is not #[repr(packet)].
// - The container (TOKEN_PRIVILEGES) is #[repr(C)].
// - The array is defined last and its hardcoded size if of 1.
unsafe impl Win32DstDef for TokenPrivilegesDstDef {
    type Container = Security::TOKEN_PRIVILEGES;

    type Item = Security::LUID_AND_ATTRIBUTES;

    type ItemCount = u32;

    type Parameters = ();

    const ITEM_COUNT_OFFSET: usize = mem::offset_of!(Security::TOKEN_PRIVILEGES, PrivilegeCount);

    const ARRAY_OFFSET: usize = mem::offset_of!(Security::TOKEN_PRIVILEGES, Privileges);

    fn new_container(_: Self::Parameters, first_item: Self::Item) -> Self::Container {
        Security::TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [first_item],
        }
    }

    fn increment_count(count: Self::ItemCount) -> Self::ItemCount {
        count + 1
    }
}

pub type TokenPrivileges = Win32Dst<TokenPrivilegesDstDef>;

// SAFETY: Just a POD with no thread-unsafe interior mutabilty.
unsafe impl Send for TokenPrivileges {}

// SAFETY: Just a POD with no thread-unsafe interior mutabilty.
unsafe impl Sync for TokenPrivileges {}

pub fn lookup_privilege_value(system_name: Option<&U16CStr>, name: &U16CStr) -> windows::core::Result<LUID> {
    let mut luid = LUID::default();

    // SAFETY: system_name and name are valid UTF16 strings per U16CStr invariants.
    unsafe {
        Security::LookupPrivilegeValueW(
            system_name.map_or_else(PCWSTR::null, U16CStrExt::as_pcwstr),
            name.as_pcwstr(),
            &mut luid,
        )
    }?;

    Ok(luid)
}

pub fn find_token_with_privilege(privilege: LUID) -> anyhow::Result<Option<Token>> {
    let snapshot = Snapshot::new(TH32CS_SNAPPROCESS, None)?;

    let token = snapshot.process_ids().find_map(|pid| {
        let proc = Process::get_by_pid(pid, PROCESS_QUERY_INFORMATION).ok()?;
        let token = proc.token(Security::TOKEN_ALL_ACCESS).ok()?;

        if token.privileges().ok()?.as_slice().iter().any(|p| p.Luid == privilege) {
            Some(token)
        } else {
            None
        }
    });

    Ok(token)
}

/// Privileges that live [`SharedPrivileges`] guards keep enabled on the process token.
static HELD_PRIVILEGES: Mutex<HeldPrivileges> = Mutex::new(HeldPrivileges {
    entries: Vec::new(),
    token: None,
});

struct HeldPrivileges {
    /// INVARIANT: one entry per privilege that at least one live guard holds, so `guards` is never 0.
    entries: Vec<HeldPrivilege>,
    /// The process token, open while `entries` is not empty.
    /// The last guard restores the privileges with it, because a thread that impersonates a user may not be allowed to open the process token again.
    token: Option<Token>,
}

struct HeldPrivilege {
    luid: LUID,
    /// The number of live guards holding the privilege.
    guards: usize,
    /// Whether the privilege was disabled before the first guard enabled it.
    /// The last guard to drop disables it again only in that case.
    was_disabled: bool,
}

/// Keeps privileges enabled on the current process token while the guard lives.
///
/// Privileges are state of the process token, shared by every thread of the process, so this guard is the only way other crates get to enable a privilege on the process token through this crate.
/// Guards are counted per privilege across the process: the first guard enables a privilege, and the last one to drop puts back the state the first one found.
/// A privilege that was already enabled, such as SeTcbPrivilege in a service running as LocalSystem, therefore stays enabled, and a guard dropped on one thread never disables a privilege that a guard on another thread still holds.
/// Asking for a privilege the token does not hold is not an error, as with `AdjustTokenPrivileges`: the call that needs it fails instead.
#[must_use = "the privileges are restored when the guard drops"]
pub struct SharedPrivileges {
    luids: Vec<LUID>,
}

impl SharedPrivileges {
    /// Enables `privileges` on the current process token until the returned guard drops.
    pub fn acquire(privileges: &[&U16CStr]) -> anyhow::Result<Self> {
        let mut luids = Vec::with_capacity(privileges.len());

        for privilege in privileges {
            let luid = lookup_privilege_value(None, privilege)
                .with_context(|| format!("look up privilege {}", privilege.to_string_lossy()))?;

            if !luids.contains(&luid) {
                luids.push(luid);
            }
        }

        let mut held = lock_held_privileges();

        let first_held: Vec<LUID> = luids
            .iter()
            .copied()
            .filter(|luid| !held.entries.iter().any(|entry| entry.luid == *luid))
            .collect();

        if !first_held.is_empty() {
            // A token opened here is stored only once the privileges are enabled, so a failure never drops the handle live guards restore through.
            let mut opened = None;
            let token = match held.token.as_mut() {
                Some(token) => token,
                None => opened.insert(process_token()?),
            };

            let entries = enable_first_held(token, first_held)?;

            if let Some(token) = opened {
                held.token = Some(token);
            }

            held.entries.extend(entries);
        }

        for entry in held.entries.iter_mut().filter(|entry| luids.contains(&entry.luid)) {
            entry.guards += 1;
        }

        Ok(Self { luids })
    }
}

impl Drop for SharedPrivileges {
    fn drop(&mut self) {
        let mut held = lock_held_privileges();
        let mut to_disable = Vec::new();

        held.entries.retain_mut(|entry| {
            if !self.luids.contains(&entry.luid) {
                return true;
            }

            // HELD_PRIVILEGES invariant: this guard is one of the `guards`, so it is at least 1.
            entry.guards -= 1;

            if entry.guards == 0 {
                if entry.was_disabled {
                    to_disable.push(entry.luid);
                }

                false
            } else {
                true
            }
        });

        if !to_disable.is_empty() {
            // The lock is still held, so no other guard can observe or change the privileges in between.
            // This may run on a thread that impersonates a user who cannot open the process token,
            // so it restores through the token opened at acquisition.
            let result = match held.token.as_mut() {
                Some(token) => token
                    .adjust_privileges(&TokenPrivilegesAdjustment::Disable(to_disable))
                    .context("disable privileges on the process token"),
                None => Err(anyhow::anyhow!("the process token is not open")),
            };

            if let Err(error) = result {
                error!(
                    error = format!("{error:#}"),
                    "Failed to restore process token privileges"
                );
            }
        }

        if held.entries.is_empty() {
            held.token = None;
        }
    }
}

/// Enables the privileges in `first_held` that are disabled on `token`, and returns their entries, with no guard counted yet.
fn enable_first_held(token: &mut Token, first_held: Vec<LUID>) -> anyhow::Result<Vec<HeldPrivilege>> {
    let current = token.privileges().context("query process token privileges")?;

    let mut to_enable = Vec::new();
    let mut entries = Vec::with_capacity(first_held.len());

    for luid in first_held {
        let enabled = current
            .as_slice()
            .iter()
            .any(|privilege| privilege.Luid == luid && privilege.Attributes.0 & Security::SE_PRIVILEGE_ENABLED.0 != 0);

        if !enabled {
            to_enable.push(luid);
        }

        entries.push(HeldPrivilege {
            luid,
            guards: 0,
            was_disabled: !enabled,
        });
    }

    token
        .adjust_privileges(&TokenPrivilegesAdjustment::Enable(to_enable))
        .context("enable privileges on the process token")?;

    Ok(entries)
}

fn lock_held_privileges() -> MutexGuard<'static, HeldPrivileges> {
    // Each critical section leaves the list consistent before anything in it can panic.
    HELD_PRIVILEGES.lock().unwrap_or_else(PoisonError::into_inner)
}

fn process_token() -> anyhow::Result<Token> {
    Process::current_process()
        .token(Security::TOKEN_ADJUST_PRIVILEGES | Security::TOKEN_QUERY)
        .context("open the process token")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    #![allow(clippy::print_stdout)]

    use super::*;

    #[test]
    fn push_token_privileges() {
        let mut privileges = TokenPrivileges::new(
            (),
            Security::LUID_AND_ATTRIBUTES {
                Luid: LUID {
                    LowPart: 32,
                    HighPart: 0,
                },
                Attributes: Security::TOKEN_PRIVILEGES_ATTRIBUTES(2),
            },
        );

        privileges.push(Security::LUID_AND_ATTRIBUTES {
            Luid: LUID {
                LowPart: 12,
                HighPart: 0,
            },
            Attributes: Security::TOKEN_PRIVILEGES_ATTRIBUTES(10),
        });

        for privilege in privileges.as_slice() {
            println!("{privilege:?}");
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn access_default_admin_privileges() {
        for privilege in DEFAULT_ADMIN_PRIVILEGES.as_slice() {
            println!("{privilege:?}");
        }
    }

    /// The state of `name` in the process token: `None` when the token does not hold it, otherwise whether it is enabled.
    fn privilege_state(name: &U16CStr) -> Option<bool> {
        let luid = lookup_privilege_value(None, name).unwrap();
        let token = Process::current_process().token(Security::TOKEN_QUERY).unwrap();

        token
            .privileges()
            .unwrap()
            .as_slice()
            .iter()
            .find(|held| held.Luid == luid)
            .map(|held| held.Attributes.0 & Security::SE_PRIVILEGE_ENABLED.0 != 0)
    }

    // Privileges are process-wide and tests run in parallel, so each test below uses a privilege no other test of this crate adjusts.

    // oracle: regression DGW-582
    #[test]
    #[cfg_attr(miri, ignore)]
    fn guard_leaves_a_privilege_enabled_before_it_enabled() {
        // Windows grants SeChangeNotifyPrivilege (bypass traverse checking) to everyone, enabled by default, as LocalSystem holds SeTcbPrivilege.
        let name = SE_CHANGE_NOTIFY_NAME;
        assert_eq!(
            privilege_state(name),
            Some(true),
            "the test needs SeChangeNotifyPrivilege held and enabled in the process token"
        );

        drop(SharedPrivileges::acquire(&[name]).unwrap());

        assert_eq!(privilege_state(name), Some(true));
    }

    // oracle: regression DGW-532
    #[test]
    #[cfg_attr(miri, ignore)]
    fn nested_guards_keep_privilege_enabled_until_last_drop() {
        // The privilege must start held and disabled: the last drop disables it, and that returns the process to the state it started in.
        let name = SE_INC_WORKING_SET_NAME;
        assert_eq!(
            privilege_state(name),
            Some(false),
            "the test needs SeIncreaseWorkingSetPrivilege held and disabled in the process token"
        );

        let first = SharedPrivileges::acquire(&[name]).unwrap();
        assert_eq!(privilege_state(name), Some(true));
        let second = SharedPrivileges::acquire(&[name]).unwrap();

        drop(first);
        assert_eq!(privilege_state(name), Some(true));

        drop(second);
        assert_eq!(privilege_state(name), Some(false));
    }

    // oracle: regression DGW-527
    #[test]
    #[cfg_attr(miri, ignore)]
    fn overlapping_guards_on_two_threads_keep_privilege_enabled_until_last_drop() {
        use std::sync::mpsc;

        let name = SE_TIME_ZONE_NAME;
        assert_eq!(
            privilege_state(name),
            Some(false),
            "the test needs SeTimeZonePrivilege held and disabled in the process token"
        );

        let (acquired_tx, acquired_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();

        // The other thread acquires first and drops first, while this thread's guard still lives.
        let other = std::thread::spawn(move || {
            let guard = SharedPrivileges::acquire(&[name]).unwrap();
            acquired_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            drop(guard);
        });

        acquired_rx.recv().unwrap();
        let guard = SharedPrivileges::acquire(&[name]).unwrap();

        release_tx.send(()).unwrap();
        other.join().unwrap();
        assert_eq!(privilege_state(name), Some(true));

        drop(guard);
        assert_eq!(privilege_state(name), Some(false));
    }

    // oracle: spec https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-impersonateanonymoustoken
    #[test]
    #[cfg_attr(miri, ignore)]
    fn guard_dropped_while_impersonating_restores_the_privilege() {
        use windows::Win32::System::Threading::GetCurrentThread;

        let name = SE_SHUTDOWN_NAME;
        assert_eq!(
            privilege_state(name),
            Some(false),
            "the test needs SeShutdownPrivilege held and disabled in the process token"
        );

        let guard = SharedPrivileges::acquire(&[name]).unwrap();
        assert_eq!(privilege_state(name), Some(true));

        // SAFETY: FFI call with no outstanding precondition.
        let thread = unsafe { GetCurrentThread() };
        // SAFETY: The pseudo handle of the current thread is always valid.
        unsafe { Security::ImpersonateAnonymousToken(thread) }.unwrap();
        let can_open_process_token = process_token().is_ok();
        drop(guard);
        // SAFETY: FFI call with no outstanding precondition.
        unsafe { Security::RevertToSelf() }.unwrap();

        assert!(
            !can_open_process_token,
            "the test needs an identity that cannot open the process token"
        );
        assert_eq!(privilege_state(name), Some(false));
    }
}
