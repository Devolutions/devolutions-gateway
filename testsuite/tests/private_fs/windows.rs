//! Tests of the Windows backend of private-fs, which read and set owners and DACLs through the Windows API rather than
//! through private-fs.
//!
//! The access masks are the file and directory access rights of [MS-SMB2] "File_Pipe_Printer_Access_Mask" and
//! "Directory_Access_Mask", which NTFS shares.
//!
//! [MS-SMB2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/

use std::io::{Read as _, Write as _};
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsRawHandle as _;
use std::process::{Command, Stdio};

use anyhow::Context as _;
use camino::{Utf8Path, Utf8PathBuf};
use private_fs::{
    Access, Account, BackupPrivilege, Dir, EntryKind, Error, ErrorKind, Existing, Fallback, FileOptions, Refusal,
    Replace, Rule, Share,
};
use rstest::rstest;
use win_api_wrappers::identity::account::lookup_account_by_name;
use win_api_wrappers::identity::sid::Sid;
use win_api_wrappers::process::Process;
use win_api_wrappers::raw::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use win_api_wrappers::raw::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, GRANT_ACCESS, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use win_api_wrappers::raw::Win32::Security::{
    self, ACE_FLAGS, DACL_SECURITY_INFORMATION, SecurityImpersonation, TOKEN_ADJUST_PRIVILEGES, TOKEN_DUPLICATE,
    TOKEN_IMPERSONATE, TOKEN_QUERY, TokenImpersonation,
};
use win_api_wrappers::raw::Win32::Storage::FileSystem::{
    DELETE, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FileDispositionInfo,
    SetFileInformationByHandle,
};
use win_api_wrappers::security::acl::{
    Acl, ExplicitAccess, InheritableAcl, InheritableAclKind, Trustee, set_named_security_info,
};
use win_api_wrappers::security::descriptor::SecurityDescriptor;
use win_api_wrappers::security::privilege::SE_RESTORE_NAME;
use win_api_wrappers::str::U16CString;
use win_api_wrappers::token::Token;
use windows::core::PWSTR;

/// Full access: `STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x1FF`, the value of `FILE_ALL_ACCESS`.
const FULL: u32 = 0x001F_01FF;
/// Read and write on a directory: `FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE |
/// FILE_DELETE_CHILD`.
const READ_WRITE_DIRECTORY: u32 = 0x0013_01FF;
/// `READ_CONTROL | SYNCHRONIZE | FILE_READ_DATA | FILE_READ_EA | FILE_READ_ATTRIBUTES`, `FILE_GENERIC_READ`.
const READ: u32 = 0x0012_0089;
/// `READ_CONTROL`.
const READ_CONTROL: u32 = 0x0002_0000;
/// `FILE_TRAVERSE`.
const TRAVERSE: u32 = 0x20;
/// `FILE_DELETE_CHILD`.
const DELETE_CHILD: u32 = 0x40;
/// `FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | SYNCHRONIZE`.
const ADD_ENTRIES: u32 = 0x0010_0006;
/// `FILE_ADD_FILE | SYNCHRONIZE`, exactly what an add-only grant gives a directory.
const ADD_FILE: u32 = 0x0010_0002;
/// `CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE`.
const INHERITED_BY_CHILDREN: u32 = 0x3;
/// `CONTAINER_INHERIT_ACE`, inherited by directories only.
const CONTAINER_INHERIT: u32 = 0x2;
/// `OBJECT_INHERIT_ACE | INHERIT_ONLY_ACE`, inherited by files only and not applying to the directory itself.
const FILES_INHERIT_ONLY: u32 = 0x9;
/// `ERROR_SHARING_VIOLATION`.
const SHARING_VIOLATION: i32 = 32;
/// `ERROR_INVALID_OWNER`, which setting an owner without the restore privilege fails with.
const INVALID_OWNER: u32 = 1307;

/// A directory under the system temporary directory, whose ancestors pass the ancestor check, removed on drop.
struct TestDir(Utf8PathBuf);

impl TestDir {
    /// Returns a path under the temporary directory that doesn't exist yet.
    fn new() -> Self {
        let temp = Utf8PathBuf::from_path_buf(std::env::temp_dir()).expect("the temporary directory path is UTF-8");
        Self(temp.join(format!("pfs-{}", uuid::Uuid::new_v4().simple())))
    }

    fn path(&self) -> &Utf8Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        remove_obstructed(&self.0);
    }
}

/// Removes `path` and everything below it, first resetting the access and read-only attribute of entries a test left
/// obstructed, which the current user owns and can still change the access of.
fn remove_obstructed(path: &Utf8Path) {
    if std::fs::remove_dir_all(path).is_err() && path.exists() {
        let quiet = |program: &str, args: &[&str]| {
            let _ = Command::new(program)
                .args(args)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        };
        quiet("icacls", &[path.as_str(), "/reset", "/T", "/C", "/Q"]);
        quiet("attrib", &["-R", &format!("{path}\\*"), "/S", "/D"]);
        let _ = std::fs::remove_dir_all(path);
    }
}

/// Reports a skipped test on standard error, where a CI log shows it.
fn skip(test: &str, reason: &str) {
    // The test harness captures `eprintln!` output from a passing test, but not direct writes to stderr.
    let _ = writeln!(std::io::stderr(), "SKIP: {test} {reason}");
}

fn user() -> Sid {
    Token::current_process_token()
        .sid_and_attributes()
        .expect("read the process user")
        .sid
}

fn well_known(kind: Security::WELL_KNOWN_SID_TYPE) -> Sid {
    Sid::from_well_known(kind, None).expect("make a well-known SID")
}

fn system() -> Sid {
    well_known(Security::WinLocalSystemSid)
}

fn administrators() -> Sid {
    well_known(Security::WinBuiltinAdministratorsSid)
}

fn owner_rights() -> Sid {
    well_known(Security::WinCreatorOwnerRightsSid)
}

fn users() -> Sid {
    well_known(Security::WinBuiltinUsersSid)
}

/// A rule the current user owns with full access, which lets the test clean up.
fn user_rule() -> Rule {
    Rule::new()
        .owner(Account::CurrentUser)
        .grant(Account::CurrentUser, Access::Full)
}

/// An allow entry: its SID, access mask and ACE flags.
type AllowEntry = (Sid, u32, u32);

/// Opens `path` to read its owner and DACL, without following a reparse point.
fn open_for_security(path: &Utf8Path) -> anyhow::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .access_mode(0x0002_0000) // READ_CONTROL
        .share_mode(0x7)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
        .open(path)
        .with_context(|| format!("open {path} to read its security"))
}

/// Reads the owner and the DACL entries of `path`, sorted, failing unless the DACL is protected and allow-only.
fn security(path: &Utf8Path) -> anyhow::Result<(Sid, Vec<AllowEntry>)> {
    security_of(&open_for_security(path)?)
}

/// Reads the owner and the DACL entries of an open file or directory, sorted, failing unless the DACL is protected and
/// allow-only.
fn security_of(file: &std::fs::File) -> anyhow::Result<(Sid, Vec<AllowEntry>)> {
    let descriptor = SecurityDescriptor::of_handle(HANDLE(file.as_raw_handle()), SE_FILE_OBJECT)?;
    let owner = descriptor.owner()?.context("no owner")?;
    let mut entries: Vec<_> = descriptor
        .protected_allow_entries()?
        .into_iter()
        .map(|entry| (entry.sid, entry.mask, entry.flags))
        .collect();
    entries.sort();
    Ok((owner, entries))
}

/// Returns the whole DACL of `path` in SDDL, protected or not, inherited entries included.
fn dacl_sddl(path: &Utf8Path) -> anyhow::Result<String> {
    let file = open_for_security(path)?;
    let descriptor = SecurityDescriptor::of_handle(HANDLE(file.as_raw_handle()), SE_FILE_OBJECT)?;
    let mut sddl = PWSTR::null();
    // SAFETY: The descriptor stays live through the call and the output is writable.
    unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor.as_raw(),
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut sddl,
            None,
        )
    }?;
    // SAFETY: The conversion returned a NUL-terminated string.
    let text = unsafe { sddl.to_string() };
    // SAFETY: The conversion allocated the string with LocalAlloc, and nothing uses it any more.
    unsafe { LocalFree(Some(HLOCAL(sddl.0.cast()))) };
    Ok(text?)
}

/// Makes `link` a directory junction to `target`, which, unlike a symbolic link, needs no privilege.
fn junction(target: &Utf8Path, link: &Utf8Path) -> anyhow::Result<()> {
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J", link.as_str(), target.as_str()])
        .stdout(Stdio::null())
        .status()?;
    anyhow::ensure!(status.success(), "mklink /J exited with {status}");
    Ok(())
}

fn sorted(mut entries: Vec<AllowEntry>) -> Vec<AllowEntry> {
    entries.sort();
    entries
}

/// Sets the DACL of `path`, through the path rather than private-fs.
fn set_dacl(path: &Utf8Path, entries: &[AllowEntry], kind: InheritableAclKind) -> anyhow::Result<()> {
    let entries: Vec<_> = entries
        .iter()
        .map(|(sid, mask, flags)| ExplicitAccess {
            access_permissions: *mask,
            access_mode: GRANT_ACCESS,
            inheritance: ACE_FLAGS(*flags),
            trustee: Trustee::Sid(sid.clone()),
        })
        .collect();
    let acl = Acl::new()?.set_entries(&entries)?;
    set_named_security_info(
        &U16CString::from_str(path.as_str())?,
        SE_FILE_OBJECT,
        None,
        None,
        Some(&InheritableAcl { kind, acl }),
        None,
    )
}

/// Makes `owner` the owner of `path` with the restore privilege, or returns `false` when the process token doesn't
/// hold it.
fn set_owner(path: &Utf8Path, owner: &Sid) -> anyhow::Result<bool> {
    let mut token = Process::current_process()
        .token(TOKEN_DUPLICATE | TOKEN_QUERY)?
        .duplicate(
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY | TOKEN_IMPERSONATE,
            None,
            SecurityImpersonation,
            TokenImpersonation,
        )?;
    token.enable_privilege(SE_RESTORE_NAME)?;
    let _impersonation = token.impersonate()?;
    let set = set_named_security_info(
        &U16CString::from_str(path.as_str())?,
        SE_FILE_OBJECT,
        Some(owner),
        None,
        None,
        None,
    );
    match set {
        Ok(()) => Ok(true),
        Err(error)
            if error
                .downcast_ref::<windows::core::Error>()
                .is_some_and(|error| error.code() == windows::core::HRESULT::from_win32(INVALID_OWNER)) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

fn refusal<T>(result: private_fs::Result<T>) -> Error {
    match result {
        Ok(_) => panic!("the operation succeeded"),
        Err(error) => error,
    }
}

fn is_refused(error: &Error, expected: fn(&Refusal) -> bool) -> bool {
    matches!(error.kind(), ErrorKind::Refused(refusal) if expected(refusal))
}

// oracle: intent crates/private-fs/INTENT.md §paths
#[test]
fn create_base_gives_each_new_directory_exactly_its_rule() -> anyhow::Result<()> {
    // Catches a new directory that inherits its parent's entries, or that maps a kind of access to the wrong mask or
    // inheritance.
    let test = TestDir::new();
    let path = test.path().join("a").join("b");
    let rule = user_rule()
        .grant(Account::System, Access::Full)
        .grant(Account::Administrators, Access::ReadWrite);
    Dir::create_base(&path, &rule)?;
    let expected = sorted(vec![
        (user(), FULL, INHERITED_BY_CHILDREN),
        (system(), FULL, INHERITED_BY_CHILDREN),
        (administrators(), READ_WRITE_DIRECTORY, INHERITED_BY_CHILDREN),
    ]);
    for directory in [test.path().to_owned(), test.path().join("a"), path] {
        assert_eq!(security(&directory)?, (user(), expected.clone()), "{directory}");
    }
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §mechanisms
#[test]
fn a_created_file_takes_its_owner_s_implicit_access_away() -> anyhow::Result<()> {
    // Catches a file whose owner keeps the READ_CONTROL and WRITE_DAC that Windows gives an owner without an OWNER
    // RIGHTS entry, through which the owner can grant itself anything.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    let rule = Rule::new()
        .owner(Account::CurrentUser)
        .grant(Account::System, Access::Full);
    // The creating handle has READ_CONTROL whatever the DACL grants.
    let file = base.create_file("file", &rule, FileOptions::new())?;
    assert_eq!(
        security_of(&file)?,
        (user(), sorted(vec![(system(), FULL, 0), (owner_rights(), 0, 0)]))
    );
    Ok(())
}

// oracle: spec Microsoft Learn "Privilege Constants" §SE_BACKUP_NAME
#[test]
fn the_backup_privilege_opens_a_file_the_token_cannot() -> anyhow::Result<()> {
    // Catches a backup privilege that is not enabled on the thread, or opens that don't ask for backup intent.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    let rule = Rule::new()
        .owner(Account::CurrentUser)
        .grant(Account::System, Access::Full);
    drop(base.create_file("file", &rule, FileOptions::new())?);
    let denied = refusal(base.open_file("file", &rule, FileOptions::new()));
    assert!(
        matches!(denied.kind(), ErrorKind::Io { source, .. } if source.kind() == std::io::ErrorKind::PermissionDenied),
        "{denied:?}"
    );
    let backup = match BackupPrivilege::enable() {
        Ok(backup) => backup,
        Err(error) => {
            skip(
                "the_backup_privilege_opens_a_file_the_token_cannot",
                &format!("the process token doesn't hold the backup privilege: {error}"),
            );
            return Ok(());
        }
    };
    assert!(base.open_file("file", &rule, FileOptions::new())?.is_some());
    // Dropping the guard takes the privilege away again.
    drop(backup);
    let denied = refusal(base.open_file("file", &rule, FileOptions::new()));
    assert!(
        matches!(denied.kind(), ErrorKind::Io { source, .. } if source.kind() == std::io::ErrorKind::PermissionDenied),
        "{denied:?}"
    );
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §paths
#[test]
fn a_rule_that_does_not_let_the_current_user_own_cannot_create() -> anyhow::Result<()> {
    // Catches a creation that makes the current user the owner although the rule doesn't allow it, or that reports it
    // as anything but an owner refusal.
    if user() == system() {
        skip(
            "a_rule_that_does_not_let_the_current_user_own_cannot_create",
            "the process runs as SYSTEM, which the rule lets own",
        );
        return Ok(());
    }
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    let rule = Rule::new()
        .owner(Account::System)
        .grant(Account::CurrentUser, Access::Full);
    let error = refusal(base.create_dir("dir", &rule, Existing::Check));
    assert!(
        is_refused(&error, |refusal| matches!(refusal, Refusal::Owner)),
        "{error:?}"
    );
    let error = refusal(base.create_file("file", &rule, FileOptions::new()));
    assert!(
        is_refused(&error, |refusal| matches!(refusal, Refusal::Owner)),
        "{error:?}"
    );
    assert!(base.entries()?.is_empty());
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §rules
#[test]
fn add_only_access_to_a_file_without_a_fallback_is_unsupported() -> anyhow::Result<()> {
    // Catches a grant that Windows cannot enforce on a file being widened or silently dropped.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    let rule = user_rule().grant(Account::System, Access::AddOnly);
    let error = refusal(base.create_file("file", &rule, FileOptions::new()));
    assert!(
        matches!(
            error.kind(),
            ErrorKind::Unsupported {
                account: Account::System,
                access: Access::AddOnly
            }
        ),
        "{error:?}"
    );
    assert!(!test.path().join("file").exists());
    Ok(())
}

// oracle: spec Microsoft Learn "File Security and Access Rights" §FILE_GENERIC_READ
#[test]
fn a_read_grant_to_users_gives_builtin_users_read_and_traverse_on_directories_and_read_on_files() -> anyhow::Result<()>
{
    // Catches a read grant mapped to a mask with write or delete access, to an account other than BUILTIN\Users, to a
    // directory without FILE_TRAVERSE, which an account denied the bypass-traverse privilege needs, or to a directory
    // entry that files inherit, which would give them FILE_EXECUTE, the same bit as FILE_TRAVERSE.
    let test = TestDir::new();
    let rule = user_rule().grant(Account::Users, Access::Read);
    let base = Dir::create_base(test.path(), &rule)?;
    drop(base.create_file("file", &rule, FileOptions::new())?);
    assert_eq!(
        security(test.path())?,
        (
            user(),
            sorted(vec![
                (user(), FULL, INHERITED_BY_CHILDREN),
                (users(), READ | TRAVERSE, CONTAINER_INHERIT),
                (users(), READ, FILES_INHERIT_ONLY),
            ])
        )
    );
    assert_eq!(
        security(&test.path().join("file"))?,
        (user(), sorted(vec![(user(), FULL, 0), (users(), READ, 0)]))
    );
    // A file another program creates in the directory, without setting its access, inherits read without execute.
    std::fs::write(test.path().join("inherited"), "saved by another program")?;
    let inherited = dacl_sddl(&test.path().join("inherited"))?;
    assert!(inherited.contains("(A;ID;FR;;;BU)"), "{inherited}");
    assert_eq!(inherited.matches(";;;BU)").count(), 1, "{inherited}");
    Ok(())
}

// oracle: spec Microsoft Learn "File Security and Access Rights" §FILE_EXECUTE
#[test]
fn a_read_entry_that_passes_traverse_on_to_files_fails_a_read_rule() -> anyhow::Result<()> {
    // Catches a check that compares a directory entry's mask with the directory's access alone, accepting a read entry
    // with FILE_TRAVERSE that files inherit as FILE_EXECUTE.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    // Created through private-fs so that the current user owns it even when elevated, and the check reaches the entry.
    drop(base.create_dir("dir", &user_rule(), Existing::Check)?);
    set_dacl(
        &test.path().join("dir"),
        &[
            (user(), FULL, INHERITED_BY_CHILDREN),
            (users(), READ | TRAVERSE, INHERITED_BY_CHILDREN),
        ],
        InheritableAclKind::Protected,
    )?;
    let error = refusal(base.open_dir("dir", &user_rule().grant(Account::Users, Access::Read), Share::Shared));
    assert!(
        is_refused(&error, |refusal| matches!(refusal, Refusal::Access)),
        "{error:?}"
    );
    Ok(())
}

// oracle: spec Microsoft Learn "File Security and Access Rights" §FILE_ADD_FILE
#[test]
fn an_add_only_entry_that_files_inherit_fails_a_rule_whose_files_get_no_access() -> anyhow::Result<()> {
    // Catches a check that bounds a directory entry files inherit only by execute, accepting FILE_ADD_FILE, which files
    // inherit as FILE_WRITE_DATA although the rule's fallback gives the account nothing on a file.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    // Created through private-fs so that the current user owns it even when elevated, and the check reaches the entry.
    drop(base.create_dir("dir", &user_rule(), Existing::Check)?);
    set_dacl(
        &test.path().join("dir"),
        &[
            (user(), FULL, INHERITED_BY_CHILDREN),
            (users(), ADD_FILE, INHERITED_BY_CHILDREN),
        ],
        InheritableAclKind::Protected,
    )?;
    let rule = user_rule().grant_or(Account::Users, Access::AddOnly, Fallback::NoAccess);
    let error = refusal(base.open_dir("dir", &rule, Share::Shared));
    assert!(
        is_refused(&error, |refusal| matches!(refusal, Refusal::Access)),
        "{error:?}"
    );
    Ok(())
}

// oracle: spec Microsoft Learn "ACE_HEADER structure" §INHERIT_ONLY_ACE
#[test]
fn an_entry_only_files_inherit_is_checked_against_file_access_alone() -> anyhow::Result<()> {
    // Catches a check that compares an inherit-only entry for files with the directory's access, refusing a file read
    // entry that a grant's file fallback allows although it grants nothing on the directory.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    drop(base.create_dir("dir", &user_rule(), Existing::Check)?);
    set_dacl(
        &test.path().join("dir"),
        &[
            (user(), FULL, INHERITED_BY_CHILDREN),
            (users(), READ, FILES_INHERIT_ONLY),
        ],
        InheritableAclKind::Protected,
    )?;
    let rule = user_rule().grant_or(Account::Users, Access::AddOnly, Fallback::Access(Access::Read));
    base.open_dir("dir", &rule, Share::Shared)?
        .context("the directory exists")?;
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §rules
#[test]
fn a_broader_grant_subsumes_read_and_add_only_access_for_one_account_in_any_order() -> anyhow::Result<()> {
    // Catches a merge that refuses read and add-only access before a later full grant to the same account subsumes them.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    let rule = user_rule()
        .grant(Account::Users, Access::Read)
        .grant(Account::Users, Access::AddOnly)
        .grant(Account::Users, Access::Full);
    base.create_dir("dir", &rule, Existing::Check)?;
    assert_eq!(
        security(&test.path().join("dir"))?,
        (
            user(),
            sorted(vec![
                (user(), FULL, INHERITED_BY_CHILDREN),
                (users(), FULL, INHERITED_BY_CHILDREN),
            ])
        )
    );
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §rules
#[test]
fn read_and_add_only_access_for_one_account_is_unsupported() -> anyhow::Result<()> {
    // Catches two grants to one account merged into a kind of access broader than both, such as read and write.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    let rule = user_rule()
        .grant(Account::Users, Access::Read)
        .grant(Account::Users, Access::AddOnly);
    let error = refusal(base.create_dir("dir", &rule, Existing::Check));
    assert!(
        matches!(
            error.kind(),
            ErrorKind::Unsupported {
                account: Account::Users,
                access: Access::AddOnly
            }
        ),
        "{error:?}"
    );
    assert!(!test.path().join("dir").exists());
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §rules
#[test]
fn a_no_access_fallback_drops_an_unsupported_grant() -> anyhow::Result<()> {
    // Catches a fallback that is ignored, so that the file grants what the rule's fallback took away.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    let rule = user_rule().grant_or(Account::System, Access::AddOnly, Fallback::NoAccess);
    drop(base.create_file("file", &rule, FileOptions::new())?);
    assert_eq!(security(&test.path().join("file"))?, (user(), vec![(user(), FULL, 0)]));
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §mechanisms
#[test]
fn a_check_refuses_an_account_the_rule_does_not_name() -> anyhow::Result<()> {
    // Catches a check that accepts an extra allow entry.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    drop(base.create_dir("child", &user_rule(), Existing::Check)?);
    set_dacl(
        &test.path().join("child"),
        &[(user(), FULL, INHERITED_BY_CHILDREN), (users(), READ, 0)],
        InheritableAclKind::Protected,
    )?;
    let error = refusal(base.open_dir("child", &user_rule(), Share::Shared));
    assert!(
        is_refused(&error, |refusal| matches!(refusal, Refusal::Access)),
        "{error:?}"
    );
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §mechanisms
#[test]
fn a_check_refuses_inherited_entries() -> anyhow::Result<()> {
    // Catches a check that ignores inherited entries, which the parent directory decides.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    drop(base.create_dir("child", &user_rule(), Existing::Check)?);
    set_dacl(
        &test.path().join("child"),
        &[(user(), FULL, INHERITED_BY_CHILDREN)],
        InheritableAclKind::Inherit,
    )?;
    let error = refusal(base.open_dir("child", &user_rule(), Share::Shared));
    assert!(
        is_refused(&error, |refusal| matches!(refusal, Refusal::Access)),
        "{error:?}"
    );
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §vocabulary
#[test]
fn a_narrower_check_accepts_less_access_than_the_rule() -> anyhow::Result<()> {
    // Catches a default check that also requires every grant of the rule.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    drop(base.create_dir("child", &user_rule(), Existing::Check)?);
    let wider = user_rule().grant(Account::System, Access::Full);
    assert!(base.open_dir("child", &wider, Share::Shared)?.is_some());
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §vocabulary
#[test]
fn an_exact_check_refuses_less_access_than_the_rule() -> anyhow::Result<()> {
    // Catches an exact check that accepts a missing grant.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    drop(base.create_dir("child", &user_rule(), Existing::Check)?);
    let wider = user_rule().grant(Account::System, Access::Full).exact();
    let error = refusal(base.open_dir("child", &wider, Share::Shared));
    assert!(
        is_refused(&error, |refusal| matches!(refusal, Refusal::Access)),
        "{error:?}"
    );
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §paths
#[test]
fn a_repair_restores_the_rule_without_changing_what_lies_below() -> anyhow::Result<()> {
    // Catches a repair that propagates the new inheritable entries to existing children, as SetSecurityInfo does.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    let child = base.create_dir("child", &user_rule(), Existing::Check)?;
    drop(child.create_file("file", &user_rule(), FileOptions::new())?);
    drop(child);
    let file = test.path().join("child").join("file");
    // The file takes inherited entries from the directory, which a propagating repair would rewrite.
    set_dacl(&file, &[(user(), FULL, 0)], InheritableAclKind::Inherit)?;
    set_dacl(
        &test.path().join("child"),
        &[
            (user(), FULL, INHERITED_BY_CHILDREN),
            (users(), FULL, INHERITED_BY_CHILDREN),
        ],
        InheritableAclKind::Protected,
    )?;
    let file_before = dacl_sddl(&file)?;
    assert!(file_before.contains("(A;ID;FA;;;BU)"), "{file_before}");
    let rule = user_rule().exact();
    drop(base.create_dir("child", &rule, Existing::Repair)?);
    assert_eq!(
        security(&test.path().join("child"))?,
        (user(), vec![(user(), FULL, INHERITED_BY_CHILDREN)])
    );
    assert_eq!(dacl_sddl(&file)?, file_before);
    Ok(())
}

// oracle: mutant a repair that writes the owner and DACL of a directory already in line with its rule
#[test]
fn a_repair_of_a_directory_already_in_line_writes_nothing() -> anyhow::Result<()> {
    // Catches a repair that writes the DACL every time, which a directory whose rule gives its owner read and write
    // but not WRITE_DAC refuses, so a repair at every start-up would fail on a correct directory.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    let rule = Rule::new()
        .owner(Account::CurrentUser)
        .grant(Account::CurrentUser, Access::ReadWrite)
        .exact();
    let child = base.create_dir("child", &rule, Existing::Check)?;
    let before = security(&test.path().join("child"))?;
    child.repair(&rule)?;
    drop(child);
    drop(base.create_dir("child", &rule, Existing::Repair)?);
    assert_eq!(security(&test.path().join("child"))?, before);
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §paths
#[test]
fn a_repair_restores_a_directory_whose_dacl_grants_its_owner_nothing() -> anyhow::Result<()> {
    // Catches a repair that opens the directory with more access than its owner's implicit READ_CONTROL and WRITE_DAC,
    // which such a directory doesn't grant.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    drop(base.create_dir("child", &user_rule(), Existing::Check)?);
    let child = test.path().join("child");
    set_dacl(&child, &[(users(), READ, 0)], InheritableAclKind::Protected)?;
    let rule = user_rule().exact();
    drop(base.create_dir("child", &rule, Existing::Repair)?);
    assert_eq!(security(&child)?, (user(), vec![(user(), FULL, INHERITED_BY_CHILDREN)]));
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §mechanisms
#[test]
fn a_repair_takes_ownership_from_an_owner_the_rule_does_not_allow() -> anyhow::Result<()> {
    // Catches a check that ignores the owner, which can always rewrite the DACL, and a repair that leaves it.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    drop(base.create_dir("child", &user_rule(), Existing::Check)?);
    let child = test.path().join("child");
    if !set_owner(&child, &well_known(Security::WinLocalServiceSid))? {
        skip(
            "a_repair_takes_ownership_from_an_owner_the_rule_does_not_allow",
            "the process token doesn't hold the restore privilege",
        );
        return Ok(());
    }
    let error = refusal(base.create_dir("child", &user_rule(), Existing::Check));
    assert!(
        is_refused(&error, |refusal| matches!(refusal, Refusal::Owner)),
        "{error:?}"
    );
    drop(base.create_dir("child", &user_rule(), Existing::Repair)?);
    assert_eq!(security(&child)?.0, user());
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §paths
#[rstest]
#[case::extra_account(&[(user(), FULL, INHERITED_BY_CHILDREN), (users(), FULL, INHERITED_BY_CHILDREN)])]
#[case::nothing_for_the_owner(&[(users(), READ, 0)])]
fn a_repair_of_access_restores_the_dacl_of_a_directory_the_current_user_owns(
    #[case] dacl: &[AllowEntry],
) -> anyhow::Result<()> {
    // Catches a repair of access that refuses, rather than repairs, a directory whose owner the rule allows.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    drop(base.create_dir("child", &user_rule(), Existing::Check)?);
    let child = test.path().join("child");
    set_dacl(&child, dacl, InheritableAclKind::Protected)?;

    drop(base.create_dir("child", &user_rule().exact(), Existing::RepairAccess)?);

    assert_eq!(security(&child)?, (user(), vec![(user(), FULL, INHERITED_BY_CHILDREN)]));
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §paths
// oracle: intent crates/agent-identity/INTENT.md §Local state
#[test]
fn a_repair_of_access_refuses_an_owner_the_rule_does_not_allow_without_changing_it() -> anyhow::Result<()> {
    // Catches a repair of access that takes ownership, as a repair does, from an owner whose DACL lets the current
    // user read and rewrite the owner and DACL but not open the directory for a check.
    const READ_ATTRIBUTES: u32 = 0x80;
    const WRITE_DAC: u32 = 0x0004_0000;
    const WRITE_OWNER: u32 = 0x0008_0000;
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    drop(base.create_dir("child", &user_rule(), Existing::Check)?);
    let child = test.path().join("child");
    // The owner is given first, so that a skipped test leaves a directory it can remove.
    if !set_owner(&child, &well_known(Security::WinLocalServiceSid))? {
        skip(
            "a_repair_of_access_refuses_an_owner_the_rule_does_not_allow_without_changing_it",
            "the process token doesn't hold the restore privilege",
        );
        return Ok(());
    }
    set_dacl(
        &child,
        &[(user(), READ_CONTROL | WRITE_DAC | WRITE_OWNER | READ_ATTRIBUTES, 0)],
        InheritableAclKind::Protected,
    )?;
    // An open through `std` adds SYNCHRONIZE, which this DACL withholds, so the test reads as a backup operator.
    let read_as_backup = || {
        let _backup = BackupPrivilege::enable()?;
        security(&child)
    };
    let before = read_as_backup()?;

    let error = refusal(base.create_dir("child", &user_rule().exact(), Existing::RepairAccess));

    assert!(
        is_refused(&error, |refusal| matches!(refusal, Refusal::Owner)),
        "{error:?}"
    );
    assert_eq!(read_as_backup()?, before);
    // The DACL is enough for a repair to take the directory, so the refusal above is the repair of access's own.
    drop(base.create_dir("child", &user_rule().exact(), Existing::Repair)?);
    assert_eq!(security(&child)?.0, user());
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §paths
// oracle: intent crates/agent-identity/INTENT.md §Local state
#[test]
fn a_repair_of_access_leaves_a_directory_whose_owner_it_cannot_read_unchanged() -> anyhow::Result<()> {
    // Catches a repair of access that writes to a directory whose owner it couldn't check.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    drop(base.create_dir("child", &user_rule(), Existing::Check)?);
    let child = test.path().join("child");
    let _give_back = GiveBack(&child);
    let local_service = well_known(Security::WinLocalServiceSid);
    if !set_owner(&child, &local_service)? {
        skip(
            "a_repair_of_access_leaves_a_directory_whose_owner_it_cannot_read_unchanged",
            "the process token doesn't hold the restore privilege",
        );
        return Ok(());
    }
    // The current user's entry still grants it WRITE_DAC, which this DACL then takes away with every other access.
    set_dacl(&child, &[(system(), FULL, 0)], InheritableAclKind::Protected)?;
    let read_as_backup = || {
        let _backup = BackupPrivilege::enable()?;
        security(&child)
    };

    let result = base.create_dir("child", &user_rule().exact(), Existing::RepairAccess);

    assert!(result.is_err());
    assert_eq!(read_as_backup()?, (local_service, vec![(system(), FULL, 0)]));
    return Ok(());

    /// Gives the directory back to the current user however the test ends, so that the test directory can be removed.
    struct GiveBack<'a>(&'a Utf8Path);

    impl Drop for GiveBack<'_> {
        fn drop(&mut self) {
            let _ = set_owner(self.0, &user());
            let _ = set_dacl(self.0, &[(user(), FULL, 0)], InheritableAclKind::Protected);
        }
    }
}

// oracle: intent crates/private-fs/INTENT.md §vocabulary
#[test]
fn administrators_as_an_owner_allow_a_member_of_the_group() -> anyhow::Result<()> {
    // Catches an owner check that compares with the BUILTIN\Administrators SID only.
    let token = Process::current_process().token(TOKEN_QUERY | TOKEN_DUPLICATE)?;
    if !token.is_member(&administrators())? {
        skip(
            "administrators_as_an_owner_allow_a_member_of_the_group",
            "the current user is not a member of Administrators",
        );
        return Ok(());
    }
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    drop(base.create_dir("child", &user_rule(), Existing::Check)?);
    let rule = Rule::new()
        .owner(Account::Administrators)
        .grant(Account::CurrentUser, Access::Full);
    assert!(base.open_dir("child", &rule, Share::Shared)?.is_some());
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §paths
#[test]
fn open_dir_refuses_a_junction() -> anyhow::Result<()> {
    // Catches an open that follows a link out of the checked directory.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    drop(base.create_dir("target", &user_rule(), Existing::Check)?);
    junction(&test.path().join("target"), &test.path().join("link"))?;
    let error = refusal(base.open_dir("link", &user_rule(), Share::Shared));
    assert!(
        is_refused(&error, |refusal| matches!(refusal, Refusal::Link)),
        "{error:?}"
    );
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §paths
#[test]
fn create_base_refuses_a_link_as_the_first_existing_directory() -> anyhow::Result<()> {
    // Catches a base directory resolved through a link that someone else can point elsewhere.
    let test = TestDir::new();
    Dir::create_base(&test.path().join("target"), &user_rule())?;
    junction(&test.path().join("target"), &test.path().join("link"))?;
    let error = refusal(Dir::create_base(&test.path().join("link").join("new"), &user_rule()));
    assert!(
        is_refused(&error, |refusal| matches!(refusal, Refusal::Link)),
        "{error:?}"
    );
    assert_eq!(error.path(), test.path().join("link"));
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §mechanisms
#[test]
fn open_file_refuses_a_file_with_another_hard_link() -> anyhow::Result<()> {
    // Catches a file that another name, in a directory with other access, also reaches.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    drop(base.create_file("file", &user_rule(), FileOptions::new())?);
    std::fs::hard_link(test.path().join("file"), test.path().join("other"))?;
    let error = refusal(base.open_file("file", &user_rule(), FileOptions::new()));
    assert!(
        is_refused(&error, |refusal| matches!(refusal, Refusal::Link)),
        "{error:?}"
    );
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §paths
#[test]
fn a_directory_above_whose_entries_others_can_delete_is_refused() -> anyhow::Result<()> {
    // Catches an ancestor check that misses FILE_DELETE_CHILD, through which another account can replace the base.
    let test = TestDir::new();
    std::fs::create_dir(test.path())?;
    set_dacl(
        test.path(),
        &[(user(), FULL, INHERITED_BY_CHILDREN), (users(), DELETE_CHILD, 0)],
        InheritableAclKind::Protected,
    )?;
    let error = refusal(Dir::create_base(&test.path().join("base"), &user_rule()));
    assert!(
        is_refused(&error, |refusal| matches!(refusal, Refusal::Replaceable)),
        "{error:?}"
    );
    assert_eq!(error.path(), test.path());
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §paths
#[rstest]
#[case::read(Access::Read)]
#[case::add_only(Access::AddOnly)]
fn a_grant_that_cannot_replace_does_not_let_its_account_replace_a_directory_above(
    #[case] access: Access,
) -> anyhow::Result<()> {
    // Catches an ancestor check that allows every account a rule names, so that a read or add-only grant to Users would
    // let any user replace the base.
    let test = TestDir::new();
    std::fs::create_dir(test.path())?;
    set_dacl(
        test.path(),
        &[(user(), FULL, INHERITED_BY_CHILDREN), (users(), DELETE_CHILD, 0)],
        InheritableAclKind::Protected,
    )?;
    let rule = user_rule().grant_or(Account::Users, access, Fallback::NoAccess);
    let error = refusal(Dir::create_base(&test.path().join("base"), &rule));
    assert!(
        is_refused(&error, |refusal| matches!(refusal, Refusal::Replaceable)),
        "{error:?}"
    );
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §paths
#[test]
fn a_directory_above_whose_entries_an_administrators_member_can_delete_is_accepted() -> anyhow::Result<()> {
    // Catches an ancestor check that, for an entry, compares with the BUILTIN\Administrators SID only.
    // The built-in Administrator account, whose RID is 500, is always a member of Administrators.
    let computer = U16CString::from_str(std::env::var("COMPUTERNAME")?)?;
    let machine = lookup_account_by_name(&computer)?;
    assert_eq!(
        machine.ty,
        Security::SidTypeDomain,
        "the computer name names the machine's account domain"
    );
    let administrator = Sid::from_well_known(Security::WinAccountAdministratorSid, Some(&machine.sid))?;
    let test = TestDir::new();
    std::fs::create_dir(test.path())?;
    set_dacl(
        test.path(),
        &[(user(), FULL, INHERITED_BY_CHILDREN), (administrator, FULL, 0)],
        InheritableAclKind::Protected,
    )?;
    Dir::create_base(&test.path().join("base"), &user_rule())?;
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §paths
#[test]
fn the_parent_of_the_first_existing_directory_is_checked() -> anyhow::Result<()> {
    // Catches an ancestor walk that starts above the parent of the directory it opened.
    let test = TestDir::new();
    std::fs::create_dir(test.path())?;
    set_dacl(
        test.path(),
        &[(user(), FULL, INHERITED_BY_CHILDREN), (users(), DELETE_CHILD, 0)],
        InheritableAclKind::Protected,
    )?;
    let existing = test.path().join("existing");
    std::fs::create_dir(&existing)?;
    let error = refusal(Dir::create_base(&existing.join("base"), &user_rule()));
    assert!(
        is_refused(&error, |refusal| matches!(refusal, Refusal::Replaceable)),
        "{error:?}"
    );
    // A directory above the first existing one is checked, and so reported, on its resolved path.
    assert_eq!(error.path().file_name(), test.path().file_name());
    Ok(())
}

// oracle: intent crates/device-key/INTENT.md §Operations
#[test]
fn a_missing_directory_under_a_replaceable_one_is_reported_missing() -> anyhow::Result<()> {
    // Catches an open that refuses a missing directory, which has nothing to protect, because of a directory above it.
    let test = TestDir::new();
    std::fs::create_dir(test.path())?;
    set_dacl(
        test.path(),
        &[(user(), FULL, INHERITED_BY_CHILDREN), (users(), DELETE_CHILD, 0)],
        InheritableAclKind::Protected,
    )?;
    assert!(Dir::open_base(&test.path().join("missing"), &user_rule())?.is_none());
    let error = refusal(Dir::open_base(test.path(), &user_rule()));
    assert!(
        is_refused(&error, |refusal| matches!(refusal, Refusal::Replaceable)),
        "{error:?}"
    );
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §paths
#[test]
fn a_directory_above_others_can_only_add_to_is_accepted() -> anyhow::Result<()> {
    // Catches an ancestor check that counts adding an entry beside the base as replacing it.
    let test = TestDir::new();
    std::fs::create_dir(test.path())?;
    set_dacl(
        test.path(),
        &[(user(), FULL, INHERITED_BY_CHILDREN), (users(), ADD_ENTRIES, 0)],
        InheritableAclKind::Protected,
    )?;
    Dir::create_base(&test.path().join("base"), &user_rule())?;
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §paths
#[test]
fn a_directory_above_that_lets_the_user_only_read_its_access_is_accepted() -> anyhow::Result<()> {
    // Catches an ancestor check that asks a directory above for more than reading its owner and DACL, such as
    // SYNCHRONIZE or FILE_READ_ATTRIBUTES, which a directory the user may only traverse doesn't grant.
    let test = TestDir::new();
    let above = test.path().join("above");
    let existing = above.join("existing");
    std::fs::create_dir_all(&existing)?;
    set_dacl(
        &existing,
        &[(user(), FULL, INHERITED_BY_CHILDREN)],
        InheritableAclKind::Protected,
    )?;
    // The directory above `above` grants no FILE_LIST_DIRECTORY either, through which Windows would grant
    // FILE_READ_ATTRIBUTES on `above` whatever its own DACL says.
    for directory in [&above, test.path()] {
        set_dacl(
            directory,
            &[(user(), READ_CONTROL | TRAVERSE, 0)],
            InheritableAclKind::Protected,
        )?;
    }
    let created = Dir::create_base(&existing.join("base"), &user_rule());
    // The owner keeps WRITE_DAC, so the test can give itself access again to clean up.
    for directory in [test.path(), &above] {
        set_dacl(
            directory,
            &[(user(), FULL, INHERITED_BY_CHILDREN)],
            InheritableAclKind::Protected,
        )?;
    }
    created?;
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §paths
#[test]
fn repair_file_brings_a_file_into_line_with_its_rule() -> anyhow::Result<()> {
    // Catches a file repair that leaves an entry the rule doesn't name.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    let wider = user_rule().grant(Account::System, Access::Full);
    let file = base.create_file("file", &wider, FileOptions::new())?;
    let path = test.path().join("file");
    let exact = user_rule().exact();
    let error = refusal(private_fs::check_file(&file, &path, &exact));
    assert!(
        is_refused(&error, |refusal| matches!(refusal, Refusal::Access)),
        "{error:?}"
    );
    private_fs::repair_file(&file, &path, &exact)?;
    assert_eq!(security_of(&file)?, (user(), vec![(user(), FULL, 0)]));
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §paths
#[test]
fn persist_replacing_moves_the_content_to_the_destination() -> anyhow::Result<()> {
    // Catches a persist that renames something other than the given file, or doesn't replace.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    base.create_file("old", &user_rule(), FileOptions::new())?
        .write_all(b"old")?;
    let mut new = base.create_file("new", &user_rule(), FileOptions::new())?;
    new.write_all(b"new")?;
    base.persist(&new, "new", "old", Replace::Allow)?;
    drop(new);
    let mut content = Vec::new();
    base.open_file("old", &user_rule(), FileOptions::new().read(true))?
        .context("the destination exists")?
        .read_to_end(&mut content)?;
    assert_eq!(content, b"new");
    assert!(!test.path().join("new").exists());
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §paths
#[test]
fn rename_refusing_to_replace_fails_on_an_existing_entry() -> anyhow::Result<()> {
    // Catches a rename without replacement that overwrites the destination.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    base.create_file("a", &user_rule(), FileOptions::new())?
        .write_all(b"a")?;
    base.create_file("b", &user_rule(), FileOptions::new())?
        .write_all(b"b")?;
    let error = refusal(base.rename("a", "b", Replace::Refuse));
    assert!(
        matches!(error.kind(), ErrorKind::Io { source, .. } if source.kind() == std::io::ErrorKind::AlreadyExists),
        "{error:?}"
    );
    assert_eq!(std::fs::read(test.path().join("b"))?, b"b");
    base.rename("a", "c", Replace::Refuse)?;
    assert_eq!(std::fs::read(test.path().join("c"))?, b"a");
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §mechanisms
#[test]
fn entries_lists_each_entry_with_its_kind() -> anyhow::Result<()> {
    // Catches a listing that follows links or misses entries.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    drop(base.create_file("file", &user_rule(), FileOptions::new())?);
    drop(base.create_dir("directory", &user_rule(), Existing::Check)?);
    junction(&test.path().join("directory"), &test.path().join("link"))?;
    let expected = vec![
        ("directory".to_owned(), EntryKind::Directory),
        ("file".to_owned(), EntryKind::File),
        ("link".to_owned(), EntryKind::Link),
    ];
    // The second listing checks that each listing starts from the first entry.
    for _ in 0..2 {
        let mut entries: Vec<_> = base
            .entries()?
            .into_iter()
            .map(|entry| (entry.name.into_string().expect("UTF-16 name"), entry.kind))
            .collect();
        entries.sort_by(|left, right| left.0.cmp(&right.0));
        assert_eq!(entries, expected);
    }
    Ok(())
}

// oracle: intent crates/private-fs/INTENT.md §mechanisms
#[test]
fn entries_report_each_file_s_hard_links() -> anyhow::Result<()> {
    // Catches a listing that can't tell a file with another hard link, so that a caller lists it as its own when it
    // can't open the file to check it.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    drop(base.create_file("linked", &user_rule(), FileOptions::new())?);
    drop(base.create_file("single", &user_rule(), FileOptions::new())?);
    std::fs::hard_link(test.path().join("linked"), test.path().join("other"))?;
    // The count is read without opening the file for its content or its DACL, so a file whose DACL grants the user
    // nothing is counted too.
    set_dacl(
        &test.path().join("linked"),
        &[(users(), 0x40, 0)],
        InheritableAclKind::Protected,
    )?;
    let mut entries: Vec<_> = base
        .entries()?
        .into_iter()
        .map(|entry| (entry.name.into_string().expect("UTF-16 name"), entry.links))
        .collect();
    entries.sort();
    assert_eq!(
        entries,
        [
            ("linked".to_owned(), Some(2)),
            ("other".to_owned(), Some(2)),
            ("single".to_owned(), Some(1))
        ]
    );
    Ok(())
}

// oracle: reference NTFS, which the test observes by creating the name
#[test]
fn entries_list_a_name_that_is_not_valid_utf16() -> anyhow::Result<()> {
    // Catches a listing that fails on a name with an unpaired surrogate, which NTFS allows, so that one stray name
    // stops every listing of the directory.
    use std::os::windows::ffi::OsStringExt as _;

    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    let name = std::ffi::OsString::from_wide(&[u16::from(b'x'), 0xD800]);
    std::fs::File::create(test.path().as_std_path().join(&name))?;
    let entries = base.entries()?;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, name);
    assert_eq!(entries[0].links, Some(1));
    Ok(())
}

// oracle: mutant a listing that fails on an entry pending deletion instead of leaving it out
#[test]
fn entries_leave_out_an_entry_pending_deletion() -> anyhow::Result<()> {
    // Catches a listing that fails as a whole on an entry another program marked for deletion with the legacy semantics
    // and still holds open, which stays listed by name but can't be opened.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    drop(base.create_file("kept", &user_rule(), FileOptions::new())?);
    drop(base.create_file("pending", &user_rule(), FileOptions::new())?);
    let pending = test.path().join("pending");
    let holder = std::fs::File::open(&pending)?;
    let deleting = std::fs::OpenOptions::new()
        .access_mode(0x0001_0000) // DELETE
        .share_mode(0x7)
        .open(&pending)?;
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: The handle is open with DELETE and the disposition structure stays live for the call.
    unsafe {
        SetFileInformationByHandle(
            HANDLE(deleting.as_raw_handle()),
            FileDispositionInfo,
            (&raw const disposition).cast(),
            u32::try_from(size_of::<FILE_DISPOSITION_INFO>())?,
        )
    }?;
    drop(deleting);
    let names: Vec<_> = base.entries()?.into_iter().map(|entry| entry.name).collect();
    drop(holder);
    assert_eq!(names, ["kept"]);
    Ok(())
}

/// Gives the owner of `path`, the current user, nothing but reading its attributes, and nobody else anything, as an
/// entry planted to obstruct its removal would.
///
/// The owner keeps READ_CONTROL and WRITE_DAC, which the removals under test never ask for, so that [`TestDir`] can
/// remove the entry afterwards.
fn obstruct(path: &Utf8Path) -> anyhow::Result<()> {
    // FILE_READ_ATTRIBUTES, READ_CONTROL and WRITE_DAC, without SYNCHRONIZE.
    set_dacl(path, &[(owner_rights(), 0x6_0080, 0)], InheritableAclKind::Protected)
}

// oracle: spec Microsoft Learn "File Security and Access Rights" §FILE_DELETE_CHILD
#[test]
fn remove_file_removes_a_file_whose_dacl_grants_nothing_through_its_parent() -> anyhow::Result<()> {
    // Catches a removal that asks the file for SYNCHRONIZE, which only its DACL grants.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    std::fs::write(test.path().join("file"), "planted")?;
    obstruct(&test.path().join("file"))?;
    assert!(base.remove_file("file")?);
    assert!(!test.path().join("file").exists());
    Ok(())
}

// oracle: spec Microsoft Learn "File Security and Access Rights" §FILE_DELETE_CHILD
#[test]
fn rename_moves_a_directory_whose_dacl_withholds_synchronize_through_its_parent() -> anyhow::Result<()> {
    // Catches a rename that asks the entry for SYNCHRONIZE, which only its DACL grants.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    std::fs::create_dir(test.path().join("dir"))?;
    obstruct(&test.path().join("dir"))?;
    base.rename("dir", "aside", Replace::Refuse)?;
    assert!(std::fs::symlink_metadata(test.path().join("dir")).is_err());
    assert!(std::fs::symlink_metadata(test.path().join("aside")).is_ok());
    Ok(())
}

// A read-only file can't be deleted or replaced without FILE_WRITE_ATTRIBUTES on it, but it can be renamed.
// oracle: spec Microsoft Learn "File Security and Access Rights" §FILE_DELETE_CHILD
#[test]
fn rename_moves_a_read_only_file_whose_dacl_grants_nothing_through_its_parent() -> anyhow::Result<()> {
    // Catches a rename that asks the file for SYNCHRONIZE, which only its DACL grants.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    let file = test.path().join("file");
    std::fs::write(&file, "planted")?;
    let mut permissions = std::fs::metadata(&file)?.permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&file, permissions)?;
    obstruct(&file)?;
    base.rename("file", "aside", Replace::Refuse)?;
    assert!(std::fs::symlink_metadata(&file).is_err());
    assert!(std::fs::symlink_metadata(test.path().join("aside")).is_ok());
    Ok(())
}
// oracle: mutant remove_file reporting the inverse of whether the file existed
#[test]
fn remove_file_reports_whether_the_file_existed() -> anyhow::Result<()> {
    // Catches a removal that reports the inverse of whether the file existed.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    drop(base.create_file("file", &user_rule(), FileOptions::new())?);
    assert!(base.remove_file("file")?);
    assert!(!test.path().join("file").exists());
    assert!(!base.remove_file("file")?);
    Ok(())
}

// oracle: mutant an exact-name operation that compares names ignoring case, as NTFS resolves them
#[test]
fn exact_name_operations_leave_an_entry_whose_name_differs_in_case() -> anyhow::Result<()> {
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    drop(base.create_file("FILE", &user_rule(), FileOptions::new())?);

    let exact = FileOptions::new().read(true).exact_name(true);
    assert!(base.open_file("file", &user_rule(), exact)?.is_none());
    assert!(!base.rename_exact("file", "moved", Replace::Refuse)?);
    assert!(!base.remove_file_exact("file")?);

    let names: Vec<_> = base.entries()?.into_iter().map(|entry| entry.name).collect();
    assert_eq!(names, ["FILE"]);
    Ok(())
}

// oracle: regression #2237
#[test]
fn an_exact_name_open_or_create_fails_beside_an_entry_whose_name_differs_in_case() -> anyhow::Result<()> {
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    drop(base.create_file("FILE", &user_rule(), FileOptions::new())?);

    let error = refusal(base.open_or_create_file("file", &user_rule(), FileOptions::new().exact_name(true)));
    assert!(
        matches!(error.kind(), ErrorKind::Io { source, .. } if source.kind() == std::io::ErrorKind::AlreadyExists),
        "{error:?}"
    );
    Ok(())
}

// oracle: mutant an exact-name operation that acts on nothing
#[test]
fn exact_name_operations_act_on_an_entry_named_exactly() -> anyhow::Result<()> {
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    drop(base.create_file("file", &user_rule(), FileOptions::new())?);

    let exact = FileOptions::new().read(true).exact_name(true);
    assert!(base.open_file("file", &user_rule(), exact)?.is_some());
    assert!(base.rename_exact("file", "moved", Replace::Refuse)?);
    assert!(base.remove_file_exact("moved")?);
    assert!(base.entries()?.is_empty());
    Ok(())
}

// oracle: mutant an exact-name rename whose handle shares deletion, so another handle can rename the entry meanwhile
#[test]
fn an_exact_name_rename_fails_while_another_handle_can_rename_the_entry() -> anyhow::Result<()> {
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    drop(base.create_file("file", &user_rule(), FileOptions::new())?);
    // DELETE access, sharing everything, as a handle that renames the entry would hold.
    let renamer = std::fs::OpenOptions::new()
        .access_mode(DELETE.0)
        .share_mode(0x7) // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
        .open(test.path().join("file"))?;

    let error = refusal(base.rename_exact("file", "moved", Replace::Refuse));
    assert!(
        matches!(error.kind(), ErrorKind::Io { source, .. } if source.raw_os_error() == Some(SHARING_VIOLATION)),
        "{error:?}"
    );
    drop(renamer);
    assert!(test.path().join("file").exists());
    Ok(())
}

// oracle: spec MS-ERREF §2.2 ERROR_SHARING_VIOLATION
#[test]
fn an_exclusive_open_makes_another_open_fail_with_a_sharing_violation() -> anyhow::Result<()> {
    // Catches an NTSTATUS mapped to an error code callers can't match, since they retry on a sharing violation.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    let _exclusive = base.create_file("file", &user_rule(), FileOptions::new().share(Share::Exclusive))?;
    let error = refusal(base.open_file("file", &user_rule(), FileOptions::new().read(true)));
    assert!(
        matches!(error.kind(), ErrorKind::Io { source, .. } if source.raw_os_error() == Some(SHARING_VIOLATION)),
        "{error:?}"
    );
    Ok(())
}

#[rstest]
// oracle: spec MS-FSCC §2.1.5 Pathname
#[case::stream("file:stream")]
// oracle: spec Microsoft Learn "Naming Files, Paths, and Namespaces" §Naming Conventions
#[case::trailing_dot("file.")]
// oracle: spec Microsoft Learn "Naming Files, Paths, and Namespaces" §Naming Conventions
#[case::trailing_space("file ")]
// oracle: spec Microsoft Learn "Naming Files, Paths, and Namespaces" §Naming Conventions
#[case::device("nul")]
// oracle: spec Microsoft Learn "Naming Files, Paths, and Namespaces" §Naming Conventions
#[case::device_with_extension("COM1.txt")]
fn a_name_win32_paths_reach_differently_is_refused(#[case] name: &str) -> anyhow::Result<()> {
    // Catches an entry that Win32 path functions reach as another entry, a stream of one, or a device.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    let error = refusal(base.create_file(name, &user_rule(), FileOptions::new()));
    assert!(
        matches!(error.kind(), ErrorKind::Io { source, .. } if source.kind() == std::io::ErrorKind::InvalidInput),
        "{error:?}"
    );
    assert!(base.entries()?.is_empty());
    Ok(())
}

// oracle: spec IEEE Std 1003.1-2017 §rename
#[test]
fn persist_replaces_a_destination_another_process_holds_open() -> anyhow::Result<()> {
    // Catches a replacement that fails while a reader, sharing deletion as std does, holds the destination open.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    base.create_file("old", &user_rule(), FileOptions::new())?
        .write_all(b"old")?;
    let reader = std::fs::File::open(test.path().join("old"))?;
    let mut new = base.create_file("new", &user_rule(), FileOptions::new())?;
    new.write_all(b"new")?;
    base.persist(&new, "new", "old", Replace::Allow)?;
    drop((new, reader));
    assert_eq!(std::fs::read(test.path().join("old"))?, b"new");
    Ok(())
}

// oracle: spec IEEE Std 1003.1-2017 §unlink
#[test]
fn removing_a_file_another_process_holds_open_frees_its_name() -> anyhow::Result<()> {
    // Catches a removal that leaves the name pending deletion until the reader closes it, so that creating it again
    // fails.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    drop(base.create_file("file", &user_rule(), FileOptions::new())?);
    let reader = std::fs::File::open(test.path().join("file"))?;
    assert!(base.remove_file("file")?);
    drop(base.create_file("file", &user_rule(), FileOptions::new())?);
    drop(reader);
    Ok(())
}

// oracle: mutant DELETE held by a created directory's handle, which fails every other open that doesn't share deletion
#[test]
fn a_created_directory_opens_elsewhere_without_sharing_deletion() -> anyhow::Result<()> {
    // Catches a directory handle that holds DELETE, so that `cd` or `_wopen` fail while the `Dir` lives.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    let child = base.create_dir("child", &user_rule(), Existing::Check)?;
    let other = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0x3) // FILE_SHARE_READ | FILE_SHARE_WRITE
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(test.path().join("child"));
    assert!(other.is_ok(), "{other:?}");
    drop(child);
    Ok(())
}

// oracle: mutant a discard that removes the file after a persist renamed it
#[test]
fn discard_keeps_a_file_persisted_under_another_name() -> anyhow::Result<()> {
    // Catches a discard after a persist whose flush failed, which would delete the file just installed while the file
    // it replaced is already gone.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    let mut file = base.create_file("new", &user_rule(), FileOptions::new())?;
    file.write_all(b"new")?;
    base.persist(&file, "new", "installed", Replace::Allow)?;
    base.discard(&file, "new")?;
    drop(file);
    assert_eq!(std::fs::read(test.path().join("installed"))?, b"new");
    Ok(())
}

// oracle: mutant a discard that compares names case-sensitively, so it keeps a file given in another case
#[test]
fn discard_removes_a_file_still_under_its_name() -> anyhow::Result<()> {
    // Catches a discard that never removes anything, given a name of another case than the one created.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    let file = base.create_file("staged", &user_rule(), FileOptions::new())?;
    base.discard(&file, "STAGED")?;
    drop(file);
    assert!(!test.path().join("staged").exists());
    Ok(())
}

// oracle: mutant a listing through a second handle, which an exclusive open refuses
#[test]
fn a_directory_opened_exclusively_lists_its_entries() -> anyhow::Result<()> {
    // Catches a listing through a second handle, which the exclusive open refuses.
    let test = TestDir::new();
    let base = Dir::create_base(test.path(), &user_rule())?;
    let child = base.create_dir("child", &user_rule(), Existing::Check)?;
    drop(child.create_file("file", &user_rule(), FileOptions::new())?);
    drop(child);
    let child = base
        .open_dir("child", &user_rule(), Share::Exclusive)?
        .context("the directory exists")?;
    let names: Vec<_> = child.entries()?.into_iter().map(|entry| entry.name).collect();
    assert_eq!(names, ["file"]);
    Ok(())
}

// oracle: mutant guards nested on one thread, whose drops out of order leave the thread with the privilege
#[test]
fn a_thread_holds_one_backup_privilege_at_a_time() -> anyhow::Result<()> {
    // Catches nested guards, whose drops out of order would leave the thread with the privilege.
    let first = match BackupPrivilege::enable() {
        Ok(first) => first,
        Err(error) => {
            skip(
                "a_thread_holds_one_backup_privilege_at_a_time",
                &format!("the process token doesn't hold the backup privilege: {error}"),
            );
            return Ok(());
        }
    };
    assert!(BackupPrivilege::enable().is_err());
    drop(first);
    drop(BackupPrivilege::enable()?);
    Ok(())
}
