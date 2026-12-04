//! Folders of the machine `TEMP` that Chocolatey deletes when it runs as LocalSystem, secured for the whole of each such run.
//!
//! As LocalSystem, Chocolatey takes its temporary folder from the machine environment, where users can create entries.
//! At the end of every run it deletes `NuGetScratch` and `x\nuget` there recursively, after clearing the ReadOnly, Hidden and System attributes of every file below them.
//! A user who created a junction at `x`, or at or below `NuGetScratch`, would have SYSTEM change or delete files anywhere.
//! Before each run, the broker leaves both folders, `NuGetScratch` and `x`, as folders only administrators can change, and keeps them open until the run ends, so nothing deletes or renames them meanwhile.
//! It also runs one such plan at a time, since a plan's handles would make another plan's checks fail.
//!
//! The broker trusts the machine `TEMP` folder itself, which administrators choose: users can't rename or replace `C:\Windows\Temp`.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsRawHandle as _;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, bail};
use parking_lot::{Mutex, MutexGuard};
use tokio_util::sync::CancellationToken;
use tracing::warn;
use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, HANDLE};
use windows::Win32::Storage::FileSystem::{
    DELETE, FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO_EX, FILE_DISPOSITION_INFO_EX_FLAGS,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, FileDispositionInfoEx, READ_CONTROL,
    SetFileInformationByHandle,
};

use super::elevated_env::{self, ADMIN_ONLY_DIRECTORY_DACL};
use super::{OperationCanceled, OwnedSecurityDescriptor};
use crate::policy_security;
use crate::policy_store::windows::rename_file_handle;

/// The folders of the machine `TEMP` that Chocolatey deletes, or whose child it deletes, as LocalSystem.
const CLEANUP_FOLDERS: [&str; 2] = ["NuGetScratch", "x"];

/// Times a cleanup folder is cleared and created, since another process can take its name in between.
const CREATE_ATTEMPTS: usize = 3;

/// How often a plan waiting for another checks whether it was canceled.
const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Held for the whole of a LocalSystem Chocolatey plan.
static LOCAL_SYSTEM_CHOCOLATEY_PLAN: Mutex<()> = parking_lot::const_mutex(());

/// Wait until no other LocalSystem Chocolatey plan of the broker runs, unless `cancel_token` fires first.
///
/// Chocolatey's own global mutex covers only its startup and its configuration writes, not the run that ends with its cleanup.
pub(super) fn wait_for_other_plans(cancel_token: &CancellationToken) -> anyhow::Result<MutexGuard<'static, ()>> {
    loop {
        if cancel_token.is_cancelled() {
            return Err(anyhow::Error::new(OperationCanceled));
        }
        if let Some(guard) = LOCAL_SYSTEM_CHOCOLATEY_PLAN.try_lock_for(CANCEL_POLL_INTERVAL) {
            return Ok(guard);
        }
    }
}

/// Open handles to the secured cleanup folders.
///
/// While they are open, nobody else can delete or rename the folders or their ancestors, so a Chocolatey process that outlived an earlier plan, or one that runs outside the broker, can't free a folder's name during the plan.
/// Chocolatey's own cleanup at the end of the run then fails to delete `NuGetScratch`, which stays for the next run, and logs that at debug level.
#[must_use]
pub(super) struct CleanupFolders {
    _handles: Vec<File>,
}

/// Leave each folder Chocolatey deletes from the machine `TEMP` as a folder only administrators can change, and keep it open.
///
/// Chocolatey reads `TEMP` from the machine environment through .NET, which expands a `REG_EXPAND_SZ` value against its process environment, `vars`, then expands the result again.
pub(super) fn secure_cleanup_folders(vars: &HashMap<String, String>) -> anyhow::Result<CleanupFolders> {
    use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;

    let temp = super::registry_string(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        "TEMP",
    )?
    .context("the machine environment has no TEMP variable")?;
    let temp = if temp.expandable {
        elevated_env::expand_variables(&temp.value, vars)
    } else {
        temp.value
    };
    let temp = elevated_env::expand_variables(&temp, vars);

    secure_cleanup_folders_in(Path::new(&temp), &CLEANUP_FOLDERS)
}

/// Leave each of `names` in the folder `temp` as a folder only administrators can change, and keep it open.
fn secure_cleanup_folders_in(temp: &Path, names: &[&str]) -> anyhow::Result<CleanupFolders> {
    let temp_folder = OpenOptions::new()
        .access_mode((FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES).0)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(temp)
        .with_context(|| format!("failed to open the temporary folder '{}'", temp.display()))?;
    // The folder checks compare the path of each folder with the path its handle resolves to, so they need the spelling Windows resolves `TEMP` to.
    let temp = policy_security::final_path_from_handle(&temp_folder)
        .with_context(|| format!("failed to resolve the temporary folder '{}'", temp.display()))?;

    let mut handles = Vec::with_capacity(names.len());
    for name in names {
        handles.push(secure_cleanup_folder(&temp_folder, &temp, name)?);
    }

    Ok(CleanupFolders { _handles: handles })
}

/// Leave `temp\name` as a folder only administrators can change, keeping the folder there if only they can change it and every entry below it, and return a handle to it.
///
/// Anything else is cleared first: a reparse point is deleted through its own handle, so the deletion never follows it, and any other entry is renamed aside, so nothing below it is opened.
fn secure_cleanup_folder(temp_folder: &File, temp: &Path, name: &str) -> anyhow::Result<File> {
    let path = temp.join(name);
    let descriptor = OwnedSecurityDescriptor::from_sddl(ADMIN_ONLY_DIRECTORY_DACL)
        .context("failed to build the cleanup folder security descriptor")?;

    // UNTESTED: An entry another process creates after the folder was cleared is cleared in turn, and the run is refused only once every attempt lost that race.
    // Tests can't create the entry between the clearing and the creation; check that a failed creation goes back to opening the entry.
    for _ in 0..CREATE_ATTEMPTS {
        match open_entry(&path) {
            Ok(entry) => {
                if clear_unless_admin_only(&entry, temp_folder, &path, name)? == Existing::Kept {
                    return Ok(entry.file);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).with_context(|| format!("failed to open '{}'", path.display())),
        }

        match elevated_env::create_directory_with_security_descriptor(&path, &descriptor) {
            // Only administrators can delete or rename the folder just created, so the handle opens that folder.
            Ok(()) => {
                return open_entry(&path)
                    .map(|entry| entry.file)
                    .with_context(|| format!("failed to open '{}'", path.display()));
            }
            Err(error)
                if error
                    .downcast_ref::<windows::core::Error>()
                    .is_some_and(|error| error.code() == ERROR_ALREADY_EXISTS.to_hresult()) => {}
            Err(error) => return Err(error.context(format!("failed to create '{}'", path.display()))),
        }
    }

    bail!(
        "another process created '{}' each time the broker cleared it",
        path.display()
    )
}

/// What became of an entry found at a cleanup folder's path.
#[derive(PartialEq, Eq)]
enum Existing {
    Kept,
    Cleared,
}

/// An entry at a cleanup folder's path, opened itself even if it is a reparse point.
struct Entry {
    file: File,
    /// Whether the handle can read the entry's owner and DACL.
    inspectable: bool,
}

/// Open the entry at `path` itself, even if it is a reparse point.
///
/// Without `FILE_SHARE_DELETE`, nobody else can rename or delete the entry while the handle is open, so the entry the checks see stays at `path`.
fn open_entry(path: &Path) -> std::io::Result<Entry> {
    let open = |access: u32| {
        OpenOptions::new()
            .access_mode(access)
            .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE).0)
            .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
            .open(path)
    };

    match open((DELETE | FILE_READ_ATTRIBUTES | READ_CONTROL).0) {
        Ok(file) => Ok(Entry {
            file,
            inspectable: true,
        }),
        // The owner of an entry can deny SYSTEM `READ_CONTROL`, while the parent still grants `DELETE` and `FILE_READ_ATTRIBUTES`, which suffice to clear it.
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => open((DELETE | FILE_READ_ATTRIBUTES).0)
            .map(|file| Entry {
                file,
                inspectable: false,
            }),
        Err(error) => Err(error),
    }
}

/// Clear `entry`, opened from `path` in `temp_folder`, unless it is a folder only administrators can change, with no entry below it that others can change.
fn clear_unless_admin_only(entry: &Entry, temp_folder: &File, path: &Path, name: &str) -> anyhow::Result<Existing> {
    let subject = format!("cleanup folder '{}'", path.display());
    let is_reparse_point =
        policy_security::is_reparse_point(&entry.file).with_context(|| format!("failed to inspect {subject}"))?;
    if is_reparse_point {
        match delete_by_handle(&entry.file) {
            Ok(()) => {
                warn!(path = %path.display(), "Deleted a reparse point at a folder LocalSystem Chocolatey deletes");
                return Ok(Existing::Cleared);
            }
            // UNTESTED: A reparse point that can't be deleted through its handle is renamed aside.
            // NTFS volumes, which tests use, delete it; check on a volume without POSIX delete semantics.
            Err(error) => warn!(
                path = %path.display(),
                error = format!("{error:#}"),
                "Failed to delete a reparse point at a folder LocalSystem Chocolatey deletes; renaming it aside"
            ),
        }
    } else if !entry.inspectable {
        warn!(
            path = %path.display(),
            "Found a folder LocalSystem Chocolatey deletes whose security SYSTEM can't read; renaming it aside"
        );
    } else {
        match policy_security::verify_admin_only_folder_tree(&entry.file, path, &subject) {
            Ok(()) => return Ok(Existing::Kept),
            Err(error) => warn!(
                path = %path.display(),
                error = format!("{error:#}"),
                "Found a folder LocalSystem Chocolatey deletes that non-administrators can change; renaming it aside"
            ),
        }
    }

    let aside = format!("{name}.untrusted-{}", uuid::Uuid::new_v4());
    rename_file_handle(&entry.file, temp_folder, OsStr::new(&aside))
        .with_context(|| format!("failed to rename {subject} aside to '{aside}'"))?;

    Ok(Existing::Cleared)
}

/// Delete `file` through its handle, with POSIX semantics so that its name is free at once, even while other handles keep it open, and whatever its ReadOnly attribute.
fn delete_by_handle(file: &File) -> anyhow::Result<()> {
    let information = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_INFO_EX_FLAGS(
            FILE_DISPOSITION_FLAG_DELETE.0
                | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS.0
                | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE.0,
        ),
    };
    // SAFETY: `file` is an open handle with `DELETE` access, and `information` is a valid structure of the size passed.
    unsafe {
        SetFileInformationByHandle(
            HANDLE(file.as_raw_handle()),
            FileDispositionInfoEx,
            std::ptr::from_ref(&information).cast(),
            u32::try_from(size_of::<FILE_DISPOSITION_INFO_EX>()).expect("disposition structure size fits u32"),
        )
    }
    .context("SetFileInformationByHandle failed")?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::os::windows::fs::MetadataExt as _;
    use std::path::PathBuf;

    use super::*;
    use crate::executor::is_canceled_error;

    const NAME: &str = "NuGetScratch";
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

    /// The folder's DACL as .NET reads it: whether it is protected from inheritance, and the SIDs it grants access to.
    fn access(path: &Path) -> (bool, BTreeSet<String>) {
        let script = format!(
            "$acl = Get-Acl -LiteralPath '{}'; \
             $lines = @([string]$acl.AreAccessRulesProtected) + @($acl.Access | ForEach-Object {{ $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }}); \
             $bytes = [Text.Encoding]::UTF8.GetBytes($lines -join \"`n\"); [Console]::OpenStandardOutput().Write($bytes, 0, $bytes.Length)",
            path.display()
        );
        let output = std::process::Command::new(super::super::trusted_windows_powershell_executable())
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run Windows PowerShell");
        assert!(output.status.success(), "{output:?}");
        let output = String::from_utf8(output.stdout).expect("UTF-8 output");
        let mut lines = output.lines();
        let protected = lines.next().expect("the protection flag") == "True";
        (protected, lines.map(str::to_owned).collect())
    }

    /// Assert that `path` is a plain folder that only SYSTEM, Administrators and the folder's owner can access.
    fn assert_admin_only_folder(path: &Path) {
        let metadata = std::fs::symlink_metadata(path).expect("inspect the cleanup folder");
        assert!(metadata.is_dir(), "{} is not a folder", path.display());
        assert_eq!(
            metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT,
            0,
            "{} is a reparse point",
            path.display()
        );
        let (protected, sids) = access(path);
        assert!(protected, "{} inherits access from its parent", path.display());
        let admin_only = BTreeSet::from(["S-1-5-18", "S-1-5-32-544", "S-1-3-4"].map(str::to_owned));
        assert!(
            sids.is_subset(&admin_only),
            "{} grants access to {sids:?}",
            path.display()
        );
    }

    fn entries(folder: &Path) -> Vec<PathBuf> {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(folder)
            .expect("list the folder")
            .map(|entry| entry.expect("list the folder").path())
            .collect();
        entries.sort();
        entries
    }

    /// The single entry of `temp` other than `path`, which must be `path` renamed aside.
    fn renamed_aside(temp: &Path, path: &Path, case: &str) -> PathBuf {
        let aside: Vec<PathBuf> = entries(temp).into_iter().filter(|entry| entry != path).collect();
        let [aside] = aside.as_slice() else {
            panic!("{case}: expected one renamed entry, found {aside:?}");
        };
        let aside_name = aside.file_name().expect("entry name").to_string_lossy();
        assert!(
            aside_name.starts_with("NuGetScratch.untrusted-"),
            "{case}: {aside_name}"
        );
        aside.clone()
    }

    fn create_folder(path: &Path, sddl: &str) -> anyhow::Result<()> {
        let descriptor = OwnedSecurityDescriptor::from_sddl(sddl)?;
        elevated_env::create_directory_with_security_descriptor(path, &descriptor)
    }

    fn create_directory_junction(link: &Path, target: &Path) {
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .expect("spawn mklink");
        assert!(status.success(), "failed to create junction {}", link.display());
    }

    fn token_user() -> win_api_wrappers::identity::sid::Sid {
        crate::impersonation::tests::current_process_token()
            .sid_and_attributes()
            .expect("query the token user")
            .sid
    }

    /// Whether the test token is elevated, which it must be to make Administrators the owner of a folder.
    fn is_elevated() -> bool {
        crate::impersonation::tests::current_process_token()
            .is_elevated()
            .expect("query the token elevation")
    }

    // oracle: regression DGW-515
    #[test]
    fn a_missing_cleanup_folder_is_created_for_administrators_only_and_kept_open() {
        let temp = tempfile::tempdir().expect("create the temporary folder");
        let path = temp.path().join(NAME);

        let folders = secure_cleanup_folders_in(temp.path(), &[NAME]).expect("secure the cleanup folder");

        assert_admin_only_folder(&path);
        assert!(
            std::fs::remove_dir(&path).is_err(),
            "the cleanup folder was deleted while the broker kept it open"
        );
        drop(folders);
        std::fs::remove_dir(&path).expect("delete the cleanup folder once the broker closed it");
    }

    // oracle: regression DGW-515
    #[test]
    fn a_junction_at_a_cleanup_folder_is_deleted_without_touching_its_target() {
        let temp = tempfile::tempdir().expect("create the temporary folder");
        let target = tempfile::tempdir().expect("create the junction target");
        let file = target.path().join("kept.txt");
        std::fs::write(&file, "kept").expect("write the target file");
        let mut permissions = std::fs::metadata(&file).expect("inspect the target file").permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&file, permissions).expect("make the target file read-only");
        create_directory_junction(&temp.path().join(NAME), target.path());

        let _folders = secure_cleanup_folders_in(temp.path(), &[NAME]).expect("secure the cleanup folder");

        assert_admin_only_folder(&temp.path().join(NAME));
        assert_eq!(
            entries(temp.path()),
            [temp.path().join(NAME)],
            "the junction was renamed rather than deleted"
        );
        assert_eq!(std::fs::read_to_string(&file).expect("read the target file"), "kept");
        let metadata = std::fs::metadata(&file).expect("inspect the target file");
        assert!(
            metadata.permissions().readonly(),
            "the target file lost its ReadOnly attribute"
        );
        let mut permissions = metadata.permissions();
        #[expect(
            clippy::permissions_set_readonly_false,
            reason = "lets the temporary folder remove the file"
        )]
        permissions.set_readonly(false);
        std::fs::set_permissions(&file, permissions).expect("make the target file writable");
    }

    // oracle: regression DGW-515
    #[test]
    fn cleanup_folders_others_can_change_are_renamed_aside() {
        let owned_by_the_user = format!("O:{}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;FA;;;OW)", token_user());
        let writable_by_users = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)";

        for (case, sddl) in [
            ("owned by the requester", Some(owned_by_the_user.as_str())),
            ("writable by users", Some(writable_by_users)),
            ("a file", None),
        ] {
            let temp = tempfile::tempdir().expect("create the temporary folder");
            let path = temp.path().join(NAME);
            let marker = match sddl {
                Some(sddl) => {
                    create_folder(&path, sddl).unwrap_or_else(|error| panic!("{case}: {error:#}"));
                    path.join("planted.txt")
                }
                None => path.clone(),
            };
            std::fs::write(&marker, "planted").unwrap_or_else(|error| panic!("{case}: {error}"));

            let folders =
                secure_cleanup_folders_in(temp.path(), &[NAME]).unwrap_or_else(|error| panic!("{case}: {error:#}"));

            assert_admin_only_folder(&path);
            assert!(
                entries(&path).is_empty(),
                "{case}: the cleanup folder holds the planted entry"
            );
            let aside = renamed_aside(temp.path(), &path, case);
            // The planted file inherits only the SYSTEM and Administrators entries, so a test token outside Administrators can't read it, only see it.
            let renamed_marker = match marker.strip_prefix(&path).expect("marker at or below the folder") {
                rest if rest.as_os_str().is_empty() => aside,
                rest => aside.join(rest),
            };
            assert!(
                std::fs::symlink_metadata(&renamed_marker).is_ok_and(|metadata| metadata.is_file()),
                "{case}: the planted entry is not in the renamed entry"
            );
            drop(folders);
        }
    }

    // oracle: regression DGW-515
    #[test]
    fn a_cleanup_folder_whose_security_the_broker_cant_read_is_renamed_aside() {
        let temp = tempfile::tempdir().expect("create the temporary folder");
        let path = temp.path().join(NAME);
        // An `OWNER RIGHTS` entry replaces the owner's implicit `READ_CONTROL`, so nobody can read this folder's security.
        let unreadable = format!("O:{}D:P(A;;0x100000;;;OW)", token_user());
        create_folder(&path, &unreadable).expect("create the folder");

        let folders = secure_cleanup_folders_in(temp.path(), &[NAME]).expect("secure the cleanup folder");

        assert_admin_only_folder(&path);
        let aside = renamed_aside(temp.path(), &path, "unreadable");
        drop(folders);
        std::fs::remove_dir(&aside).expect("delete the renamed folder");
    }

    // oracle: regression DGW-515
    #[test]
    fn a_cleanup_folder_only_administrators_can_change_is_kept() {
        // Making Administrators the owner requires an elevated token.
        if !is_elevated() {
            return;
        }
        let temp = tempfile::tempdir().expect("create the temporary folder");
        let path = temp.path().join(NAME);
        let admin_owned = format!("O:BA{ADMIN_ONLY_DIRECTORY_DACL}");
        create_folder(&path, &admin_owned).expect("create the folder");
        create_folder(&path.join("entry"), &admin_owned).expect("create an entry");

        let _folders = secure_cleanup_folders_in(temp.path(), &[NAME]).expect("secure the cleanup folder");

        assert_eq!(
            entries(temp.path()),
            std::slice::from_ref(&path),
            "the folder was renamed aside"
        );
        assert_eq!(entries(&path), [path.join("entry")], "the folder was replaced");
    }

    // oracle: regression DGW-515
    #[test]
    fn an_administrator_owned_cleanup_folder_holding_an_entry_others_can_change_is_renamed_aside() {
        // Making Administrators the owner requires an elevated token.
        if !is_elevated() {
            return;
        }
        let temp = tempfile::tempdir().expect("create the temporary folder");
        let path = temp.path().join(NAME);
        create_folder(&path, &format!("O:BA{ADMIN_ONLY_DIRECTORY_DACL}")).expect("create the folder");
        create_folder(
            &path.join("planted"),
            "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)",
        )
        .expect("create an entry users can write");

        let _folders = secure_cleanup_folders_in(temp.path(), &[NAME]).expect("secure the cleanup folder");

        assert!(entries(&path).is_empty(), "the cleanup folder holds the planted entry");
        let aside = renamed_aside(temp.path(), &path, "planted entry");
        assert_eq!(entries(&aside), [aside.join("planted")]);
    }

    // oracle: regression DGW-515
    #[test]
    fn a_plan_waiting_for_another_returns_when_canceled() {
        let running = wait_for_other_plans(&CancellationToken::new()).expect("start a plan");
        let cancel = CancellationToken::new();
        let waiting = std::thread::spawn({
            let cancel = cancel.clone();
            move || wait_for_other_plans(&cancel).map(drop)
        });

        std::thread::sleep(Duration::from_millis(500));
        assert!(!waiting.is_finished(), "a plan started while another was running");
        cancel.cancel();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !waiting.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let stopped = waiting.is_finished();
        // Ending the running plan lets a waiting plan that ignores cancellation start, so the join below returns either way.
        drop(running);
        let waited = waiting.join().expect("the waiting plan");
        assert!(stopped, "a canceled plan kept waiting for the running one");
        let error = waited.expect_err("a canceled plan must not start");
        assert!(is_canceled_error(&error), "{error:#}");
    }
}
