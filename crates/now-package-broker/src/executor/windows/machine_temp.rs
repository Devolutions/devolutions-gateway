//! Folders of the machine `TEMP` that Chocolatey uses when it runs as LocalSystem, secured for the whole of each such run.
//!
//! As LocalSystem, Chocolatey takes its temporary folder from the machine environment, where users can create entries.
//! At the end of every run it deletes `NuGetScratch` and `x\nuget` there recursively, after clearing the ReadOnly, Hidden and System attributes of every file below them.
//! A user who created a junction at `x`, or at or below `NuGetScratch`, would have SYSTEM change or delete files anywhere.
//! A Chocolatey run that a package script starts gets no `--cache-location`, unlike the plan's own, so it downloads installers into `chocolatey` there and runs them.
//! A user who could change that folder could swap a download before SYSTEM runs it.
//! Before each run, the broker leaves the three folders, `NuGetScratch`, `x` and `chocolatey`, as folders only administrators can change, and keeps them open until the run ends.
//! While they are open, nobody can delete or rename them, so the run's own cleanup fails to delete `NuGetScratch`, which stays for the next run.
//! It also runs one such plan at a time, since a plan's handles would make another plan's checks fail, and refuses a plan that would wait behind [`MAX_WAITING_PLANS`] others.
//!
//! The broker trusts the machine `TEMP` folder itself, which administrators choose: users can't rename or replace `C:\Windows\Temp`.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context as _, bail};
use parking_lot::{Mutex, MutexGuard};
use tokio_util::sync::CancellationToken;
use tracing::warn;
use win_api_wrappers::undoc::OBJECT_ATTRIBUTES;
use windows::Win32::Foundation::{
    ERROR_INVALID_PARAMETER, ERROR_SHARING_VIOLATION, HANDLE, NTSTATUS, RtlNtStatusToDosError, UNICODE_STRING,
};
use windows::Win32::Storage::FileSystem::{
    DELETE, FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO_EX, FILE_DISPOSITION_INFO_EX_FLAGS,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_TRAVERSE, FileDispositionInfoEx, READ_CONTROL, SYNCHRONIZE, SetFileInformationByHandle,
};

use super::elevated_env::{self, ADMIN_ONLY_DIRECTORY_DACL};
use super::interruptible::run_interruptible;
use super::{OperationCanceled, OwnedSecurityDescriptor, RegistryString};
use crate::policy_security;
use crate::policy_store::windows::rename_file_handle;

/// `NtCreateFile` values, from the Windows Driver Kit's `wdm.h` and `ntifs.h`.
const FILE_OPEN: u32 = 0x0000_0001;
const FILE_CREATE: u32 = 0x0000_0002;
const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
const FILE_OPEN_FOR_BACKUP_INTENT: u32 = 0x0000_4000;
const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;

#[repr(C)]
struct IoStatusBlock {
    status_or_pointer: usize,
    information: usize,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtCreateFile(
        file_handle: *mut HANDLE,
        desired_access: u32,
        object_attributes: *const OBJECT_ATTRIBUTES,
        io_status_block: *mut IoStatusBlock,
        allocation_size: *const i64,
        file_attributes: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        ea_buffer: *const core::ffi::c_void,
        ea_length: u32,
    ) -> NTSTATUS;
}

/// The folders of the machine `TEMP` that Chocolatey uses as LocalSystem: the two it deletes, or whose child it deletes, and the download cache of a run without `--cache-location`.
const CLEANUP_FOLDERS: [&str; 3] = ["NuGetScratch", "x", CACHE_FOLDER];

/// The download cache of a LocalSystem Chocolatey run without `--cache-location` or a configured `cacheLocation`.
const CACHE_FOLDER: &str = "chocolatey";

/// Times a cleanup folder is cleared and created, since another process can take its name in between.
const CREATE_ATTEMPTS: usize = 3;

/// How often a plan waiting for another checks whether it was canceled.
const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// How many LocalSystem Chocolatey plans may wait for their turn at once.
///
/// A waiting plan keeps a thread of the runtime's blocking pool, which has 512 threads by default.
/// 32 is well above what a local client submits at once, and far below the size of that pool.
const MAX_WAITING_PLANS: usize = 32;

/// Held for the whole of a LocalSystem Chocolatey plan.
static LOCAL_SYSTEM_CHOCOLATEY_PLAN: Mutex<()> = parking_lot::const_mutex(());

/// How many LocalSystem Chocolatey plans wait for their turn.
static WAITING_PLANS: AtomicUsize = AtomicUsize::new(0);

/// Wait until no other LocalSystem Chocolatey plan of the broker runs, unless `cancel_token` fires first.
///
/// A plan that would wait while [`MAX_WAITING_PLANS`] plans already wait is refused at once.
/// Chocolatey's own global mutex covers only its startup and its configuration writes, not the run that ends with its cleanup.
pub(super) fn wait_for_other_plans(cancel_token: &CancellationToken) -> anyhow::Result<MutexGuard<'static, ()>> {
    wait_for_turn(
        &LOCAL_SYSTEM_CHOCOLATEY_PLAN,
        &WAITING_PLANS,
        MAX_WAITING_PLANS,
        cancel_token,
    )
}

/// Take `turn` once it is free, unless `cancel_token` fires first, counting the plan in `waiting` while it waits.
///
/// A plan that would wait while `max_waiting` plans already wait is refused at once.
fn wait_for_turn<'turn>(
    turn: &'turn Mutex<()>,
    waiting: &AtomicUsize,
    max_waiting: usize,
    cancel_token: &CancellationToken,
) -> anyhow::Result<MutexGuard<'turn, ()>> {
    if cancel_token.is_cancelled() {
        return Err(anyhow::Error::new(OperationCanceled));
    }
    if let Some(guard) = turn.try_lock() {
        return Ok(guard);
    }
    let _waiting = WaitingPlan::count(waiting, max_waiting)?;
    loop {
        if cancel_token.is_cancelled() {
            return Err(anyhow::Error::new(OperationCanceled));
        }
        if let Some(guard) = turn.try_lock_for(CANCEL_POLL_INTERVAL) {
            return Ok(guard);
        }
    }
}

/// A plan counted as waiting for its turn until it is dropped.
struct WaitingPlan<'count>(&'count AtomicUsize);

impl<'count> WaitingPlan<'count> {
    /// Count one more waiting plan in `waiting`, unless `max_waiting` plans already wait.
    fn count(waiting: &'count AtomicUsize, max_waiting: usize) -> anyhow::Result<Self> {
        waiting
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < max_waiting).then_some(count + 1)
            })
            .map_err(|count| {
                anyhow::anyhow!(
                    "the queue of elevated Chocolatey operations is full: {count} already wait for their turn"
                )
            })?;
        Ok(Self(waiting))
    }
}

impl Drop for WaitingPlan<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// How long securing the cleanup folders may take before the plan is refused.
///
/// Securing touches only a few local folders and normally takes milliseconds.
/// Taking longer usually means another process is holding up an open, for example with an oplock it doesn't release, and users can create such entries in the machine `TEMP`.
/// A long walk of what is below the folders, for example a large download cache in `chocolatey`, takes longer too, and `CancelSynchronousIo` can't shorten it.
///
/// UNTESTED: The walk of what is below `x` and `chocolatey` stays well within this deadline.
/// Once they are secured, only administrators and SYSTEM can add entries below them, and no broker run writes below `x`, since Chocolatey's NuGet works in the run's own `TEMP`.
/// `chocolatey` grows, though: Chocolatey runs that a plan's package scripts start, and Chocolatey runs as SYSTEM outside the broker that set no `cacheLocation`, such as scheduled tasks and management tools, download into it.
/// Chocolatey also gives package scripts that folder as their `TEMP`, so installers leave their temporary files there.
/// A walk that outlasts the deadline refuses every LocalSystem Chocolatey plan, with an error that names the folder and says that clearing it lets plans run again, until an administrator clears it.
/// DGW-537 tracks recovering without an administrator.
/// When changing this deadline, or when a Chocolatey or NuGet version changes where it writes, check what makes these folders grow from run to run.
const SECURE_DEADLINE: Duration = Duration::from_secs(30);

/// Leave each folder Chocolatey uses in the machine `TEMP` as a folder only administrators can change, and keep it open until the returned guard is dropped.
///
/// Nothing is secured when the machine `TEMP` resolves into `run_profile`, the profile folder of the plan whose environment `vars` is.
/// Securing that is canceled, or passes [`SECURE_DEADLINE`], fails with every handle it opened closed again.
/// Only waits that `CancelSynchronousIo` interrupts end early, so the time it takes is not a hard limit.
//
// FIXME: The broker protects these folders only because Chocolatey, as LocalSystem, deletes `NuGetScratch` and `x\nuget` from the machine `TEMP`, where users can create entries, at the end of every run.
// Its temporary-path lookup reads the machine `TEMP` from the registry for SYSTEM, whatever the run's own `TEMP` is, and no setting moves `NuGetScratch` and `x`.
// A Chocolatey run that a package script starts also takes its download cache from there, unless Chocolatey's configuration sets `cacheLocation`, since only the plan's own run gets `--cache-location`.
// Move the cleanup and that cache into folders private to the run, and drop this protection, once Chocolatey allows it.
pub(super) fn secure_cleanup_folders(
    vars: &HashMap<String, String>,
    run_profile: &Path,
    cancel_token: &CancellationToken,
) -> anyhow::Result<CleanupFolders> {
    use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;

    let temp = super::registry_string(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        "TEMP",
    )?
    .context("the machine environment has no TEMP variable")?;

    secure_cleanup_folders_bounded(
        Path::new(&chocolatey_temp_folder(temp, vars)),
        &CLEANUP_FOLDERS,
        Some(run_profile),
        cancel_token,
        SECURE_DEADLINE,
    )
}

/// Run [`secure_cleanup_folders_in`], and end it when `cancel_token` fires or `limit` elapses.
///
/// Securing opens, inspects, renames and deletes entries any user can create in `temp`, and a user can hold up such an open with an oplock it never releases.
/// So securing runs through [`run_interruptible`], whose canceled open fails, and securing then returns and closes what it opened.
/// Securing is told to stop before its I/O is canceled, so no canceled check is read as an entry that others can change and acted on.
/// A rename or deletion whose check passed just before the stop still runs, on a genuine finding.
///
/// UNTESTED: Securing waits on other processes only in synchronous file I/O; see `secure_cleanup_folders_in`.
fn secure_cleanup_folders_bounded(
    temp: &Path,
    names: &'static [&'static str],
    run_profile: Option<&Path>,
    cancel_token: &CancellationToken,
    limit: Duration,
) -> anyhow::Result<CleanupFolders> {
    run_interruptible(
        "secure-chocolatey-cleanup-folders",
        || {
            format!(
                "securing the cleanup folders in the machine TEMP folder '{}'",
                temp.display()
            )
        },
        cancel_token,
        limit,
        |stop| secure_cleanup_folders_in(temp, names, run_profile, stop),
    )
}

/// Open the folder at `path` to resolve it and open entries relative to it.
fn open_folder(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .access_mode((FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES).0)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(path)
}

/// Open handles to the secured cleanup folders.
///
/// While they are open, nobody else can delete or rename the folders or their ancestors, so a Chocolatey process that outlived an earlier plan, or one that runs outside the broker, can't free a folder's name during the plan.
/// Chocolatey's own cleanup at the end of the run then fails to delete `NuGetScratch`, which stays for the next run.
/// Chocolatey retries the deletion for under a second, records the failure in its log file only, and skips the rest of that cleanup, whose other folders are below `x`, which stays too, or in the run's profile, which the broker removes.
#[must_use]
pub(super) struct CleanupFolders {
    _handles: Vec<File>,
}

/// Leave each of `names` in the folder `temp` as a folder only administrators can change, and keep it open, unless `temp` is inside the folder `run_profile`.
///
/// Once `stop` is set, nothing is renamed or deleted, and securing fails instead.
///
/// UNTESTED: Securing waits on other processes only in synchronous file I/O, which `CancelSynchronousIo` interrupts.
/// A wait on anything else, such as an event or a lock, would not end at the deadline and would keep the plan, and the lock on LocalSystem Chocolatey plans, held.
/// Check the waits of this function and of what it calls when changing any of them, including `policy_security::verify_admin_only_folder_tree`, which reaches `verify_admin_only_folder` and `verify_folder_contents`.
/// An entry whose security SYSTEM can't read is opened without `SYNCHRONIZE`, and a read-handle oplock on it is broken by the rename aside.
/// Whether `CancelSynchronousIo` reaches that rename is untested, since the tests hold oplocks only on entries SYSTEM can read; check that a rename held up this way ends at the deadline.
fn secure_cleanup_folders_in(
    temp: &Path,
    names: &[&str],
    run_profile: Option<&Path>,
    stop: &AtomicBool,
) -> anyhow::Result<CleanupFolders> {
    let temp_folder =
        open_folder(temp).with_context(|| format!("failed to open the temporary folder '{}'", temp.display()))?;
    // The folder checks compare the path of each folder with the path its handle resolves to, so they need the spelling Windows resolves `TEMP` to.
    let temp = policy_security::final_path_from_handle(&temp_folder)
        .with_context(|| format!("failed to resolve the temporary folder '{}'", temp.display()))?;

    // A machine `TEMP` named after a profile variable resolves into the run's profile, a new folder only administrators can change, which the broker removes after the run.
    // Keeping folders open there would keep the broker from removing the profile, for each run.
    if let Some(profile) = run_profile {
        let profile = open_folder(profile)
            .and_then(|folder| policy_security::final_path_from_handle(&folder).map_err(std::io::Error::other))
            .with_context(|| format!("failed to resolve the run's profile '{}'", profile.display()))?;
        if temp.starts_with(&profile) {
            return Ok(CleanupFolders { _handles: Vec::new() });
        }
    }

    let mut handles = Vec::with_capacity(names.len());
    for name in names {
        let path = temp.join(name);
        // Securing that the deadline stopped fails even when the folder's check finished after it, so that the refusal names the folder whose check outlasted it.
        // UNTESTED: A check of `chocolatey` that finishes only after the deadline, as a walk of a large cache that `CancelSynchronousIo` never caught in an I/O would, still gets the advice to clear the folder.
        // The tests stop securing with an oplock, whose canceled open fails the check; check that `ensure_not_stopped` still follows each folder's securing.
        let secured = secure_cleanup_folder(&temp_folder, &path, name, stop)
            .and_then(|folder| ensure_not_stopped(stop).map(|()| folder))
            .map_err(|error| {
                // The cache grows from run to run until its check outlasts the deadline; see `SECURE_DEADLINE`.
                if *name == CACHE_FOLDER && stop.load(Ordering::SeqCst) {
                    error.context(format!(
                        "the check of Chocolatey's cache folder '{}' didn't finish in time; clearing that folder lets elevated Chocolatey operations run again",
                        path.display()
                    ))
                } else {
                    error
                }
            })?;
        handles.push(secured);
    }

    Ok(CleanupFolders { _handles: handles })
}

/// The machine `TEMP` value `temp` as Chocolatey resolves it in a process whose environment is `vars`.
///
/// .NET expands a `REG_EXPAND_SZ` value as it reads it, and Chocolatey expands the result again.
///
/// Chocolatey resolves the value again for its cleanup at the end of the run, and a Chocolatey run that a package script starts resolves it for its cache, both after `Update-SessionEnvironment` may have added the variables of SYSTEM's own `HKCU\Environment`.
/// Each resolves to the same folder unless the machine `TEMP` value, or a machine variable it names, changes meanwhile, or the value names a variable that SYSTEM's `HKCU\Environment` defines differently.
/// Only administrators and SYSTEM can set either value, and Windows' default, `%SystemRoot%\TEMP`, resolves to the same folder after a refresh.
fn chocolatey_temp_folder(temp: RegistryString, vars: &HashMap<String, String>) -> String {
    let temp = if temp.expandable {
        elevated_env::expand_variables(&temp.value, vars)
    } else {
        temp.value
    };

    elevated_env::expand_variables(&temp, vars)
}

/// Leave the entry `name` of `temp_folder`, at `path`, as a folder only administrators can change, keeping the folder there if only they can change it and every entry below it, and return a handle to it.
///
/// Anything else is cleared first: a reparse point is deleted through its own handle, so the deletion never follows it, and any other entry is renamed aside, so nothing below it is opened.
///
/// Keeping a folder relies on nobody else still holding a handle that can change it or an entry below it, which a non-administrator can't arrange, since they can't make Administrators or SYSTEM own what they create and the broker never hardens an entry in place; an administrator who hardens a tree in place while a user holds a handle into it chooses to trust that user.
fn secure_cleanup_folder(temp_folder: &File, path: &Path, name: &str, stop: &AtomicBool) -> anyhow::Result<File> {
    let descriptor = OwnedSecurityDescriptor::from_sddl(ADMIN_ONLY_DIRECTORY_DACL)
        .context("failed to build the cleanup folder security descriptor")?;

    // UNTESTED: An entry another process creates after the folder was cleared is cleared in turn, and the run is refused only once every attempt lost that race.
    // Tests can't create the entry between the clearing and the creation; check that a failed creation goes back to opening the entry.
    for _ in 0..CREATE_ATTEMPTS {
        match open_entry(temp_folder, name) {
            Ok(entry) => {
                if clear_unless_admin_only(&entry, temp_folder, path, name, stop)? == Existing::Kept {
                    return Ok(entry.file);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            // Nothing can delete or rename an entry another process keeps open without delete sharing.
            Err(error) if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION.0.cast_signed()) => {
                return Err(error).with_context(|| format!("another process keeps '{}' open", path.display()));
            }
            Err(error) => return Err(error).with_context(|| format!("failed to open '{}'", path.display())),
        }

        // UNTESTED: The kept handle comes from the call that creates the folder, so it is that folder even if something deletes it and a user plants a junction at its name before the broker would reopen it.
        // Tests can't delete the folder between a creation and an open; keep the handle this call returns rather than opening the path again.
        match nt_create_file(
            temp_folder,
            name,
            (DELETE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE).0,
            FILE_CREATE,
            FILE_DIRECTORY_FILE,
            Some(&descriptor),
        ) {
            Ok(folder) => return Ok(folder),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error).with_context(|| format!("failed to create '{}'", path.display())),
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

/// Open the entry `name` of `temp_folder` itself, even if it is a reparse point.
fn open_entry(temp_folder: &File, name: &str) -> std::io::Result<Entry> {
    let open = |access: u32| nt_create_file(temp_folder, name, access, FILE_OPEN, 0, None);

    match open((DELETE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE).0) {
        Ok(file) => Ok(Entry {
            file,
            inspectable: true,
        }),
        // The owner of an entry can deny SYSTEM every access, while the parent still grants `DELETE` and `FILE_READ_ATTRIBUTES`, which suffice to clear it.
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => open((DELETE | FILE_READ_ATTRIBUTES).0)
            .map(|file| Entry {
                file,
                inspectable: false,
            }),
        Err(error) => Err(error),
    }
}

/// Open or create the entry `name` of `folder` itself, even if it is a reparse point, with no access beyond `access`, and with `descriptor` if it creates the entry.
///
/// Unlike `CreateFileW`, which always adds `SYNCHRONIZE` and `FILE_READ_ATTRIBUTES`, `NtCreateFile` asks only for `access`, so it opens an entry whose own DACL grants nothing when the parent grants `access`.
/// A handle without `SYNCHRONIZE` doesn't support synchronous I/O, only the attribute, rename and deletion requests made here.
/// Without `FILE_SHARE_DELETE`, nobody else can rename or delete the entry while the handle is open.
fn nt_create_file(
    folder: &File,
    name: &str,
    access: u32,
    disposition: u32,
    options: u32,
    descriptor: Option<&OwnedSecurityDescriptor>,
) -> std::io::Result<File> {
    // An empty name would open `folder` itself, and a separator would follow reparse points before the last component.
    debug_assert!(
        !name.is_empty() && !name.contains(['\\', '/']),
        "'{name}' is not a single path component"
    );
    let mut name: Vec<u16> = name.encode_utf16().collect();
    let name_byte_len = u16::try_from(name.len() * size_of::<u16>()).expect("a cleanup folder name is short");
    let object_name = UNICODE_STRING {
        Length: name_byte_len,
        MaximumLength: name_byte_len,
        Buffer: windows::core::PWSTR(name.as_mut_ptr()),
    };
    let object_attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).expect("OBJECT_ATTRIBUTES size fits u32"),
        RootDirectory: HANDLE(folder.as_raw_handle()),
        ObjectName: &raw const object_name,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: descriptor.map_or(std::ptr::null(), |descriptor| descriptor.0.0.cast_const()),
        SecurityQualityOfService: std::ptr::null(),
    };
    let synchronous = if access & SYNCHRONIZE.0 != 0 {
        FILE_SYNCHRONOUS_IO_NONALERT
    } else {
        0
    };
    let mut handle = HANDLE::default();
    let mut io_status = IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };

    // SAFETY: The folder handle, the object attributes with the name and descriptor they point to, the output handle and the I/O status block all outlive the call.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            access,
            &object_attributes,
            &mut io_status,
            std::ptr::null(),
            0,
            (FILE_SHARE_READ | FILE_SHARE_WRITE).0,
            disposition,
            options | synchronous | FILE_OPEN_FOR_BACKUP_INTENT | FILE_OPEN_REPARSE_POINT,
            std::ptr::null(),
            0,
        )
    };
    if status.is_err() {
        // SAFETY: `RtlNtStatusToDosError` accepts any status.
        let code = unsafe { RtlNtStatusToDosError(status) };
        return Err(std::io::Error::from_raw_os_error(code.cast_signed()));
    }

    // SAFETY: A successful `NtCreateFile` returns a new handle that nothing else owns.
    Ok(File::from(unsafe { OwnedHandle::from_raw_handle(handle.0) }))
}

/// The error of securing that was told to stop.
const STOPPED: &str = "securing the cleanup folders was stopped";

/// Fail once securing was told to stop, so that the canceled I/O that follows is not acted on.
fn ensure_not_stopped(stop: &AtomicBool) -> anyhow::Result<()> {
    if stop.load(Ordering::SeqCst) {
        bail!(STOPPED);
    }
    Ok(())
}

/// Clear `entry`, opened from `path` in `temp_folder`, unless it is a folder only administrators can change, with no entry below it that others can change.
///
/// Fails without renaming or deleting anything once `stop` is set.
///
/// UNTESTED: Nothing is renamed or deleted once `stop` is set, and a check canceled by the stop is not read as a finding about the entry.
/// A deletion of a reparse point that the stop cut short also keeps its error, which names the entry, as the cause of the refusal.
/// Tests set `stop` before securing starts, but can't make an I/O fail as canceled at a chosen point without racing the thread.
/// Check that each call of `delete_by_handle` and `rename_file_handle` follows a check of `stop` that comes after the checks it acts on.
fn clear_unless_admin_only(
    entry: &Entry,
    temp_folder: &File,
    path: &Path,
    name: &str,
    stop: &AtomicBool,
) -> anyhow::Result<Existing> {
    let subject = format!("cleanup folder '{}'", path.display());
    let is_reparse_point =
        policy_security::is_reparse_point(&entry.file).with_context(|| format!("failed to inspect {subject}"))?;
    if is_reparse_point {
        ensure_not_stopped(stop)?;
        match delete_by_handle(&entry.file) {
            Ok(()) => {
                warn!(path = %path.display(), "Deleted a reparse point at a folder LocalSystem Chocolatey uses");
                return Ok(Existing::Cleared);
            }
            // UNTESTED: A reparse point that can't be deleted through its handle is renamed aside.
            // NTFS volumes, which tests use, delete it; check on a volume without POSIX delete semantics.
            Err(error) => {
                let error = error.context(format!("failed to delete the reparse point at {subject}"));
                // A deletion held up by another process, for example through an oplock, fails as canceled once securing is stopped, and its error names the entry.
                if stop.load(Ordering::SeqCst) {
                    return Err(error.context(STOPPED));
                }
                warn!(
                    path = %path.display(),
                    error = format!("{error:#}"),
                    "Failed to delete a reparse point at a folder LocalSystem Chocolatey uses; renaming it aside"
                );
            }
        }
    } else if !entry.inspectable {
        ensure_not_stopped(stop)?;
        warn!(
            path = %path.display(),
            "Found a folder LocalSystem Chocolatey uses whose security SYSTEM can't read; renaming it aside"
        );
    } else {
        match policy_security::verify_admin_only_folder_tree(&entry.file, path, &subject) {
            Ok(()) => return Ok(Existing::Kept),
            Err(error) => {
                // A canceled check fails the same way as a finding about the folder, so once securing is stopped its error is no finding, but it names the entry that held the check up.
                if stop.load(Ordering::SeqCst) {
                    return Err(error.context(STOPPED));
                }
                warn!(
                    path = %path.display(),
                    error = format!("{error:#}"),
                    "Found a folder LocalSystem Chocolatey uses that non-administrators can change; renaming it aside"
                );
            }
        }
    }

    ensure_not_stopped(stop)?;

    let aside = format!("{name}.untrusted-{}", uuid::Uuid::new_v4());
    rename_file_handle(&entry.file, temp_folder, OsStr::new(&aside))
        .with_context(|| format!("failed to rename {subject} aside to '{aside}'"))?;

    Ok(Existing::Cleared)
}

/// Delete `file` through its handle, with POSIX semantics so that its name is free at once, even while other handles keep it open, and whatever its ReadOnly attribute.
fn delete_by_handle(file: &File) -> anyhow::Result<()> {
    let delete = |flags: u32| {
        let information = FILE_DISPOSITION_INFO_EX {
            Flags: FILE_DISPOSITION_INFO_EX_FLAGS(flags),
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
    };

    let posix_delete = FILE_DISPOSITION_FLAG_DELETE.0 | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS.0;
    match delete(posix_delete | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE.0) {
        // UNTESTED: A Windows version with the extended disposition class but not the flag ignoring the ReadOnly attribute rejects the flag as an invalid parameter, and the deletion is retried without it.
        // Versions before Windows 10 1709 lack the class, so both attempts fail and the reparse point is renamed aside; the test runners all support the flag, so check on Windows 10 1709 when changing the flags.
        Err(error) if error.code() == ERROR_INVALID_PARAMETER.to_hresult() => delete(posix_delete),
        result => result,
    }
    .context("SetFileInformationByHandle failed")
}

#[cfg(test)]
pub(super) mod tests {
    use std::collections::BTreeSet;
    use std::mem::ManuallyDrop;
    use std::os::windows::fs::MetadataExt as _;
    use std::path::PathBuf;
    use std::time::Instant;

    use windows::Win32::System::IO::OVERLAPPED;

    use super::*;
    use crate::executor::is_canceled_error;

    const NAME: &str = "NuGetScratch";
    const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

    /// `path` as Windows resolves it, as securing names a folder in its errors, which differs from the runners' `TEMP`, written with short names.
    fn resolved_path(path: &Path) -> String {
        let resolved = std::fs::canonicalize(path).expect("resolve the folder");
        resolved
            .to_str()
            .and_then(|resolved| resolved.strip_prefix(r"\\?\"))
            .expect("a local path")
            .to_owned()
    }

    /// The folder's DACL as Windows writes it in SDDL: whether it is protected from inheritance, and the trustee of each entry, by its SDDL name.
    fn access(path: &Path) -> (bool, BTreeSet<String>) {
        let sddl = super::super::tests::read_file_dacl_sddl(path);
        let dacl = sddl
            .strip_prefix("D:")
            .unwrap_or_else(|| panic!("{} has no DACL: {sddl}", path.display()));
        let (flags, entries) = dacl.split_at(dacl.find('(').unwrap_or(dacl.len()));
        let trustees = entries
            .split('(')
            .skip(1)
            .map(|entry| {
                entry
                    .trim_end_matches(')')
                    .rsplit(';')
                    .next()
                    .unwrap_or_default()
                    .to_owned()
            })
            .collect();
        (flags.contains('P'), trustees)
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
        // SYSTEM, Administrators and OWNER RIGHTS.
        let admin_only = BTreeSet::from(["SY", "BA", "OW"].map(str::to_owned));
        assert!(
            sids.is_subset(&admin_only),
            "{} grants access to {sids:?}",
            path.display()
        );
    }

    /// Secure the cleanup folder `NAME` of `temp`, keeping it open until the guard is dropped.
    fn secure(temp: &Path) -> anyhow::Result<CleanupFolders> {
        secure_cleanup_folders_in(temp, &[NAME], None, &AtomicBool::new(false))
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

    // oracle: regression DGW-535
    #[test]
    fn a_missing_cleanup_folder_is_created_for_administrators_only_and_kept_open() {
        let temp = tempfile::tempdir().expect("create the temporary folder");
        let path = temp.path().join(NAME);

        let folders = secure(temp.path()).expect("secure the cleanup folder");

        assert_admin_only_folder(&path);
        assert!(
            std::fs::remove_dir(&path).is_err(),
            "the cleanup folder was deleted while the broker kept it open"
        );
        drop(folders);
        std::fs::remove_dir(&path).expect("delete the cleanup folder once the broker closed it");
    }

    // oracle: regression DGW-535
    #[test]
    fn a_junction_at_a_cleanup_folder_is_deleted_without_touching_its_target() {
        let temp = tempfile::tempdir().expect("create the temporary folder");
        let target = tempfile::tempdir().expect("create the junction target");
        let file = target.path().join("kept.txt");
        std::fs::write(&file, "kept").expect("write the target file");
        let mut permissions = std::fs::metadata(&file).expect("inspect the target file").permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&file, permissions).expect("make the target file read-only");
        let junction = temp.path().join(NAME);
        create_directory_junction(&junction, target.path());
        // A ReadOnly attribute on the junction itself would make a plain deletion fail.
        let status = std::process::Command::new("attrib")
            .arg("+R")
            .arg("/L")
            .arg(&junction)
            .stdout(std::process::Stdio::null())
            .status()
            .expect("spawn attrib");
        assert!(status.success(), "failed to make the junction read-only");
        let attributes = std::fs::symlink_metadata(&junction)
            .expect("inspect the junction")
            .file_attributes();
        assert_ne!(attributes & FILE_ATTRIBUTE_READONLY, 0, "the junction is not read-only");

        let _folders = secure(temp.path()).expect("secure the cleanup folder");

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

    // oracle: regression DGW-535
    #[test]
    fn cleanup_folders_others_can_change_are_renamed_aside() {
        let owned_by_the_user = format!("O:{}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;FA;;;OW)", token_user());
        let writable_by_users = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)";

        for (case, sddl) in [
            ("owned by the requester", owned_by_the_user.as_str()),
            ("writable by users", writable_by_users),
        ] {
            let temp = tempfile::tempdir().expect("create the temporary folder");
            let path = temp.path().join(NAME);
            create_folder(&path, sddl).unwrap_or_else(|error| panic!("{case}: {error:#}"));
            std::fs::write(path.join("planted.txt"), "planted").unwrap_or_else(|error| panic!("{case}: {error}"));

            let folders = secure(temp.path()).unwrap_or_else(|error| panic!("{case}: {error:#}"));

            assert_admin_only_folder(&path);
            assert!(
                entries(&path).is_empty(),
                "{case}: the cleanup folder holds the planted entry"
            );
            let aside = renamed_aside(temp.path(), &path, case);
            // The planted file inherits only the SYSTEM and Administrators entries, so a test token outside Administrators can't read it, only see it.
            assert!(
                std::fs::symlink_metadata(aside.join("planted.txt")).is_ok_and(|metadata| metadata.is_file()),
                "{case}: the planted entry is not in the renamed folder"
            );
            drop(folders);
        }
    }

    // oracle: regression DGW-535
    #[test]
    fn every_folder_local_system_chocolatey_uses_is_secured() {
        let temp = tempfile::tempdir().expect("create the temporary folder");
        // Chocolatey deletes `NuGetScratch` and `x\nuget` at the end of a run, and a run that a package script starts downloads into `chocolatey`.
        let names = ["NuGetScratch", "x", "chocolatey"];
        for name in names {
            create_folder(
                &temp.path().join(name),
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)",
            )
            .unwrap_or_else(|error| panic!("{name}: {error:#}"));
        }

        let _folders = secure_cleanup_folders_in(temp.path(), &CLEANUP_FOLDERS, None, &AtomicBool::new(false))
            .expect("secure the cleanup folders");

        for name in names {
            assert_admin_only_folder(&temp.path().join(name));
        }
    }

    // oracle: regression DGW-535
    #[test]
    fn a_file_at_a_cleanup_folder_path_is_renamed_aside() {
        let temp = tempfile::tempdir().expect("create the temporary folder");
        let path = temp.path().join(NAME);
        std::fs::write(&path, "planted").expect("plant the file");

        let _folders = secure(temp.path()).expect("secure the cleanup folder");

        assert_admin_only_folder(&path);
        let aside = renamed_aside(temp.path(), &path, "a file");
        assert_eq!(
            std::fs::read_to_string(aside).expect("read the renamed file"),
            "planted"
        );
    }

    /// Secures the folder after `plant` put an entry named `NAME` in a temporary folder, with the order to stop already given, and checks that the entry is still the only one there and `intact` finds it unchanged.
    fn assert_securing_that_was_told_to_stop_leaves_the_entry_in_place(
        plant: impl FnOnce(&Path),
        intact: impl FnOnce(&Path) -> bool,
    ) {
        let temp = tempfile::tempdir().expect("create the temporary folder");
        let path = temp.path().join(NAME);
        plant(&path);

        let result = secure_cleanup_folders_in(temp.path(), &[NAME], None, &AtomicBool::new(true));

        assert!(result.is_err(), "securing that was told to stop succeeded");
        assert_eq!(
            entries(temp.path()),
            vec![path.clone()],
            "an entry was renamed or deleted"
        );
        assert!(intact(&path), "the planted entry changed");
    }

    // oracle: regression DGW-535
    #[test]
    fn securing_that_was_told_to_stop_leaves_a_junction_in_place() {
        let target = tempfile::tempdir().expect("create the junction target");

        assert_securing_that_was_told_to_stop_leaves_the_entry_in_place(
            |path| create_directory_junction(path, target.path()),
            |path| {
                let metadata = std::fs::symlink_metadata(path).expect("inspect the planted entry");
                metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            },
        );
    }

    // oracle: regression DGW-535
    #[test]
    fn securing_that_was_told_to_stop_leaves_a_file_in_place() {
        assert_securing_that_was_told_to_stop_leaves_the_entry_in_place(
            |path| std::fs::write(path, "planted").expect("plant the file"),
            |path| {
                std::fs::symlink_metadata(path)
                    .expect("inspect the planted entry")
                    .is_file()
            },
        );
    }

    // oracle: regression DGW-535
    #[test]
    fn securing_that_was_told_to_stop_keeps_its_folder_checks_error_as_the_cause() {
        let temp = tempfile::tempdir().expect("create the temporary folder");
        let path = temp.path().join(NAME);
        create_folder(&path, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)").expect("plant the folder");
        let resolved = &resolved_path(&path);

        // The stop is set before securing starts, so the folder check runs as one the stop cut short would, and fails on the folder others can change.
        let Err(error) = secure_cleanup_folders_in(temp.path(), &[NAME], None, &AtomicBool::new(true)) else {
            panic!("securing that was told to stop succeeded");
        };

        // The check's error names the entry it was checking, which a stall below the folder would leave as the only clue, and stays the cause of the stop.
        assert!(!error.to_string().contains(resolved), "{error:#}");
        assert!(
            error.chain().skip(1).any(|cause| cause.to_string().contains(resolved)),
            "{error:#}"
        );
    }

    // oracle: regression DGW-535
    #[test]
    fn securing_that_was_told_to_stop_leaves_a_folder_others_can_change_in_place() {
        let writable_by_users = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)";

        assert_securing_that_was_told_to_stop_leaves_the_entry_in_place(
            |path| {
                create_folder(path, writable_by_users).expect("plant the folder");
                std::fs::write(path.join("planted.txt"), "planted").expect("plant the entry");
            },
            |path| std::fs::symlink_metadata(path.join("planted.txt")).is_ok(),
        );
    }

    // oracle: regression DGW-535
    #[test]
    fn a_cleanup_folder_whose_security_the_broker_cant_read_is_renamed_aside() {
        // Neither folder grants the test token, which owns them, `SYNCHRONIZE`, which only a folder's own DACL can grant, so the full open fails as it does for SYSTEM on a folder a user created with no entry for SYSTEM, or with one denying it everything.
        // In the first, an `OWNER RIGHTS` entry also replaces the owner's implicit `READ_CONTROL`.
        let user = token_user();
        let grants_listing_only = format!("O:{user}D:P(A;;0x1;;;OW)");
        let denies_everyone = format!("O:{user}D:P(D;;FA;;;WD)");

        for (case, sddl) in [
            ("grants listing only", grants_listing_only),
            ("denies everyone", denies_everyone),
        ] {
            let temp = tempfile::tempdir().expect("create the temporary folder");
            let path = temp.path().join(NAME);
            create_folder(&path, &sddl).unwrap_or_else(|error| panic!("{case}: {error:#}"));

            let folders = secure(temp.path()).unwrap_or_else(|error| panic!("{case}: {error:#}"));

            assert_admin_only_folder(&path);
            let aside = renamed_aside(temp.path(), &path, case);
            drop(folders);
            let temp_folder = OpenOptions::new()
                .access_mode(FILE_LIST_DIRECTORY.0)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
                .open(temp.path())
                .expect("open the temporary folder");
            let aside_name = aside
                .file_name()
                .and_then(OsStr::to_str)
                .expect("the renamed folder name");
            let renamed = nt_create_file(
                &temp_folder,
                aside_name,
                (DELETE | FILE_READ_ATTRIBUTES).0,
                FILE_OPEN,
                0,
                None,
            )
            .unwrap_or_else(|error| panic!("{case}: {error}"));
            delete_by_handle(&renamed).unwrap_or_else(|error| panic!("{case}: {error:#}"));
        }
    }

    // oracle: regression DGW-535
    #[test]
    fn a_cleanup_folder_another_process_keeps_open_refuses_the_plan() {
        let temp = tempfile::tempdir().expect("create the temporary folder");
        let path = temp.path().join(CACHE_FOLDER);
        std::fs::create_dir(&path).expect("create the folder");
        let resolved = &resolved_path(&path);
        // Only a handle with read, write or delete access, such as listing the folder, takes part in sharing checks.
        let _held = OpenOptions::new()
            .access_mode(FILE_LIST_DIRECTORY.0)
            .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE).0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(&path)
            .expect("keep the folder open without delete sharing");

        let error = secure_cleanup_folders_in(temp.path(), &[CACHE_FOLDER], None, &AtomicBool::new(false))
            .map(drop)
            .expect_err("a folder nobody can clear must refuse the plan");

        let message = format!("{error:#}");
        assert!(
            message.contains(&format!("another process keeps '{resolved}' open")),
            "{message}"
        );
        // oracle: mutant advice to clear Chocolatey's cache folder when securing wasn't stopped
        assert!(!message.contains("clearing that folder"), "{message}");
    }

    // oracle: regression DGW-535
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

        let folders = secure(temp.path()).expect("secure the cleanup folder");

        assert_eq!(
            entries(temp.path()),
            std::slice::from_ref(&path),
            "the folder was renamed aside"
        );
        assert_eq!(entries(&path), [path.join("entry")], "the folder was replaced");
        std::fs::remove_dir(path.join("entry")).expect("delete the entry");
        assert!(
            std::fs::remove_dir(&path).is_err(),
            "the kept folder was deleted while the broker kept it open"
        );
        drop(folders);
    }

    // oracle: regression DGW-535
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

        let _folders = secure(temp.path()).expect("secure the cleanup folder");

        assert!(entries(&path).is_empty(), "the cleanup folder holds the planted entry");
        let aside = renamed_aside(temp.path(), &path, "planted entry");
        assert_eq!(entries(&aside), [aside.join("planted")]);
    }

    // oracle: reference chocolatey/choco@194ac6262ac75571c44aa0a431c3ab6f36fa73be:src/chocolatey/infrastructure/filesystem/DotNetFileSystem.cs:126-136 GetTempPath, as SYSTEM, calls Environment.ExpandEnvironmentVariables on Environment.GetEnvironmentVariable("TEMP", EnvironmentVariableTarget.Machine), whose registry read expands a REG_EXPAND_SZ value, per Microsoft's RegistryKey.GetValue documentation
    // oracle: reference Windows PowerShell 5.1.26100, where [Environment]::ExpandEnvironmentVariables expands %ÉTAPE%\Temp to C:\Data\Temp once the process variable étape is C:\Data, and leaves %KEY%\Temp spelled with the Kelvin sign U+212A as written once key is C:\Key
    #[test]
    fn the_machine_temp_is_expanded_as_chocolatey_expands_it() {
        let vars = HashMap::from([
            ("OUTER".to_owned(), "%INNER%".to_owned()),
            ("INNER".to_owned(), r"C:\Inner".to_owned()),
            ("\u{E9}tape".to_owned(), r"C:\Data".to_owned()),
            ("key".to_owned(), r"C:\Key".to_owned()),
        ]);

        for (value, expandable, expected) in [
            (r"%OUTER%\Temp", false, r"%INNER%\Temp"),
            (r"%OUTER%\Temp", true, r"C:\Inner\Temp"),
            (r"C:\Temp", true, r"C:\Temp"),
            ("%\u{C9}TAPE%\\Temp", true, r"C:\Data\Temp"),
            // Unicode lowercasing turns the Kelvin sign into `k`, but Windows keeps the names apart.
            ("%\u{212A}EY%\\Temp", true, "%\u{212A}EY%\\Temp"),
        ] {
            let temp = RegistryString {
                value: value.to_owned(),
                expandable,
            };

            assert_eq!(
                chocolatey_temp_folder(temp, &vars),
                expected,
                "{value}, expandable: {expandable}"
            );
        }
    }

    // oracle: regression DGW-535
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
        let deadline = Instant::now() + Duration::from_secs(5);
        while !waiting.is_finished() && Instant::now() < deadline {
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

    // oracle: mutant no bound on the plans waiting for their turn, or a plan refused before that many wait
    #[test]
    fn a_plan_that_would_wait_behind_the_most_waiting_plans_is_refused() {
        let turn = Mutex::new(());
        let waiting = AtomicUsize::new(0);
        let cancel = CancellationToken::new();
        let running = turn.lock();

        std::thread::scope(|scope| {
            // A failing assertion below ends the waiting plans too, so the scope ends and the test fails rather than hangs.
            let _stop_waiting = cancel.clone().drop_guard();
            let waiters: Vec<_> = (0..MAX_WAITING_PLANS)
                .map(|_| scope.spawn(|| wait_for_turn(&turn, &waiting, MAX_WAITING_PLANS, &cancel).map(drop)))
                .collect();
            let deadline = Instant::now() + Duration::from_secs(60);
            while waiting.load(Ordering::Acquire) < MAX_WAITING_PLANS {
                assert!(
                    Instant::now() < deadline,
                    "only {} plans wait for their turn",
                    waiting.load(Ordering::Acquire)
                );
                std::thread::sleep(Duration::from_millis(10));
            }

            // A plan that waits instead of being refused returns once this token fires, so the test fails rather than hangs.
            let late = CancellationToken::new();
            let (refused, stop) = std::sync::mpsc::channel::<()>();
            scope.spawn({
                let late = late.clone();
                move || {
                    let _ = stop.recv_timeout(Duration::from_secs(10));
                    late.cancel();
                }
            });
            let error = wait_for_turn(&turn, &waiting, MAX_WAITING_PLANS, &late)
                .map(drop)
                .expect_err("a plan got the turn another plan holds");
            drop(refused);
            assert!(
                !is_canceled_error(&error),
                "a plan beyond the waiting plans waited for its turn"
            );
            assert!(format!("{error:#}").contains("is full"), "{error:#}");

            cancel.cancel();
            for waiter in waiters {
                let error = waiter
                    .join()
                    .expect("the waiting plan")
                    .expect_err("a waiting plan got the turn another plan holds");
                assert!(
                    is_canceled_error(&error),
                    "a plan within the waiting plans was refused: {error:#}"
                );
            }
        });

        assert_eq!(
            waiting.load(Ordering::Acquire),
            0,
            "plans that stopped waiting are still counted"
        );
        drop(running);
    }

    // oracle: mutant a plan that got its turn still counted as waiting
    #[test]
    fn a_plan_that_gets_its_turn_is_no_longer_counted_as_waiting() {
        let turn = Mutex::new(());
        let waiting = AtomicUsize::new(0);
        let cancel = CancellationToken::new();
        let running = turn.lock();

        std::thread::scope(|scope| {
            // A failing assertion below ends the waiting plan too, so the scope ends and the test fails rather than hangs.
            let _stop_waiting = cancel.clone().drop_guard();
            let waiter = scope.spawn(|| wait_for_turn(&turn, &waiting, MAX_WAITING_PLANS, &cancel).map(drop));
            let deadline = Instant::now() + Duration::from_secs(60);
            while waiting.load(Ordering::Acquire) == 0 {
                assert!(Instant::now() < deadline, "the plan never waited for its turn");
                std::thread::sleep(Duration::from_millis(10));
            }

            drop(running);
            waiter
                .join()
                .expect("the waiting plan")
                .expect("a plan gets its turn once the running plan ends");
        });

        assert_eq!(
            waiting.load(Ordering::Acquire),
            0,
            "a plan that got its turn is still counted as waiting"
        );
    }

    // oracle: regression DGW-535
    #[test]
    fn a_machine_temp_inside_the_run_profile_is_left_alone() {
        let profile = tempfile::tempdir().expect("create the run's profile");
        let elsewhere = tempfile::tempdir().expect("create another folder");
        let inside = profile.path().join(r"AppData\Local\Temp");
        std::fs::create_dir_all(&inside).expect("create the profile's temporary folder");

        // Spelled through the profile, but resolving outside it.
        let through_profile = profile
            .path()
            .join("..")
            .join(elsewhere.path().file_name().expect("a folder name"));

        for (case, temp, secured) in [
            ("inside", inside.as_path(), false),
            ("elsewhere", elsewhere.path(), true),
            ("spelled through the profile", through_profile.as_path(), true),
        ] {
            let folders = secure_cleanup_folders_in(temp, &[NAME], Some(profile.path()), &AtomicBool::new(false))
                .unwrap_or_else(|error| panic!("{case}: {error:#}"));

            assert_eq!(temp.join(NAME).exists(), secured, "{case}");
            assert_eq!(folders._handles.len(), usize::from(secured), "{case}");
            drop(folders);
            if secured {
                std::fs::remove_dir(temp.join(NAME)).unwrap_or_else(|error| panic!("{case}: {error}"));
            }
        }
    }

    // oracle: regression DGW-535
    #[test]
    fn a_plan_whose_machine_temp_is_inside_its_profile_still_runs_in_a_job() {
        let profile = tempfile::tempdir().expect("create the run's profile");
        let temp = profile.path().join(r"AppData\Local\Temp");
        std::fs::create_dir_all(&temp).expect("create the profile's temporary folder");
        let folders = secure_cleanup_folders_in(&temp, &[NAME], Some(profile.path()), &AtomicBool::new(false))
            .expect("leave the cleanup folders in the profile alone");
        assert!(folders._handles.is_empty(), "the plan holds a cleanup folder open");

        let job = super::super::plan_job(Some(&folders)).expect("create the plan's job");

        assert!(
            job.is_some(),
            "a plan that holds no cleanup folder open runs without a job"
        );
    }

    /// `FSCTL_REQUEST_BATCH_OPLOCK`, from the Windows SDK's `winioctl.h`.
    const FSCTL_REQUEST_BATCH_OPLOCK: u32 = 0x0009_0008;

    /// A file held with a batch oplock, whose break its holder never acknowledges.
    ///
    /// An open of the file for more than its attributes breaks the oplock and waits for the acknowledgement.
    pub(crate) struct HeldFile {
        file: File,
        event: ManuallyDrop<OwnedHandle>,
        // The pending request writes to it until it completes, so it stays in place until the drop has seen the request end, and is leaked if that can't be shown.
        overlapped: ManuallyDrop<Box<OVERLAPPED>>,
    }

    impl HeldFile {
        /// Hold `path`, retrying for a few seconds, since antivirus can hold a file the test has just written and the oplock is then not granted.
        pub(crate) fn new(path: &Path) -> Self {
            let give_up = Instant::now() + Duration::from_secs(5);
            loop {
                match Self::try_new(path) {
                    Ok(held) => return held,
                    Err(_) if Instant::now() < give_up => std::thread::sleep(Duration::from_millis(100)),
                    Err(error) => panic!("hold the file with an oplock: {error}"),
                }
            }
        }

        fn try_new(path: &Path) -> Result<Self, String> {
            use windows::Win32::Foundation::ERROR_IO_PENDING;
            use windows::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED;
            use windows::Win32::System::IO::DeviceIoControl;
            use windows::Win32::System::Threading::CreateEventW;

            // An oplock request that waits needs an overlapped handle, and the file shares everything, so that other opens wait only on the oplock.
            let file = OpenOptions::new()
                .read(true)
                .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
                .custom_flags(FILE_FLAG_OVERLAPPED.0)
                .open(path)
                .map_err(|error| format!("failed to open the file: {error}"))?;
            // SAFETY: The arguments describe a manual-reset, unsignaled, unnamed event.
            let event = unsafe { CreateEventW(None, true, false, windows::core::PCWSTR::null()) }
                .map_err(|error| format!("failed to create the event: {error}"))?;
            // SAFETY: `CreateEventW` returned a new handle that nothing else owns.
            let event = unsafe { OwnedHandle::from_raw_handle(event.0) };
            let mut overlapped = Box::new(OVERLAPPED {
                hEvent: HANDLE(event.as_raw_handle()),
                ..OVERLAPPED::default()
            });
            // SAFETY: The handle and the boxed overlapped structure are valid for the call.
            // A request that stays pending writes to the structure until it completes, and `drop` frees the structure only after seeing it complete; a request that fails is not pending.
            let requested = unsafe {
                DeviceIoControl(
                    HANDLE(file.as_raw_handle()),
                    FSCTL_REQUEST_BATCH_OPLOCK,
                    None,
                    0,
                    None,
                    0,
                    None,
                    Some(&raw mut *overlapped),
                )
            };
            // A request that stays pending is a granted oplock.
            match requested {
                Err(error) if error.code() == ERROR_IO_PENDING.to_hresult() => {}
                Err(error) => return Err(format!("the oplock was not granted: {error}")),
                Ok(()) => return Err("the oplock request completed at once".to_owned()),
            }

            Ok(Self {
                file,
                event: ManuallyDrop::new(event),
                overlapped: ManuallyDrop::new(overlapped),
            })
        }
    }

    impl Drop for HeldFile {
        fn drop(&mut self) {
            use windows::Win32::Foundation::WAIT_OBJECT_0;
            use windows::Win32::System::IO::CancelIoEx;
            use windows::Win32::System::Threading::WaitForSingleObject;

            // Fails when the request completed already, with the break.
            // SAFETY: The handle is open and the overlapped structure is the one of the pending request.
            let _ = unsafe { CancelIoEx(HANDLE(self.file.as_raw_handle()), Some(&raw const **self.overlapped)) };
            // SAFETY: The event handle is open.
            let waited = unsafe { WaitForSingleObject(HANDLE(self.event.as_raw_handle()), 10_000) };
            if waited == WAIT_OBJECT_0 {
                // SAFETY: The event is signaled, so the request ended and the kernel no longer writes to the structure; each field is dropped here once, and never used after.
                unsafe { ManuallyDrop::drop(&mut self.overlapped) };
                // SAFETY: As above.
                unsafe { ManuallyDrop::drop(&mut self.event) };
            } else if !std::thread::panicking() {
                // The kernel may still write to the structure and signal the event, so both stay allocated.
                panic!("the oplock request did not end after it was canceled: {waited:?}");
            }
        }
    }

    /// Run the bounded securing of the one folder in `names` in a temporary folder where it is a file held with an oplock, canceling after `cancel_after` if given.
    ///
    /// Returns the temporary folder's path, that path as Windows resolves it, and the outcome.
    /// The oplock is released before the securing thread is joined, so a securing that ignores its bounds fails the test instead of hanging it.
    fn secure_held_file(
        names: &'static [&'static str; 1],
        deadline: Duration,
        cancel_after: Option<Duration>,
        within: Duration,
    ) -> (PathBuf, String, anyhow::Result<()>) {
        let temp = tempfile::tempdir().expect("create the temporary folder");
        let temp_path = temp.path().to_owned();
        let resolved_temp = resolved_path(temp.path());
        let path = temp.path().join(names[0]);
        std::fs::write(&path, "planted").expect("plant the file");
        let held = HeldFile::new(&path);
        let cancel = CancellationToken::new();
        let securing = std::thread::spawn({
            let temp = temp.path().to_owned();
            let cancel = cancel.clone();
            move || secure_cleanup_folders_bounded(&temp, names, None, &cancel, deadline).map(drop)
        });

        if let Some(cancel_after) = cancel_after {
            std::thread::sleep(cancel_after);
            cancel.cancel();
        }
        let limit = Instant::now() + within;
        while !securing.is_finished() && Instant::now() < limit {
            std::thread::sleep(Duration::from_millis(10));
        }
        let finished = securing.is_finished();
        drop(held);
        let outcome = securing.join().expect("the securing thread");
        assert!(
            finished,
            "securing a file held with an oplock did not end within {within:?}"
        );
        (temp_path, resolved_temp, outcome)
    }

    // oracle: regression DGW-535
    #[test]
    fn securing_a_file_held_with_an_oplock_ends_at_the_deadline() {
        let (temp, _, outcome) = secure_held_file(&[NAME], Duration::from_secs(1), None, Duration::from_secs(10));
        let error = outcome.expect_err("securing held up by another process must refuse the plan");

        assert!(!is_canceled_error(&error), "{error:#}");
        let message = format!("{error:#}");
        assert!(message.contains(&temp.display().to_string()), "{message}");
        // The securing thread's own failure stays as the cause of the deadline message.
        assert!(1 < error.chain().count(), "{message}");
        // oracle: mutant advice to clear a folder other than Chocolatey's cache
        assert!(!message.contains("clearing that folder"), "{message}");
    }

    // oracle: regression DGW-537
    #[test]
    fn securing_stopped_at_the_deadline_on_the_cache_folder_says_how_to_recover() {
        let (_, resolved_temp, outcome) =
            secure_held_file(&[CACHE_FOLDER], Duration::from_secs(1), None, Duration::from_secs(10));
        let error = outcome.expect_err("securing held up by another process must refuse the plan");

        let message = format!("{error:#}");
        let cache = Path::new(&resolved_temp).join(CACHE_FOLDER).display().to_string();
        assert!(
            error.chain().any(|cause| {
                let cause = cause.to_string();
                cause.contains(&cache)
                    && cause.contains("clearing that folder lets elevated Chocolatey operations run again")
            }),
            "{message}"
        );
    }

    // oracle: regression DGW-535
    #[test]
    fn securing_a_file_held_with_an_oplock_returns_when_canceled() {
        let (_, _, outcome) = secure_held_file(
            &[NAME],
            Duration::from_secs(600),
            Some(Duration::from_millis(300)),
            Duration::from_secs(10),
        );
        let error = outcome.expect_err("canceled securing must not succeed");

        assert!(is_canceled_error(&error), "{error:#}");
    }
}
